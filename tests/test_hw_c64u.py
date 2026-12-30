#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real-hardware test: run C64SSH on a Commodore 64 Ultimate on the LAN.

Finds a C64 Ultimate with the Ultimate Ident Service (UDP port 64 broadcast +
unicast to every ARP host, see tools/c64u_find.py), then drives it over its
REST API (firmware 1.2.1: `machine:readmem`, `machine:input`,
`runners:run_prg`):

  1. starts a throwaway sshd on this machine's LAN address with a stock-style
     configuration (ed25519 + ecdsa + rsa host keys, no algorithm pinning, so
     its KEXINIT is the big >1024-byte one) and builds both client variants
     (build/c64ssh40.prg 40-col colour, build/c64ssh80.prg 80-col mono) with
     an ssh_config.inc pointing at it;
  2. POSTs c64ssh40.prg to `runners:run_prg` (the device resets, DMA-loads
     and runs it - no menu, no SD card file needed);
  3. reads the 40-column boot screen back out of the C64's memory ($E000
     terminal grid): it is the password-only login form (Host / Port / User /
     Password, Host active, no Auth row, no '5 = Connection settings'), and
     checks the VIC-II state: D011=$3B (hires bitmap; bit 7 is the live
     raster line's bit 8 on readback and is masked), D016 40 columns /
     hires, D018 matrix $0400 bitmap $2000, DD00 VIC bank 0, matrix $F0 with
     $0F for the reverse-video (active Host) cells and the cursor cell, and
     **all 1000 hires bitmap cells against font8, character-major** (bitmap
     + row*320 + col*8 + py) - the layout bug that only showed on real
     hardware;
  4. the login form is password-only; the retained (hidden) public-key path
     is enabled for this test by writing lg_method = 0 in RAM, then RETURN
     connects: accepts the TOFU host-key prompt with y, waits for the
     interactive shell, types `echo hello123` and requires a screen line that
     is exactly `hello123`; then REU scrollback in the live shell: types
     `seq 1 60` (the ring captures the ~40 scrolled-off lines, sb_last = 63),
     C=+SHIFT+CRSR opens the 24 lines above the live screen (14..37) and
     pages back to the clamped oldest page (lines 1..N), C=+CRSR pages
     forward to the newest page and then to the live screen, C=+CRSR alone
     opens the view and RUN/STOP leaves it (`sb_combo` holds the modifiers
     with REST `press` events around the CRSR down tap);
  5. runs c64ssh80.prg: profile chooser at 80 columns (matrix $D0 green,
     keys 2 green / 3 amber / 4 white, no settings block), taps 3 (amber) ->
     login form, matrix $70, lg_method = 0 in RAM, RETURN -> the same TOFU +
     public-key auth + `echo hello123`, then the same scrollback stage in
     80 columns (view bar `C=+CRSR page  RUN/STOP live`);
  6. checks the sshd log for `Accepted publickey`;
  7. password login on real hardware (the user-facing flow): starts the
     stdlib `MockSshd` on the LAN address (user `alice`, password `s3cret`,
     the OpenSSH 10.6 post-auth `hostkeys-00@openssh.com` GLOBAL_REQUEST
     with a ~2 KB ML-DSA-44 key right after USERAUTH_SUCCESS, and the fish
     4.x-style startup batch: DCS XTGETTCAP / XTVERSION / kitty / DA1
     queries followed by >256 bytes of output), runs a 40-col build
     configured for `lan_ip:mock.port`, moves the login form to the Password
     field, types the password, RETURN, accepts the TOFU prompt with `y` and
     requires the `mock$` prompt, the query responses (`ESC[?1;2c` for DA1,
     nothing leaked to the screen) and the end of the big output; the mock
     must receive a `password` auth request carrying the typed password (its
     `sessions_ok` counter only increments when the session ends).  Finally
     deterministic REU scrollback: the mock pushes 60 `L001..L060` lines
     (live rows L038..L060, >= 37 captured), C=+SHIFT+CRSR shows L014..L037,
     and a `PUSHED` line pushed while the view is open closes the view and
     lands on the live screen (`sb_feed`).

  (The real-sshd part only accepts the generated public key, so it uses the
  same RAM-only lg_method = 0 switch as tests/test_client.py's real-sshd
  layers.  The user-facing password login is verified by
  tests/test_client.py's MockSshd layers in the emulator, and on the real
  C64U against the LAN MockSshd in step 7.)

If no device or no sshd is found the script reports SKIP.  On this Mac
Python's own TCP sockets are blocked by the local network privacy permission
while curl is allowed, so HTTP goes through curl; the UDP ident and the ARP
sweep stay in Python.

Usage:
  python3 tests/test_hw_c64u.py                  # find the device, then run
  python3 tests/test_hw_c64u.py --host c64u.local
  C64U_HOST=c64u.local python3 tests/test_hw_c64u.py
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

import c64u_find  # noqa: E402
import test_client as tc  # noqa: E402

FONT8_BIN = ROOT / "build" / "fonts" / "font8x8_c64_128.bin"


# ---------------------------------------------------------------------------
# REST transport (curl: allowed by the local-network permission, Python is not)
# ---------------------------------------------------------------------------
def _curl(base: str, path: str, data: bytes | None = None,
          json_body: dict | None = None, timeout: float = 30.0,
          tries: int = 3, method: str | None = None) -> bytes:
    cmd = ["curl", "-s", "-m", str(int(timeout))]
    if json_body is not None:
        cmd += ["-X", "POST", "-H", "Content-Type: application/json",
                "-d", json.dumps(json_body)]
    elif data is not None:
        cmd += ["-X", "POST", "--data-binary", "@-",
                "-H", "Content-Type: application/octet-stream"]
    elif method:
        cmd += ["-X", method]
    cmd.append(base + path)
    last = None
    for _ in range(tries):
        r = subprocess.run(cmd, input=data, capture_output=True)
        if r.returncode == 0:
            return r.stdout
        last = r.stderr.decode(errors="replace").strip()
        time.sleep(0.3)
    raise AssertionError(f"curl {path} failed: {last}")


class C64U:
    """The subset of the Ultimate REST API this test needs."""

    def __init__(self, host: str, timeout: float = 30.0) -> None:
        self.host = host
        self.base = f"http://{host}"
        self.timeout = timeout

    def info(self) -> dict:
        return json.loads(_curl(self.base, "/v1/info", timeout=self.timeout))

    def readmem(self, addr: int, length: int) -> bytes:
        raw = _curl(self.base,
                    f"/v1/machine:readmem?address={addr:04X}&length={length}",
                    timeout=self.timeout)
        assert len(raw) == length, f"readmem ${addr:04X} gave {len(raw)} bytes"
        return raw

    def writemem(self, addr: int, data: bytes) -> None:
        rep = json.loads(_curl(
            self.base,
            f"/v1/machine:writemem?address={addr:04X}&data={data.hex().upper()}",
            method="PUT", timeout=self.timeout))
        assert not rep.get("errors"), f"writemem ${addr:04X}: {rep}"

    def run_prg(self, prg: bytes) -> None:
        rep = json.loads(_curl(self.base, "/v1/runners:run_prg", data=prg,
                               timeout=120.0))
        assert not rep.get("errors"), f"run_prg: {rep}"

    def input(self, events: list[dict]) -> None:
        """Apply REST input events (keyboard press / release / tap)."""
        for i in range(0, len(events), 32):        # API limit: 64 events
            rep = json.loads(_curl(self.base, "/v1/machine:input",
                                   json_body={"events": events[i:i + 32]}))
            assert not rep.get("errors"), f"machine:input: {rep}"

    def tap(self, *keys: str) -> None:
        self.input([{"kind": "keyboard", "inputs": [k], "transition": "tap"}
                    for k in keys])


def keys_for(text: str) -> list[str]:
    """ASCII text -> REST key names (lowercase letters, digits, space, return)."""
    out = []
    for ch in text:
        if ch == " ":
            out.append("space")
        elif ch == "\n":
            out.append("return")
        else:
            out.append(ch)
    return out


def type_command(dev: C64U, labels: dict[str, int], cmd: str,
                 pause: float = 0.35, attempts: int = 4) -> None:
    """Type cmd at the shell prompt, confirm the client's local echo, then
    press RETURN.

    A short REST `tap` can land inside the client's UCI READ_SOCKET window on
    real hardware and be dropped (a lost 's' turned `seq 1 60` into
    `eq 1 60`, which zsh rejected).  The echoed line is checked before RETURN;
    a mangled line is erased with inst_del (DEL) and retyped."""
    for _ in range(attempts):
        for k in keys_for(cmd):
            dev.tap(k)
            time.sleep(pause)
        deadline = time.time() + 4.0
        echoed = False
        while time.time() < deadline:
            # The 40-column prompt is 30 chars, so a 13-char command wraps
            # onto the next grid row; join the non-empty body rows and check
            # the tail instead of a single row.
            _, rows = screen(dev, labels)
            joined = "".join(r for r in rows[1:] if r.strip()).rstrip()
            if joined.endswith(cmd):
                echoed = True
                break
            time.sleep(0.2)
        if echoed:
            dev.tap("return")
            time.sleep(pause)
            return
        # erase the mangled partial input before retrying
        for _ in range(len(cmd) + 2):
            dev.tap("inst_del")
            time.sleep(0.12)
    raise AssertionError(
        f"could not type {cmd!r} at the shell prompt:\n"
        + screen_text(dev, labels))


def discover(timeout: float = 2.5) -> str | None:
    """UDP ident on port 64: broadcast plus unicast to every ARP host."""
    token = f"c64ssh{os.getpid() % 100000:05d}"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", 0))
        ip, mask = c64u_find.local_ipv4()
        net = c64u_find.ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
        for target in (str(net.broadcast_address), "255.255.255.255"):
            try:
                sock.sendto(c64u_find.ident_request(token), (target, 64))
            except OSError:
                pass
        for h in c64u_find.arp_hosts():
            try:
                sock.sendto(c64u_find.ident_request(token), (h, 64))
            except OSError:
                pass
        replies = c64u_find.ident_collect(sock, token, timeout)
        for h in c64u_find.arp_hosts():              # unicast retry
            try:
                sock.sendto(c64u_find.ident_request(token), (h, 64))
            except OSError:
                pass
        replies += c64u_find.ident_collect(sock, token, 1.0)
        for r in replies:
            if "Ultimate" in r.get("product", "") or "64" in r.get("product", ""):
                return r["_addr"]
        return replies[0]["_addr"] if replies else None
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# screen / bitmap helpers
# ---------------------------------------------------------------------------
def screen(dev: C64U, labels: dict[str, int]) -> tuple[int, list[str]]:
    cols = dev.readmem(labels["t_cols"], 1)[0]
    if cols not in (40, 80):
        return cols, []
    raw = dev.readmem(labels["term_chars"], cols * 25)
    rows = [raw[r * cols:(r + 1) * cols].decode("latin-1").rstrip()
            for r in range(25)]
    return cols, rows


def screen_text(dev: C64U, labels: dict[str, int]) -> str:
    return "\n".join(screen(dev, labels)[1])


def wait_for(dev: C64U, labels: dict[str, int], needle: str,
             timeout: float = 180.0) -> str:
    deadline = time.time() + timeout
    txt = ""
    while time.time() < deadline:
        txt = screen_text(dev, labels)
        if needle in tc.flatten(txt):
            return txt
        time.sleep(0.5)
    raise AssertionError(f"timeout waiting for {needle!r} on the C64U screen:\n{txt}")


def wait_matrix(dev: C64U, want: set[int], timeout: float = 15.0,
                what: str = "") -> bytes:
    """Poll the VIC screen matrix until every byte is in `want`.

    The menu text lands in term_chars before render_dirty has finished
    repainting the matrix and bitmap, so the reads must settle."""
    deadline = time.time() + timeout
    matrix = b""
    while time.time() < deadline:
        matrix = dev.readmem(0x0400, 1000)
        if set(matrix) == want:
            return matrix
        time.sleep(0.25)
    raise AssertionError(f"screen matrix did not settle to {sorted(want)} "
                         f"({what}): got {sorted(set(matrix))}")


def check_vic_and_bitmap(dev: C64U, labels: dict[str, int]) -> None:
    """The 40-col colour login form: VIC registers, matrix and every bitmap cell."""
    d011 = dev.readmem(0xD011, 1)[0]
    d016 = dev.readmem(0xD016, 1)[0]
    d018 = dev.readmem(0xD018, 1)[0]
    dd00 = dev.readmem(0xDD00, 1)[0]
    # $D011 bit 7 reads back as the live raster line's bit 8 (set during
    # raster 256-311), so mask it: $3B and $BB are the same mode.
    assert d011 & 0x7F == 0x3B, \
        f"D011=${d011:02X} (masked ${d011 & 0x7F:02X}), want $3B (hires bitmap, display on)"
    assert d016 & 0x18 == 0x08, f"D016=${d016:02X}, want 40 columns, hires"
    assert d018 & 0xFE == 0x18, f"D018=${d018:02X}, want matrix $0400 / bitmap $2000"
    assert dd00 & 3 == 3, f"DD00=${dd00:02X}: VIC not in bank 0"
    # matrix $F0 everywhere, $0F for reverse-video cells (the active Host
    # field, term_attr bit 0) and the cursor cell (toggled); the renderer
    # paints the matrix and bitmap row by row, so poll until it matches.
    deadline = time.time() + 15.0
    matrix = b""
    want_mat = b""
    while time.time() < deadline:
        matrix = dev.readmem(0x0400, 1000)
        attrs = dev.readmem(labels["term_attr"], 1000)
        t_row = dev.readmem(labels["t_row"], 1)[0]
        t_col = dev.readmem(labels["t_col"], 1)[0]
        want_mat = bytearray([0xF0] * 1000)
        for i in range(1000):
            if attrs[i] & 1:                     # reverse video cell
                want_mat[i] = 0x0F
        want_mat[t_row * 40 + t_col] ^= 0xFF     # cursor cell, toggled
        if matrix == bytes(want_mat):
            break
        time.sleep(0.25)
    assert matrix == bytes(want_mat), (
        "screen matrix is not $F0/$0F (reverse Host field + cursor): "
        f"cursor ({t_row},{t_col}), bytes {sorted(set(matrix))}")
    print("  PASS VIC: D011=$3B hires bitmap, D016 40/hires, D018 $18, bank 0, "
          "matrix $F0/$0F (reverse Host field + cursor)")

    chars = dev.readmem(labels["term_chars"], 1000)
    attrs = dev.readmem(labels["term_attr"], 1000)
    f8 = FONT8_BIN.read_bytes()
    deadline = time.time() + 15.0
    bad: list[tuple[int, int]] = []
    while time.time() < deadline:
        bmp = dev.readmem(0x2000, 8000)
        bad = []
        for r in range(25):
            for c in range(40):
                ch, at = chars[r * 40 + c], attrs[r * 40 + c]
                idx = ch - 0x20 if 0x20 <= ch <= 0x9F else 0x7F
                g = list(f8[idx * 8:idx * 8 + 8])
                if at & 2:
                    g = [(v | (v >> 1)) & 0xFF for v in g]
                if at & 4:
                    g[7] = 0xFF
                if bmp[r * 320 + c * 8:r * 320 + c * 8 + 8] != bytes(g):
                    bad.append((r, c))
        if not bad:
            break
        time.sleep(0.25)
    assert not bad, (
        f"{len(bad)} bitmap cells do not match font8 in the character-major "
        f"layout (bitmap + row*320 + col*8 + py); first: {bad[:8]}")
    print("  PASS bitmap: 1000/1000 cells match font8, character-major layout")


def force_pubkey(dev: C64U, labels: dict[str, int]) -> None:
    """The login form is password-only (lg_method = 1).  The public-key path
    is still linked in the PRG; the throwaway sshd only accepts the generated
    key, so write lg_method = 0 in RAM before RETURN (same RAM-only switch as
    tests/test_client.py's real-sshd layers; not reachable from the UI)."""
    addr = labels["lg_method"]
    dev.writemem(addr, b"\x00")
    deadline = time.time() + 5.0
    while time.time() < deadline:
        if dev.readmem(addr, 1) == b"\x00":
            return
        time.sleep(0.1)
    raise AssertionError("could not set lg_method = 0 on the C64U")


def wait_log_count(server: tc.LocalSshd, needle: str, n: int,
                   timeout: float = 15.0) -> None:
    """Wait until the sshd log holds more than n occurrences of needle."""
    deadline = time.time() + timeout
    log = ""
    while time.time() < deadline:
        log = server.log_text()
        if log.count(needle) > n:
            return
        time.sleep(0.2)
    raise AssertionError(f"timeout waiting for #{n + 1} {needle!r}; log tail:\n{log[-1500:]}")


# ---------------------------------------------------------------------------
# REU scrollback on the real machine (C= + CRSR view)
# ---------------------------------------------------------------------------
def _sb_reg16(dev: C64U, labels: dict[str, int], name: str) -> int:
    b = dev.readmem(labels[name], 2)
    return b[0] | (b[1] << 8)


def _sb_nums(rows: list[str]) -> list[int]:
    """The 1-2 digit line numbers among screen rows (seq output `1`..`60`;
    a 3-digit remainder like a wrapped `echo hello123` -> `123` is not a
    line number)."""
    return [int(r) for r in rows if r.strip().isdigit() and len(r.strip()) <= 2]


def sb_combo(dev: C64U, shift: bool) -> None:
    """Press C= (+ left_shift) + CRSR down on the C64U over the REST input
    API.  The modifier(s) are held with `press`, CRSR down is tapped and
    then the modifier(s) released: the client scans the keyboard matrix one
    column at a time, so the modifiers must already be down at the scan
    that sees the new CRSR edge (a single `tap` of all three keys could read
    column 0 before columns 1/7)."""
    mods = ["commodore", "left_shift"] if shift else ["commodore"]
    dev.input([{"kind": "keyboard", "inputs": mods, "transition": "press"}])
    time.sleep(0.3)
    dev.tap("cursor_up_down")
    time.sleep(0.4)
    dev.input([{"kind": "keyboard", "inputs": mods, "transition": "release"}])
    time.sleep(0.5)


def wait_sb(dev: C64U, labels: dict[str, int], what: str, pred,
            timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return
        time.sleep(0.15)
    raise AssertionError(f"timeout waiting for {what} (sb_last="
                         f"{dev.readmem(labels['sb_last'], 1)[0]} sb_cnt="
                         f"{_sb_reg16(dev, labels, 'sb_cnt')} sb_q="
                         f"{_sb_reg16(dev, labels, 'sb_q')} sb_mode="
                         f"{dev.readmem(labels['sb_mode'], 1)[0]}):\n"
                         + screen_text(dev, labels))


def check_scrollback(dev: C64U, labels: dict[str, int], cols: int,
                     session_bar: str, scrollbar: str, t0: float) -> None:
    """Real-hardware REU scrollback in the live shell (C=+CRSR view).

    Runs `seq 1 60`: ~40 lines scroll off (the login notice, the earlier
    command lines and the first lines of output) and are captured in the
    REU ring; C=+SHIFT+CRSR opens the 24 lines above the live screen
    (14..37), pages back (clamped at the oldest page: lines 1..N),
    C=+CRSR returns to the newest page and then leaves the view to the
    live screen, C=+CRSR alone opens the view from live, and RUN/STOP
    leaves it."""
    sb_last = dev.readmem(labels["sb_last"], 1)[0]
    assert sb_last == 63, f"sb_last={sb_last}, want 63 (64-bank REU ring cap)"
    _, rows = screen(dev, labels)
    assert rows[0] == session_bar, f"session bar missing: {rows[0]!r}"
    live_col = dev.readmem(labels["t_col"], 1)[0]

    type_command(dev, labels, "seq 1 60")
    wait_sb(dev, labels, "seq 1 60 output + ring capture",
            lambda: (_sb_reg16(dev, labels, "sb_cnt") >= 37
                     and screen(dev, labels)[1][23] == "60" and
                     dev.readmem(labels["sb_mode"], 1)[0] == 0), timeout=60)
    cnt = _sb_reg16(dev, labels, "sb_cnt")
    _, rows = screen(dev, labels)
    assert rows[0] == session_bar, f"session bar missing: {rows[0]!r}"
    assert rows[23] == "60", f"live row 23 {rows[23]!r} != '60'"
    print(f"  PASS {cols}-col REU scrollback: seq 1 60 -> {cnt} lines captured "
          f"in the REU ring (sb_last=63) ({time.time() - t0:.1f}s)")

    # open: C= + SHIFT + CRSR down -> 24 lines above the live screen
    sb_combo(dev, True)
    wait_sb(dev, labels, "scrollback view to open",
            lambda: dev.readmem(labels["sb_mode"], 1)[0] == 1)
    assert _sb_reg16(dev, labels, "sb_q") == 24
    assert dev.readmem(labels["t_col"], 1)[0] == 0xFF, \
        "live cursor must be hidden in the view"
    _, rows = screen(dev, labels)
    assert rows[0] == scrollbar, f"view bar {rows[0]!r} != {scrollbar!r}"
    view = _sb_nums(rows[1:25])
    assert len(view) == 24, "view rows are not 24 numbers:\n" + "\n".join(rows)
    assert view == list(range(view[0], view[0] + 24)), view
    assert view[-1] == 37, f"newest page should end at 37: {view}"
    print(f"  PASS {cols}-col scrollback view: C=+SHIFT+CRSR opens "
          f"{view[0]}..{view[-1]}, bar {scrollbar!r} ({time.time() - t0:.1f}s)")

    # page back: clamped at the oldest page (lines 1..22)
    sb_combo(dev, True)
    wait_sb(dev, labels, "oldest page (sb_q clamped to sb_cnt)",
            lambda: _sb_reg16(dev, labels, "sb_q") == cnt)
    _, rows = screen(dev, labels)
    assert rows[0] == scrollbar, repr(rows[0])
    old = _sb_nums(rows[1:25])
    # the first page starts with the non-numbered rows (login notice, the
    # command lines) followed by output lines 1..N
    assert old and old[0] == 1 and old == list(range(1, len(old) + 1)) \
        and 18 <= len(old) <= 22, "oldest page:\n" + "\n".join(rows)
    assert any("seq 1 60" in r for r in rows), \
        "oldest page lost the command line:\n" + "\n".join(rows)
    print(f"  PASS {cols}-col scrollback: page back shows the oldest page "
          f"(lines 1..{old[-1]}, clamped at sb_cnt={cnt})")

    sb_combo(dev, True)
    time.sleep(0.5)
    assert screen(dev, labels)[1] == rows, "page back past the oldest line moved the view"
    assert _sb_reg16(dev, labels, "sb_q") == cnt

    # page forward: newest page again (14..37), then live
    sb_combo(dev, False)
    wait_sb(dev, labels, "page forward to the newest page",
            lambda: _sb_reg16(dev, labels, "sb_q") == 24)
    _, rows = screen(dev, labels)
    assert rows[0] == scrollbar and rows[1] == "14" and rows[24] == "37", \
        "\n".join(rows)
    sb_combo(dev, False)
    wait_sb(dev, labels, "page forward to live",
            lambda: dev.readmem(labels["sb_mode"], 1)[0] == 0)
    _, rows = screen(dev, labels)
    assert rows[0] == session_bar, repr(rows[0])
    assert rows[1] == "38" and rows[23] == "60", \
        "live screen not restored:\n" + "\n".join(rows)
    assert dev.readmem(labels["t_col"], 1)[0] == live_col, \
        "live cursor not restored"
    print(f"  PASS {cols}-col scrollback: page forward -> newest page -> live "
          f"(14..37 then 38..60)")

    # C= + CRSR (no shift) also opens the view from live; RUN/STOP leaves
    sb_combo(dev, False)
    wait_sb(dev, labels, "view opened by C=+CRSR",
            lambda: dev.readmem(labels["sb_mode"], 1)[0] == 1)
    assert _sb_reg16(dev, labels, "sb_q") == 24
    dev.tap("run_stop")
    wait_sb(dev, labels, "RUN/STOP to leave the view",
            lambda: dev.readmem(labels["sb_mode"], 1)[0] == 0)
    rows = screen(dev, labels)[1]
    assert rows[0] == session_bar and rows[23] == "60", "\n".join(rows)
    print(f"  PASS {cols}-col scrollback: C=+CRSR opens, RUN/STOP leaves "
          f"({time.time() - t0:.1f}s)")


def shell_echo(dev: C64U, labels: dict[str, int],
               t0: float, cols: int) -> None:
    """At the TOFU prompt: accept, wait for the shell, run `echo hello123`."""
    dev.tap("y")
    deadline = time.time() + 300
    while time.time() < deadline:
        # screen() reads the grid over several REST calls while the client is
        # clearing/redrawing it, so a single snapshot can catch a half-cleared
        # screen.  Require the post-auth screen to be stable before typing.
        s1 = screen_text(dev, labels)
        flat = tc.flatten(s1)
        body = [r for r in s1.split("\n")[1:] if r.strip()]   # row 0 = bar
        if (body and "Trust this host key" not in flat
                and "Opening channel" not in flat
                and "Authenticating" not in flat):
            time.sleep(0.6)
            s2 = screen_text(dev, labels)
            if tc.flatten(s2) == flat and "Trust this host key" not in s2:
                break
        time.sleep(0.5)
    else:
        raise AssertionError(f"no interactive shell prompt:\n{screen_text(dev, labels)}")
    print(f"  PASS {cols}-col public-key auth + interactive shell "
          f"({time.time() - t0:.1f}s)")

    # one key at a time with a pause: a batched tap burst can drop
    # characters because the client's session loop also services the
    # network between matrix scans.  A dropped character turns the command
    # into something else (e.g. 'echo helo123'), so retry the whole command
    # a few times before declaring failure.
    for attempt in range(3):
        type_command(dev, labels, "echo hello123")
        deadline = time.time() + 60
        while time.time() < deadline:
            _, rows = screen(dev, labels)
            if any(r.strip() == "hello123" for r in rows):
                print(f"  PASS {cols}-col shell echo on real hardware "
                      f"({time.time() - t0:.1f}s)")
                return
            time.sleep(0.5)
        if attempt < 2:
            print(f"  (attempt {attempt + 1}: command line was mangled; "
                  f"retyping `echo hello123`)")
    raise AssertionError(
        f"`echo hello123` output did not appear:\n{screen_text(dev, labels)}")


# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default=os.environ.get("C64U_HOST"),
                    help="C64 Ultimate address (default: discover on the LAN)")
    args = ap.parse_args()

    host = args.host or discover()
    if not host:
        print("SKIP: no C64 Ultimate found on the LAN "
              "(Ultimate Ident Service off? pass --host)")
        return 0
    dev = C64U(host)
    try:
        info = dev.info()
    except AssertionError as e:
        print(f"SKIP: {host} does not answer the REST API ({e})")
        return 0
    print(f"  C64 Ultimate at {host}: {info.get('product')} "
          f"firmware {info.get('firmware_version')} "
          f"FPGA {info.get('fpga_version')} core {info.get('core_version')}")
    if info.get("password_protected"):
        print("SKIP: a Network Password is set; the REST calls need X-Password")
        return 0

    if tc.find_sshd() is None:
        print("SKIP: no sshd on this machine")
        return 0
    lan_ip, _ = c64u_find.local_ipv4()
    if lan_ip.startswith("127.") or lan_ip.startswith("169.254."):
        print(f"SKIP: no LAN address on this machine ({lan_ip})")
        return 0

    work = Path(tempfile.mkdtemp(prefix="c64hw_"))
    server = tc.LocalSshd(work, bind=lan_ip, stock=True)
    # The 80-column build gets its own sshd (new port + new host key): after
    # the 40-col run accepts the TOFU prompt the host key is remembered in
    # REU bank 3, which survives the PRG reload, so the same host:port would
    # print "(known host)" and skip the prompt.  A fresh host:port keeps the
    # 80-col run on the TOFU path.
    work80 = work / "srv80"
    work80.mkdir()
    server80 = tc.LocalSshd(work80, bind=lan_ip, stock=True)
    try:
        print(f"  starting stock-config sshd on {lan_ip}:{server.port} ...")
        server.setup()
        server80.setup()
        prg40, lbl40 = tc.build_client(work, work / "build40", "40")
        prg80, lbl80 = tc.build_client(work80, work / "build80", "80")

        # ---------------- 40x25 colour build --------------------------
        labels = dict(tc.parse_labels(lbl40))
        t0 = time.time()
        dev.run_prg(prg40.read_bytes())
        wait_for(dev, labels, tc.LOGIN_FORM, timeout=180)
        cols, rows = screen(dev, labels)
        assert cols == 40, f"40-col boot screen is {cols} columns, want 40"
        assert any("C64SSH 0.4" in r for r in rows), "\n".join(rows)
        # 40-col build boots straight into the password-only login form:
        # no display-profile chooser, no connection-settings menu, no Auth row
        assert any(tc.LOGIN_FORM in r for r in rows), "\n".join(rows)
        assert not any("Select display profile" in r for r in rows), "\n".join(rows)
        assert not any("1=40x25" in r for r in rows), "\n".join(rows)
        assert not any("2=80x25" in r for r in rows), "\n".join(rows)
        assert not any("Choice:" in r for r in rows), "\n".join(rows)
        assert not any("5 = Connection settings" in r for r in rows), "\n".join(rows)
        assert not any("Auth:" in r for r in rows), "\n".join(rows)
        assert any(f"Host:     {lan_ip}" in r for r in rows), "\n".join(rows)
        assert any(f"Port:     {server.port}" in r for r in rows), "\n".join(rows)
        assert any(f"User:     {server.user}" in r for r in rows), "\n".join(rows)
        assert any("Password: (none)" in r for r in rows), "\n".join(rows)
        assert dev.readmem(labels["lg_field"], 1) == b"\x00", \
            "Host must be the active field on boot"
        assert dev.readmem(labels["lg_method"], 1) == b"\x01", \
            "login must be password-only (public key hidden)"
        print(f"  PASS 40-col login form on the real C64U: Host active, no chooser, "
              f"no Auth row, Host {lan_ip} / Port {server.port} "
              f"({time.time() - t0:.1f}s)")

        check_vic_and_bitmap(dev, labels)

        # RETURN validates and connects in 40x25 colour (public-key path via RAM)
        force_pubkey(dev, labels)
        dev.tap("return")
        wait_for(dev, labels, "Trust this host key?", timeout=300)
        cols, _ = screen(dev, labels)
        assert cols == 40, f"40-col connection is {cols} columns, want 40"
        assert "SHA256:" in tc.flatten(screen_text(dev, labels))
        print(f"  PASS 40-col colour + KEX (stock KEXINIT) + TOFU prompt "
              f"({time.time() - t0:.1f}s)")
        shell_echo(dev, labels, t0, 40)
        wait_log_count(server, "Accepted publickey", 0)
        print("  PASS 40-col build: sshd log Accepted publickey")
        check_scrollback(dev, labels, 40, tc.SESSION_BAR, tc.SCROLLBAR, t0)

        # ---------------- 80x25 monochrome build ---------------------
        labels = dict(tc.parse_labels(lbl80))
        t1 = time.time()
        dev.run_prg(prg80.read_bytes())
        wait_for(dev, labels, "Select display profile", timeout=180)
        cols, rows = screen(dev, labels)
        assert cols == 80, f"80-col boot menu is {cols} columns, want 80"
        assert any("C64SSH 0.4" in r for r in rows), "\n".join(rows)
        for want in ("2=80x25 green", "3=80x25 amber", "4=80x25 white"):
            assert any(want in r for r in rows), f"{want!r} missing:\n" + "\n".join(rows)
        assert not any("1=40x25" in r for r in rows), "\n".join(rows)
        assert not any("5 = Connection settings" in r for r in rows), "\n".join(rows)
        assert not any("Auth:" in r for r in rows), "\n".join(rows)
        assert not any("Host:" in r for r in rows), "\n".join(rows)
        d011 = dev.readmem(0xD011, 1)[0]
        d016 = dev.readmem(0xD016, 1)[0]
        d018 = dev.readmem(0xD018, 1)[0]
        dd00 = dev.readmem(0xDD00, 1)[0]
        assert d011 & 0x7F == 0x3B, \
            f"D011=${d011:02X} (masked ${d011 & 0x7F:02X}), want $3B"
        assert d016 & 0x18 == 0x08, f"D016=${d016:02X}, want hires 40-cell"
        assert d018 & 0xFE == 0x18, f"D018=${d018:02X}"
        assert dd00 & 3 == 3, f"DD00=${dd00:02X}: VIC not in bank 0"
        wait_matrix(dev, {0xD0}, what="80-col green boot menu")
        print(f"  PASS 80-col profile chooser on the real C64U: 80 columns, "
              f"keys 2/3/4, matrix $D0 green ({time.time() - t1:.1f}s)")

        # key 3 = 80x25 amber -> the login form opens at 80 columns
        dev.tap("3")
        wait_for(dev, labels, tc.LOGIN_FORM, timeout=180)
        cols, rows = screen(dev, labels)
        assert cols == 80, f"80-col login form is {cols} columns, want 80"
        assert any(f"Host:     {lan_ip}" in r for r in rows), "\n".join(rows)
        assert any(f"Port:     {server80.port}" in r for r in rows), "\n".join(rows)
        assert any("User:     " in r for r in rows), "\n".join(rows)
        assert any("Password: (none)" in r for r in rows), "\n".join(rows)
        assert not any("Auth:" in r for r in rows), "\n".join(rows)
        assert not any("5 = Connection settings" in r for r in rows), "\n".join(rows)
        assert dev.readmem(labels["lg_field"], 1) == b"\x00", \
            "Host must be the active field on boot"
        assert dev.readmem(labels["lg_method"], 1) == b"\x01", \
            "login must be password-only (public key hidden)"
        wait_matrix(dev, {0x70}, what="80-col amber login form")
        print(f"  PASS 80-col amber login form (matrix $70, Host active) "
              f"({time.time() - t1:.1f}s)")

        # RETURN connects; public-key path via RAM; KEX + TOFU prompt
        force_pubkey(dev, labels)
        dev.tap("return")
        wait_for(dev, labels, "Trust this host key?", timeout=300)
        cols, _ = screen(dev, labels)
        assert cols == 80, f"80-col amber profile is {cols} columns, want 80"
        wait_matrix(dev, {0x70}, what="80-col amber TOFU prompt")
        assert "SHA256:" in tc.flatten(screen_text(dev, labels))
        print(f"  PASS 80-col amber (matrix $70) + KEX (stock KEXINIT) + TOFU "
              f"prompt ({time.time() - t1:.1f}s)")
        shell_echo(dev, labels, t1, 80)
        wait_log_count(server80, "Accepted publickey", 0)
        print("  PASS 80-col build: sshd log Accepted publickey")
        check_scrollback(dev, labels, 80, tc.SESSION_BAR80, tc.SCROLLBAR80, t1)

        # ---------------- password login (the user-facing flow) --------
        # MockSshd sends the OpenSSH 10.6 hostkeys-00 GLOBAL_REQUEST (~2 KB)
        # right after USERAUTH_SUCCESS; the old client failed here with
        # 'Protocol error / link lost.' (v0.4.3 regression, fixed).
        pw = "s3cret"
        mock = tc.MockSshd(user="alice", password=pw, bind=lan_ip,
                           big_banner=True)
        try:
            workpw = work / "pw"
            workpw.mkdir()
            subprocess.run(
                [sys.executable, str(ROOT / "tools" / "sshconfig.py"),
                 "--host", lan_ip, "--port", str(mock.port),
                 "--user", "alice", "--new-key",
                 "--output", str(workpw / "ssh_config.inc")],
                capture_output=True, text=True, check=True)
            prgpw, lblpw = tc.build_client(workpw, workpw / "build", "40")
            labels = dict(tc.parse_labels(lblpw))
            t2 = time.time()
            dev.run_prg(prgpw.read_bytes())
            wait_for(dev, labels, tc.LOGIN_FORM, timeout=180)
            cols, rows = screen(dev, labels)
            assert cols == 40, f"password run boot screen is {cols} columns"
            assert any(f"Host:     {lan_ip}" in r for r in rows), "\n".join(rows)
            assert any(f"Port:     {mock.port}" in r for r in rows), "\n".join(rows)
            assert any("User:     alice" in r for r in rows), "\n".join(rows)
            assert any("Password: (none)" in r for r in rows), "\n".join(rows)
            print(f"  PASS password-run login form on the real C64U "
                  f"({lan_ip}:{mock.port}, user alice) ({time.time() - t2:.1f}s)")

            # move to the Password field (Host -> Port -> User -> Password)
            for _ in range(3):
                dev.tap("cursor_up_down")
                time.sleep(0.4)
            assert dev.readmem(labels["lg_field"], 1) == b"\x03", \
                "could not move the login form to the Password field"
            # type the password (masked on screen; verify in RAM, retype if a
            # key was dropped)
            typed = False
            for pause in (0.25, 0.4, 0.6):
                for _ in range(len(dev.readmem(labels["lg_pass"], 16).split(b"\x00")[0])):
                    dev.tap("inst_del")
                    time.sleep(0.25)
                for k in keys_for(pw):
                    dev.tap(k)
                    time.sleep(pause)
                got = dev.readmem(labels["lg_pass"], 16).split(b"\x00")[0]
                if got == pw.encode():
                    typed = True
                    break
            assert typed, ("password field holds %r, want %r"
                           % (dev.readmem(labels["lg_pass"], 16).split(b"\x00")[0],
                              pw.encode()))
            _, rows = screen(dev, labels)
            assert any("Password: ******" in r for r in rows), "\n".join(rows)
            assert not any(pw in r for r in rows), "\n".join(rows)
            print("  PASS password typed on the real C64U (masked as ******)")

            dev.tap("return")
            wait_for(dev, labels, "Trust this host key?", timeout=300)
            print(f"  PASS password-run KEX + TOFU prompt ({time.time() - t2:.1f}s)")
            dev.tap("y")
            wait_for(dev, labels, "mock$", timeout=300)
            # fish-style startup batch: >256 B of output must arrive (the
            # old 256-byte CHANNEL_OPEN window stalled after 256 bytes) and
            # the DA1 query must be answered; DCS/private queries must not
            # leak to the screen.
            wait_for(dev, labels, "BIGEND", timeout=300)
            # 0.4.9: grid row 0 is the reverse-video command bar; the shell
            # output (BIGEND) arrived in the 24 rows below it.
            _, rows = screen(dev, labels)
            assert rows[0] == tc.SESSION_BAR, \
                f"session command bar missing on row 0: {rows[0]!r}"
            assert dev.readmem(labels["t_bar"], 1) == b"\x01", \
                "t_bar must be 1 in the interactive session"
            print(f"  PASS session command bar on the real C64U: row 0 "
                  f"{tc.SESSION_BAR!r} ({time.time() - t2:.1f}s)")
            flat = tc.flatten(screen_text(dev, labels))
            for junk in ("q696e646e", "query-os-name", ">0q", "+q"):
                assert junk not in flat, f"query leaked to screen: {junk!r}"
            deadline = time.time() + 30
            while b"\x1b[?1;2c" not in mock.shell_rx and time.time() < deadline:
                time.sleep(0.2)
            assert b"\x1b[?1;2c" in mock.shell_rx, mock.shell_rx
            # (the mock's sessions_ok increments only when the session ends)
            assert mock.error is None, f"mock server error: {mock.error!r}"
            assert mock.auth_requests and \
                mock.auth_requests[0]["method"] == b"password", \
                mock.auth_requests
            assert mock.auth_requests[0]["user"] == b"alice", mock.auth_requests
            assert mock.auth_requests[0]["password"] == pw.encode()
            print(f"  PASS password auth on the real C64U: 2028 B post-auth "
                  f"hostkeys-00 ignored, >256 B shell output, DCS swallowed, "
                  f"DA1 answered ({time.time() - t2:.1f}s)")

            # MockSshd does not echo typed characters (each CHANNEL_DATA
            # packet gets a C64SSH_PW_OK block), so verify each tap on the
            # server side and retry a dropped one.
            for ch in "hi":
                for _ in range(10):
                    before = len(mock.shell_rx)
                    dev.tap(ch)
                    deadline = time.time() + 1.5
                    while time.time() < deadline:
                        if len(mock.shell_rx) > before:
                            break
                        time.sleep(0.05)
                    else:
                        continue
                    break
                else:
                    raise AssertionError(f"tap {ch!r} never reached the mock")
            dev.tap("return")
            time.sleep(0.35)
            wait_for(dev, labels, "C64SSH_PW_OK", timeout=120)
            assert b"hi\r" in mock.shell_rx, mock.shell_rx
            print(f"  PASS password-authenticated channel data on the real "
                  f"C64U ({time.time() - t2:.1f}s)")
            assert mock.error is None, f"mock server error: {mock.error!r}"

            # REU scrollback with deterministic mock output: push 60 lines;
            # the live screen's last 23 rows become L038..L060; C=+SHIFT+CRSR
            # opens the 24 lines above (L014..L037); output pushed while the
            # view is open (PUSHED) closes the view and lands on the live
            # screen (sb_feed).
            cnt0 = _sb_reg16(dev, labels, "sb_cnt")
            mock.push(b"".join(b"L%03d\r\n" % i for i in range(1, 61)))
            wait_for(dev, labels, "L060", timeout=60)
            wait_sb(dev, labels, "60 pushed lines captured", lambda: (
                _sb_reg16(dev, labels, "sb_cnt") >= cnt0 + 37
                and dev.readmem(labels["sb_mode"], 1)[0] == 0))
            _, rows = screen(dev, labels)
            assert rows[0] == tc.SESSION_BAR, repr(rows[0])
            assert rows[1] == "L038" and rows[23] == "L060" and rows[24] == "", \
                "\n".join(rows)
            cnt1 = _sb_reg16(dev, labels, "sb_cnt")
            sb_combo(dev, True)
            wait_sb(dev, labels, "view over the pushed lines",
                    lambda: dev.readmem(labels["sb_mode"], 1)[0] == 1)
            _, rows = screen(dev, labels)
            assert rows[0] == tc.SCROLLBAR, repr(rows[0])
            assert rows[1] == "L014" and rows[24] == "L037", "\n".join(rows)
            mock.push(b"PUSHED\r\n")
            wait_sb(dev, labels, "pushed output to close the view", lambda: (
                dev.readmem(labels["sb_mode"], 1)[0] == 0
                and screen(dev, labels)[1][23] == "PUSHED"))
            _, rows = screen(dev, labels)
            assert rows[0] == tc.SESSION_BAR, repr(rows[0])
            assert rows[1] == "L039" and rows[22] == "L060", "\n".join(rows)
            assert rows[24] == "", repr(rows[24])
            assert _sb_reg16(dev, labels, "sb_cnt") == cnt1 + 1
            print(f"  PASS REU scrollback on the real C64U: 60 pushed lines -> "
                  f"{cnt1 - cnt0} captured, view L014..L037, output while "
                  f"viewing closes the view ({time.time() - t2:.1f}s)")
            assert mock.error is None, f"mock server error: {mock.error!r}"
        finally:
            mock.stop()
        print("  PASS real C64 Ultimate end-to-end SSH (both builds + password)")
        return 0
    finally:
        server.stop()
        server80.stop()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
