#!/usr/bin/env python3
"""Real-hardware test: run C64SSH on a Commodore 64 Ultimate on the LAN.

Finds a C64 Ultimate with the Ultimate Ident Service (UDP port 64 broadcast +
unicast to every ARP host, see tools/c64u_find.py), then drives it over its
REST API (firmware 1.2.1: `machine:readmem`, `machine:input`,
`runners:run_prg`):

  1. starts a throwaway sshd on this machine's LAN address and builds the
     client with an ssh_config.inc pointing at it;
  2. POSTs the PRG to `runners:run_prg` (the device resets, DMA-loads and
     runs it - no menu, no SD card file needed);
  3. reads the boot menu back out of the C64's memory ($E000 terminal grid) and
     checks the VIC-II state: D011=$3B (hires bitmap), D016 40 columns /
     hires, D018 matrix $0400 bitmap $2000, DD00 VIC bank 0, matrix $F0, and
     **all 1000 hires bitmap cells against font8, character-major**
     (bitmap + row*320 + col*8 + py) - the layout bug that only showed on
     real hardware;
  4. taps 3 (80x25 amber) over `machine:input`, accepts the TOFU host-key
     prompt with y, waits for the interactive shell, types
     `echo hello123` and requires a screen line that is exactly `hello123`;
  5. checks the sshd log for `Accepted publickey`.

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
          tries: int = 3) -> bytes:
    cmd = ["curl", "-s", "-m", str(int(timeout))]
    if json_body is not None:
        cmd += ["-X", "POST", "-H", "Content-Type: application/json",
                "-d", json.dumps(json_body)]
    elif data is not None:
        cmd += ["-X", "POST", "--data-binary", "@-",
                "-H", "Content-Type: application/octet-stream"]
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

    def run_prg(self, prg: bytes) -> None:
        rep = json.loads(_curl(self.base, "/v1/runners:run_prg", data=prg,
                               timeout=120.0))
        assert not rep.get("errors"), f"run_prg: {rep}"

    def tap(self, *keys: str) -> None:
        events = [{"kind": "keyboard", "inputs": [k], "transition": "tap"}
                  for k in keys]
        for i in range(0, len(events), 32):        # API limit: 64 events
            rep = json.loads(_curl(self.base, "/v1/machine:input",
                                   json_body={"events": events[i:i + 32]}))
            assert not rep.get("errors"), f"machine:input: {rep}"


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


def discover(timeout: float = 2.5) -> str | None:
    """UDP ident on port 64: broadcast plus unicast to every ARP host."""
    token = f"c64ssh{os.getpid() % 100000:05d}"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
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


def check_vic_and_bitmap(dev: C64U, labels: dict[str, int]) -> None:
    """The 40-column colour menu: VIC registers, matrix and every bitmap cell."""
    d011 = dev.readmem(0xD011, 1)[0]
    d016 = dev.readmem(0xD016, 1)[0]
    d018 = dev.readmem(0xD018, 1)[0]
    dd00 = dev.readmem(0xDD00, 1)[0]
    assert d011 == 0x3B, f"D011=${d011:02X}, want $3B (hires bitmap, display on)"
    assert d016 & 0x18 == 0x08, f"D016=${d016:02X}, want 40 columns, hires"
    assert d018 & 0xFE == 0x18, f"D018=${d018:02X}, want matrix $0400 / bitmap $2000"
    assert dd00 & 3 == 3, f"DD00=${dd00:02X}: VIC not in bank 0"
    matrix = dev.readmem(0x0400, 1000)
    t_row = dev.readmem(labels["t_row"], 1)[0]
    t_col = dev.readmem(labels["t_col"], 1)[0]
    want_mat = bytearray([0xF0] * 1000)
    want_mat[t_row * 40 + t_col] = 0x0F          # cursor cell, reversed
    assert matrix == bytes(want_mat), "screen matrix is not $F0 with a $0F cursor cell"
    print("  PASS VIC: D011=$3B hires bitmap, D016 40/hires, D018 $18, bank 0, matrix $F0/$0F")

    chars = dev.readmem(labels["term_chars"], 1000)
    attrs = dev.readmem(labels["term_attr"], 1000)
    bmp = dev.readmem(0x2000, 8000)
    f8 = FONT8_BIN.read_bytes()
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
    assert not bad, (
        f"{len(bad)} bitmap cells do not match font8 in the character-major "
        f"layout (bitmap + row*320 + col*8 + py); first: {bad[:8]}")
    print("  PASS bitmap: 1000/1000 cells match font8, character-major layout")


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
    server = tc.LocalSshd(work, bind=lan_ip)
    try:
        print(f"  starting sshd on {lan_ip}:{server.port} ...")
        server.setup()
        prg, lbl = tc.build_client(work, work / "build")
        labels = dict(tc.parse_labels(lbl))

        t0 = time.time()
        dev.run_prg(prg.read_bytes())
        wait_for(dev, labels, "Select display profile", timeout=180)
        cols, rows = screen(dev, labels)
        assert cols == 40, f"boot menu is {cols} columns, want 40"
        assert any("C64SSH 0.2" in r for r in rows), "\n".join(rows)
        # runtime-editable server address block: shows the compiled defaults
        assert any("5 = Connection settings" in r for r in rows), "\n".join(rows)
        assert any(f"Host:     {lan_ip}" in r for r in rows), "\n".join(rows)
        assert any(f"Port:     {server.port}" in r for r in rows), "\n".join(rows)
        print(f"  PASS boot menu on the real C64U: Connection settings block shows "
              f"Host {lan_ip} / Port {server.port} ({time.time() - t0:.1f}s)")

        check_vic_and_bitmap(dev, labels)

        # 80x25 amber profile -> the client connects at once
        dev.tap("3")
        wait_for(dev, labels, "Trust this host key?", timeout=300)
        cols, _ = screen(dev, labels)
        assert cols == 80, f"profile 3 is {cols} columns, want 80"
        assert "SHA256:" in tc.flatten(screen_text(dev, labels))
        print(f"  PASS 80-col amber + KEX + TOFU prompt ({time.time() - t0:.1f}s)")

        dev.tap("y")
        deadline = time.time() + 300
        while time.time() < deadline:
            txt = screen_text(dev, labels)
            flat = tc.flatten(txt)
            if (txt.strip() and "Trust this host key" not in flat
                    and "Opening session channel" not in flat
                    and "Authenticating" not in flat):
                break
            time.sleep(0.5)
        else:
            raise AssertionError(f"no interactive shell prompt:\n{screen_text(dev, labels)}")
        print(f"  PASS public-key auth + interactive shell ({time.time() - t0:.1f}s)")

        # one key at a time with a pause: a batched tap burst can drop
        # characters because the client's session loop also services the
        # network between matrix scans
        for k in keys_for("echo hello123\n"):
            dev.tap(k)
            time.sleep(0.35)
        deadline = time.time() + 120
        got = None
        while time.time() < deadline:
            _, rows = screen(dev, labels)
            if any(r.strip() == "hello123" for r in rows):
                got = rows
                break
            time.sleep(0.5)
        assert got is not None, \
            f"`echo hello123` output did not appear:\n{screen_text(dev, labels)}"
        print(f"  PASS shell echo on real hardware ({time.time() - t0:.1f}s)")

        log = server.wait_log("Accepted publickey", timeout=15)
        assert "Accepted publickey" in log
        print("  PASS sshd log: Accepted publickey")
        print("  PASS real C64 Ultimate end-to-end SSH")
        return 0
    finally:
        server.stop()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
