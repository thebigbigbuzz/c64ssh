#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Render documentation screenshots of the C64SSH client from a real
Commodore 64 Ultimate.

Drives the client on the device over the Ultimate REST API against the
stdlib mock SSH server from tests/test_client.py (bind = this machine's LAN
address), and at each stage reads the VIC-II hires bitmap ($2000, 8000
bytes) and the screen matrix ($0400, 1000 bytes) out of the running machine
with machine:readmem.  The PNG is what the VIC-II fetches: bitmap bit set ->
cell high-nibble colour, clear -> low-nibble colour, through the factory
C64U palette (colour 7 swapped to the amber RGB the client programs via UCI
for the amber screenshots).  Pixel-exact, no camera, no emulator.

The screenshot PRGs are built with a documentation config (192.0.2.10 /
port 22 / user alice, RFC 5737 TEST-NET-1) so no real address ever appears
in an image; the login form is edited to the mock's LAN address only after
the login screenshots are taken.  Screens that contain a fingerprint show
the mock server's throwaway host key.

Usage:  python3 tools/screenshots.py [--host c64u.local] [--out docs/screenshots]
        python3 tools/screenshots.py --restore-only     # just reload the stock 80-col PRG
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

import test_client as tc          # noqa: E402  MockSshd, build_client, ...
import test_hw_c64u as hw         # noqa: E402  C64U REST driver, discover()
import c64u_find                  # noqa: E402

# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------
SCREEN_RAM = 0x0400
BITMAP = 0x2000
BORDER_X, BORDER_Y, SCALE = 32, 24, 2

# Factory C64U palette ("Pepto-ish"; mirrored by tools/emu6502.c
# uci_palette_default).  Index 7 is the yellow the amber profile reprograms
# to RGB FF B 00 through UCI Control SET_PALETTE_COLOR (src/amber.s).
PALETTE = [
    (0x00, 0x00, 0x00), (0xFF, 0xFF, 0xFF), (0x88, 0x39, 0x32),
    (0x67, 0xB6, 0x6F), (0x8B, 0x3F, 0x96), (0x55, 0xA0, 0x49),
    (0x40, 0x38, 0x79), (0xB8, 0xC7, 0x6F), (0x8B, 0x54, 0x29),
    (0x57, 0x42, 0x00), (0xB8, 0x69, 0x62), (0x50, 0x50, 0x50),
    (0x78, 0x78, 0x78), (0x9F, 0x9F, 0x9F), (0x94, 0xE0, 0x89),
    (0x78, 0x69, 0x64),
]
AMBER_RGB = (0xFF, 0xB0, 0x00)


def write_png(path: Path, width: int, height: int, rows: list[bytes]) -> None:
    """Minimal RGB8 PNG writer (stdlib only)."""
    def chunk(tag: bytes, data: bytes) -> bytes:
        c = tag + data
        return (struct.pack(">I", len(data)) + c
                + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF))
    raw = b"".join(b"\x00" + row for row in rows)
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height,
                                          8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 9))
           + chunk(b"IEND", b""))
    path.write_bytes(png)


def capture(dev: hw.C64U, path: Path, amber: bool = False) -> None:
    """Read bitmap + matrix from the running machine and render a PNG."""
    scr = dev.readmem(SCREEN_RAM, 1000)
    bmp = dev.readmem(BITMAP, 8000)
    pal = list(PALETTE)
    if amber:
        pal[7] = AMBER_RGB
    border = pal[0]                       # the client sets $D020/$D021 = 0
    w, h = 320 + 2 * BORDER_X, 200 + 2 * BORDER_Y
    rows: list[bytes] = []
    for y in range(h):
        line = bytearray()
        sy = y - BORDER_Y
        for x in range(w):
            sx = x - BORDER_X
            if 0 <= sx < 320 and 0 <= sy < 200:
                byte = bmp[(sy >> 3) * 320 + (sx >> 3) * 8 + (sy & 7)]
                cell = scr[(sy >> 3) * 40 + (sx >> 3)]
                rgb = pal[(cell >> 4) & 15] if (byte >> (7 - (sx & 7))) & 1 \
                    else pal[cell & 15]
            else:
                rgb = border
            line += bytes(rgb) * SCALE
        for _ in range(SCALE):
            rows.append(bytes(line))
    write_png(path, w * SCALE, h * SCALE, rows)
    print(f"    wrote {path.name} ({w * SCALE}x{h * SCALE})")


# ---------------------------------------------------------------------------
# session payloads sent by the mock server (what the screenshots show)
# ---------------------------------------------------------------------------
SESSION40 = (
    b"\x1b[1mls -l\x1b[0m\r\n"
    b"total 4\r\n"
    b"\x1b[1;34mdrwxr-xr-x\x1b[0m  docs/\r\n"
    b"\x1b[1;32m-rwxr-xr-x\x1b[0m  build.sh\r\n"
    b"-rw-r--r--  README.md\r\n"
    b"\x1b[35m-rw-r--r--\x1b[0m  logo.png\r\n"
    b"\x1b[36mlrwxrwxrwx\x1b[0m  latest -> README.md\r\n"
    b"\x1b[32mmock$ \x1b[0mgit status -s\r\n"
    b" \x1b[33mM\x1b[0m src/terminal.s\r\n"
    b"\x1b[31m??\x1b[0m docs/screenshots/\r\n"
    b"\x1b[38;5;208m256-colour\x1b[0m and \x1b[38;2;80;200;255mtruecolour\x1b[0m ok\r\n"
    b"\x1b[32mmock$ \x1b[0m"
)

SESSION80 = (
    b"uname -a\r\n"
    b"Linux srv 6.12.1 #1 SMP PREEMPT aarch64 GNU/Linux\r\n"
    b"\x1b[32mmock$ \x1b[0mgit log --oneline -6\r\n"
    b"4b7cad4 IL/DL, CSI parameter overflow, first_kex_packet_follows (v0.4.13)\r\n"
    b"3298e61 Debug-harness bugfix scan (v0.4.12)\r\n"
    b"656be88 License C64SSH under GPL-3.0-or-later\r\n"
    b"\x1b[32mmock$ \x1b[0m\xe2\x9d\xaf echo arrows\r\n"   # U+276F -> '>'
    b"arrows\r\n"
    b"\x1b[32mmock$ \x1b[0m"
)

_ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]")


def _check_widths(payload: bytes, cols: int) -> None:
    for line in payload.split(b"\r\n"):
        vis = _ANSI.sub(b"", line).decode("utf-8", "replace")
        assert len(vis) <= cols, f"{len(vis)} > {cols}: {vis!r}"


# ---------------------------------------------------------------------------
# device driving helpers
# ---------------------------------------------------------------------------
def cstr_len(dev: hw.C64U, labels: dict[str, int], name: str, maxlen: int) -> int:
    buf = dev.readmem(labels[name], maxlen)
    i = buf.find(0)
    return i if i >= 0 else maxlen


def type_keys(dev: hw.C64U, text: str, pause: float = 0.25) -> None:
    for k in hw.keys_for(text):
        dev.tap(k)
        time.sleep(pause)


def drive_login(dev: hw.C64U, labels: dict[str, int], host: str, port: int,
                password: str) -> None:
    """Point the login form at the mock and connect.

    The REST keyboard has no '.' key name, so Host/Port go straight into
    the form's text buffers with writemem (RETURN re-validates and parses
    them, exactly like typed input); the password goes through the
    keyboard so the masked-field path is exercised.  Only ever called
    after the login-form screenshots, so the mock's LAN address never
    lands in an image."""
    dev.writemem(labels["srv_host"], host.encode() + b"\x00")
    dev.writemem(labels["srv_port"], str(port).encode() + b"\x00")
    deadline = time.time() + 20
    while dev.readmem(labels["lg_field"], 1)[0] != 3:   # Host -> Password
        assert time.time() < deadline, "could not reach the Password field"
        dev.tap("cursor_up_down")
        time.sleep(0.5)
    typed = False
    for pause in (0.25, 0.4, 0.6):
        for _ in range(cstr_len(dev, labels, "lg_pass", 33)):
            dev.tap("inst_del")
            time.sleep(0.25)
        type_keys(dev, password, pause)
        got = dev.readmem(labels["lg_pass"], 33).split(b"\x00")[0]
        if got == password.encode():
            typed = True
            break
    assert typed, f"password field holds {got!r}, want {password!r}"
    dev.tap("return")


def wait_prompt_count(dev: hw.C64U, labels: dict[str, int], needle: str,
                      count: int, timeout: float = 180.0) -> None:
    """Wait until the screen shows `count` shell prompts (payload complete)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        txt = hw.screen_text(dev, labels)
        if txt.count(needle) >= count:
            return
        time.sleep(0.5)
    raise AssertionError(f"timeout waiting for {count}x {needle!r}:\n{txt}")


def reg16(dev: hw.C64U, labels: dict[str, int], name: str) -> int:
    b = dev.readmem(labels[name], 2)
    return b[0] | (b[1] << 8)


# ---------------------------------------------------------------------------
# screenshot scenarios
# ---------------------------------------------------------------------------
def build_shot_prgs(work: Path, variant: str) -> tuple[Path, Path]:
    """Build one client variant with the documentation boot defaults."""
    cfg = work / "cfg"
    cfg.mkdir(parents=True, exist_ok=True)
    import subprocess
    subprocess.run(
        [sys.executable, str(ROOT / "tools" / "sshconfig.py"),
         "--host", "192.0.2.10", "--port", "22", "--user", "alice",
         "--new-key", "--output", str(cfg / "ssh_config.inc")],
        capture_output=True, text=True, check=True)
    return tc.build_client(cfg, work / f"build{variant}", variant)


def scenario_40(dev: hw.C64U, out: Path, work: Path, lan_ip: str) -> None:
    """40-col colour: login form, TOFU prompt, session, scrollback view."""
    _check_widths(SESSION40, 40)
    mock = tc.MockSshd(user="alice", password="s3cret", bind=lan_ip,
                       shell_output=SESSION40)
    prg, lbl = build_shot_prgs(work, "40")
    labels = tc.parse_labels(lbl)
    try:
        print("  [40-col] booting screenshot PRG ...")
        dev.run_prg(prg.read_bytes())
        hw.wait_for(dev, labels, tc.LOGIN_FORM, timeout=60)
        capture(dev, out / "login-40.png")

        print("  [40-col] logging in (mock on %s:%d) ..." % (lan_ip, mock.port))
        drive_login(dev, labels, lan_ip, mock.port, "s3cret")
        hw.wait_for(dev, labels, "Trust this host key?", timeout=180)
        capture(dev, out / "tofu-40.png")

        dev.tap("y")
        hw.wait_for(dev, labels, "truecolour ok", timeout=180)
        wait_prompt_count(dev, labels, "mock$", 3)
        capture(dev, out / "session-40.png")

        print("  [40-col] scrollback view ...")
        mock.push(b"".join(b"LINE%03d\r\n" % i for i in range(1, 41)))
        hw.wait_for(dev, labels, "LINE040", timeout=120)
        deadline = time.time() + 60
        while reg16(dev, labels, "sb_cnt") < 20:
            assert time.time() < deadline, "scrollback ring did not fill"
            time.sleep(0.5)
        hw.sb_combo(dev, shift=True)
        deadline = time.time() + 30
        while dev.readmem(labels["sb_mode"], 1)[0] != 1:
            assert time.time() < deadline, "scrollback view did not open"
            time.sleep(0.25)
        time.sleep(0.5)
        capture(dev, out / "scrollback-40.png")
        hw.sb_combo(dev, shift=False)             # forward to newest page
        time.sleep(0.3)
        dev.tap("run_stop")                       # leave the view
    finally:
        mock.stop()


def scenario_80(dev: hw.C64U, out: Path, work: Path, lan_ip: str) -> None:
    """80-col mono: profile chooser, amber login form, amber session."""
    _check_widths(SESSION80, 80)
    mock = tc.MockSshd(user="alice", password="s3cret", bind=lan_ip,
                       shell_output=SESSION80)
    prg, lbl = build_shot_prgs(work, "80")
    labels = tc.parse_labels(lbl)
    try:
        print("  [80-col] booting screenshot PRG ...")
        dev.run_prg(prg.read_bytes())
        hw.wait_for(dev, labels, "Select display profile", timeout=60)
        capture(dev, out / "chooser-80.png")

        dev.tap("3")                              # amber profile
        hw.wait_for(dev, labels, tc.LOGIN_FORM, timeout=60)
        capture(dev, out / "login-80-amber.png", amber=True)

        print("  [80-col] logging in (mock on %s:%d) ..." % (lan_ip, mock.port))
        drive_login(dev, labels, lan_ip, mock.port, "s3cret")
        hw.wait_for(dev, labels, "Trust this host key?", timeout=180)
        dev.tap("y")
        hw.wait_for(dev, labels, "arrows", timeout=180)
        wait_prompt_count(dev, labels, "mock$", 4)
        capture(dev, out / "session-80-amber.png", amber=True)
    finally:
        mock.stop()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", help="C64U address (default: UDP ident discovery)")
    ap.add_argument("--out", default=str(ROOT / "docs" / "screenshots"))
    ap.add_argument("--keep-tmp", action="store_true")
    ap.add_argument("--restore-only", action="store_true",
                    help="only reload build/c64ssh80.prg on the device")
    args = ap.parse_args()

    host = args.host or hw.discover()
    if not host:
        raise SystemExit("no C64 Ultimate found on the LAN (use --host)")
    dev = hw.C64U(host)
    info = dev.info()
    print(f"C64 Ultimate at {host}: {info.get('product')} "
          f"firmware {info.get('firmware_version')}")

    if args.restore_only:
        dev.run_prg((ROOT / "build" / "c64ssh80.prg").read_bytes())
        print("restored build/c64ssh80.prg on the device")
        return

    lan_ip, _ = c64u_find.local_ipv4()
    if lan_ip.startswith(("127.", "169.254.")):
        raise SystemExit(f"no usable LAN address on this machine ({lan_ip})")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="c64ssh_shots_"))
    t0 = time.time()
    try:
        scenario_40(dev, out, work, lan_ip)
        scenario_80(dev, out, work, lan_ip)
    finally:
        if not args.keep_tmp:
            import shutil
            shutil.rmtree(work, ignore_errors=True)
    # leave the device the way we found it: the released 80-column build
    dev.run_prg((ROOT / "build" / "c64ssh80.prg").read_bytes())
    print(f"done in {time.time() - t0:.0f}s; screenshots in {out}; "
          "device restored to build/c64ssh80.prg")


if __name__ == "__main__":
    main()
