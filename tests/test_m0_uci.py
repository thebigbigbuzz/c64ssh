#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host verification of build/m0_uci.prg with py65 and a mock UCI device.

The mock implements the UCI register state machine at $DF1C-$DF1F closely
enough to run the spike end-to-end:
  - reads $DF1D return $C9 (or $FF when UCI is "not enabled")
  - writes $DF1D append command bytes
  - writes $DF1C handle PUSH_CMD / DATA_ACC / ABORT / CLR_ERR
  - reads $DF1C return DATA_AV / STAT_AV / reply-valid (STATE bit 5) / ERROR
  - reads $DF1E / $DF1F pop the data / status queues
and a scripted Network target ($03) that answers OPEN_TCP, WRITE_SOCKET,
READ_SOCKET (512-byte chunks) and CLOSE_SOCKET.

The test then checks:
  - the exact UCI commands the program issued (host, port, request bytes)
  - that READ_SOCKET was requested with 512-byte lengths and repeated
  - the complete 40x25 character screen buffer against a reference render
  - the no-UCI error path

Requires py65 (python3 -m pip install py65).
"""

from __future__ import annotations

import sys
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import gen_cards  # noqa: E402

try:
    from py65.devices.mpu6502 import MPU
except ImportError:
    sys.stderr.write(
        "py65 is required for tests/test_m0_uci.py\n"
        "  python3 -m pip install py65\n"
    )
    raise SystemExit(2)

PRG = ROOT / "build" / "m0_uci.prg"
PREVIEW_DIR = ROOT / "build" / "preview"

ENTRY = 0x080D
SENTINEL = 0x0380
SCREENBUF = 0x4000
BITMAP = 0x2000
SCREEN = 0x0400

HOST = "example.com"
PORT = 80
REQUEST = b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n"

RESPONSE = (
    b"HTTP/1.0 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    + b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ\r\n" * 14
)


class UciMockMem:
    """64 KB memory with a UCI state machine at $DF1C-$DF1F."""

    def __init__(self, present: bool = True, response: bytes = b"") -> None:
        self.ram = bytearray(65536)
        self.present = present
        self.remaining = bytearray(response)
        self.cmd: list[int] = []
        self.data_q: deque[int] = deque()
        self.status_q: deque[int] = deque()
        self.reply_valid = False
        self.error = False
        self.open_host: str | None = None
        self.open_port: int | None = None
        self.write_payload: bytes | None = None
        self.read_requests: list[int] = []
        self.close_count = 0
        self.sock_handle = 1
        self.commands: list[bytes] = []

    # --- UCI state helpers ---
    def _clear_queues(self) -> None:
        self.data_q.clear()
        self.status_q.clear()
        self.reply_valid = False

    def _status_reg(self) -> int:
        st = 0
        if self.reply_valid:
            st |= 0x20
        if self.data_q:
            st |= 0x80
        if self.status_q:
            st |= 0x40
        if self.error:
            st |= 0x08
        return st

    def _push(self) -> None:
        buf = bytes(self.cmd)
        self.cmd.clear()
        if self.reply_valid or self.data_q or self.status_q:
            self.error = True
            return
        self.commands.append(buf)
        if len(buf) < 2 or buf[0] != 0x03:
            self.status_q.extend(b"21,UNKNOWN COMMAND")
            self.reply_valid = True
            return
        cmd = buf[1]
        if cmd == 0x07:  # OPEN_TCP
            if len(buf) < 5:
                self.status_q.extend(b"81,INVALID PARAMS")
            else:
                port = buf[2] | (buf[3] << 8)
                host_bytes = buf[4:].split(b"\x00", 1)[0]
                self.open_host = host_bytes.decode("latin1")
                self.open_port = port
                self.data_q.append(self.sock_handle)
                self.status_q.extend(b"00,OK")
        elif cmd == 0x11:  # WRITE_SOCKET
            payload = buf[3:]
            self.write_payload = payload
            n = len(payload)
            self.data_q.extend([n & 0xFF, (n >> 8) & 0xFF])
            self.status_q.extend(b"00,OK")
        elif cmd == 0x10:  # READ_SOCKET
            if len(buf) < 5:
                self.status_q.extend(b"81,INVALID PARAMS")
            else:
                req = buf[3] | (buf[4] << 8)
                self.read_requests.append(req)
                if self.remaining:
                    take = min(req, 512)
                    chunk = bytes(self.remaining[:take])
                    del self.remaining[:take]
                    self.data_q.extend([len(chunk) & 0xFF, (len(chunk) >> 8) & 0xFF])
                    self.data_q.extend(chunk)
                    self.status_q.extend(b"00,OK")
                else:
                    self.status_q.extend(b"01,CONNECTION CLOSED BY HOST")
        elif cmd == 0x09:  # CLOSE_SOCKET
            self.close_count += 1
            self.status_q.extend(b"00,OK")
        else:
            self.status_q.extend(b"21,UNKNOWN COMMAND")
        self.reply_valid = True

    # --- bus ---
    def __getitem__(self, addr: int) -> int:
        addr &= 0xFFFF
        if addr == 0xDF1D:
            return 0xC9 if self.present else 0xFF
        if not self.present:
            return self.ram[addr]
        if addr == 0xDF1C:
            return self._status_reg()
        if addr == 0xDF1E:
            return self.data_q.popleft() if self.data_q else 0xFF
        if addr == 0xDF1F:
            return self.status_q.popleft() if self.status_q else 0xFF
        return self.ram[addr]

    def __setitem__(self, addr: int, value: int) -> None:
        addr &= 0xFFFF
        value &= 0xFF
        self.ram[addr] = value
        if not self.present:
            return
        if addr == 0xDF1D:
            self.cmd.append(value)
        elif addr == 0xDF1C:
            if value & 0x08:  # CLR_ERR
                self.error = False
            if value & 0x04:  # ABORT
                self.cmd.clear()
                self._clear_queues()
                self.error = False
            if value & 0x02:  # DATA_ACC
                self.cmd.clear()
                self._clear_queues()
            if value & 0x01:  # PUSH_CMD
                self._push()


def load_prg(mem: UciMockMem) -> None:
    prg = PRG.read_bytes()
    load = prg[0] | (prg[1] << 8)
    if load != 0x0801:
        raise AssertionError(f"PRG load address is ${load:04X}, expected $0801")
    body = prg[2:]
    mem.ram[load:load + len(body)] = body


def run_until_done(mem: UciMockMem, limit: int = 20_000_000) -> tuple[int, int]:
    mpu = MPU(memory=mem, pc=ENTRY)
    for n in range(1, limit + 1):
        mpu.step()
        if mem.ram[SENTINEL] == 0xA5:
            return n, mpu.processorCycles
    raise AssertionError(f"program did not reach the sentinel in {limit} instructions")


def screen_rows(mem: UciMockMem) -> list[str]:
    raw = bytes(mem.ram[SCREENBUF:SCREENBUF + 1000])
    return [raw[r * 40:(r + 1) * 40].decode("latin1") for r in range(25)]


def expected_response_rows(resp: bytes, start_row: int = 7) -> list[str]:
    """Mirror print_payload(): 40x25, CR ignored, LF newline, wrap at 40."""
    rows = [[" "] * 40 for _ in range(25)]
    r, c = start_row, 0
    for b in resp:
        if r >= 25:
            break
        if b == 13:
            continue
        if b == 10:
            r += 1
            c = 0
            continue
        if b == 9:
            for _ in range(4):
                if r >= 25:
                    break
                rows[r][c] = " "
                c += 1
                if c == 40:
                    c = 0
                    r += 1
            continue
        ch = chr(b) if 32 <= b < 127 else "."
        rows[r][c] = ch
        c += 1
        if c == 40:
            c = 0
            r += 1
    return ["".join(row) for row in rows]


def expect_rows(rows: list[str], expected: list[str], label: str) -> None:
    for i, (got, want) in enumerate(zip(rows, expected)):
        if got != want:
            raise AssertionError(
                f"{label}: row {i} mismatch\n  got : {got!r}\n  want: {want!r}"
            )


def test_present() -> None:
    mem = UciMockMem(present=True, response=RESPONSE)
    load_prg(mem)
    instr, cycles = run_until_done(mem)

    # --- mock-side command assertions ---
    assert mem.open_host == HOST, mem.open_host
    assert mem.open_port == PORT, mem.open_port
    assert mem.write_payload == REQUEST, mem.write_payload
    assert mem.read_requests == [512, 512], mem.read_requests
    assert mem.close_count == 1, mem.close_count
    assert not mem.cmd and not mem.data_q and not mem.status_q and not mem.reply_valid
    assert not mem.error

    # --- screen assertions ---
    rows = screen_rows(mem)
    expected_top = [
        "C64SSH UCI SOCKET SPIKE - M0(a)",
        "UCI: present, ID=$C9",
        f"HOST: {HOST}:{PORT}",
        f"OPEN_TCP: 00,OK handle={mem.sock_handle}",
        f"WRITE_SOCKET: 00,OK sent {len(REQUEST)}/{len(REQUEST)}",
        f"READS: {len(mem.read_requests)}  BYTES: {len(RESPONSE)}",
        "CLOSE: 00,OK  SPIKE DONE - RESET C64",
    ]
    for i, s in enumerate(expected_top):
        assert len(s) <= 40, (i, len(s), s)
        expected_top[i] = s.ljust(40)
    body_rows = expected_response_rows(RESPONSE, start_row=7)
    expect_rows(rows, expected_top + body_rows[7:], "UCI present")

    # preview from the emulated VIC RAM
    gen_cards.bitmap_to_png(
        bytes(mem.ram[BITMAP:BITMAP + 8000]),
        bytes(mem.ram[SCREEN:SCREEN + 1000]),
        PREVIEW_DIR / "emu_uci_spike.png",
    )
    print(f"  ok: UCI present path ({instr} instructions, {cycles} cycles)")
    print(f"      open {mem.open_host}:{mem.open_port}, "
          f"wrote {len(mem.write_payload)} B, "
          f"reads={mem.read_requests}, displayed={len(RESPONSE)} B")


def test_short_then_closed() -> None:
    """Response < 512 bytes: second READ returns 01,CONNECTION CLOSED BY HOST."""
    short_resp = b"HTTP/1.0 200 OK\r\n\r\nshort response body\r\n"
    mem = UciMockMem(present=True, response=short_resp)
    load_prg(mem)
    run_until_done(mem)
    assert mem.read_requests == [512, 512], mem.read_requests
    assert mem.close_count == 1, mem.close_count
    rows = screen_rows(mem)
    expected_top = [
        "C64SSH UCI SOCKET SPIKE - M0(a)",
        "UCI: present, ID=$C9",
        f"HOST: {HOST}:{PORT}",
        f"OPEN_TCP: 00,OK handle={mem.sock_handle}",
        f"WRITE_SOCKET: 00,OK sent {len(REQUEST)}/{len(REQUEST)}",
        f"READS: 1  BYTES: {len(short_resp)}  EOF",
        "CLOSE: 00,OK  SPIKE DONE - RESET C64",
    ]
    for i, s in enumerate(expected_top):
        assert len(s) <= 40, (i, len(s), s)
        expected_top[i] = s.ljust(40)
    body_rows = expected_response_rows(short_resp, start_row=7)
    expect_rows(rows, expected_top + body_rows[7:], "UCI short/closed")
    print(f"  ok: UCI short response + EOF path ({len(short_resp)} B, closed flag set)")


def test_absent() -> None:
    mem = UciMockMem(present=False)
    load_prg(mem)
    instr, cycles = run_until_done(mem)
    rows = screen_rows(mem)
    expected = [
        "C64SSH UCI SOCKET SPIKE - M0(a)".ljust(40),
        "UCI NOT DETECTED, ID=$FF".ljust(40),
        "Enable Command Interface in C64U menu:".ljust(40),
        "  C64/Cartridge Settings ->".ljust(40),
        "  Command Interface = Enabled".ljust(40),
        "Then reset and run this PRG again.".ljust(40),
    ] + [" " * 40] * 19
    expect_rows(rows, expected, "UCI absent")
    assert not mem.commands
    print(f"  ok: UCI absent error path ({instr} instructions, {cycles} cycles)")


def main() -> int:
    if not PRG.exists():
        sys.stderr.write("build/m0_uci.prg missing; run 'make' first\n")
        return 2
    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)
    print("test_m0_uci:")
    test_present()
    test_short_then_closed()
    test_absent()
    print("PASS: UCI socket spike matches the mock state machine")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
