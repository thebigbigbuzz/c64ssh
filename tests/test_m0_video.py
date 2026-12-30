#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host verification of build/m0_video.prg with py65.

Runs the real 6502 code from $080D, feeds CIA1 keyboard row reads for keys
1-4, and compares the resulting VIC bitmap ($2000-$3F3F) and screen matrix
($0400-$07E7) byte-for-byte with the card model in tools/gen_cards.py.

Requires py65:  python3 -m pip install py65   (or set PYTHONPATH)

Usage: python3 tests/test_m0_video.py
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
        "py65 is required for tests/test_m0_video.py\n"
        "  python3 -m pip install py65\n"
        "or run with PYTHONPATH pointing at a directory that contains py65.\n"
    )
    raise SystemExit(2)

PRG = ROOT / "build" / "m0_video.prg"
CARD_DIR = ROOT / "build" / "cards"
FONT_DIR = ROOT / "build" / "fonts"
PREVIEW_DIR = ROOT / "build" / "preview"

ENTRY = 0x080D
D011 = 0xD011
DC00 = 0xDC00
DC01 = 0xDC01


STOCK_PALETTE = bytes(c for rgb in gen_cards.C64_PALETTE for c in rgb)
AMBER_RGB = bytes([0xFF, 0xB0, 0x00])


class C64Mem:
    """64 KB RAM with CIA1 keyboard + UCI Control-target palette mock.

    The UCI mock implements the register state machine at $DF1C-$DF1F and
    the Control target palette commands ($51 GET_PALETTE, $53
    SET_PALETTE_COLOR, $54 RESET_PALETTE).  It records every pushed command
    and can simulate firmware that lacks palette support (pre-1.2.1 returns
    "21,UNKNOWN COMMAND").
    """

    def __init__(self, uci_present: bool = True,
                 palette_supported: bool = True,
                 palette: bytes | None = None) -> None:
        self.ram = bytearray(65536)
        self.keys: set[str] = set()
        self.uci_present = uci_present
        self.palette_supported = palette_supported
        self.palette = bytearray(palette if palette is not None else STOCK_PALETTE)
        self.commands: list[bytes] = []
        self.palette_cmds: list[bytes] = []
        self.cmd: list[int] = []
        self.data_q: deque[int] = deque()
        self.status_q: deque[int] = deque()
        self.reply_valid = False
        self.error = False

    # --- UCI palette device ---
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

    def _status(self, text: bytes) -> None:
        self.status_q.extend(text)
        self.reply_valid = True

    def _push(self) -> None:
        buf = bytes(self.cmd)
        self.cmd.clear()
        if self.reply_valid or self.data_q or self.status_q:
            self.error = True
            return
        self.commands.append(buf)
        if len(buf) < 2 or buf[0] != 0x04:
            self._status(b"21,UNKNOWN COMMAND")
            return
        op = buf[1]
        if op == 0x51:  # GET_PALETTE
            if not self.palette_supported or len(buf) != 2:
                self._status(b"21,UNKNOWN COMMAND" if not self.palette_supported
                             else b"81,INVALID PARAMS")
            else:
                self.data_q.extend(self.palette)
                self._status(b"00,OK")
        elif op == 0x53:  # SET_PALETTE_COLOR
            if not self.palette_supported:
                self._status(b"21,UNKNOWN COMMAND")
            elif len(buf) != 6 or buf[2] > 15:
                self._status(b"81,INVALID PARAMS")
            else:
                self.palette_cmds.append(buf)
                idx = buf[2]
                self.palette[idx * 3:idx * 3 + 3] = buf[3:6]
                self._status(b"00,OK")
        elif op == 0x54:  # RESET_PALETTE
            if not self.palette_supported or len(buf) != 2:
                self._status(b"21,UNKNOWN COMMAND" if not self.palette_supported
                             else b"81,INVALID PARAMS")
            else:
                self.palette[:] = STOCK_PALETTE
                self._status(b"00,OK")
        else:
            self._status(b"21,UNKNOWN COMMAND")

    def __getitem__(self, addr: int) -> int:
        addr &= 0xFFFF
        if self.uci_present:
            if addr == 0xDF1D:
                return 0xC9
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
        if self.uci_present and addr == 0xDF1D:
            self.cmd.append(value)
            return
        if self.uci_present and addr == 0xDF1C:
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
            return
        self.ram[addr] = value
        if addr == DC00:
            sel = value & 0xFF
            val = 0xFF
            if (sel & 0x80) == 0:  # column 7: '1' bit0, '2' bit3
                if "1" in self.keys:
                    val &= ~0x01
                if "2" in self.keys:
                    val &= ~0x08
            if (sel & 0x02) == 0:  # column 1: '3' bit0, '4' bit3
                if "3" in self.keys:
                    val &= ~0x01
                if "4" in self.keys:
                    val &= ~0x08
            self.ram[DC01] = val


def load_prg(mem: C64Mem) -> int:
    prg = PRG.read_bytes()
    load = prg[0] | (prg[1] << 8)
    if load != 0x0801:
        raise AssertionError(f"PRG load address is ${load:04X}, expected $0801")
    body = prg[2:]
    mem.ram[load:load + len(body)] = body
    # verify BASIC stub: 10 SYS 2061
    stub = bytes([0x0B, 0x08, 0x0A, 0x00, 0x9E, 0x32, 0x30, 0x36, 0x31, 0x00, 0x00, 0x00])
    if bytes(mem.ram[0x0801:0x080D]) != stub:
        raise AssertionError("BASIC stub mismatch")
    return load + len(body)


def expected_cards():
    font8 = (FONT_DIR / "font8x8_c64.bin").read_bytes()
    font4 = (FONT_DIR / "font4x8_c64.bin").read_bytes()
    t40 = (CARD_DIR / "card40_text.bin").read_bytes()
    c40 = (CARD_DIR / "card40_color.bin").read_bytes()
    a40 = (CARD_DIR / "card40_attr.bin").read_bytes()
    t80 = (CARD_DIR / "card80_text.bin").read_bytes()
    a80 = (CARD_DIR / "card80_attr.bin").read_bytes()
    return {
        "40": gen_cards.render40(t40, c40, a40, font8),
        "80": {
            0xD0: gen_cards.render80(t80, a80, 0xD0, font4),
            0x70: gen_cards.render80(t80, a80, 0x70, font4),
            0xF0: gen_cards.render80(t80, a80, 0xF0, font4),
        },
    }


def step_until(mpu, mem: C64Mem, pred, limit: int, what: str) -> int:
    for n in range(1, limit + 1):
        mpu.step()
        if pred():
            return n
    raise AssertionError(f"timeout waiting for {what} after {limit} instructions")


def check_card(mem: C64Mem, exp_bmp: bytes, exp_scr: bytes, label: str) -> None:
    got_bmp = bytes(mem.ram[0x2000:0x2000 + 8000])
    got_scr = bytes(mem.ram[0x0400:0x0400 + 1000])
    if got_bmp != exp_bmp:
        for i, (a, b) in enumerate(zip(got_bmp, exp_bmp)):
            if a != b:
                raise AssertionError(
                    f"{label}: bitmap mismatch at cell {i // 8} byte {i % 8}: "
                    f"got ${a:02X}, expected ${b:02X}"
                )
        raise AssertionError(f"{label}: bitmap length mismatch")
    if got_scr != exp_scr:
        for i, (a, b) in enumerate(zip(got_scr, exp_scr)):
            if a != b:
                raise AssertionError(
                    f"{label}: screen mismatch at cell {i} (row {i // 40}, col {i % 40}): "
                    f"got ${a:02X}, expected ${b:02X}"
                )
        raise AssertionError(f"{label}: screen length mismatch")
    # VIC i/o state checks
    expect_regs = {
        0xD011: 0x3B,
        0xD016: 0x08,
        0xD018: 0x18,
        0xD015: 0x00,
        0xD020: 0x00,
        0xD021: 0x00,
        0xD031: 0x8F,
    }
    for reg, val in expect_regs.items():
        if mem.ram[reg] != val:
            raise AssertionError(f"{label}: ${reg:04X} = ${mem.ram[reg]:02X}, expected ${val:02X}")
    if (mem.ram[0xDD00] & 0x03) != 0x03:
        raise AssertionError(f"{label}: VIC bank bits = {mem.ram[0xDD00] & 3}, expected 3")
    print(f"  ok: {label}")


def switch_key(mpu, mem: C64Mem, key: str, limit: int = 4_000_000) -> int:
    mem.keys = {key}
    n1 = step_until(mpu, mem, lambda: (mem.ram[D011] & 0x10) == 0, 1_000_000,
                    f"key {key}: display blank")
    mem.keys = set()
    n2 = step_until(mpu, mem, lambda: (mem.ram[D011] & 0x10) != 0, limit,
                    f"key {key}: redraw complete")
    return n1 + n2


def run_scenario(exp, label: str, uci_present: bool,
                 palette_supported: bool) -> int:
    mem = C64Mem(uci_present=uci_present, palette_supported=palette_supported)
    end = load_prg(mem)
    print(f"[{label}] loaded {PRG.name}: $0801..${end - 1:04X}")

    mpu = MPU(memory=mem, pc=ENTRY)

    c0 = mpu.processorCycles
    n = step_until(mpu, mem, lambda: (mem.ram[D011] & 0x10) != 0, 4_000_000,
                   "initial 40x25 card")
    dc = mpu.processorCycles - c0
    print(f"initial 40x25 draw: {n} instructions, {dc} cycles "
          f"({dc / 64e6 * 1000:.1f} ms @64MHz)")
    check_card(mem, exp["40"][0], exp["40"][1], "40x25 full color")
    if label == "uci+palette":
        # boot probe must have issued exactly GET_PALETTE ($04 $51)
        assert mem.commands == [b"\x04\x51"], mem.commands
        assert len(mem.palette_cmds) == 0
        gen_cards.bitmap_to_png(
            bytes(mem.ram[0x2000:0x2000 + 8000]),
            bytes(mem.ram[0x0400:0x0400 + 1000]),
            PREVIEW_DIR / "emu_card40.png",
        )

    total = n
    for key, theme, card_label in (
        ("2", 0xD0, "80x25 mono green"),
        ("3", 0x70, "80x25 mono amber"),
        ("4", 0xF0, "80x25 mono white"),
    ):
        c0 = mpu.processorCycles
        n = switch_key(mpu, mem, key)
        dc = mpu.processorCycles - c0
        total += n
        print(f"  draw: {n} instructions, {dc} cycles "
              f"({dc / 64e6 * 1000:.1f} ms @64MHz)")
        bmp, scr = exp["80"][theme]
        check_card(mem, bmp, scr, card_label)
        if key == "2":
            assert bytes(mem.palette) == STOCK_PALETTE
            assert len(mem.palette_cmds) == 0
            if label == "uci+palette":
                gen_cards.bitmap_to_png(
                    bytes(mem.ram[0x2000:0x2000 + 8000]),
                    bytes(mem.ram[0x0400:0x0400 + 1000]),
                    PREVIEW_DIR / "emu_card80_green.png",
                )
        elif key == "3":
            if palette_supported and uci_present:
                # SET_PALETTE_COLOR index 7 = FF B0 00
                assert mem.palette_cmds[-1] == b"\x04\x53\x07\xff\xb0\x00", mem.palette_cmds
                assert bytes(mem.palette[21:24]) == AMBER_RGB, mem.palette[21:24]
            else:
                assert len(mem.palette_cmds) == 0
                assert bytes(mem.palette) == STOCK_PALETTE
        elif key == "4":
            # leaving amber restores the exact saved RGB (stock yellow)
            if palette_supported and uci_present:
                assert bytes(mem.palette[21:24]) == STOCK_PALETTE[21:24], mem.palette[21:24]
                assert len(mem.palette_cmds) == 2, mem.palette_cmds
            else:
                assert len(mem.palette_cmds) == 0

    # amber -> 40-col colour must also restore the palette
    n = switch_key(mpu, mem, "3")
    total += n
    if palette_supported and uci_present:
        assert bytes(mem.palette[21:24]) == AMBER_RGB
    n = switch_key(mpu, mem, "1")
    total += n
    check_card(mem, exp["40"][0], exp["40"][1], "40x25 full color (re-entry)")
    if palette_supported and uci_present:
        assert bytes(mem.palette[21:24]) == STOCK_PALETTE[21:24]
        assert len(mem.palette_cmds) == 4, mem.palette_cmds
        # every palette command was an exact six-byte SET_PALETTE_COLOR
        assert all(len(c) == 6 and c[:2] == b"\x04\x53" for c in mem.palette_cmds)
    else:
        assert len(mem.palette_cmds) == 0

    print(f"  ok: {label} ({total} instructions exercised)")
    return total


def main() -> int:
    if not PRG.exists():
        sys.stderr.write("build/m0_video.prg missing; run 'make' first\n")
        return 2
    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)

    exp = expected_cards()
    total = 0
    total += run_scenario(exp, "uci+palette", uci_present=True, palette_supported=True)
    total += run_scenario(exp, "uci no palette", uci_present=True, palette_supported=False)
    total += run_scenario(exp, "no uci", uci_present=False, palette_supported=False)

    print(f"PASS: all cards and amber palette paths match the model "
          f"({total} instructions exercised)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
