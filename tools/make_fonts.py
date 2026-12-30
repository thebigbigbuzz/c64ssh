#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build C64-native bitmap fonts for C64SSH.

Sources (pinned in tools/fonts/):
  font8x8_basic.h      Daniel Hepper / Marcel Sondaar, public domain (U+0000-007F)
  font8x8_ext_latin.h  Daniel Hepper, public domain (U+00A0-00FF)
  font8x8_box.h        Daniel Hepper, public domain (U+2500-257F)
  font8x8_block.h      Daniel Hepper, public domain (U+2580-259F)
  font8x8_misc.h       Daniel Hepper, public domain (misc symbols)
  atari800-normal.bdf  Thomas A. Fine / Atari800 authors / Alex Myczko,
                       permissive licence, see atari800-LICENSE.txt

Outputs (in build/fonts/):
  font8x8_c64.bin  256 glyphs x 8 bytes = 2048 bytes
                   row byte, bit 7 = leftmost pixel; index 0x00-0xFF
  font4x8_c64.bin  256 glyphs x 4 bytes = 1024 bytes
                   2 rows per byte: byte k = (row 2k << 4) | row 2k+1,
                   each row nibble has bit 3 = leftmost pixel
  font_report.txt  coverage / glyph mapping notes

Glyph index map for both fonts:
  0x00-0x7F  ASCII / control slots
  0x80-0x9F  DEC Special Graphics (VT100 line drawing).  Index 0x80 + (c - 0x60)
             for the DEC characters c = 0x60-0x7F.
  0xA0-0xFF  Latin-1 Supplement.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FONT_DIR = ROOT / "tools" / "fonts"
OUT_DIR = ROOT / "build" / "fonts"

# The Atari800 font's cell has ascent 7, descent 1 (8 rows).  The cell is 4
# pixels wide with 3 usable pixels and a 1-pixel inter-character gap.
ATARI_ASCENT = 7


def reverse_byte(b: int) -> int:
    out = 0
    for i in range(8):
        if b & (1 << i):
            out |= 0x80 >> i
    return out


def parse_font8x8_header(path: Path) -> list[list[int]]:
    """Parse rows like { 0x0C, 0x1E, ... } from a font8x8 header."""
    text = path.read_text()
    rows: list[list[int]] = []
    for m in re.finditer(r"\{([^{}]*)\}", text):
        vals = [int(v, 16) for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]
        if len(vals) == 8:
            rows.append(vals)
    return rows


def load_font8_sources() -> dict[int, list[int]]:
    """Return codepoint -> 8 C64-oriented bytes (bit 7 = leftmost)."""
    basic = parse_font8x8_header(FONT_DIR / "font8x8_basic.h")
    ext = parse_font8x8_header(FONT_DIR / "font8x8_ext_latin.h")
    box = parse_font8x8_header(FONT_DIR / "font8x8_box.h")
    block = parse_font8x8_header(FONT_DIR / "font8x8_block.h")
    misc = parse_font8x8_header(FONT_DIR / "font8x8_misc.h")

    assert len(basic) == 128, len(basic)
    assert len(ext) == 96, len(ext)
    assert len(box) == 128, len(box)
    assert len(block) == 32, len(block)

    glyphs: dict[int, list[int]] = {}
    for i, row in enumerate(basic):
        glyphs[i] = [reverse_byte(b) for b in row]
    for i, row in enumerate(ext):
        glyphs[0xA0 + i] = [reverse_byte(b) for b in row]
    for i, row in enumerate(box):
        glyphs[0x2500 + i] = [reverse_byte(b) for b in row]
    for i, row in enumerate(block):
        glyphs[0x2580 + i] = [reverse_byte(b) for b in row]

    # font8x8_misc has a few extras (we only need <= and >= by index).
    if len(misc) >= 7:
        glyphs[0x2264] = [reverse_byte(b) for b in misc[5]]
        glyphs[0x2265] = [reverse_byte(b) for b in misc[6]]
    return glyphs


def parse_bdf(path: Path) -> tuple[int, dict[int, tuple[tuple[int, int, int, int], list[int]]]]:
    """Parse a BDF font. Returns (ascent, {codepoint: (bbx, rows)})."""
    ascent = 7
    glyphs: dict[int, tuple[tuple[int, int, int, int], list[int]]] = {}
    cp = None
    bbx = None
    rows: list[int] = []
    in_bitmap = False
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line.startswith("FONT_ASCENT "):
            ascent = int(line.split()[1])
        elif line.startswith("STARTCHAR"):
            cp = None
            bbx = None
            rows = []
            in_bitmap = False
        elif line.startswith("ENCODING "):
            cp = int(line.split()[1])
        elif line.startswith("BBX "):
            parts = line.split()
            bbx = tuple(int(p) for p in parts[1:5])
        elif line == "BITMAP":
            in_bitmap = True
            rows = []
        elif line.startswith("ENDCHAR"):
            if cp is not None and bbx is not None:
                glyphs[cp] = (bbx, rows)  # type: ignore[assignment]
            in_bitmap = False
        elif in_bitmap:
            if re.fullmatch(r"[0-9A-Fa-f]+", line):
                rows.append(int(line, 16))
    return ascent, glyphs


def bdf_to_rows4x8(bbx: tuple[int, int, int, int], rows: list[int], ascent: int) -> list[int]:
    """Rasterise a BDF glyph into eight 4-bit row nibbles (bit 3 = leftmost)."""
    w, h, xoff, yoff = bbx
    grid = [[0] * 4 for _ in range(8)]
    for i, rowbyte in enumerate(rows[:h]):
        y = ascent - (yoff + h) + i
        if 0 <= y < 8:
            for j in range(w):
                if rowbyte & (0x80 >> j):
                    x = xoff + j
                    if 0 <= x < 4:
                        grid[y][x] = 1
    out = []
    for y in range(8):
        n = 0
        for x in range(4):
            if grid[y][x]:
                n |= 1 << (3 - x)
        out.append(n)
    return out


# ---------------------------------------------------------------------------
# Shared glyph builders.  All 8x8 glyphs here are C64-native (bit 7 = left).
# All 4x8 glyphs are 8 nibbles, bit 3 = leftmost.
# ---------------------------------------------------------------------------

BLANK8 = [0] * 8
BLANK4 = [0] * 8

DEC_NAMES = {
    0x60: "diamond",
    0x61: "checkerboard",
    0x62: "HT (blank)",
    0x63: "FF (blank)",
    0x64: "CR (blank)",
    0x65: "LF (blank)",
    0x66: "degree",
    0x67: "plus-minus",
    0x68: "NL (blank)",
    0x69: "VT (blank)",
    0x6A: "lower-right corner",
    0x6B: "upper-right corner",
    0x6C: "upper-left corner",
    0x6D: "lower-left corner",
    0x6E: "crossing",
    0x6F: "scan line 1",
    0x70: "scan line 3",
    0x71: "horizontal line",
    0x72: "scan line 7",
    0x73: "scan line 9",
    0x74: "left tee",
    0x75: "right tee",
    0x76: "bottom tee",
    0x77: "top tee",
    0x78: "vertical line",
    0x79: "less-or-equal",
    0x7A: "greater-or-equal",
    0x7B: "pi",
    0x7C: "not-equal",
    0x7D: "pound sterling",
    0x7E: "middle dot",
    0x7F: "DEL (blank)",
}

# DEC Special Graphics code -> Unicode codepoint in the source fonts.
DEC_CODEPOINT = {
    0x61: 0x2592,
    0x66: 0x00B0,
    0x67: 0x00B1,
    0x6A: 0x2518,
    0x6B: 0x2510,
    0x6C: 0x250C,
    0x6D: 0x2514,
    0x6E: 0x253C,
    0x71: 0x2500,
    0x74: 0x251C,
    0x75: 0x2524,
    0x76: 0x2534,
    0x77: 0x252C,
    0x78: 0x2502,
    0x79: 0x2264,
    0x7A: 0x2265,
    0x7D: 0x00A3,
    0x7E: 0x00B7,
}


def dec_glyph8(code: int, src8: dict[int, list[int]]) -> list[int]:
    """Build one DEC Special Graphics slot in 8x8 C64 orientation."""
    if code in (0x62, 0x63, 0x64, 0x65, 0x68, 0x69, 0x7F):
        return BLANK8
    if code == 0x60:  # diamond
        return [0x18, 0x3C, 0x7E, 0xFF, 0xFF, 0x7E, 0x3C, 0x18]
    if code == 0x6F:  # scan line 1
        return [0xFF, 0, 0, 0, 0, 0, 0, 0]
    if code == 0x70:  # scan line 3
        return [0, 0, 0xFF, 0, 0, 0, 0, 0]
    if code == 0x72:  # scan line 7
        return [0, 0, 0, 0, 0, 0xFF, 0, 0]
    if code == 0x73:  # scan line 9
        return [0, 0, 0, 0, 0, 0, 0, 0xFF]
    if code == 0x7B:  # pi
        return [0x00, 0x00, 0x7E, 0x24, 0x24, 0x24, 0x24, 0x26]
    if code == 0x7C:  # not-equal = '=' plus a diagonal slash
        g = list(src8[0x3D])
        for r, bit in enumerate((0x02, 0x04, 0x08, 0x10, 0x20, 0x40)):
            g[r] |= bit
        return g
    cp = DEC_CODEPOINT.get(code)
    if cp is not None and cp in src8:
        return list(src8[cp])
    return BLANK8


def dec_glyph4(code: int, bdf: dict[int, tuple[tuple[int, int, int, int], list[int]]], ascent: int) -> list[int]:
    """Build one DEC Special Graphics slot in 4x8 nibble rows."""
    if code in (0x62, 0x63, 0x64, 0x65, 0x68, 0x69, 0x7F):
        return BLANK4
    if code == 0x60:  # diamond
        return [0x0, 0x6, 0xF, 0xF, 0xF, 0xF, 0x6, 0x0]
    if code == 0x6F:
        return [0xF, 0, 0, 0, 0, 0, 0, 0]
    if code == 0x70:
        return [0, 0, 0xF, 0, 0, 0, 0, 0]
    if code == 0x72:
        return [0, 0, 0, 0, 0, 0xF, 0, 0]
    if code == 0x73:
        return [0, 0, 0, 0, 0, 0, 0, 0xF]
    if code == 0x7B:  # pi
        return [0, 0, 0xF, 0x9, 0x9, 0x9, 0x9, 0x9]
    if code == 0x7C:  # not-equal
        cp = 0x2260
        if cp in bdf:
            g = list(bdf_to_rows4x8(bdf[cp][0], bdf[cp][1], ascent))
            return g
        g = [0, 0, 0xF, 0, 0xF, 0, 0, 0]
        for r, bit in enumerate((0x1, 0x2, 0x4, 0x8)):
            g[r + 1] |= bit
        return g
    cp = DEC_CODEPOINT.get(code)
    if cp is not None and cp in bdf:
        return bdf_to_rows4x8(bdf[cp][0], bdf[cp][1], ascent)
    return BLANK4


# Fallback for Latin-1 codepoints absent from the Atari800 BDF: map to a base
# ASCII glyph so accented text remains readable instead of turning into blanks.
LATIN1_FALLBACK: dict[int, int] = {
    0xA0: 0x20, 0xA4: 0x24, 0xA5: 0x59, 0xA7: 0x53, 0xA9: 0x63, 0xAA: 0x61,
    0xAB: 0x22, 0xAD: 0x2D, 0xAE: 0x52, 0xAF: 0x5F, 0xB2: 0x32, 0xB3: 0x33,
    0xB4: 0x27, 0xB6: 0x50, 0xB8: 0x2C, 0xB9: 0x31, 0xBB: 0x3E, 0xBC: 0x34,
    0xBD: 0x32, 0xBE: 0x34,
    0xC0: 0x41, 0xC1: 0x41, 0xC2: 0x41, 0xC3: 0x41, 0xC4: 0x41, 0xC5: 0x41,
    0xC6: 0x41, 0xC7: 0x43, 0xC8: 0x45, 0xC9: 0x45, 0xCA: 0x45, 0xCB: 0x45,
    0xCC: 0x49, 0xCD: 0x49, 0xCE: 0x49, 0xCF: 0x49, 0xD0: 0x44, 0xD1: 0x4E,
    0xD2: 0x4F, 0xD3: 0x4F, 0xD4: 0x4F, 0xD5: 0x4F, 0xD6: 0x4F, 0xD7: 0x78,
    0xD8: 0x4F, 0xD9: 0x55, 0xDA: 0x55, 0xDB: 0x55, 0xDC: 0x55, 0xDD: 0x59,
    0xDE: 0x54, 0xDF: 0x73,
    0xE0: 0x61, 0xE1: 0x61, 0xE2: 0x61, 0xE3: 0x61, 0xE4: 0x61, 0xE5: 0x61,
    0xE6: 0x61, 0xE7: 0x63, 0xE8: 0x65, 0xE9: 0x65, 0xEA: 0x65, 0xEB: 0x65,
    0xEC: 0x69, 0xED: 0x69, 0xEE: 0x69, 0xEF: 0x69, 0xF0: 0x64, 0xF1: 0x6E,
    0xF2: 0x6F, 0xF3: 0x6F, 0xF4: 0x6F, 0xF5: 0x6F, 0xF6: 0x6F, 0xF7: 0x2F,
    0xF8: 0x6F, 0xF9: 0x75, 0xFA: 0x75, 0xFB: 0x75, 0xFC: 0x75, 0xFD: 0x79,
    0xFE: 0x74, 0xFF: 0x79,
}


def build_font8(src8: dict[int, list[int]]) -> list[list[int]]:
    glyphs: list[list[int]] = []
    for idx in range(256):
        if idx < 0x80:
            g = list(src8.get(idx, BLANK8))
        elif idx < 0xA0:
            g = dec_glyph8(0x60 + (idx - 0x80), src8)
        else:
            g = list(src8.get(idx, BLANK8))
        assert len(g) == 8
        glyphs.append([b & 0xFF for b in g])
    return glyphs


def build_font4(
    src8: dict[int, list[int]],
    bdf: dict[int, tuple[tuple[int, int, int, int], list[int]]],
    ascent: int,
) -> tuple[list[list[int]], list[int]]:
    glyphs: list[list[int]] = []
    missing: list[int] = []
    for idx in range(256):
        if idx < 0x80:
            if idx in bdf:
                g = bdf_to_rows4x8(bdf[idx][0], bdf[idx][1], ascent)
            else:
                g = list(BLANK4)
        elif idx < 0xA0:
            code = 0x60 + (idx - 0x80)
            g = dec_glyph4(code, bdf, ascent)
            if not any(g) and code not in (0x62, 0x63, 0x64, 0x65, 0x68, 0x69, 0x7F):
                missing.append(idx)
        else:
            if idx in bdf:
                g = bdf_to_rows4x8(bdf[idx][0], bdf[idx][1], ascent)
            else:
                base = LATIN1_FALLBACK.get(idx)
                if base is not None and base in bdf:
                    g = bdf_to_rows4x8(bdf[base][0], bdf[base][1], ascent)
                else:
                    g = list(BLANK4)
                    missing.append(idx)
        assert len(g) == 8 and all(0 <= n <= 0xF for n in g)
        glyphs.append(g)
    return glyphs, missing


def pack4(glyphs: list[list[int]]) -> bytes:
    out = bytearray()
    for rows in glyphs:
        for k in range(0, 8, 2):
            out.append(((rows[k] & 0x0F) << 4) | (rows[k + 1] & 0x0F))
    return bytes(out)


def main() -> int:
    src8 = load_font8_sources()
    ascent, bdf = parse_bdf(FONT_DIR / "atari800-normal.bdf")
    if ascent != ATARI_ASCENT:
        print(f"note: BDF ascent {ascent} (using it)", file=sys.stderr)

    font8 = build_font8(src8)
    font4, missing4 = build_font4(src8, bdf, ascent)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    bin8 = bytes(b for glyph in font8 for b in glyph)
    bin4 = pack4(font4)
    assert len(bin8) == 256 * 8
    assert len(bin4) == 256 * 4
    (OUT_DIR / "font8x8_c64.bin").write_bytes(bin8)
    (OUT_DIR / "font4x8_c64.bin").write_bytes(bin4)

    # Trimmed client fonts: glyphs 0x20-0x9F only (ASCII 0x20-0x7E plus the
    # DEC Special Graphics set at 0x80-0x9F), re-indexed so glyph g lives at
    # slot (g - 0x20).  Saves 1.5 KB in the C64SSH client image.
    bin8_128 = bin8[0x20 * 8:0xA0 * 8]
    bin4_128 = bin4[0x20 * 4:0xA0 * 4]
    assert len(bin8_128) == 128 * 8
    assert len(bin4_128) == 128 * 4
    (OUT_DIR / "font8x8_c64_128.bin").write_bytes(bin8_128)
    (OUT_DIR / "font4x8_c64_128.bin").write_bytes(bin4_128)

    report = []
    report.append("C64SSH generated fonts")
    report.append("======================")
    report.append("font8x8_c64.bin  256 glyphs x 8 bytes (row byte, bit7 = leftmost)")
    report.append("font4x8_c64.bin  256 glyphs x 4 bytes (2 row nibbles per byte, bit3 = leftmost)")
    report.append("")
    report.append("8x8: 0x00-0x7F font8x8_basic (public domain)")
    report.append("     0x80-0x9F DEC Special Graphics (from font8x8_box/ext_latin, plus custom scan lines/pi/neq)")
    report.append("     0xA0-0xFF font8x8_ext_latin (public domain)")
    report.append("4x8: 0x00-0x7F atari800-normal.bdf")
    report.append("     0x80-0x9F DEC Special Graphics (box drawing from atari800-normal.bdf)")
    report.append("     0xA0-0xFF Latin-1; missing glyphs use base-letter fallbacks")
    report.append("")
    report.append("4x8 empty slots in 0x80-0x9F (expected blanks / missing): " +
                  ", ".join(f"0x{x:02X}" for x in missing4))
    (OUT_DIR / "font_report.txt").write_text("\n".join(report) + "\n")

    print(f"wrote {OUT_DIR / 'font8x8_c64.bin'} ({len(bin8)} bytes)")
    print(f"wrote {OUT_DIR / 'font4x8_c64.bin'} ({len(bin4)} bytes)")
    if missing4:
        print("4x8 missing/blank slots:", ", ".join(f"0x{x:02X}" for x in missing4))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
