#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate M0 video-test card data and PNG previews.

The render model here mirrors the assembly renderer in src/m0_video.s:

  40x25 full color
    - glyph index -> 8x8 C64 font, 8 bytes per cell (bit 7 = leftmost)
    - screen byte = (fg << 4) | bg
    - attr bit 0 REV   : swap fg/bg nibbles (color byte)
    - attr bit 1 BOLD  : glyph byte |= glyph byte >> 1
    - attr bit 2 UNDER : glyph row 7 = 0xFF

  80x25 monochrome
    - glyph index -> 4x8 font (4 packed bytes per glyph; 2 row nibbles/byte)
    - each cell pair expands to 8 bytes: (left_nibble << 4) | right_nibble
    - one global theme screen byte for the whole screen
    - attr bit 0 REV   : nibble ^= 0x0F
    - attr bit 1 BOLD  : nibble |= nibble >> 1
    - attr bit 2 UNDER : row 7 nibble = 0x0F

Outputs (in build/cards/):
  card40_text.bin  1000 bytes   card40_color.bin 1000 bytes  card40_attr.bin 1000 bytes
  card80_text.bin  2000 bytes   card80_attr.bin  2000 bytes

Previews (in build/preview/):
  card40_color.png, card80_green.png, card80_amber.png, card80_white.png,
  atlas8.png, atlas4.png

No third-party Python packages are required.
"""

from __future__ import annotations

import re
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FONT_DIR = ROOT / "build" / "fonts"
CARD_DIR = ROOT / "build" / "cards"
PREVIEW_DIR = ROOT / "build" / "preview"

ATTR_REV = 1
ATTR_BOLD = 2
ATTR_UNDER = 4

# Canonical-ish C64 palette (Pepto) for previews only.
C64_PALETTE = [
    (0x00, 0x00, 0x00),  # 0 black
    (0xFF, 0xFF, 0xFF),  # 1 white
    (0x81, 0x33, 0x38),  # 2 red
    (0x75, 0xCE, 0xC8),  # 3 cyan
    (0x8E, 0x3C, 0x97),  # 4 purple
    (0x56, 0xAC, 0x4D),  # 5 green
    (0x2E, 0x2C, 0x9B),  # 6 blue
    (0xED, 0xF1, 0x71),  # 7 yellow
    (0x8E, 0x50, 0x29),  # 8 orange
    (0x55, 0x38, 0x00),  # 9 brown
    (0xC4, 0x6C, 0x71),  # 10 light red
    (0x4A, 0x4A, 0x4A),  # 11 dark gray
    (0x7B, 0x7B, 0x7B),  # 12 gray
    (0xA9, 0xFF, 0x9F),  # 13 light green
    (0x70, 0x6D, 0xEB),  # 14 light blue
    (0xB2, 0xB2, 0xB2),  # 15 light gray
]

# Amber CRT preview palette: identical to C64_PALETTE except colour 7 (the
# 80x25 amber theme's foreground, screen byte $70) is redefined to true amber.
# This mirrors what src/m0_video.s applies at runtime with UCI Control
# SET_PALETTE_COLOR ($04 $53 07 FF B0 00) on C64 Ultimate firmware 1.2.1+.
AMBER_RGB = (0xFF, 0xB0, 0x00)
AMBER_PALETTE = list(C64_PALETTE)
AMBER_PALETTE[7] = AMBER_RGB


def dec(code: str) -> str:
    """DEC Special Graphics character on the wire (0x60-0x7F) -> glyph slot."""
    return chr(0x80 + (ord(code) - 0x60))


TL, TR, BL, BR = dec("l"), dec("k"), dec("m"), dec("j")
H, V = dec("q"), dec("x")
TD, TU, TRT, TLT, X = dec("w"), dec("v"), dec("t"), dec("u"), dec("n")
DIAMOND, CHECK = dec("`"), dec("a")
DEG, PM, LE, GE, NE, PI, POUND, DOT = (
    dec("f"), dec("g"), dec("y"), dec("z"), dec("|"), dec("{"), dec("}"), dec("~")
)
SCAN1, SCAN3, SCAN7, SCAN9 = dec("o"), dec("p"), dec("r"), dec("s")


# ---------------------------------------------------------------------------
# Rendering (must match src/m0_video.s)
# ---------------------------------------------------------------------------

def xform_nibble(n: int, attr: int) -> int:
    combo = attr & 3
    if combo == 0:
        return n
    if combo == 1:
        return n ^ 0x0F
    if combo == 2:
        return n | (n >> 1)
    n ^= 0x0F
    return n | (n >> 1)


def render40(text: bytes, color: bytes, attr: bytes, font8: bytes) -> tuple[bytes, bytes]:
    bitmap = bytearray(8000)
    screen = bytearray(1000)
    for i in range(1000):
        g = text[i]
        a = attr[i]
        c = color[i]
        glyph = bytearray(font8[g * 8:g * 8 + 8])
        if a & ATTR_BOLD:
            glyph = bytearray((b | (b >> 1)) & 0xFF for b in glyph)
        if a & ATTR_UNDER:
            glyph[7] = 0xFF
        if a & ATTR_REV:
            c = ((c & 0x0F) << 4) | (c >> 4)
        bitmap[i * 8:i * 8 + 8] = glyph
        screen[i] = c
    return bytes(bitmap), bytes(screen)


def render80(text: bytes, attr: bytes, theme: int, font4: bytes) -> tuple[bytes, bytes]:
    bitmap = bytearray(8000)
    screen = bytes([theme]) * 1000
    for r in range(25):
        for p in range(40):
            idx = r * 80 + p * 2
            out = bytearray(8)
            for side in (0, 1):
                g = text[idx + side]
                a = attr[idx + side]
                packed = font4[g * 4:g * 4 + 4]
                rows = []
                for b in packed:
                    rows.append(xform_nibble(b >> 4, a))
                    rows.append(xform_nibble(b & 0x0F, a))
                if a & ATTR_UNDER:
                    rows[7] = 0x0F
                shift = 4 if side == 0 else 0
                for y in range(8):
                    out[y] |= rows[y] << shift
            cell = r * 40 + p
            bitmap[cell * 8:cell * 8 + 8] = out
    return bytes(bitmap), screen


# ---------------------------------------------------------------------------
# PNG output (pure Python)
# ---------------------------------------------------------------------------

def write_png(path: Path, width: int, height: int, rgb: bytes) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    stride = width * 3
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        raw.extend(rgb[y * stride:(y + 1) * stride])
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )
    path.write_bytes(png)


def bitmap_to_png(bitmap: bytes, screen: bytes, path: Path, scale: int = 4,
                  palette: list[tuple[int, int, int]] | None = None) -> None:
    w, h = 320, 200
    pal = palette if palette is not None else C64_PALETTE
    base = bytearray(w * h * 3)
    for cell in range(1000):
        r, c = divmod(cell, 40)
        col = screen[cell]
        fg = pal[col >> 4]
        bg = pal[col & 0x0F]
        for y in range(8):
            byte = bitmap[cell * 8 + y]
            row_off = ((r * 8 + y) * w + c * 8) * 3
            for x in range(8):
                p = fg if (byte & (0x80 >> x)) else bg
                off = row_off + x * 3
                base[off:off + 3] = bytes(p)
    # nearest-neighbour upscale
    out = bytearray(w * scale * h * scale * 3)
    stride = w * scale * 3
    for y in range(h):
        line = bytearray()
        src = base[y * w * 3:(y + 1) * w * 3]
        for x in range(w):
            line.extend(src[x * 3:x * 3 + 3] * scale)
        for dy in range(scale):
            out[(y * scale + dy) * stride:(y * scale + dy + 1) * stride] = line
    write_png(path, w * scale, h * scale, bytes(out))


def font_atlas_png(glyphs: list[bytes], path: Path, cell_w: int, cell_h: int,
                   cols: int, scale: int) -> None:
    rows = (256 + cols - 1) // cols
    w = cols * cell_w
    h = rows * cell_h
    base = bytearray(w * h * 3)
    for idx in range(256):
        gx = (idx % cols) * cell_w
        gy = (idx // cols) * cell_h
        g = glyphs[idx]
        for y in range(cell_h):
            for x in range(cell_w):
                if cell_w == 8:
                    bit = (g[y] >> (7 - x)) & 1
                else:
                    nib = (g[y // 2] >> (4 if y % 2 == 0 else 0)) & 0x0F
                    bit = (nib >> (3 - x)) & 1
                # checkerboard-ish background so every cell boundary is visible
                bg = (40, 40, 40) if ((idx + x // 4 + y // 4) & 1) else (24, 24, 24)
                p = (230, 230, 230) if bit else bg
                off = ((gy + y) * w + gx + x) * 3
                base[off:off + 3] = bytes(p)
    out = bytearray(w * scale * h * scale * 3)
    stride = w * scale * 3
    for y in range(h):
        line = bytearray()
        src = base[y * w * 3:(y + 1) * w * 3]
        for x in range(w):
            line.extend(src[x * 3:x * 3 + 3] * scale)
        for dy in range(scale):
            out[(y * scale + dy) * stride:(y * scale + dy + 1) * stride] = line
    write_png(path, w * scale, h * scale, bytes(out))


# ---------------------------------------------------------------------------
# Card 40x25 (full color)
# ---------------------------------------------------------------------------

class Card40:
    def __init__(self) -> None:
        self.w, self.h = 40, 25
        self.text = [[0x20] * 40 for _ in range(25)]
        self.fg = [[15] * 40 for _ in range(25)]
        self.bg = [[0] * 40 for _ in range(25)]
        self.attr = [[0] * 40 for _ in range(25)]

    def put(self, row: int, col: int, s, fg: int = 15, bg: int = 0, attr: int = 0) -> int:
        if isinstance(s, str):
            vals = [ord(ch) for ch in s]
        else:
            vals = list(s)
        if col + len(vals) > self.w:
            raise ValueError(f"row {row}: {len(vals)} chars at col {col} overflows 40")
        for ch in vals:
            self.text[row][col] = ch & 0xFF
            self.fg[row][col] = fg
            self.bg[row][col] = bg
            self.attr[row][col] = attr
            col += 1
        return col


def build_card40() -> Card40:
    c = Card40()
    # Row 0: header bar
    c.put(0, 0, "C64 ULTIMATE SSH - 40x25 FULL COLOR TEST", fg=15, bg=6)

    # Row 1: 16 foreground swatches on black
    x = c.put(1, 0, "FG 0-15: ", fg=15, bg=0)
    for i in range(16):
        x = c.put(1, x, "M", fg=i, bg=0)
    c.put(1, x, " ON BLACK", fg=11, bg=0)

    # Row 2: 16 background swatches
    x = c.put(2, 0, "BG 0-15: ", fg=15, bg=0)
    for i in range(16):
        x = c.put(2, x, " ", fg=15, bg=i)
    c.put(2, x, " (FG 15)", fg=11, bg=0)

    # Row 3: colored text sample
    x = c.put(3, 0, "The quick brown fox ", fg=7, bg=0)
    x = c.put(3, x, "jumps over ", fg=3, bg=0)
    c.put(3, x, "lazy dog ", fg=15, bg=0)

    # Rows 4..19: 16x16 foreground/background matrix + colour names
    names = [
        "BLACK", "WHITE", "RED", "CYAN", "PURPLE", "GREEN", "BLUE", "YELLOW",
        "ORANGE", "BROWN", "LIGHT RED", "DARK GRAY", "GRAY", "LT GREEN",
        "LT BLUE", "LT GRAY",
    ]
    row_fg = [15, 0, 15, 0, 15, 0, 15, 0, 0, 15, 0, 15, 0, 0, 0, 0]
    for bg in range(16):
        r = 4 + bg
        for fg in range(16):
            c.put(r, fg, "M", fg=fg, bg=bg)
        c.put(r, 16, " ", fg=15, bg=bg)
        label = f"BG {bg:2d} {names[bg]}"
        x = c.put(r, 17, label, fg=row_fg[bg], bg=bg)
        while x < 40:
            x = c.put(r, x, " ", fg=row_fg[bg], bg=bg)

    # Row 20: box top border
    top = TL + H * 9 + TD + H * 9 + TD + H * 9 + TD + H * 8 + TR
    assert len(top) == 40
    c.put(20, 0, top, fg=3, bg=0)

    # Row 21: box body with alphabet and digits
    body = V + " ABCDEFGHIJKLMNOPQRSTUVWXYZ 0123456789" + V
    assert len(body) == 40, len(body)
    c.put(21, 0, V, fg=3, bg=0)
    c.put(21, 1, " ABCDEFGHIJKLMNOPQRSTUVWXYZ 0123456789", fg=15, bg=0)
    c.put(21, 39, V, fg=3, bg=0)

    # Row 22: box bottom border
    bottom = BL + H * 9 + TU + H * 9 + TU + H * 9 + TU + H * 8 + BR
    assert len(bottom) == 40
    c.put(22, 0, bottom, fg=3, bg=0)

    # Row 23: attribute showcase
    x = c.put(23, 0, "  ", fg=15, bg=0)
    x = c.put(23, x, "BOLD TEXT", fg=7, bg=0, attr=ATTR_BOLD)
    x = c.put(23, x, " ", fg=15, bg=0)
    x = c.put(23, x, "UNDERLINE", fg=3, bg=0, attr=ATTR_UNDER)
    x = c.put(23, x, " ", fg=15, bg=0)
    x = c.put(23, x, "REVERSE", fg=15, bg=0, attr=ATTR_REV)
    x = c.put(23, x, " ", fg=15, bg=0)

    # Row 24: inverted status bar
    status = " KEYS: 1=40 COLOR  2=80 MONO  (M0) "
    status = status.ljust(40)
    c.put(24, 0, status, fg=15, bg=0, attr=ATTR_REV)

    return c


# ---------------------------------------------------------------------------
# Card 80x25 (monochrome)
# ---------------------------------------------------------------------------

class Card80:
    def __init__(self) -> None:
        self.w, self.h = 80, 25
        self.text = [0x20] * 2000
        self.attr = [0] * 2000

    def put(self, row: int, col: int, s, attr: int = 0) -> int:
        if isinstance(s, str):
            vals = [ord(ch) for ch in s]
        else:
            vals = list(s)
        if col + len(vals) > self.w:
            raise ValueError(f"row {row}: {len(vals)} chars at col {col} overflows 80")
        for ch in vals:
            self.text[row * 80 + col] = ch & 0xFF
            self.attr[row * 80 + col] = attr
            col += 1
        return col

    def row(self, row: int, s, attr: int = 0) -> int:
        if len(s) > self.w:
            raise ValueError(f"row {row}: {len(s)} chars > 80")
        return self.put(row, 0, s, attr)


def build_card80() -> Card80:
    c = Card80()

    # Rows 0-2: box header
    c.row(0, TL + H * 78 + TR)
    title = " C64 ULTIMATE SSH - 80x25 MONOCHROME TEST CARD "
    pad = 78 - len(title)
    left = pad // 2
    right = pad - left
    c.put(1, 0, V)
    c.put(1, 1, " " * left + title + " " * right)
    c.put(1, 79, V)
    c.row(2, TRT + H * 78 + TLT)

    c.row(3, "  ABCDEFGHIJKLMNOPQRSTUVWXYZ  abcdefghijklmnopqrstuvwxyz  0123456789")
    ruler = "".join(str((i // 10) % 10) if (i % 10 == 0 and i // 10 < 8) else " " for i in range(80))
    c.row(4, ruler)

    c.row(6, "The quick brown fox jumps over the lazy dog. Pack my box with five dozen jugs.")
    c.row(7, "How vexingly quick daft zebras jump! 0123456789 !@#$%^&*()_+-=[]{}|;:',.<>?/")
    c.row(8, "ls -la /usr/bin | grep -E '^[a-z]+' | sort | uniq -c | awk '{print $1}' #80 cols")
    c.row(9, "VIC-II hires bitmap 320x200; bitmap $2000 (8000 B), screen $0400 (1000 B).")
    c.row(10, "80 cols x 25 rows = 2000 cells; 4x8 font: 3 usable px + 1 px gap.")

    # Rows 12-14: whole-line attribute tests
    rev_txt = " REVERSE VIDEO: each 4-pixel glyph half is inverted; theme colors stay put. "
    c.row(12, rev_txt.ljust(80), attr=ATTR_REV)
    bold_txt = " BOLD: thicken each glyph by ORing a nibble with a shifted copy (n | n>>1). "
    c.row(13, bold_txt.ljust(80), attr=ATTR_BOLD)
    under_txt = " UNDERLINE: bottom pixel row set to 0xF; spaces join into one continuous rule. "
    c.row(14, under_txt.ljust(80), attr=ATTR_UNDER)

    # Row 15: per-cell mixed attributes (separator spaces stay normal weight)
    mixed = [
        ("NORMAL", 0),
        ("REVERSE", ATTR_REV),
        ("BOLD", ATTR_BOLD),
        ("UNDERLINE", ATTR_UNDER),
        ("BOLD+REVERSE", ATTR_BOLD | ATTR_REV),
        ("BOLD+UNDER", ATTR_BOLD | ATTR_UNDER),
        ("REV+UNDER", ATTR_REV | ATTR_UNDER),
        ("ALL THREE", ATTR_REV | ATTR_BOLD | ATTR_UNDER),
    ]
    x = 0
    for i, (s, a) in enumerate(mixed):
        if i:
            x = c.put(15, x, " ")
        x = c.put(15, x, s, attr=a)
    assert x <= 80, x

    # Row 16: box drawing
    box = (
        "BOX: " + TL + H * 5 + TD + H * 5 + TR + "  "
        + BL + H * 5 + TU + H * 5 + BR + "  "
        + TLT + H * 7 + TRT + "  " + V + " OK " + V
    )
    c.row(16, box)

    # Row 17: DEC special graphics
    decs = (
        "DEC: " + DIAMOND + " " + CHECK * 4 + " " + DEG + " " + PM + " " + LE + " "
        + GE + " " + NE + " " + PI + " " + POUND + " " + DOT + "  scan: "
        + SCAN1 + SCAN3 + SCAN7 + SCAN9
    )
    c.row(17, decs)

    c.row(18, "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor")
    c.row(19, "incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis.")
    c.row(20, "0123456789" * 8)
    c.row(22, "The quick brown fox jumps over the lazy dog. 0123456789 !@#$%^&*()_+-=[]{}")

    status = " KEYS: 1=40 COLOR   2=80 GREEN   3=80 AMBER   4=80 WHITE   (M0) "
    c.row(24, status.ljust(80), attr=ATTR_REV)

    return c


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    font8 = (FONT_DIR / "font8x8_c64.bin").read_bytes()
    font4 = (FONT_DIR / "font4x8_c64.bin").read_bytes()
    assert len(font8) == 2048 and len(font4) == 1024

    CARD_DIR.mkdir(parents=True, exist_ok=True)
    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)

    # --- 40x25 ---
    c40 = build_card40()
    t40 = bytes(ch for row in c40.text for ch in row)
    col40 = bytes((c40.fg[r][c] << 4) | (c40.bg[r][c] & 0x0F)
                  for r in range(25) for c in range(40))
    a40 = bytes(ch for row in c40.attr for ch in row)
    assert len(t40) == len(col40) == len(a40) == 1000
    (CARD_DIR / "card40_text.bin").write_bytes(t40)
    (CARD_DIR / "card40_color.bin").write_bytes(col40)
    (CARD_DIR / "card40_attr.bin").write_bytes(a40)

    bmp40, scr40 = render40(t40, col40, a40, font8)
    bitmap_to_png(bmp40, scr40, PREVIEW_DIR / "card40_color.png")

    # --- 80x25 ---
    c80 = build_card80()
    t80 = bytes(c80.text)
    a80 = bytes(c80.attr)
    assert len(t80) == len(a80) == 2000
    (CARD_DIR / "card80_text.bin").write_bytes(t80)
    (CARD_DIR / "card80_attr.bin").write_bytes(a80)

    for name, theme in (("green", 0xD0), ("amber", 0x70), ("white", 0xF0)):
        bmp80, scr80 = render80(t80, a80, theme, font4)
        pal = AMBER_PALETTE if name == "amber" else None
        bitmap_to_png(bmp80, scr80, PREVIEW_DIR / f"card80_{name}.png", palette=pal)

    # --- font atlases ---
    glyphs8 = [font8[i * 8:(i + 1) * 8] for i in range(256)]
    glyphs4 = [font4[i * 4:(i + 1) * 4] for i in range(256)]
    font_atlas_png(glyphs8, PREVIEW_DIR / "atlas8.png", 8, 8, 16, 4)
    font_atlas_png(glyphs4, PREVIEW_DIR / "atlas4.png", 4, 8, 32, 6)

    print(f"wrote card data to {CARD_DIR}")
    print(f"wrote previews to {PREVIEW_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
