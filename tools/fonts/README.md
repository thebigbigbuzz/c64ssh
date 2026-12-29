# Font sources

These files are pinned inputs for `tools/make_fonts.py`. Generated binaries live in
`build/fonts/` and are rebuilt by `make`.

| File | Source | Licence | Used for |
|---|---|---|---|
| `font8x8_basic.h` | <https://github.com/dhepper/font8x8> (`font8x8_basic.h`) | Public domain (Daniel Hepper; based on Marcel Sondaar / IBM VGA public-domain fonts) | 8×8 glyphs 0x00–0x7F |
| `font8x8_ext_latin.h` | same | Public domain | 8×8 glyphs 0xA0–0xFF |
| `font8x8_box.h` | same | Public domain | 8×8 box-drawing source for DEC Special Graphics |
| `font8x8_block.h` | same | Public domain | 8×8 block elements / checkerboard source |
| `font8x8_misc.h` | same | Public domain | 8×8 `≤`/`≥` source glyphs |
| `atari800-normal.bdf` | <https://github.com/alexmyczko/atari800-font> (`atari800-normal.bdf`) | Permissive; notice must be preserved (see `atari800-LICENSE.txt` and the BDF header) | 4×8-cell glyphs (3 usable px + 1 px gap), box drawing, block elements, Latin-1 |

## Notes

- The 8×8 font source uses **bit 0 = leftmost pixel**. `make_fonts.py` bit-reverses
  each row so the generated C64 font has **bit 7 = leftmost** (matching VIC bitmap
  bit order).
- The Atari800 BDF is rasterised using `FONT_ASCENT = 7`, `FONT_DESCENT = 1`, giving
  caps rows 1–6 in an 8-row cell with descenders reaching row 7. Cell width is 4
  pixels (`BBX`/`DWIDTH`); pixels outside columns 0–3 are clipped.
- Glyph index map for both generated fonts:
  - `0x00–0x7F` ASCII/control
  - `0x80–0x9F` DEC Special Graphics (`0x80 + (c - 0x60)` for DEC characters
    `c = 0x60–0x7F`)
  - `0xA0–0xFF` Latin-1
- Latin-1 codepoints missing from the Atari800 BDF fall back to base ASCII glyphs
  (for example `À → A`, `é → e`, `ß → s`) so accented text stays readable.
- `atari800-LICENSE.txt` was fetched from the upstream repository's `LICENSE` file;
  the BDF header itself also carries the copyright and permission notice.
