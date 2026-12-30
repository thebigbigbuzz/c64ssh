# Third-party notices

C64SSH itself is original 6502 assembly, licensed under the GNU General Public
License v3.0 or later (GPL-3.0-or-later) — see the root `LICENSE` file. The
following sources are used or referenced by the repository and keep their own
licences:

## Fonts

- `font8x8_basic.h`, `font8x8_ext_latin.h`, `font8x8_box.h`,
  `font8x8_block.h`, `font8x8_misc.h` — Daniel Hepper's `font8x8`
  (<https://github.com/dhepper/font8x8>), **public domain**; based on Marcel
  Sondaar / IBM VGA public-domain fonts. See the headers in `tools/fonts/`.
- `atari800-normal.bdf` — Atari800 font
  (<https://github.com/alexmyczko/atari800-font>), permissive licence; the
  copyright/permission notice is preserved in the BDF header and in
  `tools/fonts/atari800-LICENSE.txt`.

## Crypto libraries (vendored archives in `vendor/crypto/`)

- **JC-000/c64-x25519** (<https://github.com/JC-000/c64-x25519>), pinned at
  commit `1fbf967467100ba089943724a4067b14fb117dd5` — MIT License. The
  licence text is in `vendor/crypto/LICENSES/c64-x25519.LICENSE`. Vendored as
  `vendor/crypto/x25519.a` and `x25519.inc`, rebuilt with the on-chip profile
  and shared-square-table deferral (`SHARED_SQTAB_INIT=1`,
  `LIB_SHARED_SQTAB_BASE=0x9c00`, `LIB_NO_BARE_EXPORTS=1`).
- **JC-000/c64-sha2** (<https://github.com/JC-000/c64-sha2>), pinned at commit
  `846a49fe81f34a58e943dd9dadcfff9413e316f8` — MIT License. The licence text is
  in `vendor/crypto/LICENSES/c64-sha2.LICENSE`. Vendored as
  `vendor/crypto/sha2-sha256.a` (`make lib-sha256`).
- **JC-000/c64-nist-curves** (<https://github.com/JC-000/c64-nist-curves>),
  pinned at commit `5b767d8f19fc1b8c6f76c2626ddedad5c8452d7a`. Vendored as
  `vendor/crypto/nistcurves-p256-comb-onchip.a`, `nistcurves.inc`, and
  `nistcurves_sqtab_base.inc` (`make lib-p256-comb-onchip` with
  `LIB_NO_BARE_EXPORTS=1`). **Provenance note:** the upstream repository at
  this commit contains no LICENSE file; no licence grant is asserted here.
  The project is the work of JC-000 and was used on the same terms as its
  sibling libraries; resolve licensing with the upstream author before
  redistribution beyond this workspace.
- **JC-000/c64-ChaCha20-Poly1305** (<https://github.com/JC-000/c64-ChaCha20-Poly1305>),
  pinned at commit `d99f832c310890370c5895ae79495e35c18f954c` (the compact
  profile) — **MIT License**. The licence text is in
  `vendor/crypto/LICENSES/c64-chacha20-poly1305.LICENSE`. Vendored as
  `vendor/crypto/chacha20poly1305-compact.a` and `chacha20poly1305.inc`; it
  implements the ChaCha20 and Poly1305 primitives used by the OpenSSH
  `chacha20-poly1305@openssh.com` record cipher (`src/ssh_cipher.s`).

These libraries are used by `src/ssh_kex.s`, `src/ssh_pubkey.s`,
`src/ssh_cipher.s`, `src/crypto_test.s`, and `src/cipher_test.s`. Our own
implementations of the SSH protocol transcript, KEX/authentication encoding,
RFC 6979 signing, the OpenSSH record-cipher framing, and tests are original
code in this repository.

## Test fixture: Klaus Dormann's 6502 functional test

- `tests/kd6502/6502_functional_test.bin` (plus upstream `readme.txt` and
  `license.txt`) — **Klaus Dormann, 6502/65C02 functional tests**
  (<https://github.com/Klaus2m5/6502_65C02_functional_tests>), pinned at commit
  `7954e2dbb49c469ea286070bf46cdd71aeb29e4b`, licensed under the **GNU General
  Public License v3.0**. It is used only as a test fixture to verify the
  development emulator `tools/emu6502.c` (`tests/test_emu6502.py`) and is not
  linked into or distributed with the C64SSH client PRG. See
  `tests/kd6502/README.md` and `tests/kd6502/license.txt`.

## UCI transport reference

The UCI command/response timing and state-machine patterns in
`src/m0_uci.s` are modelled on **JC-000/c64-https**
(<https://github.com/JC-000/c64-https>), which is distributed under the
following licence:

```
MIT License

Copyright (c) 2026 JC-000

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## UCI documentation

Protocol details referenced from the Ultimate documentation:
<https://1541u-documentation.readthedocs.io/en/latest/uci/core_uci_architecture.html>
and
<https://1541u-documentation.readthedocs.io/en/latest/uci/network_target.html>.
