# Repository layout

This is a navigation guide. Detailed module responsibilities and the memory
map are in [CLIENT.md](CLIENT.md#1-source-map).

## Root

| Path | Purpose |
|---|---|
| `README.md` | User guide and documentation index |
| `Makefile` | ca65/ld65 builds, generated assets and test targets |
| `SSH-CLIENT-PLAN.md` | Historical design decisions and milestone record |
| `LICENSE` | C64SSH GPL-3.0-or-later license |
| `THIRD-PARTY-NOTICES.md` | Font, crypto, reference-code and fixture notices |

## `src/` — assembly and linker inputs

| Files | Area |
|---|---|
| `c64ssh.s`, `c64ssh.cfg` | Client boot, connection/session flow and production memory map |
| `login.s` | Host/Port/User/Password form and password request |
| `terminal.s`, `render.s`, `keyboard.s` | ANSI/VT subset, cell grid, bitmap renderer and CIA1 input |
| `scrollback.s` | REU line ring and 24-line viewer |
| `ssh_transport.s`, `ssh_cipher.s` | SSH binary packets and OpenSSH ChaCha20-Poly1305 records |
| `ssh_kex.s`, `ssh_wire.s`, `ssh_strings.s` | KEX, transcript/KDF, wire codecs and algorithm constants |
| `ssh_pubkey.s` | Retained RFC 6979 P-256 public-key path, hidden from the UI |
| `ssh_net.s`, `hwcheck.s`, `amber.s` | UCI networking/randomness, prerequisites and amber palette |
| `reu_cache.s`, `hostkeys.s` | Integrity-checked comb-table cache and volatile known-host table |
| `client_*.s`, `ssh_zp.s`, `ssh_data.s`, `chacha_zp.s` | BSS, persistent data and zero-page layouts |
| `ssh_defs.inc` | Shared SSH message IDs, limits and status codes |
| `crypto_test.s`, `ssh_client.cfg` | Crypto/KEX test harness and its linker layout |
| `cipher_test.s`, `cipher_test.cfg` | Record-cipher test harness and linker layout |
| `m0_video.*` | Standalone video feasibility card |
| `m0_uci.*` | Standalone UCI socket spike and its configuration |
| `ssh_config.inc` | **Generated, git-ignored** boot defaults and private scalar |

## `tools/` — host utilities

| Path | Purpose |
|---|---|
| `make_fonts.py`, `fonts/` | Pinned font sources and generated 8×8/4×8 fonts |
| `gen_cards.py` | M0 card model, binaries and PNG previews |
| `sshconfig.py` | Generate `ssh_config.inc` and an `authorized_keys` line |
| `emu6502.c` | Test-only NMOS 6502, REU, UCI, VIC-II, CIA1 and PLA model |
| `c64u_find.py` | Ultimate Ident Service and LAN discovery |
| `screenshots.py` | Capture/render documentation images from real C64U RAM |

## `tests/`

| Path | Coverage |
|---|---|
| `test_m0_video.py`, `test_m0_uci.py` | py65 feasibility-spike tests |
| `test_emu6502.py`, `kd6502/` | Klaus Dormann 6502 functional fixture and emulator check |
| `test_crypto.py`, `test_cipher.py` | Independent crypto, transcript, signing and record-cipher oracles |
| `test_client.py` | Full client under `emu6502`, mock SSH server and real-`sshd` integration |
| `test_hw_c64u.py` | Real C64U display, login, SSH, password and scrollback harness |

## `docs/`

| Path | Contents |
|---|---|
| `CLIENT.md` | As-built architecture, protocol, terminal and limitations |
| `C64U-HARDWARE.md` | Required settings, registers, REU/UCI and display findings |
| `CRYPTO-KEX-AUTH.md` | Cryptography, KEX, authentication and security limits |
| `BUILDING.md` | Build/configuration reference and test harnesses |
| `CHANGELOG.md` | Release and verification history |
| `ROADMAP.md` | Open protocol, terminal and hardware-validation items |
| `M0.md`, `M0-UCI.md` | Historical feasibility results and spike instructions |
| `screenshots/` | Real-hardware PNGs used by the README and client reference |

## Other directories

- `vendor/crypto/` contains pinned cc65 archives, headers, license texts and
  rebuild notes.
- `build/` is generated and git-ignored: fonts, cards, previews, objects, maps,
  labels, PRGs, test vectors and `emu6502`.

Run `make client` for only the two distributable PRGs, or `make` for all client,
spike, test and preview outputs. See [BUILDING.md](BUILDING.md).
