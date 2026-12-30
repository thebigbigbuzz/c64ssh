# C64SSH client — architecture and protocol details

![40-column colour session](screenshots/session-40.png)
![80-column amber session](screenshots/session-80-amber.png)

*(Real-hardware captures by [../tools/screenshots.py](../tools/screenshots.py);
more in [../README.md](../README.md#screenshots).)*

The client is a native 6502 SSH-2 client for the **Commodore 64 Ultimate
(C64U)**, built as **two PRGs** so each display mode carries only the
renderer, font and terminal grid it needs:

| PRG | Display | Font | Grid | Boot screen |
|---|---|---|---|---|
| `build/c64ssh40.prg` | 40×25 **full colour** (16 fg × 16 bg per cell) | 8×8 | 1000 cells × (chars, attr, colour) | login form |
| `build/c64ssh80.prg` | 80×25 **monochrome** green / amber / white | 4×8 | 2000 cells × (chars, attr) | profile chooser → login form |

Both are 51,201 bytes, load at `$0801` (`SYS 2061`), and share all protocol
code: `curve25519-sha256` KEX, `ecdsa-sha2-nistp256` host-key verification
with trust-on-first-use, password userauth from the login form (the
public-key userauth code is linked but **hidden from the UI**),
`chacha20-poly1305@openssh.com` records, an interactive pty shell over the
UCI Network target, known-host memory in REU bank 3 and REU line scrollback.

Usage lives in [../README.md](../README.md); build and test instructions in
[BUILDING.md](BUILDING.md); the release history in [CHANGELOG.md](CHANGELOG.md).

## 1. Source map

| File | Role |
|---|---|
| `src/c64ssh.s` | Boot stub, profile select, connection flow (`run_connection`), version exchange, `kex_phase`, `auth_phase`, `channel_phase`, `session_loop`, `send_keys`, message dispatch, result screens |
| `src/ssh_transport.s` | SSH binary packet protocol: `transport_send`/`transport_recv`, `transport_reset` (per-connection state), padding, sequence numbers, strict-KEX reset, AEAD length handling |
| `src/ssh_cipher.s` | `chacha20-poly1305@openssh.com` record cipher glue (length key / payload key, nonce = seq, Poly1305 tag) |
| `src/ssh_kex.s` | KEXINIT (incl. `first_kex_packet_follows` guess handling), X25519 ECDH (`ssh_kex_ecdh_prepare` computes `Q_C` before TCP opens), exchange hash `H`, host-signature verification, KDF A–F, NEWKEYS |
| `src/ssh_pubkey.s` | User public-key blob, RFC 6979 ECDSA P-256 signing, `USERAUTH_REQUEST` (hidden path) |
| `src/login.s` | Login form: Host/Port/User/Password editing and validation (`srv_validate`), password `USERAUTH_REQUEST` (RFC 4252 §8) |
| `src/ssh_wire.s` | Wire encode/decode (`w_u32`, `w_str`, `r_str`, canonical mpint parser `r_mpint32`, …) |
| `src/ssh_strings.s` | Algorithm names, version string, P-256 constants |
| `src/ssh_net.s` | UCI Network target driver: IDENTIFY, OPEN_TCP, READ/WRITE/CLOSE_SOCKET, GET_RANDOM |
| `src/hwcheck.s` | C64U prerequisites: `$D031` turbo readback (login-form hint), REU bank-2 probe (`check_prereqs`), 80-col profile chooser |
| `src/reu_cache.s` | Versioned, SHA-256-checked P-256 comb-table cache in REU bank 2 |
| `src/hostkeys.s` | Known-host table in REU bank 3: `kh_check` / `kh_store` / `kh_prompt` (TOFU) |
| `src/amber.s` | UCI Control palette: colour 7 → `FF B0 00`, restore on exit (80-col only) |
| `src/terminal.s` | VT100/ANSI parser + cell grid: SGR (8 CSI params, 256-colour/truecolour via `t_ansi_tab`), ICH/DCH/ECH/IL/DL, ED/EL, scrolling, DEC graphics, UTF-8 arrows → `>`, session command bar (`term_session_bar`, `t_bar` = 1) |
| `src/scrollback.s` | REU line ring: `sb_start` (REU size probe), `sb_capture`, `C=+CRSR` view (`sb_view`/`sb_draw`), `sb_feed` (close view on new output) |
| `src/render.s` | VIC-II hires bitmap renderer, dirty-row incremental; 8×8 path (`BUILD40`) or 4×8 path (`BUILD80`) |
| `src/keyboard.s` | CIA1 matrix scan, auto-repeat, key map to ANSI sequences, `C=+RUN/STOP` disconnect, `C=+CRSR` scrollback keys |
| `src/client_buffers.s`, `src/client_data.s`, `src/client_zp.s`, `src/chacha_zp.s`, `src/ssh_zp.s` | BSS and zero-page layout |
| `src/c64ssh.cfg` | ld65 memory map |
| `src/ssh_config.inc` | **Generated** boot defaults + user private key (`tools/sshconfig.py`); git-ignored |

Crypto primitives are vendored in `vendor/crypto/` (c64-x25519, c64-sha2,
c64-nist-curves, c64-ChaCha20-Poly1305); see
[../THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md).

## 2. Memory map

One contiguous image `$0801`–`$CFFF`. The boot stub sets `$01 = $35`
(LORAM=1, HIRAM=0, CHAREN=1: RAM at `$A000`–`$BFFF` and `$E000`–`$FFFF`,
**I/O still visible** — `$34` would hide VIC/CIA/REU/UCI), writes
`$D031 = $8F` (64 MHz, no badline/sprite stalls), points IRQ/NMI at an
`RTI` and zeroes BSS.

| Area | Range | Contents |
|---|---|---|
| ZP | `$0084`–`$00BA` | Application zero page |
| BSS2 | `$0200`–`$03FF` | Terminal/keyboard/UCI/transport/session state |
| LOW | `$0801`–`$1FFF` | Boot stub, connection flow, terminal parser, cipher glue |
| BITMAP | `$2000`–`$3F3F` | VIC-II hires bitmap (8000 B, character-major: cell byte at `$2000 + row*320 + col*8 + py`) |
| SPARE | `$3F40`–`$3FFF` | Bitmap tail: login-form UI, `sb_feed` |
| HIGH | `$4000`–`$9BFF` | Crypto libraries, fonts, public-key code, known-host code, 80-col scrollback view; two alignment holes hold `KEX_HIGH` (`kex_nl_first`) and `WIRE_HIGH` (`w_mpint_le32`) |
| SQTAB | `$9C00`–`$9FFF` | Quarter-square multiply table, rebuilt at boot |
| BANK | `$A000`–`$CFFF` | ChaCha20-Poly1305 library, KEX/transport/net/render/keyboard/amber/REU-cache code, RODATA, 40-col scrollback |
| BSS | `$E000`–`$FFF8` | Terminal grid, `BSS_UNION` (KEX/auth scratch), `BSS_APP` (packet buffers + persistent KEX/auth data), `BSS_SB` |
| Vectors | `$FFFA`–`$FFFF` | Re-pointed at `isr_rti` |

The linker leaves `$FFF9` unused between BSS and the vectors.

Free bytes after v0.4.13 (computed from `build/c64ssh{40,80}.map`):

| Area | 40-col end / free | 80-col end / free |
|---|---|---|
| LOW | `$1FEF` / 16 B | `$1FB1` / 78 B |
| SPARE | `$3FF3` / 12 B | `$3FF3` / 12 B |
| HIGH | `$9BED` / 18 B | `$9BF2` / 13 B |
| BANK | `$CFF3` / 12 B | `$CFEC` / 19 B |
| BSS | `$FCEB` / 781 B | `$FFDB` / 29 B |

Memory is the binding constraint on this project: new code has to be paired
with a relocation into one of the free tails or the HIGH alignment holes
(`KEX_HIGH` ends `$4DF8`, 7 B free; `WIRE_HIGH` ends `$84F6`, 9 B free).

Key buffer facts:

- **Terminal grid**: 40-col has `term_chars`/`term_attr`/`term_color`
  (1000 B each; attr bit 0 reverse, bit 1 bold, bit 2 underline; colour =
  `(fg<<4)|bg`). 80-col has `term_chars`/`term_attr` (2000 B each; one
  screen-wide theme byte, no per-cell colour).
- **Receive packet**: `rx_pkt` 1472 B (`RX_MAX_PLEN` 1452) before
  authentication; after `auth_done` the KEX/auth union is dead and the window
  grows to `RX_MAX_PLEN_BIG` 3040, with `rx_pkt` physically extending into
  the union. This is what absorbs OpenSSH 10.6's ~2 KB
  `hostkeys-00@openssh.com` GLOBAL_REQUEST after `USERAUTH_SUCCESS`.
  `transport_reset` restores the small window for the next connection.
- **Exchange hash streaming**: there is no server-KEXINIT copy buffer.
  `V_C ‖ V_S ‖ I_C ‖ I_S` is absorbed into SHA-256 directly (I_S read in
  place from `rx_pkt`), so a stock server's >1 KB KEXINIT fits; the only cap
  is the transport packet size.
- **REU layout**: bank 0 = live grid parked while the scrollback view is
  open; bank 2 = P-256 comb table (16 KB at `$020000`) + 48-byte
  integrity-checked header (`$024000`); bank 3 = known-host table; banks
  4..`sb_last` = scrollback ring.
- **Scrollback records**: `TCOLS` chars + `TCOLS` attrs (+ `TCOLS` colours
  in 40-col) = 120 B / 160 B per line; 546 / 409 whole records per 64 KB
  bank (records never straddle a bank). `sb_start` probes the REU size by
  bank aliasing (the C64U REU status register does not report the size) and
  caps the ring at 60 banks = 3.75 MB.
- **Scrollback state** reuses handshake-only zero-page slots — KEX does not
  run during an interactive session (a mid-session KEXINIT is the
  unsupported-rekey error), so the ZP is free then.

## 3. Connection flow

1. **Boot**: `render_init` (hires bitmap), `hw_init` (80-col: save palette
   colour 7; `$D031` readback → optional turbo hint), `kbd_init`,
   `login_init` (copy configured user, force password-only, parse default
   port).
2. **Boot screen**: 40-col goes straight to the login form; 80-col shows the
   profile chooser (`2` green / `3` amber / `4` white) first.
   The form edits Host (IPv4 dotted quad), Port (1–65535), User and Password
   (masked, RAM-only). `RETURN` validates (`! Bad IP` / `! Port 1-65535`)
   and connects.
3. **`run_connection`**:
   `check_prereqs` (UCI IDENTIFY `$C9`; REU bank-2 STASH/FETCH probe —
   failure shows the REU setup instructions instead of dying in KEX) →
   P-256 cache validation (`ec_precompute_256` only on a miss, ~32 s at
   64 MHz) → `ssh_kex_ecdh_prepare` (**`Q_C` computed before the socket
   opens**, keeping the ~7 s base-point multiply outside the server's
   `LoginGraceTime`) → `transport_reset` (ciphers off, sequence numbers
   zeroed — a retry never encrypts plaintext with the previous connection's
   keys) → `net_open` (which, like `net_close`, clears `net_pos`/`net_len`
   so unread bytes of an aborted attempt are never replayed as the next
   server's banner) → version exchange → KEX → TOFU → NEWKEYS + KDF C/D.
4. **KEX**: send KEXINIT (`curve25519-sha256,curve25519-sha256@libssh.org,
   ext-info-c,kex-strict-c-v00@openssh.com`; host key `ecdsa-sha2-nistp256`;
   cipher `chacha20-poly1305@openssh.com`; compression `none`), honour the
   server's `first_kex_packet_follows` guess, send `KEX_ECDH_INIT`, receive
   `KEX_ECDH_REPLY`, build `H` (streamed, see §2), verify the P-256 host
   signature over `H` using ECDSA with SHA-256.
5. **TOFU**: `kh_prompt` shows the `SHA256:` fingerprint of `K_S`. A new
   host asks `Trust this host key? (Y/N)`; a remembered host:port with the
   same key prints ` (known host)` and continues without a key press; a
   changed key prints `WARNING: host key changed!` first. `Y` stores the
   record in REU bank 3.
6. **`auth_phase`**: `ssh-userauth` service request, then password
   `USERAUTH_REQUEST` (RFC 4252 §8; the hidden public-key branch signs with
   RFC 6979 ECDSA P-256 low-S). Failure → `Authentication failed.` On
   success `auth_done = 1` unlocks the larger receive window.
7. **`channel_phase`**: `CHANNEL_OPEN` session (initial window **65536**),
   `pty-req` (xterm, profile width × **24 rows** — row 0 is the client's own
   command bar), `shell`. Replies interleaved with data are dispatched, not
   dropped.
8. **Session**: grid row 0 is a reverse-video command bar
   (`C=+RUN/STOP quit  C=+CRSR scroll`, plus `SHIFT+HOME clear` in 80-col);
   the terminal uses rows 1..24 and never scrolls or clears the bar.
   Loop: `render_dirty` → `kbd_scan` → `sb_keys` → `send_keys` →
   `transport_recv` → `session_msg`. Local window accounting sends
   `CHANNEL_WINDOW_ADJUST` below 32768.
9. **Disconnect**: `C=+RUN/STOP` → `Disconnected.`; any key returns to the
   login form (fields kept) or the profile chooser.

### Known-host record (REU bank 3)

16 fixed 128-byte slots at `$030000 + i*128`; 92 bytes used:

| Offset | Size | Field |
|---|---|---|
| +0 | 8 | magic `"C64KHOST"` |
| +8 | 2 | format version (1) + reserved |
| +10 | 16 | host text (NUL padded) |
| +26 | 2 | port (little-endian) |
| +28 | 32 | SHA-256 of the host key blob `K_S` |
| +60 | 32 | SHA-256 over bytes +0..+59 (rejects partial/garbage REU) |

`kh_store` updates the matching slot, else uses the first empty slot, else
slot 0 — adding a server uses empty space before any eviction.
REU contents survive resets and PRG reloads, so a later connection to the
same host:port skips the prompt while that volatile REU data remains intact.
Power-off clears the table.

## 4. Wire-protocol notes (as verified against OpenSSH 10.x)

- **K mpint** (RFC 8731 §3.1): the raw 32-byte X25519 output is read as an
  unsigned big-endian integer and mpint-encoded.
- **Canonical mpint parsing**: `r_mpint32` accepts every RFC 4251 §5 form a
  P-256 signature scalar can take (31-byte magnitude, 32-byte with `0x00`
  sign byte, 33-byte) and rejects zero/negative/non-canonical inputs.
- **Padding**: with `chacha20-poly1305@openssh.com` the encrypted length is
  AAD, so `packet_length % 8 == 0`.
- **Record format**: 64-byte key = payload key (first 32) ‖ length key (last
  32); nonce = 8 zero bytes ‖ `be32(seq)`; Poly1305 key =
  `ChaCha20(payload, ctr 0)[0..31]`; tag over encrypted length ‖ body.
- **Strict KEX**: advertised; when the server acknowledges it, both sequence
  numbers reset at NEWKEYS. Strict KEX is not required.
- **`first_kex_packet_follows`** (RFC 4253 §7.1): the client records whether
  the server's first kex / host-key name-list entries match the negotiated
  algorithms; with the boolean TRUE and a wrong guess it receives and
  discards the next packet before waiting for `KEX_ECDH_REPLY`.
- **OpenSSH quirks handled**: `CHANNEL_OPEN_CONFIRMATION` with window 0
  followed by the real `CHANNEL_WINDOW_ADJUST`; EXT_INFO, DEBUG and
  GLOBAL_REQUEST (`hostkeys-00@openssh.com`) ignored; the post-auth window
  covers the ~2 KB hostkeys packet.
- **Handshake idle timeout**: a CIA1-TOD wall-clock timer (60 s) abandons a
  handshake whose socket stays silent-but-open (the C64U TCP stack reports
  `02,NO DATA` rather than closed after the server's `LoginGraceTime`
  expires). The interactive session never times out.
- **fish 4.x startup**: DCS strings (XTGETTCAP), XTVERSION and kitty-keyboard
  queries are swallowed; DA1 (`ESC[0c`) is answered with `ESC[?1;2c`, so fish
  starts immediately instead of after its 10 s warning.

## 5. Terminal

- Grid: 40×25 with per-cell fg/bg, or 80×25 monochrome (two 4×8 glyphs share
  each 8-pixel colour cell, so no colour clash by construction).
- SGR: 16 colours, bold, reverse, underline; up to 8 CSI parameters are
  retained (values saturate at 255), a 9th+ is swallowed;
  `38;5;N`/`48;5;N` (256-colour) and
  `38;2;R;G;B`/`48;2;R;G;B` (truecolour, quantised to the xterm cube/grey
  ramp) map through one 256-entry ANSI→C64 table (`t_ansi_tab`). Notable
  choices: ANSI `90` → C64 12 grey (11 is nearly invisible on black), `93` →
  7 yellow. The 80-col build consumes extended colour parameters silently.
- Editing: ICH, DCH, ECH, IL, DL (ECMA-48 semantics inside the terminal
  area; the command bar is never touched), ED/EL, save/restore cursor,
  deferred wrap.
- Glyphs: the fonts contain ASCII, DEC Special Graphics and Latin-1 slots.
  The terminal's UTF-8 decoder translates selected curly quotes/dashes and
  maps prompt arrows (`❯ › → ⇒ ▶ ▸ ➔ ➜ ➡ ➤ ⟶ ⮕ »`) to `>`; unsupported
  Unicode and raw high bytes print `?`. It is not a general Latin-1/UTF-8
  decoder.
- Scrollback: lines scrolled off grid row 1 are captured into the REU ring.
  `C=+SHIFT+CRSR` opens the 24-line view and pages back (clamped at the
  oldest page), `C=+CRSR` pages forward and leaves from the newest page,
  `RUN/STOP` leaves, typed keys are swallowed while viewing, and new channel
  data closes the view first. The live grid is parked in REU bank 0 and
  restored on exit; the view bar reads `C=+CRSR page  STOP live` /
  `RUN/STOP live`.

## 6. Display profiles and amber

| Build | Key | Profile | Theme |
|---|---|---|---|
| `c64ssh40` | — | 40×25 full colour | per-cell `(fg<<4)|bg` |
| `c64ssh80` | `2` | 80×25 green | `$D0` |
| `c64ssh80` | `3` | 80×25 amber | `$70` + UCI palette colour 7 → `FF B0 00` |
| `c64ssh80` | `4` | 80×25 white | `$F0` |

Amber saves colour 7's RGB at boot (`GET_PALETTE`), sets `FF B0 00` on
selection and restores it on exit (`RESET_PALETTE` as fallback); without
firmware palette support it degrades to stock yellow. The 40-col build never
touches the palette. Rendering is incremental per dirty row, with a keyboard
scan per row so typing is never lost during a repaint.

## 7. Keyboard

Direct CIA1 matrix scan, edge-detected, 10 Hz auto-repeat after 0.4 s.
Printable keys map to their ASCII values (`£` = `\`, `↑` = `^`, `←` = `` ` ``);
`INST/DEL` → DEL, `Shift+DEL` → `ESC[2~`; cursors → `ESC[A/B/C/D` (Shift
reverses); `HOME` → `ESC[H`, `Shift+HOME` → `ESC[2J`; `F1`–`F8` →
`ESC O P/Q/R/S`, `ESC[15/17/18/19~`; `RUN/STOP` → ESC; `CTRL`/`C=` + letter →
control code; `C=+RUN/STOP` → disconnect; `C=+(SHIFT)+CRSR` → scrollback
keys. Pending bytes go through a 32-entry FIFO. The current key map does not
provide `"`, `{` or `}`, so passwords containing them cannot be entered.

## 8. Configuration

`src/ssh_config.inc` is generated by `tools/sshconfig.py` (git-ignored — it
contains the user private key, which only the hidden public-key path uses):

```sh
python3 tools/sshconfig.py --host 192.0.2.10 --port 22 --user alice
make client
```

Host/Port/User are only **boot defaults**: all three are editable in the
login form at runtime, and password auth needs no config change at all. The
password is typed on the 64, masked, held in RAM only, and never written to
the PRG or the config. See [BUILDING.md](BUILDING.md) for the full tool
reference.

## 9. Known limitations

- No rekeying (a mid-session KEXINIT shows "Rekey not supported"), no
  compression, no exec/sftp/scp/port-forwarding/agent, no
  keyboard-interactive auth.
- Host keys `ecdsa-sha2-nistp256` only; cipher
  `chacha20-poly1305@openssh.com` only; KEX `curve25519-sha256` (+ alias).
- Public-key userauth is implemented and tested but hidden from the UI.
- Known-host memory is a volatile 16-slot REU table, not a persistent
  `known_hosts` file; slot 0 is evicted when all slots are full.
- Scrollback holds whole lines that scrolled off the top, without reflow; it
  needs an REU of at least 512 KB.
- The terminal has no alternate-screen buffer, scroll regions, mouse mode or
  general UTF-8 rendering. It is a useful subset, not full xterm emulation.
- One session at a time; the pty is opened at the profile width × 24 rows
  and never resized. The advertised channel maximum packet is 1024 bytes;
  there is no general 32 KB streaming-packet path.
- Built for the C64 Ultimate's 64 MHz turbo; at 1 MHz the crypto is
  impractical.

## 10. Verification

`make test` runs every host harness; `make test-hw` drives a real C64
Ultimate over its REST API. The full descriptions are in
[BUILDING.md](BUILDING.md#host-verification):

- `tests/test_emu6502.py` — Klaus Dormann's 6502 functional test suite
  against the emulator itself.
- `tests/test_crypto.py`, `tests/test_cipher.py` — SHA-256, X25519, ECDSA,
  KEX transcript/KDF, RFC 6979 signing and the ChaCha20-Poly1305 record
  format against pure-Python oracles.
- `tests/test_client.py` — the client in `build/emu6502` with a mock UCI
  device and a stdlib mock SSH server: hardware checks, profiles, login UI,
  password auth, reconnects, known-host memory, REU cache, SGR/UTF-8/line
  editing, session bar, scrollback, KEX framing/mpint widths/KEX guess,
  idle timeouts, and end-to-end against a real `sshd`.
- `tests/test_hw_c64u.py` — display, login, SSH and scrollback flows on real
  hardware, including VIC register/bitmap checks.
