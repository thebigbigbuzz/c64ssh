# C64SSH client — architecture, usage, and verification

![40-column colour session](screenshots/session-40.png)
![80-column amber session](screenshots/session-80-amber.png)

*(Screens captured from a real C64 Ultimate by
[../tools/screenshots.py](../tools/screenshots.py): the VIC-II hires bitmap
and colour matrix read straight out of device RAM over the Ultimate REST
API.  More in [../README.md](../README.md#screenshots).)*

The C64SSH client is a native 6502 SSH-2 client for the **Commodore 64
Ultimate (C64U)**, built as **two separate PRGs** so each display mode carries
only the renderer, font and terminal grid it needs and the freed memory is
available to the rest of the client (the single-binary build left 3 bytes
free in BANK and none in HIGH):

| PRG | Display | Font | Grid | Boot screen |
|---|---|---|---|---|
| `build/c64ssh40.prg` | 40×25 **full colour** (16 fg × 16 bg per cell) | 8×8 | 1000 cells × (chars, attr, colour) | **login form** (no profile chooser, no settings menu): Host, Port, User, Password |
| `build/c64ssh80.prg` | 80×25 **monochrome** green / amber CRT / white | 4×8 | 2000 cells × (chars, attr) | profile chooser `2` green, `3` amber, `4` white → the same login form |

Both builds share the protocol code and features: `curve25519-sha256` key
exchange, `ecdsa-sha2-nistp256` host-key verification (trust-on-first-use),
**username/password** user authentication (entered at runtime in the on-screen
login form, where the server IPv4 address and port are also edited at runtime;
the public-key userauth code in `src/ssh_pubkey.s` is kept in the tree but
**hidden from the UI for now** — `login_init` forces `lg_method = 1`),
`chacha20-poly1305@openssh.com` session records, and an interactive pty shell
over the UCI Network target. A host key accepted at the TOFU prompt is
remembered per host:port in REU bank 3 (`src/hostkeys.s`): the next connection
to the same server skips the prompt (and warns if the key has changed).
Every session line that scrolls off the top of the screen is captured into a
REU line ring (`src/scrollback.s`, banks 4..`sb_last`, sized by an REU size
probe, up to 64 banks = 3.75 MB of records) and can be browsed with the
`C=`+`CRSR` scrollback view. The
80-column build additionally has the amber
CRT palette override through the C64 Ultimate's UCI Control target
(`src/amber.s` is linked into `c64ssh80` only).

Each PRG loads at `$0801` (BASIC `SYS 2061`), banks out the KERNAL/BASIC (but
not I/O), switches to a VIC-II hires bitmap display and runs entirely in
assembly. `make client` builds both (51,201 bytes each), from the same sources
with `-D BUILD40` / `-D BUILD80` (`src/render.s`, `src/c64ssh.s`,
`src/client_buffers.s`, `src/hwcheck.s` use the defines; `BUILD40` excludes
`amber.s`).

## 1. Source map

| File | Role |
|---|---|
| `src/c64ssh.s` | Boot, main menu, profile select, connection flow (`run_connection`), version exchange, `kex_phase`, `tofu_prompt`, `auth_phase`, `channel_phase`, `session_loop`, `send_keys`, message dispatch (`session_msg`), result screen, strings |
| `src/ssh_transport.s` | SSH binary packet protocol: `transport_send` / `transport_recv`, `transport_reset` (per-connection state: ciphers off, sequence numbers 0 — called before `net_open`), padding rules, sequence numbers, strict-KEX sequence reset, AEAD/EtM length handling |
| `src/ssh_cipher.s` | OpenSSH `chacha20-poly1305@openssh.com` record cipher glue (length key / payload key, Poly1305 tag, nonce = seq) |
| `src/ssh_kex.s` | KEXINIT, X25519 ECDH (`ssh_kex_ecdh_prepare` computes the ephemeral public key `Q_C` before the TCP connection opens; `ssh_kex_ecdh_init` builds `ECDH_INIT` from it), exchange hash `H`, mpint `K`, host-signature verification, RFC 4253 KDF A–F, NEWKEYS |
| `src/ssh_pubkey.s` | User public-key blob, RFC 6979 ECDSA P-256 signing, `SSH_MSG_USERAUTH_REQUEST` |
| `src/login.s` | **Login form** (boot screen of the 40-col build, after the profile choice in the 80-col build): Host, Port, User, Password (no Auth row), IPv4/port validation (`srv_validate`, `sp_num`), and password authentication: `login_init`, `login_edit` + `lg_key`/`lg_render`/`lg_ret`, `login_build_request` (`SSH_MSG_USERAUTH_REQUEST` method `password`, RFC 4252 §8) |
| `src/ssh_wire.s` | SSH wire encode/decode (`w_u8`, `w_u32`, `w_str`, `w_mpint_be32`, `r_u32`, `r_str`, `r_mpint32`, …) |
| `src/ssh_strings.s` | Algorithm names, identifiers, P-256 constants |
| `src/ssh_net.s` | UCI Network target driver: IDENTIFY, OPEN_TCP, READ_SOCKET, WRITE_SOCKET, CLOSE_SOCKET, GET_RANDOM, timeouts |
| `src/hwcheck.s` | C64U prerequisites: `$D031` turbo-register readback (`print_turbo_hint`, shown on the login form and the 80-col chooser) and REU bank-2 STASH/FETCH probe (`check_prereqs`, result code 12); 80-col-only `print_menu` profile chooser |
| `src/reu_cache.s` | Versioned P-256 comb-table cache in REU bank 2; full-table SHA-256 validation and header store (`comb_cache_valid`, `comb_cache_store`) |
| `src/hostkeys.s` | Known-host table in REU bank 3: 16 slots × 128 B (`KH_SLOTS`, `KH_REC` 92 bytes used per record); `kh_check` (KH_NONE / KH_MATCH / KH_CHANGED), `kh_store`, and `kh_prompt` (the TOFU prompt, `(known host)`, `WARNING: host key changed!`). `kh_prompt`/`kh_check`/`kh_dma` and strings live in `CLIENT_HIGH2` (HIGH); `kh_store` is in `CODE` (BANK) so both builds fit their HIGH areas |
| `src/amber.s` | UCI Control target palette: `GET_PALETTE`, `SET_PALETTE_COLOR` (colour 7 → `FF B0 00`), restore / `RESET_PALETTE` (80-column build only) |
| `src/terminal.s` | VT100/ANSI parser and cell grid (40×25 or 80×25), SGR/attributes (8 CSI parameters, `38;5;N` 256-colour and `38;2;R;G;B` truecolor via the 256-entry `t_ansi_tab` ANSI→C64 palette table in BANK when `BUILD40`), scrolling, DEC graphics, UTF-8 → Latin-1 plus the `E2 xx yy` prompt arrows → `>` (`t_utf8_3b`/`s_utf8_gt_tab`, BANK). `term_session_bar` draws the reverse-video session command bar in grid row 0 and reserves it with `t_bar` = 1: the terminal then addresses rows 0..23 → grid rows `t_bar`..24 (`t_index` adds `t_bar`, scroll/clear/CSI row clamp use 24−`t_bar`); the bar text is `s_sess_txt` (`C=+RUN/STOP quit  C=+CRSR scroll` in 40 columns, `C=+RUN/STOP quit  C=+CRSR scroll  SHIFT+HOME clear` in 80); `t_scroll_up` calls `sb_capture` first so every line that scrolls off the top is copied to the REU scrollback ring; cold `t_el`/`t_dch` live in `TERM_COLD_B` (BANK, 40-col) / `TERM_COLD_H` (HIGH, 80-col) because LOW is full |
| `src/scrollback.s` | REU line scrollback (`sb_start` probes the REU size and resets the ring, `sb_stop` disables it on the result screen, `sb_capture` copies the scrolled-off grid row 1 to the ring, `sb_keys`/`sb_view` handle `C=`+`CRSR` paging and drain keys while viewing, `sb_draw` paints the 24-line view, `sb_bar` writes the view/session bar, `sb_exit` restores the live grid parked in REU bank 0, `sb_feed` closes the view when channel data arrives). Record = TCOLS chars + TCOLS attrs (+ TCOLS colours in 40-col): 120 B (40-col) / 160 B (80-col), 546 / 409 records per 64 KB bank. State: `sb_last` in `BSS_SB`, the rest in handshake-only ZP slots (`ssh_zp.s`) |
| `src/render.s` | VIC-II hires bitmap renderer, conditional per build: `-D BUILD40` keeps only the 8×8 glyph path with per-cell fg/bg (`r_expand40`/`r_draw40`, `font8`); `-D BUILD80` keeps only the 4×8 glyph path with one theme (`r_expand4`/`r_draw80`/`r_xtab`, `font4`). Dirty-row incremental redraw; writes the bitmap character-major as the VIC fetches it (8 contiguous bytes per cell, `bitmap + row*320 + col*8 + py`; `r_cell_ptr`/`r_blit8`) |
| `src/keyboard.s` | CIA1 matrix scanner, edge detection, 10 Hz auto-repeat, key map to ANSI/VT byte sequences, C= + RUN/STOP disconnect, C=+SHIFT+CRSR (`K_SBUP`) / C=+CRSR (`K_SBDN`) scrollback keys → `sb_key` |
| `src/client_buffers.s` | BSS layout, terminal/keyboard/UCI/transport/session state (`BSS` at `$E000`, small state `BSS2` at `$0200`, incl. `auth_user`, `auth_priv`, `qc_pre` 32 B for the precomputed `Q_C`), `rx_pkt`/`tx_pkt`/`resp_buf` (264 B = 2-byte count + `UCI_READ_CHUNK` 256 + slack) in `BSS_APP` (with the `BSS_SB` scrollback state after them) |
| `src/client_data.s` | KEX/auth buffers (`BSS_UNION`, at `$F400` in the 40-col build and `$F7E8` in the 80-col build), compact transport `keys[128]` (KDF C/D), session ID; persistent buffers (`session_id`, `keys`, `pubkey_blob`, `kex_flags`, `kex_err` and `tx_buf` in the 40-col build) moved to `BSS_APP` to free BANK for the scrollback module (`tx_buf` stays in `APP`/BANK in the 80-col build, whose BSS tail has no room) |
| `src/client_zp.s`, `src/chacha_zp.s`, `src/ssh_zp.s` | Zero-page allocations (`$84`–`$BA`) |
| `src/c64ssh.cfg` | ld65 memory map |
| `src/ssh_config.inc` | **Generated** boot-default Host/Port/User + user private key (`tools/sshconfig.py`); Host, Port and User are editable at runtime in the login form |
| `tools/sshconfig.py` | Generates `ssh_config.inc` and the `authorized_keys` line; `--new-key`, `--output`, `--pub`, `--show`, `--if-missing` |

Crypto primitives come from the vendored `vendor/crypto/` archives
(c64-x25519, c64-sha2, c64-nist-curves, c64-ChaCha20-Poly1305); see
`vendor/crypto/README.md` and `THIRD-PARTY-NOTICES.md`.

## 2. Memory map (`src/c64ssh.cfg`)

The PRG is one contiguous image from `$0801` to `$CFFF`. At boot the stub
banks out the BASIC/KERNAL ROM (`$01 = $35`: LORAM=1, HIRAM=0, CHAREN=1 —
RAM at `$A000-$BFFF` and `$E000-$FFFF`, I/O still at `$D000-$DFFF`; never
`$34`, which hides the whole I/O area), writes
`$D031 = $8F` (64 MHz turbo, badline/sprite CPU stalls off — only effective
when Turbo Control is a registers mode), points the IRQ/NMI vectors at an
`RTI`, and zeroes BSS2 (`$0200`–`$03FF`) and BSS (`$E000`–`$FFF9`).
`hw_init` (in `hwcheck.s`) then checks the hardware: in the 80-col build it
first runs `pal_init` (save colour 7), then `$D031` is read back (bit 0 of
`hw_flags` in BSS2) and `check_prereqs`
probes REU bank 2 on every connection attempt. `reu_probe` (4 bytes) is also
in BSS2 (`hw_flags`/`reu_probe` live at the end of the BSS2 area).

| Area | Range | Contents |
|---|---|---|
| ZP | `$0084`–`$00BA` | Application zero page (`ssh_zp.s`, `client_zp.s`, `chacha_zp.s`) |
| BSS2 | `$0200`–`$03FF` | Terminal, keyboard, UCI, transport, session state (`client_buffers.s`) |
| LOW | `$0801`–`$1FFF` | Boot stub, `client_main`/connection flow (`CLIENT_LOW`), terminal parser (`TERM_CODE`), cipher glue (`CIPHER_CODE`), `sb_stop` (`SB_LOW`); always visible |
| BITMAP | `$2000`–`$3F3F` | VIC-II hires bitmap (8000 B = 25 rows × 40 cells × 8 bytes, character-major: cell `(row, col)` pixel row `py` at `$2000 + row*320 + col*8 + py`; $3F40–$3FFF is never fetched) |
| SPARE | `$3F40`–`$3FFF` | Bitmap tail: `CLIENT_SPARE` — login-form UI (`login_init`, `lg_draw`, `lg_rows`, `lg_render`, `lg_value`, `lg_ret`) — then `SB_SPARE` (`sb_feed`) |
| HIGH | `$4000`–`$9BFF` | Crypto libraries, fonts, public-key code, one-time crypto/cache initialization; the two alignment holes in front of the `$100`-aligned `LIB_X25519_DATA` (`$4D53`–`$4DFF`) and `LIB_NISTCURVES_TABLES` (`$84A3`–`$84FF`) hold `CLIENT_HIGHB` (`lg_put`, `lg_key`, `lg_del`) / `CLIENT_HIGHC` (`lg_esc`); `CLIENT_HIGH` ends with `lg_mask` and `c64ssh.s` code, followed by `CLIENT_HIGH2` (known-host memory, `hostkeys.s`), then the 80-col build's `TERM_COLD_H` and `SB_HIGH` (scrollback view/draw/bar code) |
| SQTAB | `$9C00`–`$9FFF` | Shared quarter-square multiply table, rebuilt at boot by `mul_tables_init` |
| BANK | `$A000`–`$CFFF` | ChaCha20-Poly1305 library, KEX/transport/net/render/keyboard/amber/REU-cache code, RODATA, persistent data, then `SB_CODE` + `SB_RODATA` (the 40-col build's scrollback module and strings) |
| BSS | `$E000`–`$FFF9` | Terminal grid, `BSS_UNION` (crypto union), `BSS_APP` (packet buffers + persistent KEX/auth data), `BSS_SB` (`sb_last`) |
| Vectors | `$FFFA`–`$FFFF` | IRQ/NMI/RESET re-pointed at `isr_rti` |

Both builds use the same linker config; only the conditional buffers differ.
End of each area and bytes left free (from `build/c64ssh40.map` /
`build/c64ssh80.map`):

| Area | Range | 40-col build ends / free | 80-col build ends / free |
|---|---|---|---|
| LOW (`SB_LOW`) | `$0801`–`$1FFF` | `$1FEE` / 17 B | `$1FE3` / 28 B |
| SPARE (`SB_SPARE`) | `$3F40`–`$3FFF` | `$3FF3` / 12 B | `$3FF3` / 12 B |
| HIGH (`SB_HIGH` 80-col, `CLIENT_HIGH2` 40-col) | `$4000`–`$9BFF` | `$9BED` / 18 B (`font8` 1 KB linked; `font4` absent) | `$9BF9` / 6 B (`font4` 512 B linked; `font8` absent) |
| BANK (`SB_RODATA`) | `$A000`–`$CFFF` | `$CFD4` / 43 B | `$CFE2` / 29 B |
| BSS (`BSS_SB`) | `$E000`–`$FFF9` | `$FCE9` / 784 B | `$FFD9` / 32 B |

BSS highlights (`src/client_buffers.s`, `src/client_data.s`):

- Terminal grid, conditional per build: the **40-col build** has `term_chars`
  1000 B (glyph index per cell), `term_attr` 1000 B (bit 0 reverse, bit 1
  bold, bit 2 underline) and a separate `term_color` 1000 B of `(fg<<4)|bg`.
  The **80-col build** has `term_chars` 2000 B and `term_attr` 2000 B (no
  per-cell colour: the whole matrix is one theme byte; `term_color` is an
  unused alias at `term_attr + 1000`).
- `rx_pkt` 1472 B (`RX_MAX_PLEN` 1452 packet_length — enough for a stock
  OpenSSH 10.x KEXINIT, measured 1035 payload bytes), `tx_pkt` 384 B,
  `resp_buf` 264 B (2-byte count + `UCI_READ_CHUNK` 256 + 6 slack; the UCI
  socket read chunk went from 512 to 256 to free BSS for the scrollback
  module — at 64 MHz turbo the extra UCI transaction per 256 bytes is free).
  These live in `BSS_APP`. Before networking, cache validation reuses 256 B of
  `rx_pkt` as a REU FETCH staging page and 48 B of `resp_buf` for the cache
  header; no additional BSS is required.
  `rx_pkt` is the **last** item of the BSS segment and sits immediately
  before `BSS_UNION` (pinned by `.assert union_base = rx_pkt + 1472,
  lderror` in `client_data.s`). Before authentication the receive window is
  `RX_MAX_PLEN` (1452) so `rx_pkt` stays inside its own 1472 bytes; once
  `auth_done` is set (right after `auth_phase` succeeds) the KEX/auth union
  is dead and `transport_recv` accepts `packet_length` up to
  `RX_MAX_PLEN_BIG` (3040), letting `rx_pkt` grow physically into the union
  (1472 + 1602 = 3074 bytes available; 4 + 3040 + 16 = 3060 used). That is
  what holds the ~2 KB `hostkeys-00@openssh.com` GLOBAL_REQUEST an OpenSSH
  10.6 server sends immediately after `USERAUTH_SUCCESS` (see "OpenSSH 10.6
  hostkeys-00 finding" below). `transport_reset` clears `auth_done` again so
  the next connection starts with the small window.
- `BSS_UNION` (starts at `$F400` in the 40 build, `$F7E8` in the 80 build):
  KEX/auth scratch — `ic_buf` 384, `vs_buf` 128, `ks_buf` 128, `sig_buf` 128,
  `qc_buf`/`qs_buf` 32, `k_secret` 32, `k_mpint` 40, `h_buf` 32, lengths,
  padded to 1602 B so the fixed-offset auth-phase aliases (`req_len` at
  1600–1601) do not move. There is no server-KEXINIT copy buffer: the
  exchange hash is streamed into SHA-256 straight from `rx_pkt` (see below).
- Persistent KEX/auth data (`BSS_APP`, was `APP`/BANK until 0.4.10):
  `session_id` 32, `keys` 128 (KDF C/D, 64 B each), `pubkey_blob` 128,
  `kex_flags`, `kex_err`, `tx_buf` 320 (40-col build; 80-col keeps `tx_buf`
  in `APP` because its BSS tail has no room). Moving the zero-initialised
  buffers from BANK to the BSS tail freed the BANK space the scrollback
  module needed.
- `BSS_SB` (`sb_last`, 1 B after `BSS_APP`): the last scrollback ring bank;
  zeroed at boot so terminal scrolling during the handshake never touches
  the REU. The rest of the scrollback state (`sb_off` 2, `sb_cnt` 2,
  `sb_bank`, `sb_full`, `sb_mode`, `sb_key`, `sb_q` 2, `sb_col`) reuses
  handshake-only zero-page slots (`mp_be_p`, `nl_p`, `nl_l`, `hm_keyp`,
  `hm_keylen`, `hm_msgp` in `ssh_zp.s`): KEX and public-key auth do not run
  during an interactive session (a server KEXINIT mid-session is the
  unsupported rekey error), so scrollback gets 2-byte ZP addressing for
  free. `sb_start` clears the 8 bytes `sb_off..sb_key` on every session.
- **REU layout during a session** (`src/scrollback.s`): bank 0 = the live
  grid parked while the view is open (24 line records at offset 0); bank 2
  = the P-256 comb table + header (`reu_cache.s`); bank 3 = the known-host
  table (`hostkeys.s`); banks 4..`sb_last` = the scrollback ring. A record
  is `TCOLS` chars + `TCOLS` attrs (+ `TCOLS` colours in the 40-col build):
  120 B / 160 B, so a bank holds 546 / 409 whole lines (records never
  straddle a bank). `sb_start` probes the REU size by aliasing: it writes
  `$5A` to bank 0 `$FF00`, then for k = 4, 8, 16, 32, 64 writes `$A5` to
  bank k (reloading the buffer each time) and checks whether bank 0 changed;
  the first aliasing k is the REU size in banks. `sb_last = min(k, 64) - 1`:
  a 4-bank (256 KB) REU gives 3 and scrollback stays off (< 7), 8 banks →
  7, 16 → 15, 32 → 31, 64 → 63, and anything larger is capped at 63
  (63 − 3 = 60 ring banks = 3.75 MB of line records on a 16 MB C64U; the
  C64U's REU status register reports the same value for every size, so the
  alias probe is used).
- `qc_pre` 32 B at the end of BSS (`client_buffers.s`): the precomputed
  X25519 ephemeral public key `Q_C`. It lives outside `BSS_UNION` so the
  version exchange (`vs_buf`) cannot clobber it before `ECDH_INIT` is built.
- Authentication identity and server address edited in `login.s`:
  `srv_host` (16-byte writable text buffer in RODATA: `SSH_HOST` + slack) and
  `srv_port` (6 bytes: `SSH_PORT_STR` + slack) hold the NUL-terminated
  IPv4 text and port text; `srv_port_num` (2 B, BSS2) is the parsed 16-bit
  port that `net_open` sends (read by `run_connection` for the `Server:`
  header). `auth_user` 41 B (NUL-terminated user name, initialised from
  `SSH_USER` by `login_init`), `auth_priv` 32 (copied from `ssh_key_d`), and
  the form state `lg_method` (0 = public key, 1 = password; **forced to 1
  by `login_init`** — the public-key path is kept in the build but hidden
  from the UI), `lg_field` (0 Host, 1 Port, 2 User, 3 Password), `lg_flags`,
  `lg_hi`, `lg_tmp`, `lg_tmp2`, `lg_pass` 33 (password, NUL-terminated).
  BSS2 is zeroed at boot, so the password is empty; the port text is parsed
  by `login_init`.

Memory is extremely tight (the load image is the full `$0801`–`$CFFF`). The
login-form module is packed into the linker's unused bytes: the SPARE
tail of the bitmap area, the two HIGH alignment holes (ld65 places segments
of an area in cfg-list order, so a segment placed in front of an
`align = $100` segment fills the padding; if the crypto libraries grow, the
link fails with an alignment overflow instead of overlapping), the tail of
LOW (`login_build_request`), the tail of HIGH (`lg_mask`), and
`CODE`/`RODATA` in BANK (`srv_validate`, `sp_num`, `login_edit`, strings and
tables). The strings were paid for by shortening the existing `r_messages`
texts and aliasing the duplicate `str_ecdsa_sha2`/`str_nistp256` strings.
`session_id` in `APP` is no longer 32-byte aligned (`.align 32` removed) to
free the last bytes of BANK.

The SSH transport uses `keys` (C, client→server) and `keys+64` (D,
server→client) for the 64-byte ChaCha20-Poly1305 keys. The production client
derives only those two required keys; the standalone crypto harness retains
the full 384-byte A–F array and verifies every byte against the Python oracle.
This compaction reclaims 256 B of the tightly packed `BANK` area.

### Exchange hash streaming (no KEXINIT size cap)

The first single-binary client copied the server KEXINIT into a 1024-byte
`is_buf` (`SSH_KEXINIT_MAX`). A stock OpenSSH 10.x server (ed25519 + ecdsa +
rsa host keys, no algorithm pinning) sends a KEXINIT payload of ~1035 bytes,
which the cap rejected before parsing — `KEX/host key failed.` with
`kex_err = KEX_ERR_WIRE` on real hardware. `ssh_kex_parse_kexinit` now calls
`sha256_init` and absorbs `V_C ‖ V_S ‖ I_C ‖ I_S` directly (I_S is read in
place from `rx_pkt`, which is sized for it), and `ssh_kex_ecdh_reply`
continues the same SHA-256 stream with `K_S`, `Q_C`, `Q_S`, `K` and calls
`sha256_final`. The only limit left is the transport packet size
(`RX_MAX_PLEN` 1452).

## 3. Connection flow

1. **Boot**: `render_init` (VIC hires bitmap, display off), `hw_init`
   (`pal_init` in the 80-col build only: probe UCI Control palette support
   and save colour 7; `$D031` turbo readback), `kbd_init`, `login_init`
   (copy `SSH_USER` to the editable `auth_user`, force `lg_method = 1`
   password-only, parse the default `SSH_PORT_STR` into `srv_port_num`).
2. **Boot screen**:
   * **40-col build**: 40×25 colour is its only display mode, so there is
     **no display-profile chooser** and **no connection-settings menu** —
     it boots straight into the login form. The palette is never touched.
   * **80-col build**: the profile chooser `2` = 80×25 green, `3` = 80×25
     amber, `4` = 80×25 white (`Choice:`). Picking one sets the renderer
     profile (applies / releases the amber palette) and opens the login
     form; other keys are ignored.

   Connecting prints the `Server: host:port` header first. After a result
   screen (`Press any key to continue.`) any key returns to the login form
   (40-col build, fields kept) or the profile chooser (80-col build).

   **Login form**: a four-field form — `Host:` (server IPv4 address, up to
   15 chars, digits and `.`), `Port:` (digits only, up to 5 chars,
   1–65535), `User:` (up to 40 chars), `Password:` (masked as stars, or
   `(none)`). There is **no Auth row**: authentication is password-only for
   now. The form opens with the **Host field active** (reverse video,
   `ESC [ 7 m`). Keys: `UP`/`DOWN` (or `Shift`+cursor) select a field
   (cursor down wraps around), printable keys append to the active text
   field, `DEL` erases the last character, `RETURN` validates and connects,
   lone `ESC` (`RUN/STOP`) does the same as `RETURN`, and `C=` + `RUN/STOP`
   is ignored while the form is open. Edits are live — there is no revert
   buffer. A turbo hint (`!! Turbo off: ...`) is printed under the help
   lines when `$D031` is not writable.

   `RETURN` runs `srv_validate`: the Host must be an IPv4 dotted quad
   (four decimal octets 0–255 separated by `.`, nothing else) and the Port
   must be 1–65535 with no trailing text. On failure the error is printed
   under the help lines (`! Bad IP` or `! Port 1-65535`), `srv_port_num` is
   left unchanged, and the form stays open until the next key (which clears
   the error and continues editing). On success `srv_port_num` takes the
   parsed port and the connection starts. The Host/Port buffers
   (`srv_host`, `srv_port`) are writable RAM, so the runtime address is lost
   on power-off; the password is likewise held in RAM only — never written
   to the PRG, `ssh_config.inc`, or the screen. Printable characters
   reachable on the C64 keyboard are the ones the client's key map produces
   (letters, digits and the usual punctuation; the C64 cannot type `"`, `{`
   or `}`).
3. **`run_connection`** (result code returned to `show_result`):
   `check_prereqs` — UCI IDENTIFY (`$C9`, else result 1) and the REU bank-2
   probe at bank-2 offset `$7FFC` (else result 12; see
   [C64U-HARDWARE.md](C64U-HARDWARE.md)) → P-256 cache validation, with
   `ec_precompute_256` only on a miss → (public-key mode only) user public-key
   derivation; password mode skips it, saving the ~12 s P-256 key derivation;
   the private key copy from `ssh_config.inc` is only used by public-key auth →
   **`ssh_kex_ecdh_prepare`**: generate the ephemeral X25519 public key `Q_C`
   now, *before* the TCP socket exists (the base-point multiply takes ~7 s at
   64 MHz; doing it before connecting keeps it out of the server's
   `LoginGraceTime` window — see "Short LoginGraceTime servers" below) →
   `transport_reset` (ciphers off, `auth_done`/`tx_seq`/`rx_seq`/
   `rx_have`/`rx_need`/`rx_total`/`tr_err` zeroed, so a second connection in
   the same PRG run starts in plaintext again with the 1452-byte window) → open TCP socket (both `net_open` and
   `net_close` reset `net_pos`/`net_len` to 0 so the UCI receive buffer is
   empty at the start of every connection: bytes left unread by an aborted
   attempt — TOFU reject, auth failure, disconnect, timeout — can never be
   replayed as the next connection's server banner or packets) → **version
   exchange** (`SSH-2.0-C64U_SSH_0.4.4`) → **`kex_phase`**: send KEXINIT
   (`curve25519-sha256,curve25519-sha256@libssh.org,ext-info-c,kex-strict-c-v00@openssh.com`;
   host key `ecdsa-sha2-nistp256`; cipher `chacha20-poly1305@openssh.com`;
   MAC `hmac-sha2-256`; compression `none`), receive server KEXINIT, send
   `SSH_MSG_KEX_ECDH_INIT` (X25519 public key), receive
   `KEX_ECDH_REPLY` (host key blob, server public value, signature), build
   `H = SHA256(V_C ‖ V_S ‖ I_C ‖ I_S ‖ K_S ‖ Q_C ‖ Q_S ‖ mpint(K))` (streamed:
   see "Exchange hash streaming" in §2; a server KEXINIT is bounded only by
   `RX_MAX_PLEN`), verify the
   P-256 host signature over `SHA256(H)`, **TOFU prompt** showing
   `SHA256:` fingerprint (base64 of `SHA256(K_S)`): `kh_prompt` looks the
   host up in the known-host memory (REU bank 3) — a never-seen host shows
   `Trust this host key? (Y/N) `, an accepted host:port with the same key
   prints ` (known host)` and goes straight on (no key press), and a changed
   key prints `WARNING: host key changed!` before asking. `Y` also stores the
   record. Then send NEWKEYS, derive the production transport KDF C/D (strict
   KEX resets sequence numbers at NEWKEYS).
   The REU cache occupies `$020000`–`$023FFF` (16 KB table),
   `$024000`–`$02402F` (48-byte header), and `$027FFC`–`$027FFF` (probe
   scratch). The header contains the `C64P256` identity, cache format,
   c64-nist-curves major/minor/patch/ABI versions, table size, and SHA-256 of
   every table byte. A hit displays `Using cached P-256 table.`; any mismatch
   rebuilds and saves a fresh header. Thus a warm PRG reload can skip the ~32 s
   precompute without trusting stale, partial, garbage, or corrupted REU RAM.
   Emulator tests prove cold/warm reload behavior; persistence through real
   C64U resets and full power cycles remains a hardware-validation item.
4. **`auth_phase`**: `ssh-userauth` service request, then — depending on
   `lg_method` (forced to 1 = password by `login_init`; the public-key branch
   is kept in the code, hidden from the UI) — the password form
   (RFC 4252 §8): `"ssh-userauth"`-service request body =
   `string "ssh-connection"`, `string "password"`, `boolean FALSE`,
   `string password` (built by `login_build_request` from `auth_user` and
   `lg_pass`). With `lg_method = 0` (only reachable by writing RAM in tests)
   it sends the public-key `SSH_MSG_USERAUTH_REQUEST` signed with RFC 6979
   ECDSA P-256 (low-S) using the key in `ssh_config.inc`. Waits for
   `SSH_MSG_USERAUTH_SUCCESS`; `USERAUTH_FAILURE` (and a
   `PASSWD_CHANGEREQ`/code 60 answer in password mode) returns result code 6
   (`Authentication failed.`). `USERAUTH_BANNER` is ignored. On success
   `run_connection` sets `auth_done = 1`, unlocking the larger post-auth
   receive window (`RX_MAX_PLEN_BIG`) before `channel_phase`.
5. **`channel_phase`**: `CHANNEL_OPEN` session, `pty-req` (xterm, columns =
   current profile width, 24 rows — grid row 0 is the client's command bar,
   320×200 px), `shell`; any
   `CHANNEL_WINDOW_ADJUST` / `CHANNEL_DATA` that arrives between the replies is
   dispatched instead of being dropped.
6. **Session command bar**: before `session_loop`, `term_clear_home` then
   `term_session_bar` draw a reverse-video bar in grid row 0
   (`C=+RUN/STOP quit  C=+CRSR scroll` padded to the screen width;
   `C=+RUN/STOP quit  C=+CRSR scroll  SHIFT+HOME clear` in the 80-col
   build) and set `t_bar = 1`.  The terminal's 24 rows map to grid rows 1..24:
   `t_index` adds `t_bar`, `t_lf`/`t_move_down`/`t_abs_row`/`tc_restore`
   clamp to row 23, `t_scroll_up`/`t_scroll_down`/`t_clear_no_home`/ED1
   skip row 0, and a server RIS (`ESC c`) clears only the terminal area
   (`t_soft_clear`).  `render_dirty` compares the cursor against
   `r_trow = t_row + t_bar`.  The result screens call `term_clear_home`
   (`t_bar = 0`), restoring the full 25-row screen.  `sb_start` then
   probes the REU size and resets the scrollback ring ("Session scrollback
   (0.4.10)" below).
7. **`session_loop`**: `render_dirty` → `kbd_scan` → `sb_keys` (the
   `C=+CRSR` scrollback keys, or key draining while the view is open) →
   `send_keys` (queued key bytes as `CHANNEL_DATA`, bounded by the remote
   window; skipped while the view is open) → `transport_recv` →
   `session_msg` (CHANNEL_DATA/EXTENDED_DATA → terminal, WINDOW_ADJUST, EOF,
   CLOSE, REQUESTS, GLOBAL_REQUEST, DISCONNECT, KEXINIT → rekey not
   supported). Local window accounting sends `CHANNEL_WINDOW_ADJUST` when it
   drops below 32768. The `CHANNEL_OPEN` initial window is 65536
   (`w_u32_win64k`, wire bytes `00 01 00 00`).
8. **Disconnect**: C= + RUN/STOP sets `kbd_disc`; `session_loop` returns 0 and
   the result screen shows `Disconnected.` (any other return maps to a message
   in `r_messages`). Any printable key returns to the login form (40-col
   build, fields kept) or the profile chooser (80-col build).

### Short LoginGraceTime servers, Q_C precompute, and known-host memory

OpenSSH closes a connection whose authentication has not completed within
`LoginGraceTime` (default 120 s, but some servers set it to **20 s**; the
user's `server.local` does). On a 64 MHz C64 the handshake is slow: the
X25519 base-point multiply (`ssh_kex_ecdh_prepare`, ~7 s) used to run after
`net_open`, and the rest of KEX (scalar multiply, ECDSA host-signature
verification, key derivation) is another ~8 s, so the connection was being
closed at ~20 s before authentication could start → `Protocol error / link
lost.` or `Closed during handshake.`.

Three changes fixed the "hanging on authentication" report:

1. **`Q_C` is computed before the socket is opened.** `run_connection` calls
   `ssh_kex_ecdh_prepare` (stores `qc_pre` in BSS) before `net_open`, so the
   ~7 s base-point multiply is outside the server's grace window. Only
   ~15.5 s of KEX remains after the TCP connection exists, and the password
   `USERAUTH_REQUEST` reaches the server at ~16 s. `ssh_kex_ecdh_init` only
   copies `qc_pre` → `qc_buf` (and re-checks for the all-zero shared secret).
   The screen order is `Key exchange...` → `Opening socket...` → `Host key:`.
2. **`transport_reset` before every connection.** After a connection that
   reached NEWKEYS, `tx_enc`/`rx_enc` stay 1 and `tx_seq`/`rx_seq` keep
   their values. Without the reset, the next connection in the same PRG run
   encrypted its plaintext KEXINIT with the *previous* connection's keys, so
   the server saw garbage and hung up (`Protocol error / link lost.`).
   `transport_reset` (in `ssh_transport.s`) zeroes `tx_enc`, `rx_enc`,
   `rx_need`, `rx_have`, `rx_total`, `tr_err`, `tx_seq[0..3]`, `rx_seq[0..3]`;
   `run_connection` calls it just before `net_open`.
3. **Known-host table in REU bank 3** (`src/hostkeys.s`). The window after
   the `Host key:` prompt appears is only a few seconds on a 20 s server
   (~4.5 s), so a human `Y` is tight on the first connect. After `Y` the
   client stores a record for that host:port. REU bank 3 holds `KH_SLOTS` =
   **16** fixed 128-byte slots (slot `i` at bank 3 offset `i*128`,
   i.e. `$030000 + i*128`; banks 0–2 belong to c64-nist-curves). A slot whose
   magic/version/digest do not validate is empty. Record layout (92 bytes of
   each 128-byte slot):

   | Offset | Size | Field |
   |---|---|---|
   | +0 | 8 | magic `"C64KHOST"` |
   | +8 | 1 | format version (1) |
   | +9 | 1 | reserved (0) |
   | +10 | 16 | host text (`srv_host`, NUL padded) |
   | +26 | 2 | port (little-endian) |
   | +28 | 32 | SHA-256 of the host key blob `K_S` (`hostkey_hash`) |
   | +60 | 32 | SHA-256 over bytes +0..+59 (rejects partial/garbage REU) |

   `kh_check` scans the 16 slots and returns `KH_NONE` (no valid record for
   this host:port), `KH_MATCH` (same key → ` (known host)`, no prompt, no key
   press), `KH_CHANGED` (same host:port, different key → `WARNING: host key
   changed!` then the prompt). `kh_store` (on `Y`, REU STASH `$90`) updates
   the slot for this host:port in place, else uses the first empty slot, else
   overwrites slot 0 when all 16 are valid — so accepting host keys for other
   servers (several machines, tests) does not displace an already-remembered
   server. `rx_pkt` is the 92-byte DMA staging buffer (dead at that point;
   `resp_buf` is not safe because it can hold already-buffered packets).
   REU contents survive C64U resets and PRG reloads, so on a real device the
   second connection to the same server skips the prompt entirely — verified
   on hardware against `server.local:22` (first connect: prompt at ~15.5 s
   after TCP connect, `Y` at ~15.6 s, password auth at ~16 s; second connect:
   `SHA256:… (known host)` and straight to auth). If the server's grace time
   is still too short for the first-accept flow, raise it on the server
   (`LoginGraceTime 120` in `sshd_config`, then reload sshd).

### Protocol details verified against OpenSSH 10.5

- **K mpint (RFC 8731 §3.1)**: the raw 32-byte X25519 output is interpreted as
  an unsigned **big-endian** integer and mpint-encoded (leading zero octets
  stripped, `0x00` prefix when the high bit is set).
- **Padding**: for `chacha20-poly1305@openssh.com` the encrypted length is the
  AAD, so `packet_length % 8 == 0` (OpenSSH checks `packet_length`, not
  `4 + packet_length`).
- **Record format**: 64-byte key = `K_main` (first 32, payload) ‖ `K_header`
  (last 32, length); nonce = 8 zero bytes ‖ `be32(seq)`; length XOR
  `ChaCha20(K_header, ctr 0)`; payload XOR `ChaCha20(K_main, ctr 1)`;
  Poly1305 key = `ChaCha20(K_main, ctr 0)[0..31]`; tag over encrypted length ‖
  encrypted body.
- **Strict KEX**: `kex-strict-c-v00@openssh.com` is advertised; both sequence
  numbers reset to 0 at NEWKEYS.
- **OpenSSH quirks handled**: `CHANNEL_OPEN_CONFIRMATION` carries window 0 and
  the real window arrives in a separate `CHANNEL_WINDOW_ADJUST`; EXT_INFO,
  GLOBAL_REQUEST `hostkeys-00@openssh.com` and DEBUG messages are ignored;
  zsh's `\r`-prefixed prompt redraws and the server's `\r\r\n` are parsed.
- **OpenSSH 10.6 hostkeys-00 finding (fixed in 0.4.3)**: OpenSSH 10.6 enables
  the hybrid post-quantum host key `ssh-mldsa44-ed25519` by default, and
  sshd's `notify_hostkeys()` sends `SSH2_MSG_GLOBAL_REQUEST
  "hostkeys-00@openssh.com"` (want_reply 0) with **all** host keys right
  after `USERAUTH_SUCCESS` (skipped only for `SSH_BUG_HOSTKEYS` compat
  clients). With rsa (407 B) + ecdsa (104 B) + ed25519 (51 B) + ML-DSA-44
  (~1.4 KB) the payload is ~1974 B → `packet_length` ~1984 → ~2004 B on the
  wire, which tripped the old fixed `RX_MAX_PLEN` 1452 check (`RX_BADPKT` →
  result 9 `Protocol error / link lost.`) even though the password was
  correct. The client now raises the receive window after authentication
  (`RX_MAX_PLEN_BIG` 3040, `rx_pkt` growing into the dead `BSS_UNION`) and
  `channel_phase`'s `@wait_open` loop ignores the GLOBAL_REQUEST as before.
  `MockSshd` sends a 2 KB hostkeys-00 request after `USERAUTH_SUCCESS` so the
  stdlib password-auth layer reproduces the old failure (verified: with the
  1452 limit restored the session ends in `Protocol error / link lost.`).
- **Channel window finding (fixed in 0.4.4)**: monitoring the first successful
  password login on the real C64U showed the shell (`fish` 4.x) printing its
  first ~173 bytes and then stalling forever with `tx = 6`, `rx = 10` and no
  errors. `channel_phase` sent the `CHANNEL_OPEN` initial window with
  `lda #1 / ldx #0 / jsr w_u32`, but `w_u32` only encodes 16 bits as
  `00 00 A X`, so the wire carried `00 00 01 00` = **256**, not 65536
  (`00 01 00 00`). The local accounting (`loc_win`) started at 65536, so the
  client never thought it needed to send `CHANNEL_WINDOW_ADJUST`; the server
  respected the 256-byte window and stopped sending (sshd sends at most the
  advertised window). Small test sessions (<256 B) never noticed. Fix:
  `w_u32_win64k` (`CLIENT_BANK`, `c64ssh.s`) writes the 4 bytes `00 01 00 00`.
  `MockSshd` now honours the client's advertised window like a real server
  (chunks `CHANNEL_DATA` to it and waits for `CHANNEL_WINDOW_ADJUST`), and
  its password layer sends a fish-style startup batch (DCS/XTGETTCAP,
  XTVERSION, kitty, DA1 queries + >256 bytes of output); verified that with
  the 256-byte window restored `BIGEND` never arrives and with the fix the
  whole batch is received.
- **Terminal answers fish's startup queries (0.4.4)**: fish 4.x sends a batch
  of terminal queries at startup and blocks up to 10 s for a Primary Device
  Attribute (DA1, `ESC [ 0 c`) reply, then prints a warning. The parser now:
  - skips DCS strings (`ESC P ... ESC \`, used by XTGETTCAP `indn` /
    `query-os-name`) like OSC, so their payload no longer leaks to the screen
    (it used to print `0q+q696e646e+q71756572792d6f732d6e616d65`);
  - keeps parsing CSI after private parameter bytes `$3A-$3F` (`:` `<` `=`
    `>`), so XTVERSION `ESC [ > 0 q` is ignored instead of printing `0q`;
  - ignores CSI sequences with the private marker `?` (e.g. kitty-keyboard
    `ESC [ ? u` no longer triggers cursor-restore);
  - answers DA1 (`CSI c` / `CSI 0 c`) with `ESC [ ? 1 ; 2 c` queued through
    `kbd_q`, which `send_keys` delivers as `CHANNEL_DATA` (`tc_c`, kept in
    `CODE`/BANK so LOW stays tiny).
- **SGR colour mapping (fixed in 0.4.5)** — "the color mapping is bad": eza's
  `ls -l` output (bold yellow/red/green permission bits, dark-grey
  punctuation, cyan symlinks) lost most of its colours on the real C64U.
  Root cause: in `@csi` (`src/terminal.s`) the parameter separator `;`
  (`$3B`) fell through the `'0'..'9'` range test into `@csi_high`, where the
  `cmp #$40 / bcc @csi_keep` private-byte check dropped it — the
  `cmp #';' / beq @csi_semi` inside `@csi_low` was unreachable for `;`.
  Every multi-parameter CSI therefore concatenated its digits into `p0`
  (`ESC [ 1 ; 33 m` → 133 → capped at 200 → ignored), so `bold+colour`
  sequences never applied and cells kept the previous colour (the first
  `r` of `.rw-r--r--` stayed cyan, the `-` runs stayed yellow, ...).  Fixes:
  - `;` is recognised before the digit test; `@csi_semi` now keeps up to 8
    parameters (`t_vt_p0..t_vt_p7`, `t_vt_np` 0..7), cleared on each CSI;
  - parameter accumulation saturates at 255 (truecolor R/G/B need 255; the
    old cap was 200);
  - extended colour `38;5;N` / `48;5;N` (256-colour) and `38;2;R;G;B` /
    `48;2;R;G;B` (truecolor) are parsed by `t_sgr_ext` (`CODE`/BANK): the
    sub-parameters are consumed (never mis-read as SGR codes — a trailing
    `1` in a truncated sequence no longer turns bold on) and, in the
    40-column build, mapped to a C64 colour.  Truecolor is quantised to the
    xterm 256-colour palette (6×6×6 cube / 24-step grey ramp) and looked up
    in the same table.
  - One 256-entry table `t_ansi_tab` (`CODE`/BANK) is the single source of
    truth: entries 0-7 = ANSI 30-37, 8-15 = ANSI 90-97 (used directly by
    `t_sgr` as `t_fg_tab` / `t_fg_bright`), 16-231 nearest C64 colour for
    the 6×6×6 cube, 232-255 nearest neutral for the grey ramp.  Two palette
    choices changed: `90` (DarkGray) now maps to C64 **12 grey** instead
    of 11 dark grey (11 is nearly invisible on black, and eza paints the
    permission dashes with it), and `93` (bright yellow) maps to **7
    yellow** instead of 8 orange.  ANSI 34/94 remain C64 6/14 blue.
  - The 80-column monochrome build ignores colour SGR entirely (its table
    and colour lookups are compiled out; `t_sgr_ext` only consumes the
    extended parameters), which also frees LOW space there.
  Tests: new `test_sgr_colors` layer in `tests/test_client.py` (mock SSH
  server sends multi-param SGR, 30-37/90-97, 40-47/100-107, 256-colour,
  truecolor, malformed extended colour and an eza-style `.rw-r--r--`
  string; every cell's `term_color`/`term_attr` is checked, plus the
  80-column consume-only path).
- **Prompt arrows map to `>` (0.4.6)**: the fish prompt ended in a `?` because
  the prompt symbol is a 3-byte UTF-8 arrow (`❯` U+276F etc.), which the
  parser used to skip as `?`.  A new state 9 in `term_putc` (entered for a
  `$E2` lead byte) hands the continuation bytes to `t_utf8_3b` (`CODE`/BANK,
  shared by both builds), which parks the second byte in `t_vt_priv` and
  matches the third against `s_utf8_gt_tab`: right-pointing arrows `›`
  U+203A, `→` U+2192, `⇒` U+21D2, `▶` U+25B6, `▸` U+25B8, `❯` U+276F,
  `➔` U+2794, `➜` U+279C, `➡` U+27A1, `➤` U+27A4, `⟶` U+27F6, `⮕` U+2B95
  print `>`; `»` U+00BB is handled in the 2-byte path.  Other `E2` codes
  (e.g. box drawing `─` U+2500) still print `?`, as does a broken sequence.
  `test_utf8_glyphs` in `tests/test_client.py` pins all of these.
- **Handshake receive idle timeout (0.4.7)**: a real login sat at
  "Authenticating..." forever after the user pressed `Y` at the TOFU prompt
  1-2 minutes after connecting.  The client had completed KEX (`tx=1,
  rx=1`: SERVICE_REQUEST sent, server EXT_INFO read) and then waited for
  SERVICE_ACCEPT that never came: sshd's `LoginGraceTime` (120 s) had
  already expired while the prompt was on screen, and the C64 Ultimate's
  TCP stack kept answering READ_SOCKET with `02,NO DATA` rather than
  `01,CLOSED`, so the client never saw the dead connection (and
  `recv_msg` had no deadline).  Fix: a wall-clock idle timer (CIA1 TOD,
  `RX_IDLE_TENTHS` 600 = 60 s, `rx_idle_reset`/`rx_idle_expired` in
  `CLIENT_HIGH` of `c64ssh.s`, state `net_to_last`/`net_to_cnt` in BSS2).
  `net_open` arms it, `recv_msg` re-arms it at entry (so slow local crypto
  or the TOFU prompt itself never count as idle) and, while waiting on
  RX_NODATA, abandons the attempt with the standard "Protocol error / link
  lost." result screen once 60 s pass without a single received byte;
  `net_getc` (version exchange) uses `rx_wait_poll`, which polls
  `net_poll` and returns NET_EOF on the same timeout.  The interactive
  session loop is untouched (an idle shell never times out).  Test:
  `test_recv_idle_timeout` (`MockSshd(stall_after_newkeys=True)`: silent
  server, open connection).  Note for users: press `Y` at the TOFU prompt
  within two minutes of RETURN; once accepted the key is remembered in REU
  bank 3 and later connects print ` (known host)` and skip the prompt.
  Follow-up fix in the same release: `rx_wait_poll` called
  `rx_idle_expired`, which clobbers A, and on the not-yet-expired path
  returned that garbage instead of NET_NODATA.  `net_getc` then treated
  the status as a socket error, so ANY handshake that saw a single
  `02,NO DATA` poll ended with "Closed during handshake." (seen in the
  emulator end-to-end layers against a real sshd, and a latent risk on
  hardware whenever the server banner was not ready on the first poll).
  `rx_wait_poll` now rebuilds A (`NET_NODATA` while the timer runs,
  `NET_EOF` once it expires); pinned by `test_nodata_wait`
  (`MockSshd(banner_delay=0.05)`), which fails to reach the TOFU prompt
  on the buggy build.  The emulator's CIA1 TOD also gained an opt-in
  `EMU_TOD_REAL=1` mode (wall-clock ticking like the real CIA) used by
  the two real-sshd end-to-end layers, whose server latency is wall time
  while the default emulated TOD runs ~120x faster (60 s of TOD in
  ~0.5 s).
- **Login-form commands at the top of the screen (0.4.8)**: the key hints
  (`UP/DN field  DEL erase` / `RETURN connect`) were printed after the
  fields at the bottom of the form; `lg_render` (`src/login.s`) now prints
  the title, the command block, then the Host/Port/User/Password rows
  (blank line between them), so the commands sit at the top of the screen
  in both builds.  Validation errors (`! Bad IP`, `! Port 1-65535`), the
  turbo hint and the cursor now follow the Password row instead of the
  old bottom lines.  `test_login_ui` asserts the row order
  `title < UP/DN < RETURN connect < Host`.
- **Session command bar (0.4.9)**: the connected client reserved no screen
  row for its own commands.  `term_session_bar` (`src/terminal.s`) now
  draws the reverse-video bar `C=+RUN/STOP disconnect SHIFT+HOME clear` in
  grid row 0 and sets `t_bar = 1`, so the terminal uses rows 1..24 (24
  rows, also requested in `pty-req`): `t_index` adds `t_bar`, scrolls,
  clears, ED1 and the line-feed/cursor clamps honour 24−`t_bar`,
  `render_dirty` offsets the cursor (`r_trow`), and server RIS clears only
  the terminal area.  `t_render_top`/`t_render_bot` (unused) became
  `t_bar`.  To make room, `t_el`/`t_dch` moved from LOW to `TERM_COLD_B`
  (BANK) / `TERM_COLD_H` (HIGH) — the 40-col LOW had 17 B free.  Tests:
  `test_session_bar` (30-line scroll, `ESC[2J`, CSI row 25 clamp,
  disconnect restores the 25-row result screen); the SGR/UTF-8 layers
  assert row 0 is the bar and their probes moved to rows 2+.
- **Session scrollback (0.4.10)**: every line that scrolls off grid row 1
  is copied into a REU ring (banks 4..`sb_last`, sized by an alias probe of
  the REU, capped at 64 banks = 3.75 MB of records) and browsed with the
  `C=`+`CRSR` view.  `C=+SHIFT+CRSR` opens the 24 lines above the live
  screen and pages back (clamped at the oldest page), `C=+CRSR` pages
  forward and leaves the view from the newest page, `RUN/STOP` leaves the
  view, typed keys are swallowed while viewing, and channel data arriving
  while viewing closes the view first (`sb_feed`).  While the view is open
  the live grid is parked in REU bank 0, the cursor is hidden (`t_col =
  $FF`) and the bar row reads `C=+CRSR page  STOP live` (40-col) /
  `C=+CRSR page  RUN/STOP live` (80-col); the session bar itself now reads
  `C=+RUN/STOP quit  C=+CRSR scroll` (40) / `C=+RUN/STOP quit  C=+CRSR
  scroll  SHIFT+HOME clear` (80).  Memory: UCI socket read chunk 512→256
  (`resp_buf` 264), persistent APP buffers moved to `BSS_APP`, new segments
  `SB_LOW`/`SB_HIGH`/`SB_SPARE`/`SB_CODE`/`SB_RODATA`/`BSS_SB`.  Tests:
  `test_scrollback` (both builds, paging, clamp, keys, REU sizes
  4/8/16/32/64/128 banks, output during view, 8-bank ring wrap-around) and
  the hardware test stages (`seq 1 60` + `C=`+`CRSR` on the C64U, both
  builds, plus MockSshd push + push-while-viewing).
- **Rare `KEX/host key failed.` (0.4.10, `kex_err = 7`)**: a host signature
  whose `r` or low-`s` is a 31-byte magnitude with the top bit **set** is a
  canonical 32-byte mpint with a `0x00` sign byte (`00 a4 68 …`).
  `r_mpint32` only stripped a `0x00` sign byte at length 33 and rejected
  every shorter leading zero as "non-canonical", so about 1 login in 170
  (P(r) ≈ 1/512 + P(s) ≈ 1/256) failed at KEX with `kex_err = 7`
  (`KEX_ERR_MPINT`) before the signature was even verified.  `r_mpint32`
  (`src/ssh_wire.s`) now accepts the general RFC 4251 §5 rule for lengths
  1..33: a leading `0x00` is a sign byte iff the next byte has bit 7 set
  (strip it, left-pad the 1..32-byte magnitude), otherwise the bytes must
  start with a non-zero positive byte and fit in 32.  Zero (`len 0`, or
  `00`), negative (bit 7 set with no sign byte), non-canonical leading
  zeros (`00 00 ..`, `00 7f ..`) and magnitudes > 32 bytes are still
  rejected.  Pinned by the new `test_kex_robust` layer: `MockSshd` gained
  `sig_shape` (`r31`/`s31`/`r32z`/`s32z`/`r33`, a valid signature with a
  nonce chosen per mpint width; the `(k, r)` nonce table is precomputed by
  `tcrypto.warm_sign_cache` so the mock signs in milliseconds) and
  `send_chunk` (fragment every server write into N-byte TCP segments:
  7/13/64 bytes, which splits the reply, the banner+KEXINIT pair and the
  4-byte length fields across UCI reads).  The old `r_mpint32` fails
  `r32z` and `s32z` with `kex_err = 7`; the fix passes all eight cases.
  Note: a very slow mock (nonce search inside the session, or trickling a
  2 KB packet) can exceed the 60 s **emulated** receive idle timeout (~0.5 s
  wall in `build/emu6502`), which looks like a handshake failure but is the
  idle timer doing its job.
- **Public re-release (0.4.11)**: no functional change — version string only
  (`SSH-2.0-C64U_SSH_0.4.11`, title bar).  The repository history was
  rewritten so the LAN addresses, the workstation account name, the unit
  hostname and a host-key fingerprint no longer appear anywhere in the tree,
  commit messages, tag messages or release notes (placeholders `c64u.local`,
  `server.local`, `workstation.local`, `user`, `C64-Ultimate-XXXXXX`,
  `SHA256:<redacted>`).  GitHub immutable releases permanently reserve the
  tag names `v0.4.5` … `v0.4.10` once their releases are deleted, so those
  six release pages were removed together with the old tags and the
  confirmed-working v0.4.10 build is republished as **v0.4.11**.
- **Debug-harness bugfix scan (0.4.12)**: CSI `P` (DCH) blanked the cells
  at the cursor instead of the line end (the copy loop had decremented
  `t_iter` to 0; it now blanks at `t_dst`), so `ABCDEFGH` + `ESC[2P` gives
  `CDEFGH`; `net_write` rejects a UCI `sent` larger than the chunk it asked
  for (`uci_tmpc`) and commits `net_wlen` only after the borrow check,
  keeping the caller's `cz_b` intact (`send_keys` uses it for `rem_win`);
  the entropy fallback switches SID voice 3 off after sampling;
  the session screen (clear + command bar + `sb_start`) is set up before
  `channel_phase`, so shell output that arrives with the pty-req/shell
  replies (fed by `wait_chan_reply`) is no longer wiped by a clear after
  the handshake — the first prompt could disappear on real hardware;
  `SB_RODATA` moves to the LOW tail in the 80-column build (BANK is full);
  `emu6502` analyzer fixes (dead store, early-return leak, double getenv).
  Harness: `test_terminal_editing` (DCH/ICH/ECH), a stable post-auth prompt
  wait + wrapped-row echo verification + dropped-tap retries in
  `test_hw_c64u`, `ast.literal_eval`, missing kd6502 fixture exits 2
  instead of skipping.
- **IL/DL, CSI overflow and KEX guess (0.4.13)**:
  - CSI `Ps L` (IL, insert lines) and CSI `Ps M` (DL, delete lines) are
    implemented (`t_il` / `t_dl`): Ps (default 1) lines are inserted above
    or deleted at the cursor row in `term_chars`/`term_attr` (and
    `term_color` in the 40-col build), clamped to the rows left below the
    cursor; the terminal area is grid rows `t_bar..24`, so the session
    command bar is never touched; new lines are blank in the current SGR;
    the cursor moves to column 0.  Scrolling and line edits share
    `t_mulcols` (row -> cells), `t_arr_up`/`t_arr_down` (per-array row
    move by `t_shift` cells), `t_move_up_one`/`t_copy_back`; the width is a
    build-time constant (`TERMCOLS`).
  - The CSI parser keeps the first 8 parameters (`t_vt_p0..p7`) exactly;
    a 9th or later parameter is now swallowed (overflow bit 7 of
    `t_vt_priv`) instead of having its digits appended to `p7`.
  - `first_kex_packet_follows` (RFC 4253 §7.1) is honoured:
    `ssh_kex_parse_kexinit` records whether the server's first kex
    algorithm and first host-key algorithm (`kex_nl_first`) are the
    negotiated ones (`kex_flags` bits 1/2); with the boolean TRUE and a
    wrong guess it sets bit 3 and `kex_phase` receives and discards the
    next packet before waiting for `KEX_ECDH_REPLY`.  A correct guess
    (bit 3 clear) is used as the reply.  Tested by `test_kex_guess`.

## 4. Display profiles and the amber CRT option

Each build carries only its own profile(s):

| Build | Key | Profile | Grid | Glyph | Colour |
|---|---|---|---|---|---|
| `c64ssh40` | — (boots into the login form) | Full colour | 40×25 | 8×8 | 16 foreground × 16 background per cell |
| `c64ssh80` | `2` | Monochrome green | 80×25 | 4×8 | one screen-wide theme `$D0` |
| `c64ssh80` | `3` | Monochrome amber | 80×25 | 4×8 | theme `$70` + UCI palette colour 7 → `FF B0 00` |
| `c64ssh80` | `4` | Monochrome white | 80×25 | 4×8 | one screen-wide theme `$F0` |

After the choice the 80-col build shows the login form in that profile; the
40-col build has no chooser at all.

Amber (`src/amber.s`, 80-col build only): at boot `pal_init` sends UCI Control
`GET_PALETTE` (`$04 $51`) and saves colour 7's RGB. Selecting profile 3 sends
`SET_PALETTE_COLOR` (`$04 $53 07 FF B0 00`); leaving profile 3 restores the
saved RGB (or `RESET_PALETTE` `$04 $54` if the restore fails). When the
firmware has no palette commands `amber_apply` is a no-op and profile 3 falls
back to the stock yellow `$70`. The 40-col build has no amber option and
never reprograms the palette.

Rendering (`src/render.s`) is incremental: the terminal marks dirty rows
(`t_dirty`) and `render_dirty` repaints only those rows. Each rendered row
calls `kbd_scan` once so keystrokes are queued even during a full-screen
repaint.

## 5. Keyboard

Direct CIA1 matrix scan (`$DC00`/`$DC01`), edge-detected, with 10 Hz
auto-repeat after a 0.4 s delay (`CIA1` TOD tenths). C64 key → ANSI/VT:

- all printable keys in their normal/shifted positions (`£` = `\`, `↑` = `^`,
  `←` = `` ` ``, `Shift+Home` = clear screen `ESC [ 2 J`);
- `INST/DEL` → DEL (`$7F`), `Shift+DEL` → Insert `ESC [ 2 ~`;
- cursor keys → `ESC [ A/B/C/D`, `Shift` reverses; `HOME` → `ESC [ H`;
- `F1`–`F8` → `ESC O P/Q/R/S`, `ESC [ 15/17/18/19 ~`;
- `RUN/STOP` → ESC;
- `CTRL` or `C=` + letter → control code (`& $1F`); `C=` + `RUN/STOP` =
  disconnect from the session;
- `C=` + `SHIFT` + `CRSR down` / `C=` + `CRSR down` → scrollback page back /
  page forward: in the live session either one opens the 24-line scrollback
  view (when at least 24 lines have scrolled off), in the view they page
  back / forward (`C=`+`CRSR` on the newest page returns to live).
  `RUN/STOP` leaves the view; other keys are dropped while viewing so
  nothing leaks into the shell.

Pending bytes are queued in a 32-entry FIFO (`kbd_q`).

The login form lists its key commands at the top of the screen (under the
title, above the fields): `UP/DN field  DEL erase` and `RETURN connect`.
The interactive session does the same in grid row 0 with a reverse-video
bar: `C=+RUN/STOP quit  C=+CRSR scroll` (40-col) /
`C=+RUN/STOP quit  C=+CRSR scroll  SHIFT+HOME clear` (80-col); the terminal
then scrolls in the 24 rows below it (keyboard mapping unchanged:
`RUN/STOP` = ESC, `C=` + letter = control code, `Shift+Home` = `ESC[2J`).
In the scrollback view the bar shows `C=+CRSR page  STOP live` (40-col) /
`C=+CRSR page  RUN/STOP live` (80-col).

## 6. Configuration (`tools/sshconfig.py`)

`src/ssh_config.inc` is generated — edit the tool, not the file. It is
git-ignored (it holds the private key); `make` generates a default one with a
fresh key when the file is missing (a fresh clone):

```sh
python3 tools/sshconfig.py --host my.server --port 22 --user alice --new-key
```

- `--host`, `--port`, `--user` — **boot-default** server address and SSH
  user name. The host must be an IPv4 dotted quad of at most 15 characters
  and the port 1–65535 (both are edited as text on the C64 in the login
  form); `sshconfig.py` emits `SSH_HOST`, `SSH_PORT`, `SSH_PORT_STR` (the
  port as text for the login form) and `SSH_USER`.
- `--new-key` — generate a fresh ECDSA P-256 private key; `--key FILE` imports
  a raw 32-byte / 64-hex-digit scalar.
- `--output src/ssh_config.inc` (default) and `--pub authorized_keys` write the
  include and the matching `authorized_keys` line
  (`ecdsa-sha2-nistp256 AAAA... c64ssh@host`); `--show` prints the line;
  `--if-missing` leaves an existing file alone.
- The include contains the private key: treat it (and the built PRG) as a
  secret; do not commit or publish it. Both `build/c64ssh40.prg` and
  `build/c64ssh80.prg` embed it.

Add the generated `authorized_keys` line to `~/.ssh/authorized_keys` on the
server (public-key auth is hidden from the UI for now). A different server,
port or user needs no `ssh_config.inc` change at all: edit Host, Port, User
and Password in the login form at runtime (RAM only; the compiled-in values
are the boot defaults). The login form is password-only. Keyboard-interactive
is not implemented.

## 7. Running on a Commodore 64 Ultimate

Hardware specifications and the reasoning behind these settings are in
[C64U-HARDWARE.md](C64U-HARDWARE.md). All three settings are **off by
default** on the C64U:

1. **Command Interface** = Enabled (*C64 and Cartridge Settings*) and connect
   the network (Ethernet or Wi-Fi).
2. **RAM Expansion Unit** = Enabled, **REU Size** 512 KB or more (*Memory &
   ROMs*; the default 2 MB or 16 MB is fine). The P-256 Lim-Lee comb table
   is built in REU bank 2 (`$020000`–`$023FFF`), with its integrity-checked
   cache header at `$024000`; without the REU the client stops with the
   setup instructions (result code 12) instead of failing inside KEX.
   Scrollback uses banks 4..`sb_last`: with 4 banks (256 KB) the ring stays
   off, 8 banks (512 KB) gives 4 ring banks (2,184 / 1,636 lines), 64 banks
   (4 MB) or more uses the full cap (60 ring banks = 3.75 MB: 32,760 lines
   of 40-column colour, 24,540 of 80-column mono).  The size is probed on
   every connection (`sb_start`), so enabling/resizing the REU in the
   Ultimate menu only needs a RETURN press at the login form.
3. **Turbo Control = C64U Turbo Registers** (64 MHz, *U64 Specific
   Settings*); exit the menu and press `Y` to save. The client writes
   `$D031 = $8F` (64 MHz + badline/sprite stalls off). The client is designed
   for turbo: a cold/invalid P-256 table build (`ec_precompute_256`) is
   ~2,061 M cycles (≈ 32 s at 64 MHz); a valid cache skips that call and
   validates the table instead. The emulated cold handshake is ~1 G
   instructions. At 1 MHz it is impractical. If `$D031` reads `$FF` (Turbo Control Off or
   Manual), the boot menu shows a hint; Manual mode with CPU Speed 64 still
   works, the client just cannot switch off badline stalls.
4. Configure the server with `tools/sshconfig.py` and rebuild (`make client`).
5. Copy `build/c64ssh40.prg` (40-column colour) and/or `build/c64ssh80.prg`
   (80-column monochrome) to USB/SD, run one from the Ultimate file browser
   (BASIC `SYS 2061`). The 40-col build boots straight into the login form;
   the 80-col build asks for a display profile first (`2` green, `3` amber,
   `4` white) and then shows the same form. The Host field is active first:
   check/edit Host and Port (defaults come from `ssh_config.inc`), move to
   User and type the password, then `RETURN` validates and connects.
   Accept the host-key fingerprint at the TOFU prompt (`Y`) — compare it
   with `ssh-keygen -lf` out of band the first time; on a server with a short
   `LoginGraceTime` (e.g. 20 s) answer **promptly** (~4 s after the prompt
   appears), or raise `LoginGraceTime` to 120 on the server. The accepted key
   is remembered in REU bank 3, so later connections to the same host:port
   print ` (known host)` and skip the prompt (a changed key prints
   `WARNING: host key changed!`). Then type commands. C= + RUN/STOP
   disconnects; any key returns to the login form (40-col) or the profile
   chooser (80-col).
6. Amber (`3`, `c64ssh80` only) requires firmware with the UCI Control palette
   commands (`GET_PALETTE`/`SET_PALETTE_COLOR`); otherwise it uses stock
   yellow.

If the REU is enabled while the client is at the login form (the C64U menu
can be opened at any time and pauses the program), simply press `RETURN`
again: the REU probe runs on every connection attempt.

Host-key trust is trust-on-first-use: the fingerprint is shown the first time
and must be compared out of band (e.g. `ssh-keygen -lf
/etc/ssh/ssh_host_ecdsa_key.pub`). Accepted keys are remembered in a
16-slot table in REU bank 3 (per host:port); there is no `known_hosts` file
— clearing the table means running the client on a device with REU bank 3
cleared (or overwriting REU bank 3), after which the prompt returns.

## 8. Known limitations

- No rekeying (`SSH_MSG_KEXINIT` during a session shows "Rekey not
  supported"), no compression (`none`). Known-host memory is a 16-slot table
  of `(host, port, key)` records in REU bank 3 (not a `known_hosts` list;
  slot 0 is evicted when all 16 slots are full); REU contents are lost if
  the device's REU is disabled/cleared.
- Servers with a very short `LoginGraceTime` need a quick `Y` on the first
  connect (the ~15.5 s handshake leaves only a few seconds); the remembered
  host key removes that race on later connects.
- Host keys: `ecdsa-sha2-nistp256` only (no Ed25519/RSA). User keys:
  `ecdsa-sha2-nistp256` only — and public-key userauth is hidden from the UI
  for now (password login only; the code stays in the build and is enabled
  in tests with a RAM write). Cipher: `chacha20-poly1305@openssh.com` only.
  KEX: `curve25519-sha256` (and its `@libssh.org` alias).
- Interactive shell only: no exec, no sftp/scp, no port forwarding, no agent,
  no keyboard-interactive auth. (IL/DL line editing landed in 0.4.13.)
- Scrollback: a REU ring of whole lines that scrolled off the top of the
  24-row session area (up to 60 ring banks = 3.75 MB: 32,760 lines of
  40×25 colour / 24,540 lines of 80×25 mono on a 64-bank REU; disabled
  below 8 REU banks).  The `C=`+`CRSR` view shows 24-line pages (paging
  back clamps at the oldest line), and closes as soon as server output
  arrives (the view never hides new output; no anchored browsing).
  Scrolling back does not reflow or restore the cursor/attributes of the
  live screen — the live screen is parked in REU bank 0 and restored on
  exit; lines already overwritten on screen are not in the ring.
- Password authentication (`password` method only): the password lives in RAM
  (BSS2) for the session, is shown only as `*`, and is lost on power-off; it
  is not written to the PRG or `ssh_config.inc`. Because the C64 keyboard has
  no `"`, `{`, `}` keys, passwords containing those characters cannot be typed
  on the C64 (use public-key auth or a different password).
- Remote window and max packet are advisory: outbound data is chunked to 32
  bytes per `CHANNEL_DATA` and bounded by the remote window.
- 80-column text is monochrome by construction (4×8 glyphs share each 8-pixel
  colour cell); the 40-column profile has full per-cell fg/bg colour.
- The client assumes a single SSH session and no terminal resize (the pty is
  opened at the profile's column count, 25 rows).

## 9. Verification

```sh
make            # builds the client, M0 PRGs, crypto/cipher harnesses, emu6502
make test       # runs every harness (needs cc65 + python3; py65 for M0 tests,
                # sshd/ssh-keygen for the end-to-end part)
make client     # just build the two client PRGs (c64ssh40.prg, c64ssh80.prg)
```

- `tests/test_client.py` — every layer builds whichever variant it needs
  (`build_client(..., "40"|"80")`, temporary `ssh_config.inc`). **VIC display
  layer** (no server): the emulator's
  picture-level VIC-II model (`$D011`/`$D016`/`$D018`/`$DD00`; `frame FILE`
  renders the 320×200 hires bitmap a real chip would fetch) must produce the
  terminal screen pixel for pixel for the 40-column colour build's login
  form (no profile chooser, no settings menu) and result screen and the
  80-col build's green/amber/white chooser, login form and result screens,
  and the picture must decode back to the readable text (catches bitmap
  layout / VIC mode errors).
  **Hardware checks layer** (no server): boots the
  client with `--no-turbo --no-reu` (a default C64U: `$D031` reads `$FF`,
  `$DF00`–`$DF0A` read `$FF` and ignore writes), checks the turbo hint on the
  login form and that RETURN shows the REU-disabled setup message (result
  code 12) and returns to the login form without attempting KEX.
  **Login form layer** (no server): the 40-col boot screen is the four-field
  form Host / Port / User / Password (no Auth row, no `5 = Connection
  settings` block, `lg_method = 1`, Host highlighted on entry): DEL and typed
  characters edit the user name, a typed password is shown only as stars
  (`*******`) and never in clear, cursor up/down moves between fields,
  RETURN validates and connects (dead port → `Could not open the TCP
  connection.` → `Press any key to continue.`), the result returns to the
  form with `User` and the masked password kept, C= + RUN/STOP is ignored in
  the form, and lone ESC (RUN/STOP) validates and connects.
  **Server address layer** (no server): Host and Port are the first two form
  fields (Host highlighted on entry); Port `99999` is rejected with
  `! Port 1-65535`, the form stays open and `srv_port_num` keeps the old
  value; Host `10.0.0.` is rejected with `! Bad IP`; typing clears the error
  and appends; a valid host/port pair is accepted by RETURN, stored in
  `srv_host`/`srv_port`/`srv_port_num`, the connection shows
  `Server: host:port` and really opens TCP to it — a listener bound to the
  edited address receives the client's `SSH-2.0-` banner — and the fields
  persist on the form afterwards.
  **Password auth layer** (`tests/test_client.py`'s stdlib `MockSshd`, no sshd
  needed): the mock server performs curve25519-sha256 KEX with strict-KEX, an
  ECDSA P-256 host key, chacha20-poly1305 records and the password method;
  the test sets user `alice` / password `s3cret!` in the login form, checks
  that the client skips its public-key derivation (`pubkey_blob_len == 0`),
  that the server receives exactly one `USERAUTH_REQUEST` with method
  `password`, user `alice`, boolean FALSE and password `s3cret!`, that typed
  channel data is echoed back, and that a rejected password ends on the
  `Authentication failed.` result screen. `MockSshd` also sends the OpenSSH
  10.6 post-auth `hostkeys-00@openssh.com` GLOBAL_REQUEST (~2 KB with a fake
  ML-DSA-44 key, 2028 B packet) right after `USERAUTH_SUCCESS`; the client
  must ignore it and still open the channel (0.4.3 regression: it used to
  fail with `Protocol error / link lost.`). After the shell opens it sends a
  fish 4.x-style startup batch — DCS XTGETTCAP (`indn`, `query-os-name`),
  XTVERSION, kitty-keyboard, DA1 queries and >256 bytes of output — and
  honours the client's advertised channel window like a real server: the
  queries must not leak to the screen, the DA1 query must be answered with
  `ESC [ ? 1 ; 2 c`, and `BIGEND` at the end of the big output must arrive
  (0.4.4 regression: the client advertised a 256-byte window and stalled).
  **KEX framing / mpint width layer** (`MockSshd(send_chunk=7|13|64)`,
  `MockSshd(sig_shape="r31"|"s31"|"r32z"|"s32z"|"r33")`): each login must
  reach the TOFU prompt with `kex_err = 0`, then accept the key and reach
  `KEXDONE`; `send_chunk` forces the handshake records to be reassembled
  across UCI reads and the `sig_shape` cases cover every canonical host
  signature mpint width (regression for the rare `kex_err = 7` above).
  **REU scrollback layer** (`MockSshd(shell_output=60 lines)`): the 40-col
  build captures the 37 scrolled-off lines (`sb_last = 63` on a 256-bank
  emulated REU, `sb_cnt = 37`); `C=+SHIFT+CRSR` opens the 24 lines above
  live (`LINE014..LINE037`, view bar, reverse video, `t_col = $FF`); page
  back shows the oldest 24 lines (`mock$ LINE001..LINE024`, clamped at
  `sb_cnt`); page forward returns to the newest page and then restores the
  live screen (`LINE038..LINE060`, cursor restored); `C=+CRSR` (no shift)
  opens from live too; typed keys are swallowed while viewing; RUN/STOP
  leaves the view.  The 80-col build repeats the paging with the 80-col
  bar (`SCROLLBAR80`) and 160-byte records.  The REU size probe is run for
  4/8/16/32/64/128 banks (`sb_last` 3/7/15/31/63/63; 4 banks disables
  scrollback and the view never opens).  Channel data pushed while the
  view is open (`MockSshd.push`) closes the view first and lands on the
  live screen (row 0 back to the session bar, `sb_cnt` + 1).  An 8-bank
  REU wraps: 2,220 lines saturate the 2,184-line ring (`sb_full = 1`,
  `sb_cnt = 2,184`) and the newest view page is `LINE2174..LINE2197`, the
  second-newest `LINE2150..LINE2173`.
  **SGR colour layer** (`MockSshd(..., shell_output=...)`, no sshd needed):
  the 40-col build receives eight probe rows — multi-parameter SGR in both
  orders (`ESC[1;33m`, `ESC[33;1m`, `ESC[1m ESC[33m`, `ESC[0;1;33m`,
  `ESC[22;33m`, `ESC[39m`), ANSI 30-37/90-97, 40-47/100-107 with `49`, a two-
  parameter background switch, 256-colour `38;5;N` (base, cube, grey ramp),
  truecolor `38;2;R;G;B` and `48;2;R;G;B`, an extended colour sandwiched
  between attributes (`1;38;5;196;4` then `24;38;2;0;255;0`), malformed /
  truncated extended colour (must be swallowed, not read as bold), and an
  eza-style `.rw-r--r--` permission string — and every cell's `term_color`
  (fg and bg) and `term_attr` must match the C64 palette table
  (0.4.5 regression: `;` was dropped by the CSI parser, so `ESC[1;33m`
  became 200 and was ignored).  The 80-col monochrome build receives the
  same kind of payload and must consume `38`/`48` sub-parameters silently
  while keeping the bold bit.
  **UTF-8 glyph layer** (`MockSshd(..., shell_output=...)`): the 40-col build
  receives every mapped prompt arrow (`❯ ➜ → ⇒ ▶ ▸ ➔ ➡ ➤ ⟶ ⮕ › »`), box
  drawing `─` and a broken `E2 !` sequence; row 0 must read
  `mock$ >>>>>>>>>>>>?Z>GLYPHDONE` and row 1 `Q?R`.
  **Idle-timeout layer** (`MockSshd(stall_after_newkeys=True)`): the server
  stops sending after the client's NEWKEYS while keeping the TCP connection
  open; after the 60 s idle window (`RX_IDLE_TENTHS`) the client must show
  `Protocol error / link lost.` + `Press any key to continue.` and return to
  the login form (0.4.7 regression: it hung at `Authenticating...`
  forever).
  **NO DATA receive layer** (`MockSshd(banner_delay=0.05)`): the server
  accepts the connection but sends its SSH banner 50 ms later, so the
  client's receive loop sees `02,NO DATA` before any data; the handshake
  must keep waiting and reach the TOFU prompt (not `Closed during
  handshake.`).  This pins the `rx_wait_poll` A-clobber fix.
  **Session command bar layer** (`MockSshd(shell_output=...)`): the bar
  `C=+RUN/STOP quit  C=+CRSR scroll` (40-col; `SESSION_BAR80` with the
  SHIFT+HOME hint in 80 columns) must be in grid row 0 (reverse
  video, `t_bar` = 1).  Session 1 sends 30 lines: LINE01..07 scroll off,
  LINE08 sits in grid row 1 and LINE30 in grid row 23 while row 0 keeps
  the bar; C= + RUN/STOP returns to the 25-row result screen (`t_bar` = 0,
  bar gone).  Session 2 sends `BEFORE`, `ESC[2J`, `ESC[H`, `BARSTILL`,
  `ESC[25;1H`, `CLAMP`: the bar survives the clear, `BARSTILL` is in grid
  row 1 and CSI row 25 clamps to grid row 24.  The 40-col SGR layer and
  the 80-col monochrome SGR layer also assert row 0 is the bar (their
  probes moved to rows 2+).
  **Reconnect-after-abort layer** (no sshd needed, stdlib `MockSshd` accepting
  two connections): attempt 1 reaches the TOFU prompt and is rejected (`n` →
  `Host key not trusted.`), which leaves part of the server's KEXINIT unread
  in the UCI receive buffer; the test asserts `net_pos == 0` and `net_len == 0`
  after the abort, then returns to the login form (same PRG, no reload) and
  presses RETURN: attempt 2 must do a fresh version exchange, reach the TOFU
  prompt again (not `Closed during handshake.` / `Protocol error / link
  lost.`), accept `y`, authenticate by password and open the session (two
  connections served, one completed session).
  **Known-host memory layer** (stdlib `MockSshd`, no sshd needed): attempt 1
  reaches the TOFU prompt, accepts `y` and ends on `Authentication failed.`
  (the record is now in a REU bank-3 slot); attempt 2 to the same host:port
  from the login form (same PRG, no reload) must **not** prompt and must
  reach authentication (`auth_requests == 2`); attempt 3 to a different port
  (Port field edited on the form) is a new host:port and must prompt again
  (accepting it stores a second slot); attempt 4 switches the Port back to
  the first server and must still skip the prompt (`auth_requests == 3`),
  proving the table holds several records and a new host does not displace
  the old one. Attempt 2 is also the regression test for `transport_reset`
  (without it the second connection would encrypt its KEXINIT with the first
  connection's keys and die with `Protocol error / link lost.`).
  **Profiles layer** (no server): boots each build with the mock UCI device.
  `c64ssh40`: boots in 40 columns straight into the login form with **no
  display-profile chooser** and no settings block (no `Select display
  profile`, `1=40x25`, `Choice:`, `5 = Connection settings` or `Auth:` on
  screen; Host active); RETURN connects in 40 columns and the palette is
  never touched. `c64ssh80`: boots in 80 columns green, the chooser offers
  `2`/`3`/`4`, key `1` is ignored, a choice opens the login form, key `3`
  sets colour 7 to `FF B0 00` via `SET_PALETTE_COLOR` and leaving amber
  restores the stock RGB. A failed connection shows the result screen.
  **REU cache layer** (no server): `--reu-load` / `--reu-save` preserve the
  real bank-2 bytes between client runs. Cold zeroed REU, a valid warm cache,
  stale library metadata, deterministic garbage, and table corruption with a
  valid header are exercised. Every run derives the configured public key;
  Python independently checks the saved SHA-256 header, and the warm run must
  skip precompute without changing any bank-2 byte.
  **End-to-end layer** (real `sshd` on 127.0.0.1, pinned algorithms): the
  40-col build — login form, TOFU fingerprint prompt, public-key auth, shell
  prompt, `echo C64SSH_OK` echoed back, C= + RUN/STOP → `Disconnected.`
  result screen → login form, and `Accepted publickey` in the sshd log.
  **Stock-server end-to-end layer**: the same sshd configured like a stock
  OpenSSH install (ed25519 + ecdsa + rsa host keys, no algorithm pinning, so
  its KEXINIT payload is >1024 bytes — the test probes and asserts that),
  the 80-col build, profile `3` (amber) → login form, same flow. The UI is
  password-only, so both real-sshd layers enable the retained (hidden)
  public-key path with a RAM-only `lg_method = 0` write (the emulator's
  `poke`); the password path is covered by the MockSshd layer.
- `tests/test_hw_c64u.py` (real hardware) gives the 80-col build its own
  sshd (fresh port and host key), because the 40-col run's accepted host key
  is remembered in REU bank 3 across the PRG reload; a fresh host:port keeps
  the 80-col run on the TOFU prompt path.
- Hardware verification of REU scrollback (C64 Ultimate at
  `c64u.local`, firmware 1.2.1s2p24, `tests/test_hw_c64u.py --host
  c64u.local`): both builds pass the scrollback stage after the real
  shell — `seq 1 60` captured 42 (40-col) / 41 (80-col) lines with
  `sb_last = 63`, `C=+SHIFT+CRSR` opened 14..37 with the reverse bar, page
  back clamped at the oldest page (1..19 / 1..20), page forward returned to
  14..37 then to live (38..60, cursor restored), `C=+CRSR` opened the view
  and RUN/STOP left it; with MockSshd, 60 pushed lines (`L001..L060`)
  captured 56 lines, the view showed `L014..L037`, and a `PUSHED` line
  pushed while viewing closed the view and landed on the live screen.
  The C64U reported a 64+ bank REU (`sb_last = 63`, the 3.75 MB cap).
  The REST keyboard combo holds the modifiers with `press` events around
  the CRSR down tap because the client scans the matrix column by column.
- Hardware verification of the "hanging on authentication" fix (C64 Ultimate
  at `c64u.local`, firmware 1.2.1s2p24):
  * local LAN sshd with `LoginGraceTime 20`: TOFU prompt 15.5 s after TCP
    connect, `y` accepted, `Authentication failed.` (wrong test password) —
    sshd logged `Failed password for user`, no `Timeout before
    authentication`; a second connect from the login form printed
    ` (known host)` and reached auth with no prompt.
  * the user's `server.local:22`: same result — TOFU prompt at 24.25 s after
    RETURN (15.5 s after `Opening socket...`), `y` → `Authentication failed.`
    at 26.87 s; second connect: `SHA256:<redacted>… (known host)` → auth with no
    prompt. The remembered fingerprint matches `ssh-keyscan -t ecdsa
    server.local` (`SHA256:<redacted>`).
  * multi-slot table (0.4.2): after accepting a new local sshd
    (`workstation.local:50655`) with `Y`, connecting to that server again and to
    `server.local:22` again both printed ` (known host)` with no prompt —
    accepting the new host did not displace the already-remembered `.190`
    record (REU bank 3 holds 16 slots), and the local sshd logged `Failed
    password` for both local connections (inside its 20 s grace).
- `tests/test_crypto.py` — SHA-256, X25519, ECDSA verification, full KEX
  transcript/H/KDF, RFC 6979 signing and `USERAUTH_REQUEST` against a
  pure-Python oracle.
- `tests/test_cipher.py` — ChaCha20-Poly1305 record framing against the
  OpenSSH construction (incl. the draft-ietf-sshm-chacha20-poly1305 example).
- `tests/test_emu6502.py` — verifies the emulator itself with Klaus Dormann's
  6502 functional test suite (`tests/kd6502/`, GPL-3.0 fixture): every
  official opcode/addressing mode, binary and decimal ADC/SBC, flags, stack
  and BRK/RTI; success is the suite's self-trap at `$3469` after 30,646,176
  instructions.

### Emulator harness (`build/emu6502`)

`tools/emu6502.c` is a fast NMOS 6502 + minimal REU emulator with a mock UCI
device, used only for tests:

- `--uci` — mock UCI at `$DF1C`–`$DF1F`: IDENTIFY `$C9`, Network target
  (OPEN_TCP/CLOSE/READ_SOCKET/WRITE_SOCKET/GET_RANDOM backed by a real POSIX
  socket), Control target palette (GET_PALETTE/SET_PALETTE_COLOR/
  RESET_PALETTE).
- `--ctl` — reads commands from stdin: `tap <key> [hold]`, `down <key>`,
  `up <key>`, `type <text>`, `dump ADDR:LEN:FILE`, `palette FILE`,
  `watch ADDR:LEN`, `quit`. Keys are `return`, `space`, `del`, `lshift`,
  `rshift`, `ctrl`, `c=`, `runstop`, `home`, or a single ASCII character.
  `type` schedules each key press/release in emulated time (hold 200,000
  instructions, below the client's 400,000-instruction repeat delay); for a
  shifted character LSHIFT is pressed one poll interval (`0x4000`
  instructions) before the key, so the client's column-by-column matrix scan
  cannot read the key before the shift bit; `tap` presses immediately and
  schedules the release (`hold` default 400,000).
- `--reu-load ADDR:FILE` — preload file bytes at a 24-bit REU address;
  `--reu-save ADDR:LEN:FILE` — save a bounded REU range at halt (repeatable).
  These options model a warm reset/reload for the cache tests.
- `--no-reu` / `--no-turbo` — simulate a C64U with RAM Expansion Unit =
  Disabled / Turbo Control = Off or Manual (`$DF00`–`$DF0A` and `$D031` read
  `$FF`, writes ignored).  `--reu-banks N` (1..256, default 256) sets the
  REU size for the scrollback probe tests: banks alias modulo N × 64 KB
  (the C64U REU only decodes the low bank-address bits).
- `--trap ADDR` — stop when `PC` reaches `ADDR` and report the instruction
  count (used by `tests/test_emu6502.py`); `--max N` instruction limit;
  `--load ADDR` raw binary load; `--inject`, `--dump`, `--trace`,
  `--trace-from`, `--quiet`.
- Environment: `EMU_UCI_DEBUG` (UCI logging), `EMU_TRACE_RESP=<len>`
  (instruction trace after a UCI response ≥ len), `EMU_WATCH=<addr>:<len>`
  (watch writes), `EMU_RAND_HEX=<hex>` (deterministic GET_RANDOM bytes, for
  predicting the client's X25519 key in reference checks).

Emulator timing note: the emulator executes at a 1 MHz-equivalent instruction
rate (100,000 instructions per TOD tenth). A single `CHANNEL_DATA` encrypt plus
echo decrypt + 80-column redraw can exceed the 200,000-instruction test key
hold, so `tests/test_client.py` types one key at a time and confirms the
client consumed it (the remote channel window `rem_win` shrinks) before
sending the next.
