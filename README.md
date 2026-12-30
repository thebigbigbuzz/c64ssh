# C64SSH — SSH client for the Commodore 64 Ultimate

A native 6502-assembly SSH-2 client for the **Commodore 64 Ultimate (C64U)**, with two
display profiles built on the VIC-II hires bitmap mode:

| Profile | Grid | Glyph | Colour |
|---|---|---|---|
| **Full-colour 40** | 40×25 | 8×8 | 16 foreground × 16 background per cell |
| **Monochrome 80** | 80×25 | 4×8 | one screen-wide theme, per-character reverse |

The authoritative software plan is [SSH-CLIENT-PLAN.md](SSH-CLIENT-PLAN.md).

<p>
  <img src="docs/screenshots/session-40.png" width="49%" alt="40-column colour SSH session on a C64 Ultimate">
  <img src="docs/screenshots/session-80-amber.png" width="49%" alt="80-column amber SSH session on a C64 Ultimate">
</p>

No PC or Raspberry Pi bridge: the 64 itself does the curve25519 key
exchange, verifies the server's ECDSA signature, runs
ChaCha20-Poly1305 transport encryption, emulates the terminal and drives
the login — at 64 MHz, in 6502 assembly.

## Screenshots

Captured from a real C64 Ultimate: [tools/screenshots.py](tools/screenshots.py)
drives the client on the machine over the Ultimate REST API and renders the
VIC-II hires bitmap (`$2000`) and colour matrix (`$0400`) straight out of
device RAM — pixel-exact, no camera.  The fingerprint shown is a throwaway
test-server key; `192.0.2.10` is the RFC 5737 documentation address.

| 40-column colour | 80-column monochrome |
|---|---|
| ![Login form](docs/screenshots/login-40.png) **Login form** — editable Host / Port / User / Password, key commands on top | ![Profile chooser](docs/screenshots/chooser-80.png) **Boot profile chooser** — `2` green, `3` amber, `4` white |
| ![TOFU prompt](docs/screenshots/tofu-40.png) **TOFU host-key prompt** — SHA-256 fingerprint, remembered in REU | ![Amber login form](docs/screenshots/login-80-amber.png) **Amber login form** — real amber RGB via the UCI palette |
| ![Colour session](docs/screenshots/session-40.png) **Session** — SGR colours, 256-colour/truecolour mapping, command bar in row 0 | ![Amber session](docs/screenshots/session-80-amber.png) **Amber session** — 80×25 mono, UTF-8 `❯` shown as `>` |
| ![Scrollback](docs/screenshots/scrollback-40.png) **REU scrollback view** — paged with `C=+CRSR`, colours kept | |

## Features

**Protocol and crypto** (all on the 64, all assembly)

- SSH-2 transport: `curve25519-sha256` (+ `@libssh.org` alias), strict KEX
  (`kex-strict-c-v00@openssh.com`), RFC 4253 §7.1 `first_kex_packet_follows`,
  KEXINIT guess handling, NEWKEYS, RFC 4253 KDF A–F.
- Host key `ecdsa-sha2-nistp256` — the ECDSA signature is verified on-device
  over the exchange hash (canonical mpint widths 31/32/33 handled).
- Cipher `chacha20-poly1305@openssh.com` (length key / payload key,
  sequence-number nonce, per-packet Poly1305).
- X25519, P-256 ECDSA, SHA-256 and ChaCha20-Poly1305 from the vendored
  c64-x25519 / c64-nist-curves / c64-sha2 / c64-ChaCha20-Poly1305 libraries,
  each verified against dependency-free Python oracles.

**Security**

- TOFU: SHA-256 fingerprint prompt on first connect; accepted keys live in a
  16-slot known-host table in REU bank 3; a changed key warns loudly.
- Password authentication (typed, masked, RAM-only); public-key auth code is
  linked and tested but deliberately hidden from the UI for now.
- Entropy from SID voice-3 noise, plus UCI `GET_RANDOM` when available.

**Terminal**

- 40×25 full colour (16 fg × 16 bg per cell, 8×8 font) or 80×25 monochrome
  (4×8 font; green / amber / white theme, per-character reverse).
- SGR: 16 colours, bold, reverse, underline; 256-colour and truecolour
  sequences quantised through a 256-entry ANSI→C64 table (40-col build).
- ICH / DCH / ECH / IL / DL, ED / EL, save/restore cursor, deferred wrap,
  DEC Special Graphics + Latin-1 glyphs, UTF-8 prompt arrows (`❯ › → ➜` …)
  rendered as `>`, OSC/DCS/private queries swallowed, DA1 answered
  (`ESC[?1;2c`) so fish 4.x starts without its 10 s warning.

**Session**

- Reverse-video command bar in grid row 0 (outside the scrolling area):
  `C=+RUN/STOP` disconnects, `C=+CRSR` scrolls, 80-col adds `SHIFT+HOME` clear.
- **REU scrollback**: every line scrolled off the top is captured into an REU
  ring — up to 3.75 MB (60 banks): ~32,760 lines 40-col / ~24,540 lines 80-col
  on a 4 MB REU.  `C=+SHIFT+CRSR` opens the 24-line pager and pages back,
  `C=+CRSR` pages forward, `RUN/STOP` returns to live; new output closes the
  view so a prompt is never missed.

**Hardware integration**

- Networking through the Ultimate Command Interface (UCI) network target;
  amber theme through the UCI Control target palette (`FF B0 00`).
- REU: P-256 Lim-Lee comb table cache (16 KB + SHA-256-checked header, bank
  2) — the ~32 s table build happens once, not per login.
- Self-checks: missing 64 MHz turbo shows a hint; a disabled REU stops with
  the exact menu steps instead of failing inside KEX.

## Quick start

1. Download `c64ssh40.prg` / `c64ssh80.prg` from
   [Releases](https://github.com/thebigbigbuzz/c64ssh/releases) (or
   [`make client`](#build)).
2. On the C64 Ultimate (all off by default — see
   [docs/C64U-HARDWARE.md](docs/C64U-HARDWARE.md)):
   **Command Interface** = Enabled (*C64 and Cartridge Settings*),
   **RAM Expansion Unit** = Enabled, size ≥ 512 KB (*Memory & ROMs*;
   4 MB+ for full scrollback),
   **Turbo Control** = C64U Turbo Registers (*U64 Specific Settings*),
   Ethernet or Wi-Fi connected.  Exit with `Y` to save.
3. Run the PRG from the Ultimate file browser (or `SYS 2061`).
4. The 40-col build boots straight into the login form; the 80-col build
   asks for a display profile first (`2` green / `3` amber / `4` white).
5. Check Host / Port / User (pre-filled from the compiled config), type the
   password, `RETURN` connects, `Y` accepts the host-key fingerprint.

| Where | Key | Action |
|---|---|---|
| Login form | `CRSR ↑/↓` | move between Host / Port / User / Password |
| | `DEL` | erase in the active field |
| | `RETURN` | validate (`! Bad IP` / `! Port 1-65535`) and connect |
| Session | `C=`+`RUN/STOP` | disconnect |
| | `C=`+`SHIFT`+`CRSR ↓` | open scrollback / page back |
| | `C=`+`CRSR ↓` | page forward / close at the newest page |
| | `RUN/STOP` | leave the scrollback view |
| | `SHIFT`+`HOME` (80-col) | clear screen |

## Server compatibility

Any stock OpenSSH server works: the three negotiated algorithms
(`curve25519-sha256`, `ecdsa-sha2-nistp256`, `chacha20-poly1305@openssh.com`)
are OpenSSH defaults.  Tested against OpenSSH 10.6, including its post-auth
`hostkeys-00@openssh.com` GLOBAL_REQUEST (~2 KB with a hybrid ML-DSA-44 key).
The handshake takes ~15 s at 64 MHz and the ephemeral X25519 public key is
computed *before* the TCP connect, so the default `LoginGraceTime 120` is
comfortable; if your server sets a very short one, use `LoginGraceTime 600`.

**Limits:** password auth in the UI; interactive shell only (no exec,
sftp/scp, forwarding, or rekeying yet); ecdsa-sha2-nistp256 host keys only;
IPv4 + numeric port; built for the C64 Ultimate's 64 MHz turbo.

## Documentation

- [docs/CLIENT.md](docs/CLIENT.md) — architecture, memory map, protocol
  details, keyboard map, emulator and hardware test harnesses
- [docs/C64U-HARDWARE.md](docs/C64U-HARDWARE.md) — required C64U settings,
  what the hardware does (and does not) do for 80-column mode
- [docs/CRYPTO-KEX-AUTH.md](docs/CRYPTO-KEX-AUTH.md) — crypto/KEX design and
  verification
- [SSH-CLIENT-PLAN.md](SSH-CLIENT-PLAN.md) — the agreed software plan

## Development status

- **Plan:** written and agreed in substance.
- **M0 video feasibility spike:** complete and emulator-verified.
  - Source: [src/m0_video.s](src/m0_video.s), linker config: [src/m0_video.cfg](src/m0_video.cfg)
  - Build: `build/m0_video.prg` (21,505 bytes, BASIC `SYS 2061`, load address `$0801`)
  - Amber CRT option: key `3` redefines C64 colour 7 to RGB `FF B0 00` via
    UCI Control `SET_PALETTE_COLOR`, restoring the saved RGB when leaving
    amber (falls back to stock yellow `$70` when UCI palette commands are
    unavailable).
  - Result: [docs/M0.md](docs/M0.md)
- **M0(a) UCI socket spike:** assembled and mock-verified; hardware run pending.
  - Source: [src/m0_uci.s](src/m0_uci.s), config: [src/m0_uci_config.inc](src/m0_uci_config.inc)
  - Build: `build/m0_uci.prg` (6,145 bytes, BASIC `SYS 2061`, load address `$0801`)
  - Result: [docs/M0-UCI.md](docs/M0-UCI.md)
- **Crypto, KEX, and public-key auth:** implemented in 6502 assembly and
  emulator-verified against a pure-Python oracle (`curve25519-sha256`,
  `ecdsa-sha2-nistp256` host verification, RFC 4253 KDF A–F, RFC 6979
  `ecdsa-sha2-nistp256` public-key userauth).
  - Sources: `src/ssh_defs.inc`, `src/ssh_zp.s`, `src/ssh_data.s`,
    `src/ssh_strings.s`, `src/ssh_wire.s`, `src/ssh_kex.s`, `src/ssh_pubkey.s`
  - Test build: `build/crypto_test.prg` + `build/emu6502`
  - Result: [docs/CRYPTO-KEX-AUTH.md](docs/CRYPTO-KEX-AUTH.md)
- **C64SSH client (SSH-2):** **complete**, built as **two PRGs** so each
  display mode carries only its own renderer, font and grid and gets the
  memory back — `make client` builds
  `build/c64ssh40.prg` (40×25 full colour) and `build/c64ssh80.prg`
  (80×25 monochrome, amber CRT option), 51,201 bytes each, load `$0801`,
  BASIC `SYS 2061`. Same sources with `-D BUILD40` / `-D BUILD80`.
  - Sources: `src/c64ssh.s`, `ssh_transport.s`, `ssh_cipher.s`, `ssh_kex.s`,
    `ssh_pubkey.s`, `login.s`, `ssh_wire.s`, `ssh_strings.s`, `ssh_net.s`,
    `amber.s` (80-col build only), `terminal.s`, `render.s`, `keyboard.s`,
    `client_*.s`; documentation: [docs/CLIENT.md](docs/CLIENT.md)
  - Startup: the deterministic P-256 comb table is cached in REU bank 2 with
    format/library-version metadata and a SHA-256 integrity check. A valid
    table survives a warm PRG reload and skips the ~32 s rebuild; zeroed,
    stale, garbage, or corrupted contents fall back to rebuilding.
  - Features: **40×25 full-colour** (`c64ssh40` — no display-profile chooser:
    it boots straight into the **login form**) and **80×25 monochrome** green /
    amber CRT / white (`c64ssh80`, profile chooser `2`/`3`/`4` first), amber
    palette override via UCI Control (`FF B0 00`, restored on leaving amber,
    80-col build only), `curve25519-sha256` KEX (server KEXINIT is streamed
    into the exchange hash — no size cap, stock OpenSSH 10.x ~1035-byte
    KEXINIT accepted), TOFU host-key fingerprint prompt with
    `ecdsa-sha2-nistp256` verification, username/password userauth, and the
    public-key userauth implementation kept in `ssh_pubkey.s` (hidden from
    the UI for now: `lg_method` is forced to password), `chacha20-poly1305@openssh.com`
    record cipher, pty + shell session, VT100/ANSI terminal, C64 keyboard map,
    C= + RUN/STOP disconnect, REU line **scrollback** (`src/scrollback.s`:
    every line that scrolls off the top is captured in a REU ring in banks
    4..`sb_last` — sized by an REU alias probe, up to 64 banks = 3.75 MB —
    and browsed with C=+SHIFT+CRSR / C=+CRSR in 24-line pages; RUN/STOP or
    C=+CRSR on the newest page returns to live).
  - The **login form** (boot screen of the 40-col build, shown after the
    profile choice in the 80-col build) has four fields — **Host** (IPv4) and
    **Port** editable at runtime so no rebuild is needed to change the target,
    **User**, and a masked **Password** (shown as `*`, kept in RAM only, never
    written to the PRG or config). It opens with the Host field active
    (reverse video); UP/DOWN move between fields, DEL erases, RETURN
    validates (`! Bad IP`, `! Port 1-65535`) and connects. There is no
    separate Connection-settings menu and no Auth row.
  - Verified end-to-end in `build/emu6502` against a real OpenSSH `sshd`
    (`tests/test_client.py`): the 40-col build (login form, 40 columns, KEX,
    TOFU, public-key auth, shell echo, disconnect, login-form return,
    `Accepted publickey` in the sshd log) and the 80-col build against a
    **stock-config** sshd (ed25519+ecdsa+rsa host keys, no algorithm pinning,
    KEXINIT payload 1035 bytes > the old 1024 cap; amber profile 3, same
    flow) — the UI is password-only, so these real-sshd layers enable the
    retained public-key path with a RAM-only `lg_method = 0` write; the
    user-facing password login is verified against a stdlib mock SSH-2 server
    (accepted and rejected passwords); plus the per-build profile + amber
    palette restore layer, the login-form UI layer (Host first, DEL/typing,
    masked password, cursor up/down, RETURN, lone ESC, C= + RUN/STOP ignored,
    runtime Host/Port editing, validation and a connection that reaches the
    edited target), cold/warm/stale/garbage/corrupted REU cache tests,
    the REU scrollback layer (both builds, REU sizes 4..128 banks, ring
    wrap-around, output arriving while viewing), and the KEX framing / mpint
    width layer (fragmented delivery at 7/13/64 bytes per TCP write and
    every canonical host-signature mpint width).
  - C64U hardware prerequisites are checked at runtime ([src/hwcheck.s](src/hwcheck.s)):
    the login form (and the 80-col profile chooser) hints when `$D031` is not
    writable (Turbo Control not `C64U Turbo Registers`), and a connection
    attempt probes REU bank 2 and stops with setup instructions when the RAM
    Expansion Unit is disabled.
  - Configure the boot defaults with `tools/sshconfig.py` (host, port, user,
    key → `src/ssh_config.inc` + `authorized_keys` line), then `make client`.
    Host, Port and User can all be changed at runtime in the login form, so
    the compiled-in address is only the starting value.
  - C64U specs, required settings and what the hardware does (and does not)
    do for 80-column mode: [docs/C64U-HARDWARE.md](docs/C64U-HARDWARE.md).
- **Verified on a real C64 Ultimate** (`make test-hw`, `tests/test_hw_c64u.py`):
  the device is found by the Ultimate Ident Service (UDP port 64) and driven
  over its REST API (`runners:run_prg`, `machine:readmem`, `machine:writemem`,
  `machine:input`).  The 40-col build boots into its login form in 40-column
  colour (Host active, Host/Port/User/Password, no chooser, no Auth row, no
  settings menu), VIC state (`D011=$3B` hires bitmap, `D018=$18`, bank 0,
  matrix `$F0` with `$0F` for the reverse-video Host field and cursor cell)
  and **all 1000 bitmap cells** checked byte for byte against `font8` in the
  character-major layout; RETURN + curve25519 KEX + TOFU prompt, public-key
  auth and an interactive shell (`echo hello123` → `hello123` line); then the
  80-col build (`2/3/4` profile chooser, matrix `$D0` green → key `3` →
  amber login form, matrix `$70`) through the same flow, against a throwaway
  **stock-config** sshd on the LAN (big KEXINIT) with `Accepted publickey`
  in its log (~38 s end to end per build).  The real-sshd hardware flow uses
  the retained public-key path via a RAM-only `lg_method = 0` write (the UI
  is password-only).  Two bugs only real hardware could show were found and
  fixed earlier this way: `$01` must be `$35` (see
  [docs/C64U-HARDWARE.md](docs/C64U-HARDWARE.md)) and the REU address/length
  registers advance after a transfer, so a second command must rewrite them
  (the client's REU probe did not, and the emulator did not model the
  advance). The login form was also driven on the device (`machine:input`:
  `cursor_up_down`, `inst_del`, digits, `return`): invalid Host `10.0.0.` →
  `! Bad IP`, invalid Port `99999` → `! Port 1-65535` (form stays open, old
  port kept), valid Host/Port saved to `srv_host`/`srv_port_num`. A third
  hardware-only bug was found and fixed: unread bytes of the UCI receive
  buffer (`resp_buf`/`net_pos`/`net_len`) survived an aborted attempt (TOFU
  reject, auth failure, disconnect) and were replayed as the next
  connection's server banner, so every retry without reloading the PRG failed
  with `Closed during handshake.` or `Protocol error / link lost.`;
  `net_open` and `net_close` now clear `net_pos`/`net_len`. Verified on the
  device against a stock OpenSSH 10.6 server: attempt 1 reaches TOFU, reject
  (`n`), `net_pos`/`net_len` read back 0, RETURN again reaches TOFU in ~23 s.
  A fourth hardware finding — **"hanging on authentication"** — was a server
  `LoginGraceTime` race: OpenSSH closes a connection whose authentication has
  not finished in time, and `server.local` allows ~20 s while the C64
  handshake from `net_open` took ~22–24 s. Fixed by computing the ephemeral
  X25519 public key `Q_C` *before* the TCP socket opens
  (`ssh_kex_ecdh_prepare`), resetting the per-connection transport state
  (`transport_reset`, also fixing retries that sent KEXINIT encrypted with
  the previous connection's keys → `Protocol error / link lost.`), and
  remembering accepted host keys (`host:port` + SHA-256 of `K_S`) in a
  16-slot table in REU bank 3 (`src/hostkeys.s`) so the next connect shows
  ` (known host)` and skips the TOFU prompt (a changed key prints `WARNING:
  host key changed!`; accepting another server does not displace an existing
  record). Verified on the device against a LAN sshd with `LoginGraceTime
  20` and against `server.local:22` with password auth: the password request
  reached the server ~16 s after TCP connect (sshd logged `Failed password`
  for the dummy test password, no timeout), a second connect skipped the
  prompt and reached auth again, and after accepting a new local server both
  it and `server.local:22` were remembered (` (known host)`, no prompt).
  A fifth finding — **"attempt failed" after the password was accepted** —
  was an OpenSSH 10.6 packet-size issue: 10.6 enables the hybrid ML-DSA-44
  host key by default and sshd sends a `hostkeys-00@openssh.com`
  GLOBAL_REQUEST with *all* host keys (~2 KB on the wire) right after
  `USERAUTH_SUCCESS`; the fixed 1452-byte receive limit rejected it
  (`Protocol error / link lost.`) even though authentication had succeeded.
  A post-auth receive window (`RX_MAX_PLEN_BIG` 3040, `rx_pkt` growing into
  the now-dead crypto union) fixes it, and the hardware test now also drives
  the **password** login on the real C64U against a LAN mock sshd that sends
  that 2 KB packet. The hardware test also verifies REU scrollback on both
  builds (`seq 1 60` in the live shell → ~40 lines captured with
  `sb_last = 63`, C=+SHIFT+CRSR opens 14..37, page back/forward and
  RUN/STOP; plus mock-pushed lines and output arriving while the view is
  open, which closes the view and lands on the live screen).
  Monitoring that first live password login exposed a sixth bug (fixed in
  0.4.4): the shell (`fish` 4.x) stalled after its first ~173 bytes of output
  because the `CHANNEL_OPEN` initial window was sent as `00 00 01 00` (**256**,
  `w_u32` only encodes 16 bits) instead of `00 01 00 00` (65536), so sshd
  stopped sending after 256 bytes and the client (whose local accounting
  started at 65536) never sent a `CHANNEL_WINDOW_ADJUST`. The client now
  advertises 65536 (`w_u32_win64k`), skips DCS (`ESC P ... ESC \`) and
  private-marker CSI queries (fish's XTGETTCAP / XTVERSION / kitty probes no
  longer leak text to the screen), and answers the Primary Device Attribute
  query (`ESC [ 0 c` → `ESC [ ? 1 ; 2 c`) so fish starts immediately without
  its 10 s warning. The mock server now honours the advertised window like a
  real sshd and sends a fish-style startup batch (>256 B of output + the
  queries) in both the emulator and real-hardware password tests.
  The first live fish session then showed "the color mapping is bad" (fixed
  in 0.4.5): eza's `ls -l` output lost most of its bold colours because the
  CSI parser dropped the `;` parameter separator (it fell into the
  `$3A-$3F` private-byte path), so `ESC [ 1 ; 33 m` was concatenated into a
  single `p0` = 133 → capped at 200 → ignored. The parser now keeps up to 8
  CSI parameters, saturates at 255 and understands extended colour
  (`38;5;N`/`48;5;N` 256-colour and `38;2;R;G;B`/`48;2;R;G;B` truecolor,
  quantised to the xterm palette), all mapped through one 256-entry
  ANSI→C64 table (`t_ansi_tab`, BANK) in the 40-column build. `90`
  (DarkGray) now maps to C64 12 grey instead of the nearly invisible 11, and
  `93` to 7 yellow instead of 8 orange. The new `test_sgr_colors` layer
  pins every cell's colour/attribute, including an eza permissions string;
  the 80-column monochrome build consumes extended SGR without leaking it.
  v0.4.6 maps the fish prompt's 3-byte UTF-8 arrow (`❯` U+276F, plus `› →
  ⇒ ▶ ▸ ➔ ➜ ➡ ➤ ⟶ ⮕ »`) to `>` instead of `?` (`t_utf8_3b` /
  `s_utf8_gt_tab`, BANK; `test_utf8_glyphs`), other `E2` glyphs still `?`.
  A real login then hung at "Authenticating…" (0.4.7): the host key was
  accepted at the TOFU prompt after the server's `LoginGraceTime` had
  already expired, sshd closed the connection, but the C64 Ultimate's UCI
  socket kept reporting `02,NO DATA` instead of closed, and the handshake
  receive path had no deadline. A 60 s wall-clock idle timer (CIA1 TOD,
  `RX_IDLE_TENTHS = 600`, `rx_idle_reset`/`rx_idle_expired`/`rx_wait_poll`
  in `CLIENT_HIGH`) now ends the handshake with "Protocol error / link
  lost." instead of waiting forever; an idle interactive session is never
  timed out (`test_recv_idle_timeout`). A follow-up bug in the same path:
  `rx_wait_poll` returned the clobbered A from `rx_idle_expired` instead of
  `NET_NODATA`, so a single `NO DATA` poll aborted the handshake with
  "Closed during handshake."; it now returns `NET_NODATA` until the timer
  expires (`test_nodata_wait`, mock server with a delayed banner), and the
  emulator's TOD can tick on wall time (`EMU_TOD_REAL=1`) for the real-sshd
  end-to-end layers. Press `Y` at the TOFU prompt within two minutes; the
  accepted key is remembered in REU bank 3 and the next connect prints
  ` (known host)` without asking again.
  v0.4.8 moves the login form's key commands (`UP/DN field  DEL erase` /
  `RETURN connect`) from the bottom of the form to the top, directly under
  the title and above the Host/Port/User/Password fields (`lg_render`,
  `src/login.s`; `test_login_ui` checks the row order).
  v0.4.9 does the same for the connected session: grid row 0 is a
  reverse-video command bar (`C=+RUN/STOP disconnect SHIFT+HOME clear`)
  and the terminal scrolls in the 24 rows below it (`t_bar` = 1,
  `term_session_bar` in `src/terminal.s`; `pty-req` asks for 24 rows;
  `ESC[2J`, scrolling and server RIS never touch the bar; the result screen gets all
  25 rows back). Cold `t_el`/`t_dch` moved to `TERM_COLD_B`/`TERM_COLD_H`
  (BANK/HIGH) to make room in LOW; `test_session_bar` pins it.
  v0.4.10 adds **REU scrollback**: every line that scrolls off grid row 1
  is copied into a REU ring (banks 4..`sb_last`; `sb_start` probes the REU
  size by bank aliasing — 4/8/16/32/64+ banks → `sb_last`
  3/7/15/31/63/63, capped at 64 banks = 3.75 MB of 120 B/160 B line
  records), C=+SHIFT+CRSR opens the 24 lines above the live screen and
  pages back (clamped at the oldest page), C=+CRSR pages forward and leaves
  the view from the newest page, RUN/STOP leaves it, typed keys are dropped
  while viewing, and server output arriving during the view closes it first
  (`sb_feed`). `C=`+`CRSR` works from the session bar (`C=+RUN/STOP quit
  C=+CRSR scroll` / `… SHIFT+HOME clear` in 80 columns); the view bar reads
  `C=+CRSR page  STOP live` / `RUN/STOP live`. Memory: UCI read chunk
  512→256 (`resp_buf` 264), persistent APP buffers moved to `BSS_APP`,
  new SB_* segments; both builds still link (40-col: LOW 17 B free, HIGH
  18 B, BANK 43 B, SPARE 12 B, BSS 784 B; 80-col: LOW 28 B, HIGH 6 B,
  BANK 29 B, SPARE 12 B, BSS 32 B). Tests: `test_scrollback` (both builds,
  paging/clamp, keys, REU sizes 4/8/16/32/64/128 banks, output during
  view, 8-bank ring wrap) and the hardware test stages; the C64U at
  `c64u.local` passed the scrollback checks for 40 and 80 columns.
  v0.4.10 also fixes the rare `KEX/host key failed.` (`kex_err = 7`):
  `r_mpint32` rejected a canonical 32-byte mpint that begins with the `0x00`
  sign byte (a 31-byte magnitude whose top bit is set, `00 a4 68 …`) — a
  valid host signature fails that way in about 1 login in 170.  The parser
  now strips a `0x00` sign byte at any length 2..33 (when the next byte has
  bit 7 set) and pads the magnitude to 32 bytes; zero, negative,
  non-canonical leading zeros and >32-byte magnitudes are still rejected.
  New `test_kex_robust` layer: `MockSshd(send_chunk=7|13|64)` fragments the
  handshake across UCI reads (UCI_READ_CHUNK = 256) and
  `MockSshd(sig_shape="r31"|"s31"|"r32z"|"s32z"|"r33")` signs with a
  nonce chosen so r / low-s has each canonical mpint width (31 bytes, the
  32-byte `0x00`-sign form, the 33-byte form); the pre-fix parser fails the
  two `*32z` cases with `kex_err = 7`.
  v0.4.11 is a **public, PII-free re-release** of the v0.4.10 build: no
  functional change (only the version string).  The repository history was
  rewritten so LAN addresses, the workstation account name and a host-key
  fingerprint no longer appear (placeholders `c64u.local`, `server.local`,
  `workstation.local`, `user`); GitHub's immutable-release tag names
  `v0.4.5` … `v0.4.10` are permanently reserved once deleted, so the
  confirmed-working build is republished under the fresh tag `v0.4.11`.
  v0.4.12 is a **debug-harness bugfix release**: CSI `P` (DCH) blanked the
  cells at the cursor instead of the line end (the copy loop had already
  decremented its counter to 0, so `ABCDEFGH` + `ESC[2P` rendered `  EFGH`
  instead of `CDEFGH`); `net_write` now rejects a UCI write count larger
  than the chunk it asked for and no longer commits a wrapped `net_wlen`
  on a short write (nor clobbers the caller's `cz_b`); the entropy fallback
  switches SID voice 3 back off after sampling.  The session screen (clear
  + command bar + `sb_start`) is now set up before `channel_phase`: shell
  output arriving with the pty-req/shell replies is no longer wiped by the
  clear that used to run after it (the first prompt vanished on real
  hardware).  The 80-column build moves the 28-byte scrollback strings to
  the LOW tail to make room for the larger `net_write` in BANK.  New
  `test_terminal_editing` layer covers DCH/ICH/ECH; the hardware harness
  waits for a stable post-auth prompt, verifies the local command echo
  across wrapped 40-column rows and retries dropped taps.  `test_crypto`
  uses `ast.literal_eval`; `test_emu6502` fails (exit 2) instead of skipping
  when the committed fixture is missing.
  v0.4.13 completes three terminal/KEX items that were left open in 0.4.12.
  **IL/DL**: CSI `L` (insert lines) and CSI `M` (delete lines) are now
  implemented — Ps lines (default 1) inserted above / deleted at the cursor
  row inside the terminal area (the session command bar is never touched),
  Ps clamped to the rows left below the cursor, the new lines blank in the
  current SGR, and the cursor moves to column 0 (ECMA-48).  The scroll and
  line routines now share one row-move helper (`t_arr_up`/`t_arr_down`,
  `t_mulcols`), and the grid width is a build-time constant, which paid for
  the new code.  **CSI parameters**: a 9th (and later) parameter is now
  swallowed instead of being appended to `p7` (so `ESC[30;…;30;3;1m` no
  longer turns `p7` into 31 = red, nor `ESC[…;1;7m` into 17); up to 8
  parameters are kept exactly.  **KEX guess**: the server's
  `first_kex_packet_follows` boolean is honoured per RFC 4253 §7.1 — the
  client records whether the server's guessed kex and host-key algorithms
  (the first entry of each name-list) are the negotiated ones, and when the
  guess is wrong (`kex_flags` bit 3) it receives and discards the next
  packet before waiting for `KEX_ECDH_REPLY`; a correct guess is used as
  the reply.  New tests: `test_terminal_lines` (IL/DL 1 and 2 lines, clamp
  at the bottom, cursor column, both builds), an extra SGR row for 9-param
  sequences, and `test_kex_guess` (wrong kex guess, wrong host-key guess,
  correct guess with a real reply; `MockSshd` gained `kex_algs`,
  `hostkey_algs`, `first_kex_packet_follows` and `guess_payload`).
  Memory: `kex_nl_first` lives in the 38-byte HIGH alignment hole at
  `$4DDA` (`KEX_HIGH`) and `w_mpint_le32` in the 33-byte hole at `$84DF`
  (`WIRE_HIGH`).
- **Still open on hardware**: display legibility on HDMI, UCI timing under
  sustained typing, the UCI DOS path, `GET_RANDOM`, and REU cache persistence
  across a power cycle. The client targets 64 MHz turbo (`$D031 = $8F`); a
  cold or invalid P-256 table build is ~32 s at 64 MHz, while a valid REU
  cache skips that precompute.

The M0 PRGs remain as the standalone feasibility proofs (`m0_video.prg`
display card, `m0_uci.prg` UCI socket spike).

## Build

Requirements:

- `ca65` and `ld65` from **cc65 2.19** (only used as assembler/linker; the client is pure assembly)
- Python 3 (standard library only) for font/card generation and previews
- Optional for the M0 host tests: `py65` (`python3 -m pip install py65`); the
  crypto test needs only the Python standard library

```sh
make          # c64ssh40.prg + c64ssh80.prg, m0_video.prg, m0_uci.prg, crypto/cipher test PRGs, emu6502, previews
make client   # just build build/c64ssh40.prg and build/c64ssh80.prg
make test     # every host harness (py65 for M0, emu6502 for crypto/cipher/client/emulator;
              # the client end-to-end layer needs sshd + ssh-keygen)
make test-hw  # real hardware: finds a C64 Ultimate on the LAN and runs the whole
              # client on it against a local sshd (skips when no device is found)
make crypto   # just build build/crypto_test.prg
make ciphers  # just build build/cipher_test.prg
make emu      # just build build/emu6502
make clean
```

If `ca65`/`ld65` are not on `PATH`, pass `CA65=/path/to/ca65 LD65=/path/to/ld65`.

### Configure and build the SSH client

`src/ssh_config.inc` (boot-default server host/port, user name, and the
client's ECDSA private key) is generated by `tools/sshconfig.py` — edit the
tool, not the file. The host (IPv4 dotted quad, up to 15 characters), port
(1–65535) and user name are only the **boot defaults**: the C64 lets you
change them at runtime in the login form. It is **git-ignored** because it
holds the C64's private key; a fresh clone has no such file and `make`
creates a default one (placeholder host, new random key) on first build. To
configure a real server:

```sh
python3 tools/sshconfig.py --host 192.168.1.10 --port 22 --user alice --new-key \
        --pub authorized_keys          # or --show
make client
```

Add the printed `authorized_keys` line to `~/.ssh/authorized_keys` on the server
(public-key auth is hidden from the UI for now). Password auth and a
different server need no config change: the client boots into the login form
(40-col build) or shows it after the profile choice (80-col build). Edit the
server `Host` and `Port` (both pre-filled from the config), the user name,
and type the password (shown as `*`, kept in RAM only, never written to the
PRG or config); the Host field is active first. Invalid values are rejected on
the spot (`! Bad IP` unless Host is a dotted quad of four octets 0–255;
`! Port 1-65535`) and `RETURN` re-validates; once valid, `RETURN` connects.
The include embeds the private key (used only by the hidden public-key path):
keep it and the built PRG secret. On the C64 Ultimate (all three settings are
off by default; see [docs/C64U-HARDWARE.md](docs/C64U-HARDWARE.md)):

1. **Command Interface** = Enabled (F2 settings, *C64 and Cartridge Settings*).
2. **RAM Expansion Unit** = Enabled, **REU Size** 512 KB or more — default is
   2 MB (*Memory & ROMs*); the P-256 comb table and its integrity-checked
   cache live in REU bank 2, and scrollback uses banks 4..63 (3.75 MB on a
   4 MB or larger REU; 8 banks = 512 KB gives a small 4-bank ring, 4 banks
   = 256 KB leaves scrollback off).
3. **Turbo Control** = **C64U Turbo Registers** (*U64 Specific Settings*) so
   the client's `$D031 = $8F` write takes effect (64 MHz, no badline stalls).
4. Connect Ethernet or Wi-Fi. Exit the menu and press `Y` to save.

Run `build/c64ssh40.prg` (40×25 colour) or `build/c64ssh80.prg` (80×25
monochrome) from the file browser. The 40-col build boots straight into the
login form (no profile chooser, no settings menu); the 80-col build asks for
a profile first (`2` green / `3` amber / `4` white) and then shows the same
login form. Check Host / Port / User, type the password, press `RETURN` to
connect. Accept the TOFU fingerprint with `Y`, and use the shell; `C=` +
`RUN/STOP` disconnects and any key returns to the login form (40-col, fields
kept) or the profile chooser (80-col). The client checks the C64U settings
itself: a missing turbo mode adds a hint to the login form (and the 80-col
profile chooser), and a disabled REU stops the connection with the exact menu
steps instead of failing inside KEX.
See [docs/CLIENT.md](docs/CLIENT.md) for the architecture, memory map, keyboard
map, protocol details, limitations and emulator harness.

### Host verification

`make test` runs the M0 harnesses in [py65](https://github.com/mnaberez/py65)
(install with `python3 -m pip install py65`; the tests exit with a clear message if
it is missing) and the crypto/KEX/auth harness under `build/emu6502`:

- [tests/test_m0_video.py](tests/test_m0_video.py) executes the real 6502 code from
  `$080D`, emulates CIA1 keyboard columns for keys `1`–`4`, and compares the resulting
  8000-byte bitmap and 1000-byte screen matrix byte-for-byte against the model in
  `tools/gen_cards.py`. It also checks the VIC configuration registers (`$D011`,
  `$D016`, `$D018`, `$DD00`, `$D031`, …).
- [tests/test_m0_uci.py](tests/test_m0_uci.py) runs `m0_uci.prg` against a mock UCI
  register state machine and Network target, checks the exact commands issued
  (host, port, request bytes, 512-byte read lengths, close), and compares the full
  40×25 text screen for the present, short/EOF, and UCI-absent paths.
- [tests/test_emu6502.py](tests/test_emu6502.py) verifies the emulator itself
  with Klaus Dormann's NMOS 6502 functional test suite
  (`tests/kd6502/6502_functional_test.bin`, GPL-3.0 test fixture): every
  official opcode and addressing mode, binary and decimal ADC/SBC, flags,
  stack and BRK/RTI. The test loads the 64 KiB image at `$0000`, starts at
  `$0400` and requires execution to stop at the suite's success self-trap
  `$3469` (`build/emu6502 --load 0 --trap 0x3469 ... 0x0400`), reporting the
  instruction count (30,646,176); a deliberately wrong trap address is used
  as a negative control.
- [tests/test_crypto.py](tests/test_crypto.py) runs `build/crypto_test.prg`
  under `tools/emu6502.c` (a fast functional 6502 + minimal REU emulator, built
  as `build/emu6502`) and checks SHA-256, X25519, ECDSA verify, the full KEX
  transcript + tampered host signature, KDF A–F, RFC 6979 public-key signing,
  the signed `SSH_MSG_USERAUTH_REQUEST`, invalid-key rejection, and scalar
  wiping against a dependency-free pure-Python oracle. No `cryptography`
  package is needed.
- [tests/test_cipher.py](tests/test_cipher.py) runs `build/cipher_test.prg` and
  checks the OpenSSH `chacha20-poly1305@openssh.com` record framing (length
  key / payload key, sequence number nonce, Poly1305 tag) against a pure-Python
  oracle, including the worked example from
  draft-ietf-sshm-chacha20-poly1305-04 and packets across the Poly1305 chunk
  boundary; a tampered tag must be rejected.
- [tests/test_client.py](tests/test_client.py) builds whichever client variant
  each layer needs (`build_client(..., "40"|"80")` → `c64ssh40.prg` /
  `c64ssh80.prg`, temporary `ssh_config.inc`) and runs it in `build/emu6502`
  with the mock UCI device. **Hardware
  checks layer** (no server): simulates a default C64U with `--no-turbo`
  (`$D031` reads `$FF`) and `--no-reu` (`$DF00`–`$DF0A` open bus), checks the
  turbo hint on the login form and the REU-disabled setup message after RETURN
  (the client must not attempt KEX without a REU).
  **Profiles layer** (no server): boots each build — the 40-col build has
  **no display-profile chooser** and **no connection-settings menu**: it boots
  straight into the login form (no `Select display profile`, no `1=40x25
  colour`, no `Choice:`, no `5 = Connection settings`, no `Auth:`), Host is
  the active field, RETURN connects in 40 columns and the palette is never
  touched; the 80-col build's boot screen is the chooser (`2/3/4`, ignores key
  `1`), a profile choice opens the login form, boots in 80 columns green — and
  checks `t_cols`, the mock Control-target palette (colour 7 → `FF B0 00` on
  profile 3, restored when leaving amber), plus the failed-connection result
  screen. **Login form layer** (no server): the 40-col boot screen has four
  fields (Host, Port, User, Password — no Auth row, `lg_method = 1`); DEL +
  typing edit the user name, the typed password shows only as `*******`,
  cursor up/down moves between fields, RETURN validates and connects, lone ESC
  (RUN/STOP) does the same, C= + RUN/STOP is ignored, and the result screen
  returns to the form with the edits kept.
  **Server address layer** (no server): Host and Port are the first two form
  fields; port `99999` is rejected (`! Port 1-65535`, `srv_port_num` kept),
  host `10.0.0.` is rejected (`! Bad IP`, form stays open), a valid pair is
  accepted by RETURN and stored in `srv_host`/`srv_port`/`srv_port_num`; the
  connection attempt opens TCP to the edited host:port (a listener bound to
  that exact address receives the client's SSH banner; `Server: host:port` is
  shown on screen).
  **VIC display layer** (no server): `build/emu6502` models the VIC-II at
  picture level (`$D011`/`$D016`/`$D018`/`$DD00` and a `frame FILE` command
  that renders the 320×200 hires bitmap the chip would fetch), and the test
  asserts that picture — every pixel of the 40-col build's login form and
  result screen and of the 80-col build's green/amber/white chooser, login
  form and result screens — equals the terminal model and decodes back to
  the readable screen text.  This is what catches bitmap-layout bugs: a VIC-II
  hires cell is 8 contiguous bytes, `bitmap + row*320 + col*8 + py` (the chip
  reuses its character fetch), not 40 bytes per pixel row - that scrambles
  every glyph on real hardware.  The same test also pins the bitmap bytes in
  memory so the emulator model and the renderer cannot drift together.
  `build/emu6502` also models the
  PLA gate on the CPU port (`$01`): with LORAM=HIRAM=0 the whole
  `$D000-$DFFF` I/O area is plain RAM, which is what an `$01 = $34` boot
  stub gets on real hardware (VIC/CIA/REU/UCI all unreachable, the screen
  frozen in the loader's state).  **CPU-port layer** (no server): boots the
  client, asserts it leaves `$01 = $35`, and uses the control interface's
  `poke` to force `$01 = $34` / back to `$35`, proving that with `$34` VIC
  register writes no longer change the picture and CIA1 keys no longer
  arrive, and that `$35` restores both.  **Password auth layer** (no sshd needed): a stdlib `MockSshd` in the test
  file speaks the same KEX/cipher/protocol and checks the client's
  `SSH_MSG_USERAUTH_REQUEST` (method `password`, boolean FALSE, user/password
  from the login form), that password mode skips the public-key derivation,
  that channel data is echoed, and that a rejected password shows
  `Authentication failed.`. The mock also sends the OpenSSH 10.6 post-auth
  `hostkeys-00@openssh.com` GLOBAL_REQUEST (~2 KB with a fake ML-DSA-44
  key) right after `USERAUTH_SUCCESS`; the client must ignore it and still
  open the channel (0.4.3 regression: it used to end in `Protocol error /
  link lost.`). The mock honours the client's advertised channel window and,
  after the shell opens, sends a fish 4.x-style startup batch (DCS XTGETTCAP,
  XTVERSION, kitty, DA1 queries + >256 bytes of output): the queries must be
  swallowed (no text on screen), DA1 must be answered with `ESC [ ? 1 ; 2 c`
  and the output must arrive (0.4.4 regression: a 256-byte initial window
  stalled after 256 bytes). **Reconnect-after-abort layer**: attempt 1 is
  rejected at the TOFU prompt (leaving unread bytes in the UCI receive
  buffer); the client must clear `net_pos`/`net_len` and attempt 2 from the
  same login form (no PRG reload) must complete a fresh handshake, TOFU and
  password login instead of failing with `Closed during handshake.` /
  `Protocol error / link lost.`. **Known-host memory layer** (stdlib
  `MockSshd`): attempt 1 accepts `y` at the TOFU prompt and fails
  authentication — the accepted key is stored in REU bank 3; attempt 2 to
  the same host:port must skip the prompt (`(known host)`) and reach
  authentication, attempt 3 to a different port must prompt again, and
  attempt 4 back on the first port must still skip the prompt (REU bank 3
  holds 16 slot records, so a new host does not displace an old one). This
  layer also regression-tests `transport_reset`: without it, attempt 2 would
  encrypt its plaintext KEXINIT with attempt 1's keys and die with
  `Protocol error / link lost.`. **REU cache layer** (no server): a cold zeroed
  bank builds and saves the real 16 KB table; a warm preload must skip
  `ec_precompute_256` and still derive the exact configured public key. Stale
  library metadata, deterministic garbage, and a table flip behind a valid
  header must all trigger a rebuild. Every saved header is checked
  independently with Python SHA-256. **End-to-end layer** (real OpenSSH `sshd`
  on 127.0.0.1 with an ECDSA host key and a fresh user key): the 40-col build
  — login form, `curve25519-sha256` KEX, TOFU fingerprint prompt, public-key
  auth, shell prompt, `echo C64SSH_OK` echoed back, C= + RUN/STOP →
  `Disconnected.` result screen → back to the login form, and `Accepted
  publickey` in the sshd log. **Stock-server end-to-end layer**: the same sshd
  without algorithm pinning and with ed25519 + ecdsa + rsa host keys (so its
  KEXINIT payload is >1024 bytes; `kexinit_probe` asserts that), the 80-col
  build, profile 3 amber → login form, same flow.  (The UI is password-only;
  these real-sshd layers exercise the retained public-key path by writing
  `lg_method = 0` in RAM via the emulator's `poke`, as documented in the test
  file.)  Every layer builds its own client PRG with a
  temporary `ssh_config.inc` and never touches `src/ssh_config.inc`; the
  end-to-end parts are skipped when no `sshd`/`ssh-keygen` is found
  (`--no-e2e` runs all non-server layers).

`tests/test_m0_video.py` also exercises the amber palette path against a mock
UCI Control target (palette supported, palette unknown, and UCI absent).

The preview PNGs are generated from the same model, and `build/preview/emu_*.png` are
rendered from the emulated C64 RAM; the M0 card PNGs are identical by SHA-256.

## Run the M0 test card on a C64 Ultimate

1. Copy `build/m0_video.prg` to a USB/SD volume visible to the Ultimate.
2. Run it from the Ultimate file browser (or `LOAD "M0_VIDEO.PRG",8,1` then `RUN`).
3. Keys:
   - `1` — 40×25 full-colour card (8×8 font, 16×16 fg/bg matrix, box drawing, attributes)
   - `2` — 80×25 monochrome card, green theme (`$D0`)
   - `3` — 80×25 monochrome card, amber CRT theme (`$FFB000` via UCI palette
     command when supported, otherwise stock yellow `$70`)
   - `4` — 80×25 monochrome card, white theme (`$F0`)

For 64 MHz operation, set **Turbo Control = C64U Turbo Registers** (or Turbo Enable
Bit) in the Ultimate menu. The PRG writes `$D031 = $8F` (64 MHz + badline/sprite CPU
stalls disabled); the register write is ignored otherwise. The card still works at
1 MHz, only slower (a full 80-column redraw is ~1.7 s at 1 MHz).

### UCI socket spike (`build/m0_uci.prg`)

1. In the Ultimate menu enable **Command Interface** and connect the network.
2. Copy `build/m0_uci.prg` to USB/SD and run it.
3. It shows `UCI: present, ID=$C9`, connects to `example.com:80`, sends
   `GET / HTTP/1.0`, reads the response in 512-byte `READ_SOCKET` requests, closes
   the socket, and displays the status lines plus the first 18 lines of text.
4. To change host/port/path edit [src/m0_uci_config.inc](src/m0_uci_config.inc)
   and run `make` again. Setting `UCI_PORT 22` against an SSH server displays its
   `SSH-2.0-...` banner.
5. With Command Interface disabled it shows the exact menu setup instructions.

On real hardware the program writes `$0380 = $A5` immediately before halting (a
cassette-buffer test sentinel); everything else is normal C64 memory.

## Repository layout

```
SSH-CLIENT-PLAN.md     authoritative software plan
README.md              this file
Makefile               ca65/ld65 build, font/card generation, host test

src/
  m0_video.s           M0 dual-profile video test card + amber palette support
  m0_video.cfg         ld65 memory layout for the M0 PRG
  m0_uci.s             M0(a) UCI socket spike (6502 assembly)
  m0_uci_config.inc    host / port / request path for the UCI spike
  m0_uci.cfg           ld65 memory layout for the UCI spike PRG
  ssh_defs.inc         SSH-2 message IDs, limits, status codes
  ssh_zp.s             application zero page ($84–$BA)
  ssh_data.s           KEX transcript, auth, signing, HMAC/DRBG buffers
  ssh_strings.s        algorithm/version strings, P-256 n / p / n/2
  ssh_wire.s           SSH wire encode/decode + canonical mpint parser
  ssh_kex.s            KEXINIT, X25519 ECDH, H, host-key verify, KDF A–F
  ssh_pubkey.s         public-key prepare, RFC 6979 sign, USERAUTH_REQUEST
  ssh_transport.s      SSH binary packet layer, AEAD/EtM padding, seq, strict KEX
  ssh_cipher.s         chacha20-poly1305@openssh.com record cipher glue
  ssh_net.s            UCI Network target driver (TCP socket, GET_RANDOM)
  hwcheck.s            C64U prerequisites: $D031 turbo check, REU bank-2 probe
  reu_cache.s          versioned, SHA-256-checked P-256 comb-table REU cache
  hostkeys.s           known-host table (16 slots x 128 B: host, port, K_S hash)
                       in REU bank 3; kh_check / kh_store / kh_prompt
  amber.s              UCI Control palette: GET/SET_PALETTE_COLOR, restore
  terminal.s           VT100/ANSI parser + 40x25/80x25 cell grid
  render.s             VIC-II hires bitmap renderer (40-col colour, 80-col mono)
  keyboard.s           CIA1 matrix scan, repeat, key map, C=+RUN/STOP disconnect,
                       C=+CRSR scrollback keys
  scrollback.s         REU line ring: capture, C=+CRSR 24-line view, REU size probe
  c64ssh.s             client boot, menu, flow, KEX/auth/channel/session loops
  c64ssh.cfg           ld65 memory map for the client PRG
  client_buffers.s     BSS layout (terminal grid, buffers, state)
  client_data.s        KEX/auth data, keys, union scratch
  client_zp.s          client zero page; chacha_zp.s cipher ZP
  ssh_config.inc       GENERATED by tools/sshconfig.py (host/port/user/key)
  crypto_test.s        vector-driven test harness (T1–T8)
  ssh_client.cfg       unified ld65 layout for crypto/KEX/test builds

tools/
  make_fonts.py        font sources -> font8x8_c64.bin (2 KB) + font4x8_c64.bin (1 KB)
  gen_cards.py         card definitions, render model, PNG previews, card binaries
  sshconfig.py         generate ssh_config.inc + authorized_keys line
  emu6502.c            fast functional 6502 + minimal REU + mock UCI + VIC-II picture model
                       + CPU-port ($01) PLA banking emulator (tests);
                       --no-reu / --no-turbo simulate a default C64U;
                       --reu-banks N sets the REU size (scrollback probe tests);
                       --reu-load / --reu-save preload and save REU ranges
  screenshots.py       docs screenshots: drives the client on a real C64U over
                       its REST API (against the mock SSH server) and renders
                       the VIC-II bitmap + colour matrix from device RAM
  c64u_find.py         find Ultimate devices on the LAN (UDP ident on port 64,
                       broadcast + ARP sweep + /v1/info fallback)
  fonts/               pinned font sources + licences (see tools/fonts/README.md)

tests/
  test_m0_video.py     py65-based byte-exact renderer/register/palette test
  test_m0_uci.py       py65 + mock UCI state machine socket-spike test
  test_emu6502.py      Klaus Dormann 6502 functional test against emu6502
  test_crypto.py       emu6502 + pure-Python crypto/KEX/public-key oracle
  test_cipher.py       emu6502 + OpenSSH ChaCha20-Poly1305 record-cipher oracle
  test_client.py       hardware/profiles/login UI/password auth (mock server)/
                       REU cache/scrollback + end-to-end vs real sshd
  test_hw_c64u.py      real hardware (`make test-hw`): finds a C64 Ultimate,
                       runs the client on it over REST, checks VIC registers and
                       all 1000 bitmap cells, then a full SSH session against a
                       local sshd over the LAN
  kd6502/              Klaus Dormann 6502 functional test fixture (GPL-3.0)

docs/
  screenshots/         README screenshots, captured from a real C64 Ultimate
  CLIENT.md            client architecture, memory map, usage, limitations
  C64U-HARDWARE.md     C64U specs, required settings, what helps 80-column
  M0.md                M0 video results, memory map, timing, next steps
  M0-UCI.md            M0(a) UCI socket spike results and hardware checklist
  CRYPTO-KEX-AUTH.md   crypto/KEX/public-key design, verification, limits

vendor/crypto/         vendored c64-x25519, c64-sha2, c64-nist-curves and
                       c64-ChaCha20-Poly1305 archives (+ provenance/rebuild
                       notes in vendor/crypto/README.md)

THIRD-PARTY-NOTICES.md font, crypto, c64-https and test-fixture attributions

build/                 generated (fonts/, cards/, preview/, *.prg, *.map, *.lbl,
                       vectors/, emu6502)
```

## M0 results in brief

- Both profiles use one 320×200 hires bitmap at `$2000` and a 1000-byte screen matrix
  at `$0400`; screen byte = `(fg << 4) | bg`; colour RAM is unused.
- **40×25 colour:** 8×8 glyphs; per-cell fg/bg; reverse swaps colour nibbles; bold
  thickens glyph; underline sets row 7.
- **80×25 mono:** 4×8 glyphs; two characters share each 8-pixel colour cell; the
  whole matrix is one theme byte; reverse/bold transform the 4-bit nibble and
  underline sets row 7 — no colour clash by construction.
- **Fonts:** both generated as 256 glyphs: ASCII, DEC Special Graphics (`0x80`–`0x9F`),
  Latin-1 (`0xA0`–`0xFF`). The 8×8 font is 2 KB; the 4×8 font is 1 KB packed
  (two row nibbles per byte).
- **Timing (emulated 6502 cycles, 64 MHz, badlines off):** full 40-col redraw
  ≈ 445k cycles (≈ 6.9 ms); full 80-col redraw ≈ 1.70M cycles (≈ 26.6 ms, including
  the display-off blanking interval). A full 80-col redraw therefore does **not** fit
  one PAL frame; the production renderer needs incremental dirty-cell updates.
- **VICE is not installed on this machine**; the py65 harness is the automated runtime
  check. A visual check on real C64U HDMI output (especially 4×8 legibility) is still
  needed.

## Licence

C64SSH is free software: you can redistribute it and/or modify it under the terms
of the **GNU General Public License, version 3 or (at your option) any later
version** (GPL-3.0-or-later). The full licence text is in [LICENSE](LICENSE).

Copyright (C) 2026 The Big Big Buzz.

Our own sources carry `SPDX-License-Identifier: GPL-3.0-or-later` headers. Vendored
and bundled third-party components keep their own licences (MIT, public domain,
permissive font licence, and the GPL-3.0 Klaus Dormann test fixture); see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Font sources and licences

- `tools/fonts/font8x8_*.h` — Daniel Hepper's `font8x8`, **public domain** (based on
  Marcel Sondaar / IBM VGA fonts, public domain).
- `tools/fonts/atari800-normal.bdf` — Atari800 4×8-oriented font, permissive licence
  requiring the notice to be preserved; see `tools/fonts/atari800-LICENSE.txt` and the
  BDF header.

## Next steps

1. **Hardware checks still open on `build/c64ssh40.prg` / `build/c64ssh80.prg`**:
   enable Command Interface, the RAM Expansion Unit (RAM & ROMs) and Turbo
   Control = C64U Turbo Registers (64 MHz), connect to an OpenSSH server,
   confirm the TOFU fingerprint matches `ssh-keygen -lf`, public-key login,
   interactive typing and 40-column colour / 80-column monochrome legibility
   over HDMI, the amber palette override (`3`) and restore, and measure the
   on-hardware timings (cold P-256 table build ≈ 32 s at 64 MHz, cached rebuild
   avoidance, KEX, per-keystroke latency). Verify cache survival over a real
   C64U reset and a full power cycle.
2. Known-host table holds 16 `(host, port, key)` slots in REU bank 3
   (accepted keys skip the TOFU prompt and a changed key warns). A
   `known_hosts` import or more slots would be a natural extension.
3. Optional protocol width: rekeying, Ed25519/RSA host and user keys,
   `known_hosts` import, or keyboard-interactive auth (scrollback is done,
   REU ring up to 3.75 MB, and IL/DL landed in v0.4.13).
4. Run `m0_uci.prg` on hardware as well if a standalone UCI timing check is
   wanted (real DNS/TCP timing, FPGA fence timing, READ_SOCKET 40 ms empty
   read, `GET_RANDOM`, UCI DOS, REU DMA).
