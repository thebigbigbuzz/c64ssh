# C64SSH development and verification history

The version-by-version development log, including what was verified on
emulators and on a real C64 Ultimate at each step (moved out of
README.md; oldest first, newest last).

- **Plan:** written and agreed in substance.
- **M0 video feasibility spike:** complete and emulator-verified.
  - Source: [src/m0_video.s](../src/m0_video.s), linker config: [src/m0_video.cfg](../src/m0_video.cfg)
  - Build: `build/m0_video.prg` (21,505 bytes, BASIC `SYS 2061`, load address `$0801`)
  - Amber CRT option: key `3` redefines C64 colour 7 to RGB `FF B0 00` via
    UCI Control `SET_PALETTE_COLOR`, restoring the saved RGB when leaving
    amber (falls back to stock yellow `$70` when UCI palette commands are
    unavailable).
  - Result: [docs/M0.md](M0.md)
- **M0(a) UCI socket spike:** assembled and mock-verified; hardware run pending.
  - Source: [src/m0_uci.s](../src/m0_uci.s), config: [src/m0_uci_config.inc](../src/m0_uci_config.inc)
  - Build: `build/m0_uci.prg` (6,145 bytes, BASIC `SYS 2061`, load address `$0801`)
  - Result: [docs/M0-UCI.md](M0-UCI.md)
- **Crypto, KEX, and public-key auth:** implemented in 6502 assembly and
  emulator-verified against a pure-Python oracle (`curve25519-sha256`,
  `ecdsa-sha2-nistp256` host verification, RFC 4253 KDF A–F, RFC 6979
  `ecdsa-sha2-nistp256` public-key userauth).
  - Sources: `src/ssh_defs.inc`, `src/ssh_zp.s`, `src/ssh_data.s`,
    `src/ssh_strings.s`, `src/ssh_wire.s`, `src/ssh_kex.s`, `src/ssh_pubkey.s`
  - Test build: `build/crypto_test.prg` + `build/emu6502`
  - Result: [docs/CRYPTO-KEX-AUTH.md](CRYPTO-KEX-AUTH.md)
- **C64SSH client (SSH-2):** **complete**, built as **two PRGs** so each
  display mode carries only its own renderer, font and grid and gets the
  memory back — `make client` builds
  `build/c64ssh40.prg` (40×25 full colour) and `build/c64ssh80.prg`
  (80×25 monochrome, amber CRT option), 51,201 bytes each, load `$0801`,
  BASIC `SYS 2061`. Same sources with `-D BUILD40` / `-D BUILD80`.
  - Sources: `src/c64ssh.s`, `ssh_transport.s`, `ssh_cipher.s`, `ssh_kex.s`,
    `ssh_pubkey.s`, `login.s`, `ssh_wire.s`, `ssh_strings.s`, `ssh_net.s`,
    `amber.s` (80-col build only), `terminal.s`, `render.s`, `keyboard.s`,
    `client_*.s`; documentation: [docs/CLIENT.md](CLIENT.md)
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
  - C64U hardware prerequisites are checked at runtime ([src/hwcheck.s](../src/hwcheck.s)):
    the login form (and the 80-col profile chooser) hints when `$D031` is not
    writable (Turbo Control not `C64U Turbo Registers`), and a connection
    attempt probes REU bank 2 and stops with setup instructions when the RAM
    Expansion Unit is disabled.
  - Configure the boot defaults with `tools/sshconfig.py` (host, port, user,
    key → `src/ssh_config.inc` + `authorized_keys` line), then `make client`.
    Host, Port and User can all be changed at runtime in the login form, so
    the compiled-in address is only the starting value.
  - C64U specs, required settings and what the hardware does (and does not)
    do for 80-column mode: [docs/C64U-HARDWARE.md](C64U-HARDWARE.md).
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
  [docs/C64U-HARDWARE.md](C64U-HARDWARE.md)) and the REU address/length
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
