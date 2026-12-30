# C64 Ultimate SSH Client — Software Plan

**Status:** Draft for review · 2026-12-28  
**Target:** Commodore 64 Ultimate (C64U), firmware 1.2.1 or later  
**Working name:** `C64SSH` (repo: `Client U64SSH`)

> **Implementation status (2026-12-29):** M0 video spike complete — both display
> profiles are implemented in pure `ca65` assembly (`src/m0_video.s`, `build/m0_video.prg`),
> the 256-glyph 8×8 and 4×8 fonts are generated from pinned sources, and the rendered
> VIC RAM matches the card model byte-for-byte in a py65 harness (`make test`).
> The amber CRT option is implemented: colour 7 is redefined to RGB `FF B0 00`
> through UCI Control `SET_PALETTE_COLOR` (saved/restored at runtime, stock yellow
> fallback). See [docs/M0.md](docs/M0.md). The M0(a) UCI socket spike
> (`src/m0_uci.s`, `build/m0_uci.prg`) is assembled and mock-verified in py65 (UCI
> detect, OPEN_TCP, WRITE_SOCKET, two 512-byte READ_SOCKETs, CLOSE_SOCKET, no-UCI
> path); see [docs/M0-UCI.md](docs/M0-UCI.md).
>
> **Crypto/KEX/public-key auth** is implemented in 6502 assembly and verified in a
> fast emulator (`tools/emu6502.c`) against a dependency-free pure-Python oracle:
> SHA-256, X25519 (`curve25519-sha256`), ECDSA P-256 host-signature verification,
> exchange hash H, RFC 4253 KDF A–F, RFC 6979 deterministic ECDSA P-256 signing,
> signed `SSH_MSG_USERAUTH_REQUEST`, invalid-key rejection, and secret wiping.
> See [docs/CRYPTO-KEX-AUTH.md](docs/CRYPTO-KEX-AUTH.md). Public-key auth is now a
> V1 feature (no longer deferred).
>
> **Full SSH-2 client (2026-12-29):** the transport layer, ChaCha20-Poly1305
> record cipher (`chacha20-poly1305@openssh.com`), terminal parser, 40-column
> colour and 80-column monochrome renderers, keyboard scanner, amber CRT palette
> and config generator are implemented in assembly and complete. The client is
> split into two PRGs to free memory — `build/c64ssh40.prg` (40×25 colour,
> no display-profile chooser: boots into the login form) and
> `build/c64ssh80.prg` (80×25 monochrome green/amber/white, profile keys
> `2`/`3`/`4` → login form) — 51,201 bytes each, built from the same sources with
> `-D BUILD40` / `-D BUILD80`. `tests/test_client.py` runs each build in
> `build/emu6502` against a real OpenSSH `sshd` — boot menu, profiles (incl.
> the amber palette reprogram/restore through the mock UCI Control target),
> `curve25519-sha256` KEX (server KEXINIT streamed into the exchange hash, no
> 1024-byte cap — a stock OpenSSH 10.x 1035-byte KEXINIT works),
> TOFU host-key fingerprint prompt, `ecdsa-sha2-nistp256` public-key auth
> (or username/password), pty + shell, `echo C64SSH_OK` echoed back, and
> C= + RUN/STOP disconnect back to the result screen and menu.
> See [docs/CLIENT.md](docs/CLIENT.md) and [README.md](README.md).
>
> **P-256 REU cache (2026-12-29):** `src/reu_cache.s` now validates a 48-byte
> format/library-version/SHA-256 header and reuses the 16 KB comb table across
> warm PRG reloads, skipping the ~32 s `ec_precompute_256` rebuild on a hit.
> Zeroed, stale, garbage, and corrupted REU images rebuild safely. The emulator
> supports bounded `--reu-load` / `--reu-save` ranges, and `tests/test_client.py`
> exercises all five paths plus correct public-key derivation on cached tables.
> Real-reset/full-power-cycle persistence remains a hardware validation item.
>
> **C64U hardware research (2026-12-29):** the C64U specification was checked
> against Commodore's product page and user guide, the Ultimate documentation
> and third-party measurements; see [docs/C64U-HARDWARE.md](docs/C64U-HARDWARE.md).
> Key results: the FPGA has **no second VIC, no extra video mode and no extended
> VIC registers**, so 80-column remains a software bitmap job that the 64 MHz
> turbo makes cheap; the **REU is disabled by default** and is required for the
> P-256 comb table (bank 2, any size >= 256 KB); **Turbo Control is Off by
> default** and `$D031` only responds in a registers mode; Ethernet delivers
> ~600 kB/s and Wi-Fi ~300 kB/s over TCP. `src/hwcheck.s` now checks `$D031`
> (boot-menu hint) and probes REU bank 2 on every connection attempt (result
> code 12 with the exact menu steps when disabled); `build/emu6502 --no-reu`
> and `--no-turbo` simulate a default C64U for the tests.
>
> **Username/password auth + Login settings UI (2026-12-29):** new
> `src/login.s` adds RFC 4252 §8 `password` authentication (`lg_method` selects
> public key or password at runtime) and an on-screen *Login settings* form on
> boot-menu key `5` (User, Auth method, masked Password; reverse-video active
> field, UP/DOWN/SHIFT+cursor to move, SPACE toggles the method, DEL erases,
> RETURN saves, RUN/STOP returns with edits kept). The password is held in RAM
> only (BSS2 `lg_pass`), never written to the PRG/config or shown in clear, and
> password mode skips the ~12 s public-key derivation. `auth_user`/`auth_priv`
> moved to BSS2 and the login module is packed into the bitmap tail (`SPARE`),
> two HIGH alignment holes and the BANK tails so the 51,201-byte load image is
> unchanged. `tests/test_client.py` adds a login-UI layer and a password-auth
> layer against a new stdlib `MockSshd` (accepted + rejected password);
> `make clean && make test` passes.
>
> **Login-only UI (2026-12-29):** the connection-settings menu (`5 =`
> Connection settings) is gone. The login form is now the 40-col build's boot
> screen (and follows the profile chooser in the 80-col build), starting with
> the **Host** field active; it has four fields — Host, Port, User, Password —
> with the **Auth row removed**: authentication is password-only for now
> (`login_init` forces `lg_method = 1`; the public-key code in `ssh_pubkey.s`
> stays linked but hidden from the UI, and the real-sshd tests enable it with
> a RAM-only `lg_method = 0` write). RETURN validates and connects; lone ESC
> (RUN/STOP) does the same; C= + RUN/STOP is ignored in the form. The turbo
> hint moved from the menu to the login form (`print_turbo_hint`). After a
> session the 40-col build returns to the form with the fields kept, the
> 80-col build to the profile chooser. Verified on the real C64 Ultimate: both
> builds' boot screens, VIC state and 1000/1000 bitmap cells, KEX + TOFU,
> public-key path (RAM-enabled) + interactive shell + `echo hello123`,
> `Accepted publickey`; `make test` passes (emulator + real sshd + MockSshd
> password auth).
>
> **REU scrollback + top command bars (2026-12-29, v0.4.10):** `src/scrollback.s`
> captures every session line that scrolls off grid row 1 into a REU ring
> (banks 4..`sb_last`, REU size probed by bank aliasing, capped at 64 banks =
> 3.75 MB of 120 B/160 B records) and browses it in 24-line pages: C=+SHIFT+CRSR
> opens the 24 lines above live / pages back (clamped to the oldest page),
> C=+CRSR pages forward and exits from the newest page, RUN/STOP exits, typed
> keys are swallowed in the view, and output arriving in the view closes it
> first (`sb_feed`). The session bar (`C=+RUN/STOP quit  C=+CRSR scroll`, 80-col
> adds `SHIFT+HOME clear`) and the view bar sit in grid row 0. Memory: UCI read
> chunk 512→256, persistent APP buffers moved to `BSS_APP`, new SB_* segments.
> Verified by `test_scrollback` (both builds, REU sizes 4..128 banks, ring wrap,
> output during view) and `tests/test_hw_c64u.py` on the real C64 Ultimate at
> `c64u.local` (both builds: `seq 1 60`, open/page/clamp/forward/RUN/STOP;
> mock-pushed lines and push-while-viewing).
>
> **Rare `KEX/host key failed.` fixed (v0.4.10, `kex_err = 7`):** `r_mpint32`
> (`src/ssh_wire.s`) rejected a canonical 32-byte mpint with a leading `0x00`
> sign byte — the encoding of a 31-byte magnitude whose top bit is set
> (`00 a4 68 …`), which a valid host signature's r or low-s takes in about 1
> login in 170 (P(r) ≈ 1/512 + P(s) ≈ 1/256). It only accepted a sign byte at
> length 33 and treated every shorter leading zero as non-canonical. The parser
> now applies the RFC 4251 §5 rule for lengths 1..33 (strip a `0x00` sign byte
> whenever the next byte has bit 7 set, left-pad the 1..32-byte magnitude) and
> still rejects zero, negative, non-canonical leading zeros and >32-byte
> magnitudes. Pinned by the new `test_kex_robust` layer: `MockSshd` gained
> `send_chunk` (handshake reply delivered 7/13/64 bytes per TCP write, split
> across UCI reads) and `sig_shape` (`r31`/`s31`/`r32z`/`s32z`/`r33` — valid
> signatures with a nonce chosen per mpint width); the pre-fix parser fails
> `r32z` and `s32z` with `kex_err = 7`.
>
> **Public, PII-free re-release (v0.4.11):** version string only; repository
> history rewritten to drop LAN addresses / account name / host-key
> fingerprint, history pushed, immutable-release tag names `v0.4.5` …
> `v0.4.10` replaced by the fresh tag `v0.4.11`.
>
> **Debug-harness bugfix scan (v0.4.12):** `t_dch` blanked at the cursor
> instead of the line end (`t_iter` was 0 after the copy loop) — fixed to
> blank at `t_dst`; `net_write` validates `sent <= chunk` before subtracting
> and commits `net_wlen` only after the borrow check (without touching the
> caller's `cz_b`); the RNG fallback disables SID voice 3 afterwards;
> `SB_RODATA` moves to the LOW tail in the 80-column build; the session
> screen (clear/bar/`sb_start`) is set up before `channel_phase` so channel
> data arriving with the pty-req/shell replies is not wiped by the clear
> (the first prompt could vanish on real hardware).  Harness:
> `test_terminal_editing` (DCH/ICH/ECH), stable-prompt wait + wrapped-row
> echo verification + tap retries in `test_hw_c64u`, `ast.literal_eval` in
> `test_crypto`, missing kd6502 fixture fails instead of skipping.
>
> **IL/DL, CSI parameter overflow, KEX guess (v0.4.13):** CSI `Ps L` (insert
> lines) and `Ps M` (delete lines) are implemented (`t_il`/`t_dl`, shared
> `t_lines_prep`) over the terminal area (grid rows `t_bar..24`, command bar
> untouched), Ps clamped to the rows below the cursor, blank lines in the
> current SGR, cursor to column 0.  Scrolling and line edits share
> `t_mulcols` (row -> cells), `t_arr_up`/`t_arr_down` (per-array move by
> `t_shift` cells) and `t_move_up_one`/`t_copy_back`; the grid width is a
> build-time constant (`TERMCOLS`).  A 9th (or later) CSI parameter is
> swallowed (overflow bit 7 of `t_vt_priv`) instead of merging into `p7`.
> `first_kex_packet_follows` (RFC 4253 §7.1) is honoured: the server's
> guessed kex / host-key algorithms (first token of each name-list,
> `kex_nl_first`) are compared with the negotiated ones (`kex_flags` bits
> 1/2); a wrong guess with the flag set (bit 3) makes `kex_phase` receive and
> drop the next packet; a correct guess is used as the reply.  Harness:
> `test_terminal_lines` (both builds), a 9-parameter row in `test_sgr_colors`,
> `test_kex_guess` (`MockSshd`: `kex_algs`, `hostkey_algs`,
> `first_kex_packet_follows`, `guess_payload`).  Memory: `kex_nl_first` in
> the 38-byte HIGH hole at `$4DDA` (`KEX_HIGH`), `w_mpint_le32` in the
> 33-byte hole at `$84DF` (`WIRE_HIGH`).

> Real C64 Ultimate hardware validation of the display, login form, VIC bitmap,
> REU cache reset behaviour, KEX/TOFU/auth/shell, password login, session
> command bar and REU scrollback has been performed on the device at
> `c64u.local` (`tests/test_hw_c64u.py`, see [docs/CLIENT.md](docs/CLIENT.md)
> §9); UCI DOS and standalone `GET_RANDOM` checks remain optional items.

---

## 0. Verdict and recommendation

Build a **native 6502 SSH-2 client that runs entirely on the C64 Ultimate** — no PC, Raspberry Pi, or host-side SSH proxy.

This is feasible now, but only with the C64U's modern features:

| Requirement | Why |
|---|---|
| **64 MHz turbo** (`$D031`) | X25519 and ECDSA verification are not practical at 1 MHz. |
| **UCI enabled** (`Command Interface`) | Provides the TCP socket, DNS, file I/O, and hardware-entropy interface. |
| **REU enabled** (16 MB) | Holds code overlays, packet/input rings, scrollback, and session buffers outside the 64 KB address space. |
| **Wi-Fi enabled for hardware entropy** | `UCI GET_RANDOM` draws from the ESP32's hardware RNG; Wi-Fi disabled means no hardware entropy. |

At 64 MHz, a full handshake is in the **roughly 30–40 second** range (budget below), which is inside OpenSSH's default 120-second `LoginGraceTime`. At 1 MHz it is unusable; the client should detect and refuse that mode with a clear setup message.

The display plan uses **two first-class profiles built on the same C64 hires bitmap mode**:

- **Full-color 40×25** — 8×8 cells with 8×8 glyphs. Each screen-RAM byte gives a foreground and background nibble, so every character can use all 16 foreground × 16 background colors.
- **Monochrome 80×25** — classic soft-80: 4×8 glyphs in the same 320×200 bitmap, one foreground/background theme for the whole screen, with per-character reverse implemented by inverting the glyph half. No color clash, because the terminal is intentionally monochrome.

No Upic, no beam-racing, and no global-background compromise are needed. The SSH and terminal layers are width-agnostic; the profile selects the font, renderer path, and `pty-req` size.

### Definition of "working" for V1.0

V1.0 is complete when a stock C64 Ultimate can:

1. Boot `C64SSH` from the Ultimate file browser with its sidecar `.cfg`.
2. Connect to a stock OpenSSH server over Ethernet or Wi-Fi.
3. Negotiate:
   - `curve25519-sha256` key exchange,
   - `ecdsa-sha2-nistp256` host key,
   - `chacha20-poly1305@openssh.com` encryption.
4. Display and persist a host-key fingerprint on first use; refuse a changed key.
5. Log in with `publickey` (`ecdsa-sha2-nistp256`, implemented and verified) or
   `password` / `keyboard-interactive` (still to implement).
6. Select a display profile at connection time — **full-color 40×25** or **monochrome 80×25** — request the matching PTY size, run an interactive shell, and render the terminal in the chosen profile.
7. Map the C64 keyboard to arrows, Ctrl, function keys, Backspace, Delete, Home, Escape, and Tab equivalents.
8. Handle server-initiated rekeying, channel window updates, EOF, exit status, and clean disconnect.
9. Meet the performance targets: handshake under 60 seconds at 64 MHz, typical keystroke echo under 300 ms, and sustained terminal output of at least 2 KB/s.

**Deferred to V1.1 or later:** Ed25519 and RSA host keys, compression, agent/X11/port forwarding, SFTP/SCP, multiple simultaneous sessions, mouse reporting, window resizing, exact 24-bit color, and any full-color 80-column framebuffer experiment (Upic/Upic Lite). Public-key authentication (`ecdsa-sha2-nistp256`) is implemented and is part of V1.

---

## 1. Platform facts that drive the design

| Area | Fact | Design consequence |
|---|---|---|
| CPU | C64U tops out at 64 MHz through the turbo registers; `$D031` bits 0–3 select speed and bit 7 disables badline/sprite CPU stalls. Turbo control must be set to `C64U Turbo Registers` (or `TurboEnable Bit`). | Detect and require 64 MHz; use the badline-disable bit. Ship a sidecar `.cfg` that sets turbo and REU when launched from the file browser. |
| UCI network | UCI target `$03` provides client TCP sockets; `OPEN_TCP` resolves DNS and blocks until connected (about 18 s for an unreachable host); `READ_SOCKET` and `WRITE_SOCKET` exchange blocks. One UCI command can be in flight at a time. | Use them; do not implement TCP/IP on the C64. Open sockets behind a progress screen. Use a non-blocking command scheduler. |
| UCI read semantics | On C64U 1.2.1, `READ_SOCKET` on an empty socket waits about 40 ms before returning `02,NO DATA`; newer firmware may return immediately. Requests above 512 bytes may be split by older firmware. | Push the READ command, poll its status from the main loop, and never busy-wait or block a video frame. Request at most 512 bytes per read. |
| UCI entropy | `GET_RANDOM` (`$03 $20`) returns 1–512 hardware-random bytes from the ESP32 Wi-Fi module when Wi-Fi is enabled and the module firmware is new enough. | Seed an HMAC-DRBG from 512 bytes at session start. Fall back only with an explicit weak-entropy warning. |
| UCI file I/O | UCI DOS targets provide file open/read/write/seek/delete/rename; `/Temp` is volatile; USB writes have sector-boundary quirks. | Store profiles and `known_hosts` under a dedicated directory, write small records, and verify by read-back. |
| REU | C64U offers up to 16 MB of REU. UCI registers `$DF1C–$DF1F` overlap the REU register mirror, so the two must be addressed deliberately. | Use REU banks for overlays and ring buffers; keep UCI and REU access routines separate. |
| Video | Standard hires bitmap mode: 320×200; 8000-byte bitmap; 1000-byte screen matrix of 8×8 color cells. Each screen byte holds foreground in the high nibble and background in the low nibble. Color RAM is ignored. | One bitmap supports two terminal profiles: full-color 40×25 with 8×8 glyphs, or monochrome 80×25 with 4×8 glyphs. |
| Keyboard | No Ctrl, Tab, Escape, or PC-style function keys. The C64 has `RUN/STOP`, `C=`, cursor keys, `INST/DEL`, `HOME/CLR`, and `RESTORE`. | Own the keyboard scan and map C64 chords to the missing terminal keys. |
| Fonts | The stock character ROM is PETSCII, not ASCII with lowercase and box-drawing. | Load custom fonts into bitmap memory: 8×8 for full-color 40, 4×8 for monochrome 80. |

References for the measured facts are in the [References](#references) section.

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────────┐
│ Local UI: home, connection form, progress, host-key prompt, │
│ password prompt, local menu, scrollback, help               │
├─────────────────────────────────────────────────────────────┤
│ Terminal engine: VT/ANSI parser, cell grid, scrollback      │
├─────────────────────────────────────────────────────────────┤
│ SSH session/channel: auth, session open, pty-req, shell,    │
│ channel data, window updates, EOF/close/exit                │
├─────────────────────────────────────────────────────────────┤
│ SSH transport: packet codec, KEX, rekey, strict KEX,        │
│ sequence numbers, disconnect handling                       │
├─────────────────────────────────────────────────────────────┤
│ Crypto: X25519, P-256 verify, ChaCha20-Poly1305, SHA-256,   │
│ HMAC-DRBG                                                   │
├───────────────────────┬─────────────────────────────────────┤
│ Platform services     │ VIC renderer                        │
│ UCI socket scheduler  │ 40×25 color / 80×25 mono bitmap     │
│ UCI DOS / REU / RNG   │ cursor, attributes, dirty cells     │
│ timers, keyboard, IRQ │ vblank commit                       │
└───────────────────────┴─────────────────────────────────────┘
```

### Design principles

- **State machines, not blocking calls.** UCI socket operations, SSH packet parsing, authentication, and terminal processing are polled from one main loop. Only the unavoidable crypto calls (X25519, ECDSA verify) and `OPEN_TCP` block, and those happen on dedicated progress screens.
- **Networking only through a small ABI.** Mirror the proven `c64-https` split: `net_open`, `net_read_async`, `net_write`, `net_close`, `net_poll`. This keeps a VICE test backend and a hardware UCI backend interchangeable.
- **Crypto is an overlay.** The handshake crypto — X25519, P-256 verify, SHA-256, DRBG — is loaded into a fixed main-RAM window from the REU only while connecting or rekeying. The session keeps only the ChaCha20-Poly1305 code resident.
- **The terminal does not know about SSH.** The parser consumes bytes and produces cells; the renderer consumes cells. Either can be tested in isolation on VICE.
- **No host bridge.** A PC-side proxy would be easier but would not be an SSH client on the C64. The test harness may use a PC as a server or packet oracle; that is a test tool, not a runtime dependency.

### Main-loop cadence

1. Poll the UCI pending command.
2. Drain the SSH input ring enough to keep the terminal fed.
3. Process terminal data and mark dirty cells.
4. If a UCI read is not pending, start one; otherwise send queued output when the command slot frees.
5. Scan the keyboard and enqueue input.
6. Commit dirty cells to the bitmap during vertical blank.
7. Advance the 50/60 Hz frame clock, cursor blink, and elapsed-time counter.

At 64 MHz there is ample CPU for this loop. The expensive operations are isolated, measured, and bounded.

---

## 3. SSH protocol profile

### 3.1 Algorithms

| Purpose | Offered / accepted | Implementation |
|---|---|---|
| Key exchange | `curve25519-sha256`, `curve25519-sha256@libssh.org` | `c64-x25519`, on-chip-multiply profile, constant-time scalar multiplication |
| Server host key | `ecdsa-sha2-nistp256` | `c64-nist-curves`, `ecdsa_verify_256`, on-chip-multiply profile |
| Cipher, both directions | `chacha20-poly1305@openssh.com` | `c64-ChaCha20-Poly1305`; streaming wrapper for large packets |
| MAC | `hmac-sha2-256` in the name-list only | Ignored for the AEAD cipher; no HMAC data path needed |
| Compression | `none` | No zlib in V1 |
| Extensions | `ext-info-c`; `kex-strict-c-v00@openssh.com` | Parse/ignore ext-info; enforce strict KEX when acknowledged |
| User auth | `publickey` (`ecdsa-sha2-nistp256`), `none` probe, then `password` or `keyboard-interactive` | Public-key auth implemented (RFC 6979, low-S); password/keyboard-interactive still to implement |
| Session | `session` channel, `pty-req` (40×25 or 80×25, `TERM=xterm`), `shell` | No exec, subsystem, X11, or forwarding |

This profile is deliberately narrow. Every algorithm has an optimized C64 implementation already measured on C64 Ultimate hardware. A server that offers none of these gets a clear, actionable error rather than a silent failure.

**Why not ECDH P-256 for key exchange?** The optimized P-256 library does not claim constant-time scalar multiplication and says its scalars must be public. X25519 is the constant-time choice for the ephemeral secret. P-256 is used only for public signature verification. A future V1.1 can add Ed25519 and RSA-SHA2 host keys for broader server coverage.

### 3.2 Key exchange and host-key verification

- Send `SSH-2.0-C64U_SSH_0.4.9\r\n`; tolerate pre-banner lines from the server.
- Send and receive `SSH_MSG_KEXINIT` with a DRBG cookie. `first_kex_packet_follows` is false.
- `curve25519-sha256`:
  - Generate an ephemeral X25519 key pair; send `Q_C` as a 32-byte SSH string.
  - Receive `Q_S`, compute the shared secret.
  - Convert the 32-byte little-endian X25519 output to an unsigned big-endian integer and encode it as an SSH `mpint` for `K`.
  - Compute `H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)`.
- Host key:
  - Parse `K_S` as `string "ecdsa-sha2-nistp256"`, `string "nistp256"`, `string Q` where `Q = 0x04 || X || Y`.
  - Parse the signature blob as `string "ecdsa-sha2-nistp256"`, then a nested string containing `mpint r` and `mpint s`.
  - Verify the ECDSA signature over `SHA-256(H)` using the host key. Reject malformed lengths, negative/oversized mpints, zero values, and wrong algorithm names.
- If strict KEX was acknowledged, reset both sequence numbers to zero after `NEWKEYS`.
- The first exchange hash becomes the session identifier and stays fixed across rekeys.
- Derive keys with RFC 4253's `HASH(K || H || letter || session_id)` expansion for letters A–F. For `chacha20-poly1305@openssh.com`, derive 64 bytes per direction.

### 3.3 `chacha20-poly1305@openssh.com` packet format

Implement the OpenSSH variant exactly; it is not RFC 8439 AEAD.

- 64-byte key material per direction:
  - **First 32 bytes:** payload key; encrypts the packet body and generates the Poly1305 key.
  - **Second 32 bytes:** header key; encrypts only the 4-byte packet length.
- Nonce: the 64-bit SSH packet sequence number encoded big-endian in the last 8 bytes of a 12-byte nonce (`00 00 00 00 || be64(seq)`).
- Sender:
  1. `packet_length = 1 + payload_len + padding_len`, with at least 4 bytes of random padding and `4 + packet_length` a multiple of 8.
  2. Encrypt `packet_length` with the header key at block counter 0.
  3. Encrypt `padding_length || payload || padding` with the payload key starting at block counter 1.
  4. Compute the Poly1305 key from the payload key at counter 0.
  5. Tag `encrypted_length || encrypted_body`; append the 16-byte tag.
- Receiver:
  1. Read 4 bytes; decrypt the length with the header key.
  2. Reject lengths outside the SSH maximum (`packet_length` must be at least 16 and the total must not exceed 35,000 bytes). Never allocate or read based on an unauthenticated length beyond the cap.
  3. Read `packet_length + 16` bytes.
  4. Verify the tag over the encrypted length and body **before** using the payload.
  5. Decrypt the body.
- Sequence numbers increment once per packet, are independent per direction, and do not reset at rekey (except under strict-KEX initial NEWKEYS).
- Maximum packet size supports 32,768-byte payloads as required by RFC 4253. Because a 32 KB packet does not fit in main RAM, implement **streaming AEAD**:
  - Receive ciphertext into an REU ring.
  - Process 512-byte chunks through Poly1305 and ChaCha20, storing plaintext into a separate REU area.
  - Verify the tag at the end; only then expose the plaintext to the message parser.

The Poly1305 and ChaCha state are simple to carry across chunks: keep the running Poly1305 accumulator and the next ChaCha block/counter; the existing primitives provide the block operations.

### 3.4 Authentication

- Request `ssh-userauth`; expect `SSH_MSG_SERVICE_ACCEPT`.
- Try `none` first to obtain the server's list of methods.
- **Public key (implemented in `src/ssh_pubkey.s`):**
  - Algorithm `ecdsa-sha2-nistp256` with a P-256 user key; the private scalar
    `d` lives in a 32-byte unlocked key file (big-endian) managed by the UI.
  - Derive the public key blob `string "ecdsa-sha2-nistp256" || string "nistp256" ||
    string 0x04||Qx||Qy` from `Q = d·G`.
  - Send `SSH_MSG_USERAUTH_REQUEST` with `publickey`, boolean TRUE, the
    algorithm name, the public-key blob, and `string(sig_blob)`. The signed data
    is `string(session_id) || request-prefix` (everything up to but not including
    the signature).
  - Sign `SHA-256(session_id || request-prefix)` with deterministic RFC 6979
    nonces (HMAC-SHA256) and low-S normalization; the signature blob is
    `string "ecdsa-sha2-nistp256" || string(mpint r || mpint s)`.
  - Reject invalid keys (`d = 0` or `d >= n`) before signing; wipe the DRBG,
    scalar copies, HMAC key block, and the nist-curves `cm_k` scratch after use.
  - **Caveat:** c64-nist-curves' scalar multiplies are documented as
    non-constant-time and intended for public scalars. Using them for `d·G` and
    the signing nonce `k·G` is a pragmatic trade-off for this hobby client and
    is not side-channel hardened.
  - Verified test vectors and protocol field checks are in
    [docs/CRYPTO-KEX-AUTH.md](docs/CRYPTO-KEX-AUTH.md).
- **Password:** send `SSH_MSG_USERAUTH_REQUEST` with `password` and `FALSE`; handle `SSH_MSG_USERAUTH_PASSWD_CHANGEREQ` if the server asks for a new password.
- **Keyboard-interactive:** send `keyboard-interactive` with empty submethods; parse `SSH_MSG_USERAUTH_INFO_REQUEST` (name, instruction, prompt count, prompt text, echo flags); display prompts and send `SSH_MSG_USERAUTH_INFO_RESPONSE`. Support multiple prompts for simple two-factor flows; cap prompt count and text length.
- Show `SSH_MSG_USERAUTH_BANNER` text on the progress screen.
- Limit displayed failures; do not store passwords. Clear password buffers after use.

### 3.5 Session channel

- `SSH_MSG_CHANNEL_OPEN "session"` with sender channel 0, initial window **65,536**, maximum packet **32,768**.
- On confirmation, send:
  - `pty-req`: `TERM=xterm` (configurable to `ansi`), columns 80 / rows 25 for the monochrome profile or 40 / 25 for the full-color profile, pixel width 320, pixel height 200, empty terminal modes.
  - optionally `env` for `LANG=C` (if accepted, apps use DEC line drawing; if rejected, the UTF-8 decoder and glyph mapping handle common Unicode).
  - `shell` with `want_reply = true`.
- Handle:
  - `CHANNEL_DATA` → terminal input ring.
  - `CHANNEL_WINDOW_ADJUST` → remote window accounting.
  - `CHANNEL_EOF` and `CHANNEL_CLOSE` → clean shutdown.
  - `CHANNEL_REQUEST` with `exit-status` / `exit-signal` → show exit result.
  - `CHANNEL_EXTENDED_DATA` → display stderr text on the terminal.
- Send `CHANNEL_WINDOW_ADJUST` when the consumed window passes half the advertised size.
- Queue keystrokes locally when the server's remote window is exhausted.

### 3.6 Rekey and strict KEX

- Respond to a server `SSH_MSG_KEXINIT` at any time after the initial session is established; rekey while preserving channels and the session identifier.
- Initiate a rekey before 1 GB transferred or 1 hour, whichever comes first, and never reuse a key/nonce pair.
- Prefer strict KEX. If the server does not include `kex-strict-s-v00@openssh.com`, show a one-time warning and allow the user to continue or abort. Strict mode:
  - forbids non-KEX messages before initial `NEWKEYS`,
  - resets sequence numbers after `NEWKEYS`,
  - rejects the extra KEX packet if the server's guess is wrong.

### 3.7 Messages to handle explicitly

`SSH_MSG_DISCONNECT`, `IGNORE`, `DEBUG`, `UNIMPLEMENTED`, `EXT_INFO`, `GLOBAL_REQUEST` (reply with failure), `REQUEST_FAILURE`, `CHANNEL_REQUEST`, and unexpected message types. Any unauthenticated or malformed length is a disconnect, not a buffer overrun.

---

## 4. Crypto and performance budget

Measured/derived from the current C64 crypto libraries and C64 Ultimate measurements:

| Operation | Cost at 64 MHz | Notes |
|---|---:|---|
| X25519 scalar multiplication, on-chip profile | ≈ 7.0 s | 449.6 M cycles at 1 MHz-equivalent; scales with clock when REU DMA is removed |
| X25519 handshake (keygen + shared secret) | ≈ 14 s | Two scalar multiplications |
| ECDSA P-256 verify, on-chip profile | ≈ 11.8 s | Measured on C64 Ultimate at 64 MHz; conservative baseline for current library |
| SHA-256 | ≪ 1 s per handshake | ~326 k cycles per 64-byte block at 1 MHz; negligible after turbo scaling |
| ChaCha20-Poly1305, 1 KB | tens of ms | Compact profile measured at ~78 ms/KB at 64 MHz; throughput profile is faster but larger |
| UCI empty socket read | ≈ 40 ms | C64U 1.2.1 behavior; hide it with the async scheduler |
| UCI socket bulk copy | up to tens of KiB/s | UCI register copy is the bottleneck, not Ethernet |
| P-256 comb precompute (`ec_precompute_256`, on-chip) | ≈ 32 s at 64 MHz | 2,061 M cycles; only on a cold/invalid cache, builds 16 KB in REU bank 2; valid cached tables skip this call |
| ECDSA P-256 signing (per signature) | ≈ one fixed-base scalar mul + DRBG + mod-n inverse | Used once for the public-key USERAUTH_REQUEST |

**Handshake budget (64 MHz):** X25519 14 s + ECDSA verify 12 s + SHA/DRBG/transport 1–3 s + UCI/DNS/TCP 1–3 s (LAN) ≈ **28–32 s**, with a 60-second acceptance ceiling. Public-internet DNS and TCP setup can add time. This fits inside OpenSSH's default 120-second grace period.

**Session budget:** terminal traffic is small (often tens to hundreds of bytes per update). A 2 KB/s sustained target is conservative; 8–12 KB/s bursts are realistic with the faster AEAD profile. Input latency is dominated by the 40 ms empty-read wait and is acceptable if reads are scheduled asynchronously.

**Hard rule:** no 1 MHz fallback. Detect turbo at boot; if unavailable, show setup instructions and stop. 48 MHz may be allowed with a warning and a slower-handshake notice; 64 MHz is the supported configuration.

---

## 5. Memory, storage, and overlay plan

The client owns the machine: BASIC and KERNAL are banked out, I/O stays visible, and the program provides its own IRQ, keyboard scan, and timing.

### 5.1 Main RAM

| Range | Use |
|---|---|
| `$0000–$00FF` | Zero page: time-shared UI, terminal, network, and crypto variables; each module documents its claim |
| `$0100–$01FF` | 6502 stack |
| `$0200–$03FF` | UCI command/status buffers, small scratch, keyboard state |
| `$0400–$07FF` | VIC screen matrix: 1000 bytes, high nibble foreground / low nibble background |
| `$0801–$1FFF` | Resident code/data: boot, UI, renderer, keyboard, timing (~6 KB) |
| `$2000–$3FFF` | VIC bitmap: 8000 bytes of 8×8 glyph pixels |
| `$4000–$7FFF` | Overlay window (16 KB): handshake crypto overlay, or session transport/ChaCha overlay |
| `$8000–$9FFF` | Resident code/data under BASIC ROM (~8 KB) |
| `$A000–$BFFF` | Scratch/data under BASIC ROM (~8 KB), not visible to VIC |
| `$C000–$C7FF` | 256-glyph 8×8 font (2 KB) |
| `$C800–$CFFF` | Resident code/data (~2 KB) |
| `$D000–$DFFF` | I/O: VIC, CIA, REU (`$DF00–$DF0A`), UCI (`$DF1C–$DF1F`) |
| `$E000–$FFFF` | Resident code/data and vectors with KERNAL banked out (~8 KB) |

The exact split will move during implementation; the constraints are fixed: the bitmap occupies `$2000–$3FFF`, the screen matrix occupies `$0400–$07FF`, and the overlay window must be contiguous.

### 5.2 REU

The C64U's **RAM Expansion Unit is disabled by default** (*Memory & ROMs* →
*RAM Expansion Unit*; default REU Size 2 MB). As implemented, the client only
uses **REU bank 2 offset `$0000`–`$3FFF`** (16 KB) for the P-256 Lim-Lee comb
table (`ec_precompute_256`), `$4000`–`$402F` for its versioned SHA-256 cache
header, and `$7FFC`–`$7FFF` for probe scratch. Any REU size of 256 KB or more
is enough (the 2 MB default is fine); `src/hwcheck.s` probes that bank before
connecting, and `src/reu_cache.s` rebuilds unless the complete table digest
and all format/library-version metadata match.
The plan below assumes a 16 MB REU for future overlays/scrollback (512 KB
may be enough for a reduced build):

| Region | Size | Use |
|---|---:|---|
| Overlay image | 64–128 KB | Handshake crypto, session overlay, UI/test overlays |
| Network input ring | 128 KB | Raw UCI socket bytes waiting for transport decoding |
| Packet plaintext ring | 128 KB | Authenticated plaintext waiting for SSH message parsing |
| Scrollback | 128–256 KB | Cell records for 500–1000 off-screen lines |
| Session state / keys | small | Ephemeral keys, host-key records, profile cache |
| Spare | rest | Future public-key auth, larger scrollback, second session |

Overlays are copied from the REU into `$4000–$7FFF` with REU DMA when the state machine changes phase. The loader reads the payload file into the REU at startup.

### 5.3 Packaging

Ship a small file set in one folder, e.g. `/USB1/C64SSH/`:

- `C64SSH.PRG` — small bootstrap that checks the environment, loads `C64SSH.BIN` into the REU, and transfers control.
- `C64SSH.BIN` — resident code plus all overlays and the font.
- `C64SSH.CFG` — sidecar configuration picked up by the Ultimate file browser:
  - `[C64 and Cartridge Settings]`: `Command Interface=Enabled`, `RAM Expansion Unit=Enabled`, `REU Size=16 MB`
  - `[U64 Specific Settings]`: `Turbo Control=C64U Turbo Registers`, `CPU Speed=64`
- `README` and optional `KNOWNHOS`/`PROFILES` files created on first use.

The sidecar is an optimization, not the only path: if the user launches the PRG some other way, the bootstrap detects missing UCI/turbo/REU and prints the exact menu settings.

---

## 6. Display profiles: full-color 40×25 and monochrome 80×25

### 6.1 Why bitmap mode is the right mode

In standard hires bitmap mode (`$D011` bit 5 = 1, `$D016` bit 4 = 0):

- The screen is 320×200 = 40 columns × 25 rows of 8×8 cells.
- The 8000-byte bitmap holds one bit per pixel in cell-major order: cell `(col,row)` starts at `row*320 + col*8`, with 8 consecutive bytes for the 8 pixel rows.
- The 1000-byte screen matrix holds **two colors per cell**:
  - bits 7–4: foreground color for bitmap bits that are 1,
  - bits 3–0: background color for bitmap bits that are 0.
- Color RAM is ignored in this mode.

That is exactly a terminal cell: glyph bitmap + 4-bit foreground + 4-bit background. All 16×16 color combinations are available per cell with no raster tricks.

For 80 columns, the same 320×200 bitmap is divided into 80×25 cells of **4×8 pixels**. Each 8×8 VIC color cell then holds two adjacent characters. In the monochrome profile both characters use the same screen-wide foreground/background pair, so there is no color clash; per-character reverse is still exact by inverting the glyph bits of that character's 4-pixel half.

| Profile | Grid | Glyph | Color model | PTY size |
|---|---|---|---|---|
| **Full-color 40** | 40×25 | 8×8 | 16 foreground × 16 background per character | 40×25 |
| **Monochrome 80** | 80×25 | 4×8 | One foreground/background pair for the screen; reverse/bold/underline per character | 80×25 |

### 6.2 VIC setup

- VIC bank 0: bitmap at `$2000–$3FFF`, screen matrix at `$0400–$07FF`.
- `$D018 = $18` (screen at `$0400`, bitmap at `$2000`).
- `$D011 = $3B` (bitmap mode, display enabled, 25 rows, fine Y scroll 3).
- `$D016 = $08` (40 columns, hires, X scroll 0).
- `$DD00` low bits select VIC bank 0; preserve the serial-bus bits.
- Set `$D031` bit 7 to remove badline/sprite stalls while in turbo mode. The VIC still fetches bitmap and color data; verify actual CPU availability in the M0 spike.
- Use X and Y scroll 0; no sprites, no FLI, no raster splits.

**Update strategy:** commit dirty cells during vertical blank. **M0 measurement:** the unoptimised full-card renderer in `src/m0_video.s` takes 444,785 cycles for 40×25 (≈6.9 ms at 64 MHz) and 1,701,950 cycles for 80×25 (≈26.6 ms at 64 MHz), so a 40-column full repaint fits a PAL frame but a full 80-column repaint does not (PAL frame = 20 ms). M0 blanks the display during mode switches; the production renderer must commit incremental dirty cells rather than repaint the full 9 KB, and the M5 80-column path should be optimised/measured before relying on vblank-only updates. If the vblank budget is tight on NTSC, use a double buffer in VIC bank 2 (`$8400` screen, `$A000` bitmap) so `$D018` stays `$18`, and flip `$DD00` at vblank.

### 6.3 Font and attributes

- Two custom fonts, both 256 glyphs (generated by `tools/make_fonts.py`; see [docs/M0.md](docs/M0.md) and `tools/fonts/README.md`):
  - **8×8 font (2 KB)** for the full-color 40 profile,
  - **4×8 font (1 KB)** for the monochrome 80 profile, with roughly 3 usable pixels plus a 1-pixel inter-character gap.
  - M0 covers printable ASCII, DEC Special Graphics/box drawing, and Latin-1 in the 256-slot map. Block elements, arrows, and bullets (needed by some TUIs) still need an extended mapping in M5, since the 256 slots are currently full; the 4×8 font is designed specifically for legibility at one pixel per 4-pixel cell.
- Attributes are stored per cell in the terminal model and resolved at render time:
  - **bold:** thicken the glyph (OR with a shifted copy); in full-color mode also brighten the foreground,
  - **dim:** full-color mode maps to a darker color; monochrome ignores it (or uses the theme's dim color if a second shade is available),
  - **underline:** set the bottom row of the glyph,
  - **reverse:** full-color mode swaps cell foreground/background; monochrome inverts the 4-pixel glyph half, preserving the theme colors,
  - **blink:** ignored for text; used only for the cursor,
  - **italic:** ignored (or slant in a later font).
- Cursor: block or underline, blinking at ~1 Hz. In full-color mode it inverts cell colors; in monochrome it inverts or overlays the character half. Hiding the cursor is supported.
- No hardware cursor or KERNAL editor is used; the renderer draws the cursor into the bitmap.

### 6.4 ANSI color mapping (full-color profile)

In the monochrome 80 profile, color SGR sequences are parsed and discarded; all text uses the selected monochrome theme (green, amber, white, or light gray on black, for example). Reverse, bold, and underline still apply.

In the full-color 40 profile:

- ANSI 30–37 / 90–97 → the 16 C64 palette indices through a fixed lookup table.
- ANSI 40–47 / 100–107 → background indices through the same table.
- `38;5;n` / `48;5;n`: 0–15 direct; 16–231 map the 6×6×6 cube to the nearest C64 palette entry; 232–255 map to the nearest C64 gray/black/white.
- `38;2;r;g;b` / `48;2;r;g;b`: nearest C64 color by weighted RGB distance against the canonical C64 palette. Precompute a 256-entry table for the 256-color cube at boot; truecolor is computed per change and cached.
- Default foreground/background are user-selectable themes: black/light-gray, classic C64 blue/light-gray, or a high-contrast monochrome theme.
- SGR attributes reset with `0`; `22` restores normal intensity; `24` clears underline; `27` clears reverse.

### 6.5 Monochrome 80×25 profile (soft-80)

The SSH stack and terminal model are width-agnostic. The 80-column profile is a renderer/font variant, not a protocol or crypto change.

- **Geometry:** 80 columns × 4 pixels = 320 pixels; 25 rows × 8 pixels = 200 pixels. Use the dedicated 4×8 font (roughly 3 usable pixels plus a 1-pixel gap). 80×32 with a 4×6 font is possible but less legible and is not the target.
- **Monochrome only:** the screen matrix is filled with one foreground/background pair for the whole screen. ANSI foreground/background colors are ignored in this profile. The renderer never needs per-character or per-pair color selection, so there is no color clash between adjacent characters.
- **Attributes:** bold thickens the glyph; underline sets the bottom row; reverse inverts the glyph bits in that character's 4-pixel half, which is exact because the theme colors are global; blink/italic are ignored. Cursor is a 4-pixel block or underline, inverted, with blink.
- **Themes:** green-on-black, amber-on-black, white-on-black, or light-gray-on-black. Theme selection is per profile. The amber option is implemented in the M0 video card: it redefines C64 colour 7 to RGB `FF B0 00` via UCI Control `SET_PALETTE_COLOR` (`$04 $53`), saves the original RGB at boot with `GET_PALETTE` (`$04 $51`), and restores it when leaving amber; without UCI palette support it falls back to the stock `$70` yellow.
- **Memory:** the bitmap and screen matrix are unchanged (8 KB + 1 KB). The 80×25 cell buffer is 8 KB per screen (16 KB for normal + alternate), double the 40-column buffer. Scrollback is stored by line and width in the REU; 80-column scrollback roughly doubles. Full repaint is still 9 KB and is committed during vblank at 64 MHz.
- **PTY:** the session must start with `pty-req` columns = 80, rows = 25. Changing width mid-session requires an SSH `window-change` request and a renderer switch; V1 makes the display profile a per-connection/profile setting and reconnects to change it.
- **UI:** keep the local UI at 40×25 with the 8×8 full-color font for readability, and switch the terminal viewport to 80×25 with the 4×8 monochrome font. Both use the same VIC bitmap mode and renderer API; only font, color policy, and column/row geometry change.

**Hardware-assisted improvements for monochrome 80:**

- **64 MHz turbo + `$D031` bit 7:** makes a full 9 KB repaint fit comfortably in vertical blank, makes scrolling fast, and removes badline/sprite CPU stalls while the bitmap display is active. This is what allows tear-free 80-column updates at 50/60 Hz.
- **REU (16 MB):** holds scrollback, 80-column cell buffers, glyph/attribute caches, and off-screen render data. VIC cannot display directly from REU, so the visible bitmap stays in main RAM; REU DMA can move changed rows or glyph data from REU storage without a CPU copy loop. At 64 MHz a CPU copy is also fast, so benchmark both.
- **HDMI 1080p + palette:** HDMI gives crisp integer-scaled pixels for the 4×8 font. Use the `Palette Definition` setting (or UCI palette commands on firmware that supports them) to define a high-contrast green, amber, or white-on-black monochrome theme; disable scanlines for maximum legibility.
- **VIC double buffer:** use VIC bank 0 for one bitmap and VIC bank 2 for the other, then flip banks at vblank. This hides scrolling and full-screen redraws and makes 80-column output feel smoother.
- **Geometry choice:** 80×25 with 8-pixel rows is the readable target. 80×32 with a 4×6 font fits the bitmap but is noticeably harder to read; treat it as an optional experiment.

**What the hardware cannot do for 80 columns:** the VIC-II color cell is still 8 pixels wide, so turbo, REU, and extra RAM cannot give two adjacent 4-pixel characters independent 16-color attributes. That limit is in the VIC display path, not the CPU or memory.

**Experimental full-color 80 using Upic:** full Upic can display 384×256 with 16 colors per pixel at 64 MHz (PAL only), which could render 80×25 or 80×32 text in color. But the CPU is busy racing the beam for almost the whole frame (measured free budget about 17.7% for 256 rows), interrupts and DMA stalls inside the picture glitch it, and the 48 KB buffer does not fit a second copy in main RAM. It is unsuitable for a live SSH loop; it could only be a special static/banner mode that pauses the session. Upic Lite (live 320×256, CPU at roughly 1/6 speed) offers at most 4 colors at 320 pixels and depends on firmware 3.15+, which is not yet reliable on C64 Ultimate 1.2.1. A true native 80-column color text mode would require a new FPGA/firmware video mode, which the C64U does not currently expose.

**Bottom line:** the C64U hardware can make monochrome 80 columns fast, smooth, and crisp, but it cannot give the stock VIC-II per-character 16-color attributes at 80 columns. Full-color 80 remains an Upic/future-firmware experiment; the shipping plan keeps monochrome 80 and full-color 40 as the two supported profiles.

**Recommendation:** support both as first-class profiles, selectable per connection:

| Profile | Geometry | Font | Color | Best for |
|---|---|---|---|---|
| **Monochrome 80** | 80×25 | 4×8 | One fg/bg theme; exact per-character reverse | Standard Unix tools, editors, logs, compatibility |
| **Full-color 40** | 40×25 | 8×8 | 16 fg × 16 bg per character | Readability, colorful TUIs, local UI |

Suggested terminal default: **80×25 monochrome**, because standard Unix tools assume 80 columns. **40×25 full color** remains one menu choice away and is also the local UI mode. The SSH and terminal milestones do not change; only the font, renderer path, cell-buffer sizing, and `pty-req` width do.

---

## 7. Terminal emulation scope

Implement a VT100/VT220/xterm subset sufficient for shell work, `vim`, `less`, `man`, `nano`, `htop`, `tmux`, and `mc`.

### Required controls

- C0: BEL, BS, HT, LF, VT, FF, CR, SO/SI.
- ESC: 7/8 save/restore cursor, D (index), E (next line), M (reverse index), c (reset), `(`/`)` charset designation, `#8` optional alignment test.
- CSI:
  - cursor movement: CUU/CUD/CUF/CUB, CUP/HVP, CHA/VPA, CNL/CPL, HPA;
  - erase: ED (0/1/2), EL (0/1/2), ECH;
  - insert/delete: ICH, DCH, IL, DL;   (IL/DL: implemented in v0.4.13)
  - scrolling: SU, SD, DECSTBM scroll regions;
  - SGR: 0, 1, 2, 4, 7, 22, 24, 27, 30–37, 39, 40–47, 49, 90–97, 100–107, 38;5, 48;5, 38;2, 48;2;
  - mode set/reset: cursor visibility `?25`, alternate screen `?1049`/`?47`, autowrap `?7`, origin mode `?6`;
  - device status: DSR `6n` (cursor position report) and device attributes `c`;
  - tab controls: HTS `H`, TBC `g`.
- OSC: consume title/icon strings and terminate on BEL or ST; optionally show a shortened title in the local menu.
- DEC Special Graphics: map line-drawing characters to font glyphs.
- UTF-8 decoder: map Latin-1, box drawing, block elements, arrows, and bullets; map unsupported code points to a visible fallback glyph.

### Explicitly out of scope for V1

Mouse reporting, bracketed paste, sixel, Kitty graphics, true double-width/combined characters, exact 24-bit color, full-color 80-column output, and dynamic terminal resizing. Apps that request these should still run; their unsupported features are ignored.

### Screen model

- Grid is **40×25** (full-color profile) or **80×25** (monochrome profile); 4 bytes per cell: glyph index, foreground, background, attribute bits. The monochrome renderer ignores the color fields except for theme selection.
- Two full buffers: normal screen and alternate screen — 4 KB each at 40 columns, 8 KB each at 80 columns.
- Scrollback ring in REU: 500–1000 lines at the selected width, stored as compact cell records; render a page into the active 25-row view.
- Parser state: ground, escape, CSI (parameter bytes, intermediate bytes, final byte), OSC, charset, UTF-8. Fixed-size buffers; overflow discards the sequence and returns to ground, never overruns.
- Terminal responses (DSR, DA) go into the SSH input queue, not directly to the socket.

### TERM choice

- Default `TERM=xterm`; optional `TERM=ansi` fallback for very old systems.
- Provide two terminfo sources in the repository for users who can install them on the server:
  - `c64u-40col`: 40 columns, 25 lines, 16 colors, alternate screen, scroll regions, no mouse.
  - `c64u-80mono`: 80 columns, 25 lines, no color, alternate screen, scroll regions, no mouse.
- `TERM=xterm` remains the safe default because it exists on every server; the custom entries are optional precision improvements.
- Optionally send an `env` request for `LANG=C`; if accepted, many applications use DEC line drawing instead of UTF-8, which maps cleanly to the font.

---

## 8. Input, UI, and persistence

### 8.1 Keyboard mapping

The client scans the C64 keyboard matrix directly; Shift, `C=`, and key chords are decoded in software.

| C64 key | Sends |
|---|---|
| Printable keys | ASCII/PETSCII converted to terminal input |
| Return | CR (`0x0D`) |
| `INST/DEL` | Backspace (`0x7F`) |
| Shift + `INST/DEL` | Insert (`ESC[2~`) |
| Cursor keys | `ESC[A/B/C/D` |
| `HOME` | Home (`ESC[H`) |
| Shift + `HOME` | Ctrl+L (clear/refresh) |
| `RUN/STOP` | Escape (`0x1B`) |
| `C=` + letter | Ctrl + letter (`C=+C` = Ctrl+C, `C=+D`, `C=+Z`, …) |
| `C=` + digit 1–8 | F1–F8 |
| Shift + `C=` + digit 1–8 | F9–F12 |
| `C=` + `I` | Tab (Ctrl+I); Shift + `C=` + `I` = Shift+Tab (`ESC[Z`) |
| Shift + Up/Down | Page Up / Page Down |
| `C=` + `RUN/STOP` | Disconnect from the session (implemented; returns to the result screen) |
| `C=` + `SHIFT` + CRSR down | Scrollback view: open (lines above live) / page back |
| `C=` + CRSR down | Scrollback view: page forward, leave from the newest page; opens the view from live; `RUN/STOP` leaves the view |
| `RESTORE` | Local SSH menu (NMI) |

`C=` is thus the terminal modifier; it is not sent as a character. Key repeat is implemented for arrows, Backspace, Delete, and page keys, with a configurable initial delay.

### 8.2 Screen flow

1. **Boot/check** — detect C64U, UCI, turbo, REU, and entropy availability. Show pass/fail rows and exact setup instructions for failures.
2. **Home** — profiles, New Connection, Settings/Theme, Key Help, About/Quit.
3. **Connection form** — Host, Port (default 22), Username, Auth method, Display profile (**80×25 monochrome** or **40×25 full color**), TERM, Save Profile. Accept `user@host:port` as a convenience parser.
4. **Handshake progress** — stage name, elapsed seconds, cancel hint. Stages: TCP/DNS, key exchange, host-key verify, authentication, shell.
5. **Host-key prompt** — host:port, key type, `SHA256:<base64>` fingerprint, `Accept / Reject`. On mismatch: loud warning and default Reject.
6. **Password / keyboard-interactive prompts** — masked input; echo per server flag; banner text above.
7. **Terminal** — 80×25 monochrome or 40×25 full-color session, according to the profile; local menu on demand.
8. **Scrollback** — page through history; return to live screen.
9. **Disconnect** — send EOF/close/disconnect, show exit status and reason, return to Home.

### 8.3 Profiles and known hosts

- Directory: `/USB1/C64SSH/` (fall back to the current Ultimate volume if the path does not exist; list volumes with UCI DOS).
- `PROFILES`: fixed records with host, port, username, display profile (80 mono / 40 color), monochrome theme, TERM, last-used timestamp/serial. No passwords.
- `KNOWNHOS`: one record per host: `host:port keytype base64(public_key_blob) fingerprint`. On connect, compare the full key blob and the SHA-256 fingerprint; store only after the user accepts.
- Writes use conservative chunks (≤508 data bytes per UCI DOS write), a temporary file, read-back verification, and rename where supported. A corrupt or missing file is reported, not silently ignored.

---

## 9. Security and entropy

### Threat model

The client should protect against:

- passive network eavesdropping,
- active man-in-the-middle attacks when the host key is verified,
- truncation/prefix attacks (strict KEX),
- tampered SSH packets (AEAD tag checked before use).

It cannot protect against:

- a compromised or physically instrumented C64 Ultimate,
- a malicious server or a user who accepts a wrong host key,
- side-channel attacks on the C64 hardware,
- a weak RNG fallback if the user chooses to proceed,
- unauthenticated terminal escape sequences doing nothing worse than confusing the display (the parser must still be memory-safe).

### Randomness

1. At session start, call UCI Network `GET_RANDOM` for 512 bytes. Retry `88,ENTROPY SOURCE BUSY`; require Wi-Fi enabled and ESP32 bridge firmware V1.15+ for `00,OK`.
2. Seed HMAC-DRBG (SHA-256) and use it for the KEXINIT cookie, X25519 private scalar, transport padding, and any future keys.
3. If `87,NO ENTROPY SOURCE`:
   - explain that Wi-Fi must be enabled for the ESP32 hardware RNG;
   - offer a fallback seeded from SID noise, CIA timers, raster position, and keypress timing, but require explicit confirmation and display a persistent warning for the session.
4. Do not reuse DRBG output across sessions. Re-seed on each connection.
5. Clear password and ephemeral-key buffers after use (best effort on a machine without protected memory).

### Protocol hardening

- Require strict KEX when available; warn/refuse otherwise by default.
- Use only AEAD; no CBC, no separate MAC, no compression.
- Enforce packet-size, string-length, mpint, and prompt-count limits everywhere.
- Compare host keys/fingerprints in constant time; never trust a changed key.
- Verify the server signature over the exchange hash before sending credentials.
- Do not implement agent forwarding, port forwarding, X11, or remote environment injection beyond the optional `LANG=C` request.
- Label the implementation honestly: it is a hobby/retro-computing client built on unaudited 6502 crypto libraries, not a replacement for a modern SSH client on a security-critical host.

### Public-key authentication (implemented)

- The user key is an ECDSA P-256 key generated on a modern machine and converted to an unencrypted C64-friendly key file (or a passphrase-protected format with a clearly documented warning, to be added with the UI).
- The user-auth request is signed with RFC 6979 deterministic nonces and low-S normalization; implementation and test vectors are in `src/ssh_pubkey.s` and [docs/CRYPTO-KEX-AUTH.md](docs/CRYPTO-KEX-AUTH.md).
- c64-nist-curves' P-256 scalar multiply is documented as non-constant-time and intended for public scalars; this implementation uses it for secret scalars (`d·G`, `k·G`). The scratch copies are wiped, but the client is not side-channel hardened.
- Never silently fall back from public key to password.

---

## 10. Testing and verification

### Unit and vector tests

- SHA-256 and HMAC-DRBG: FIPS 180-4 and RFC 6979 vectors, chunk-boundary tests.
- X25519: RFC 7748 vectors, clamping, little-endian conversion, both basepoint and variable-base.
- P-256 verify: RFC 6979/RFC 6979 A.2.5 and random signatures from `cryptography`; reject tampered r/s/hash/Q.
- ChaCha20-Poly1305: RFC 8439 vectors plus OpenSSH chacha20-poly1305 test vectors; encrypt/decrypt round trips; tag-first rejection; streaming in 1-, 7-, 63-, 512-, 1024- and 32768-byte chunks.
- SSH wire encoding: uint32/string/mpint name-list, exchange hash, KDF, signature blob parsing; malformed-input rejection.

### Protocol integration

1. **Python SSH peer/oracle** using `cryptography` and the SSH message definitions:
   - deterministic server host key and ephemeral keys for repeatable tests,
   - records every packet and computes expected keys/transcripts,
   - injects bad lengths, wrong algorithms, bad signatures, bad tags, truncated packets, unexpected messages, rekey requests, and strict-KEX variants.
   - **Already automated:** `tests/test_crypto.py` runs the KEX/public-key harness under `build/emu6502` with a pure-Python oracle (T1–T8 in `docs/CRYPTO-KEX-AUTH.md`).
2. **VICE logic build**:
   - network backend replaced by a test shim that feeds recorded byte streams,
   - crypto calls stubbed with precomputed values where appropriate so the state machine can run at warp speed,
   - full terminal parser and renderer run on captured output; compare the cell grid against `pyte` or a reference model.
3. **Real OpenSSH**:
   - OpenSSH 9.x and 10.x, local and internet,
   - `ForceCommand` tests for deterministic output,
   - password and keyboard-interactive auth,
   - `RekeyLimit 1M` to force rekeying,
   - each connection profile exercised at its native PTY size (80×25 mono and 40×25 color),
   - servers configured with only Ed25519 to verify the clear error message.
4. **C64 Ultimate hardware**:
   - stock firmware 1.2.1; repeat on current firmware/development builds where available,
   - Ethernet and Wi-Fi,
   - PAL and NTSC,
   - 64 MHz and 48 MHz (if supported in the build),
   - 1-hour soak, 1 MB output, rapid typing, window exhaustion, disconnect at each stage,
   - real-reset and power-cycle persistence of the P-256 REU cache, plus
     power-cycle persistence of `KNOWNHOS` and `PROFILES` when implemented.

### Terminal differential tests

Capture real byte streams from:

- `ls --color=always`, `grep --color=always`, `dircolors`,
- `vim` (insert, visual, search, status line, alternate screen),
- `less`, `man`, `nano`,
- `htop`/`top` (colors, reverse, box drawing),
- `tmux` (status line, scroll regions, alternate screen),
- `mc` (boxes, colors, function keys).

Feed each stream to the C64 parser and to a reference terminal model; compare the **selected grid** (40×25 or 80×25) after every chunk. Run the same streams through both profiles to catch width-dependent wrap/scroll bugs. Add a random ANSI/UTF-8 fuzzer that asserts the parser always returns to ground and never writes out of bounds. Capture screenshots of both profiles to review the 4×8 monochrome font's legibility and the 40-column color output.

### Latency and throughput measurements

- Handshake stage timings on C64U at 64 MHz; compare to the 60 s acceptance ceiling.
- Per-keystroke echo latency (median and worst case).
- Sustained output from `cat` of a 1 MB text file; record KB/s and dropped window adjustments.
- UCI empty-read behavior; confirm the scheduler never blocks the render loop.
- VIC/CPU interaction in bitmap mode; confirm handshake timings are not degraded beyond budget.

### Acceptance tests

- `tests/acceptance.md` with a scripted pass/fail run on real hardware for **both display profiles**: connect, host-key prompt, login, run a deterministic command, verify terminal cells, force rekey, disconnect, reconnect with stored key, mismatch rejection. Confirm each profile requests the correct PTY size and persists its selection in `PROFILES`.
- Every failure message must name the stage and the next action (e.g., "UCI disabled — enable Command Interface in C64 and Cartridge Settings").

---

## 11. Milestones

Indicative effort for one experienced 6502 engineer working full-time. The sequence front-loads the two technical risks: UCI/turbo and the bitmap color renderer.

| Milestone | Deliverable | Exit criterion | Est. |
|---|---|---|---:|
| **M0. Feasibility spikes** | Three throwaway proofs: (a) UCI TCP + REU + 64 MHz echo/read loop; (b) display test cards for both profiles — 40×25 full-color 8×8 and 80×25 monochrome 4×8; (c) X25519 and P-256 verify timings on hardware. | (a) stable 512-byte read/write and 40 ms empty-read handling; (b) both cards render all cells correctly, 80-column glyphs are legible, and vblank updates fit; (c) handshake crypto fits the budget. | 1–2 wks |
| **M1. Platform skeleton** | Repo, cc65 build, loader, memory map, IRQ/timers, keyboard scan, bitmap UI, UCI DOS, REU DMA, test harness. | Boots, shows diagnostics, navigates a 40×25 color UI, saves/loads a small file. | 1–2 wks |
| **M2. Crypto and packet layer** | SHA-256, HMAC-DRBG, ChaCha20-Poly1305 streaming, X25519, P-256 verify; unencrypted and encrypted packet codecs. **Done so far:** SHA-256, X25519, P-256 verify, KEX/ECDH transcript, RFC 6979 signing and signed USERAUTH_REQUEST verified in emulator; ChaCha20-Poly1305 record layer and SSH packet framing remain. | All vectors pass; packet round-trips against Python oracle; malformed packets rejected. | 2–3 wks |
| **M3. KEX and host key** | Version exchange, KEXINIT, X25519 exchange, exchange hash, ECDSA verify, KDF, NEWKEYS, strict KEX, rekey. **Done so far:** KEXINIT, X25519 ECDH, H, host-key verify, KDF A–F, NEWKEYS payload, tampered-signature rejection; transport framing and rekey remain. | Completes a handshake to a test SSH server; wrong host key rejected; rekey passes. | 2–3 wks |
| **M4. Auth and session** | Service request, public-key (done), password, keyboard-interactive, session open, pty-req, shell, channel data/window/EOF/exit. | Logs in to local OpenSSH and gets a shell prompt; can type commands. | 2 wks |
| **M5. Terminal and renderer** | VT parser, width-agnostic cell model, scrollback, alt screen, SGR/color mapping, both fonts (8×8 and 4×8), full-color 40×25 renderer, monochrome 80×25 renderer, cursor. | `ls --color`, `vim`, `htop`, `tmux`, `mc` render correctly in both profiles; differential tests pass for 40×25 and 80×25. | 3–4 wks |
| **M6. UX and persistence** | Profiles, host-key TOFU, password prompts, progress, local menu, key help, `.cfg`, packaging. | A new user can install from a folder, enter host/user/password, accept a key, and use a shell. | 2 wks |
| **M7. Hardening and release** | Real-server matrix, PAL/NTSC, Ethernet/WiFi, soak, security tests, docs, release package. | All acceptance tests pass; documented limitations and setup. | 2–3 wks |

**Working V1.0** is realistically **3–4 months of focused work** including spikes; a rough end-to-end demo can exist after M4/M5 at roughly 2–3 months. V1.1 public-key auth and broader host-key support is a further 3–5 weeks.

---

## 12. Risks and mitigations

| Risk | Likelihood | Mitigation |
|---|---|---|
| Handshake exceeds server grace period | Medium | 64 MHz requirement; on-chip X25519 and P-256 profiles; measure and show progress; test against stock OpenSSH's 120 s default. |
| UCI empty-read 40 ms stalls input | High (1.2.1) | Push READ and poll asynchronously; one command in flight; prioritize queued writes between reads; measure worst-case echo. |
| Bitmap mode slows the CPU or misses vblank | Medium | M0 spike; `$D031` badline-disable bit; dirty-cell updates; fallback to double-buffered bitmap or slower text renderer. |
| 4×8 font is hard to read | Medium–High | M0 spike renders a real 80-column text sample; design a dedicated 3-pixel-wide glyph set; offer 40×25 full color as the readability fallback; test on HDMI at 1080p. |
| 80-column buffers crowd main RAM or slow scrolling | Low–Medium | 80×25 cell buffers are 8 KB per screen; keep scrollback and overlays in REU; full bitmap repaint remains 9 KB; measure in M5. |
| Only Ed25519 host key offered | Medium | Clear error in V1; add Ed25519/RSA host-key verification in V1.1; document how to enable an ECDSA host key on the server. |
| Code + crypto exceeds main RAM | Medium | Overlay window from REU; stage crypto only during handshake; keep session ChaCha-only; measure map after every milestone. |
| Wi-Fi disabled → no hardware entropy | Medium | Detect and explain; opt-in fallback with persistent warning; document Wi-Fi requirement. |
| Server algorithm mismatch | Medium | Narrow advertised list; local OpenSSH test matrix; explicit diagnostics; expand list in V1.1. |
| USB file corruption / bad writes | Low–Medium | Small writes, read-back verification, temp+rename, kept under eight-character filenames if needed. |
| Custom 6502 crypto bug | Medium | Vector tests, Python oracle, differential fuzzing, tag-first checks, no secret-dependent branches in X25519/AEAD. |
| P-256 scalar multiply is not constant-time (secret `d` / nonce `k`) | Medium (local side channel) | Documented limitation of c64-nist-curves; wipe scalar scratch and `cm_k` after use; accept for a hobby client on a standalone C64; add a constant-time path if the library provides one. |
| P-256 comb precompute delays first connect | Medium | **Implemented:** the 16 KB table persists in REU bank 2 with format/library-version metadata and a full SHA-256 check; a hit skips the ≈32 s build, while any miss shows progress and rebuilds. Validate real reset/power-cycle persistence on hardware. |
| C64 keyboard ghosting / missing keys | Medium | Direct matrix scan with debounce; documented chords; optional USB keyboard support if the firmware exposes one. |
| Library licensing or drift | Low | Pin versions; keep the crypto ABI behind thin wrappers; do not copy GPL Upic code. Note: c64-nist-curves has no LICENSE file upstream at the pinned commit — resolve with the author before redistribution (see `THIRD-PARTY-NOTICES.md`). |

### Fallback if native SSH proves too slow

The architecture still allows a **host-assisted mode** later: a small PC/Raspberry Pi proxy terminates SSH and exposes a TCP stream that the C64 renders. That is a different product with different security properties. It is not part of this plan and must not be presented as the C64 SSH client.

---

## 13. Repository and build outline

```
/src
  boot.s              BASIC stub, environment detection, loader
  main.s              event loop and state machine
  platform/           C64U detect, turbo, REU, IRQ, timer, keyboard
  net/                UCI socket ABI and scheduler, UCI DOS
  crypto/             sha2, x25519, chacha20poly1305, p256 verify, drbg
  ssh/                transport, kex, auth, channel, messages
  term/               VT parser, screen model, scrollback, color mapping
  video/              VIC bitmap setup, font renderer, cursor, vblank commit
  ui/                 home, forms, prompts, local menu, known_hosts
  data/               fonts (8×8 color, 4×8 mono), palette, strings
/tools
  build.py            assemble, link, layout checks, package
  ssh_oracle.py       SSH peer, packet logger, transcript oracle
  make_font.py        font sources -> 2 KB (8×8) and 1 KB (4×8) binaries
  run_vice_tests.py   VICE harness runner
  hardware_rig.py     upload/run/measure on C64U
/tests
  vectors/            RFC/FIPS vectors
  integration/        captured terminal streams, malformed packets
/docs
  SSH-CLIENT-PLAN.md
  SETUP.md
  KEYBOARD.md
  SECURITY.md
```

### Build outputs

- `build/C64SSH.PRG` — bootstrap.
- `build/C64SSH.BIN` — resident code + overlays + font.
- `build/C64SSH.CFG` — sidecar configuration.
- `build/C64SSH.zip` / folder — release package.

### Libraries to pin

- `JC-000/c64-x25519` (MIT), on-chip-multiply profile.
- `JC-000/c64-nist-curves` (MIT), P-256 verify on-chip profile.
- `JC-000/c64-ChaCha20-Poly1305` (MIT), chosen size/speed profile.
- `JC-000/c64-sha2` (MIT) for SHA-256/SHA-512.
- UCI backend patterns and HMAC-DRBG patterns from `JC-000/c64-https` (MIT), with tests.
- `c64-test-harness` and VICE for automation.

Do not link TLS-specific code into the SSH client; reuse the crypto, UCI, REU, and harness layers behind the documented ABIs.

---

## 14. Immediate next actions

1. **Run M0 spike (a):** on a C64U at 64 MHz, open a TCP socket via UCI, issue `READ_SOCKET` on an empty socket, verify the 40 ms behavior, and test a non-blocking push/poll wrapper while the bitmap display is active.
2. **Run M0 spike (b):** build two hires-bitmap test cards — 40×25 full-color with the 8×8 font and 80×25 monochrome with the 4×8 font; verify PAL/NTSC, vblank update budget, CPU availability, and 80-column legibility on HDMI.
3. **Run M0 spike (c):** time the pinned X25519 on-chip build and P-256 verify on the target firmware; replace the estimates in this plan with measured numbers.
4. **Freeze the V1.0 protocol profile** (curve25519 + ECDSA-P256 host key + ChaCha20-Poly1305 + public-key auth; password/keyboard-interactive still to implement) and expand the Python SSH oracle/transport tests. **Done so far:** KEX/KDF/public-key/auth message paths verified (`make test`).
5. **Remaining product decision:** is requiring strict KEX acceptable, or should a warning-and-continue path ship in V1.0? (Public-key auth is decided: implemented for V1.)

---

## References

- Commodore 64 Ultimate specifications: <https://commodore.net/computer>
- UCI Network Target (including `GET_RANDOM`): <https://1541u-documentation.readthedocs.io/en/latest/uci/network_target.html>
- UCI Core Architecture / register protocol: <https://1541u-documentation.readthedocs.io/en/latest/uci/core_uci_architecture.html>
- Ultimate turbo registers: <https://1541u-documentation.readthedocs.io/en/latest/config/turbo_mode.html>
- C64 Ultimate measurements and UCI/network details (c64bridge): <https://github.com/chrisgleissner/c64bridge/tree/main/data/ultimate>
- C64-https (UCI backend, crypto integration patterns, test rigs): <https://github.com/JC-000/c64-https>
- c64-x25519: <https://github.com/JC-000/c64-x25519>
- c64-nist-curves: <https://github.com/JC-000/c64-nist-curves>
- c64-ChaCha20-Poly1305: <https://github.com/JC-000/c64-ChaCha20-Poly1305>
- c64-sha2: <https://github.com/JC-000/c64-sha2>
- Standard bitmap mode color layout: <https://www.c64-wiki.com/wiki/Standard_Bitmap_Mode>
- C64 Soft-80 (80-column bitmap terminal technique): <https://mikenaberezny.com/commodore/articles/c64-soft-80>
- 80 Columns Text on the Commodore 64 (soft-80 design and color compromise): <https://www.pagetable.com/154>
- Upic software framebuffer on C64 Ultimate: <https://github.com/chrisgleissner/c64bridge/blob/main/data/ultimate/upic.md>
- Upic Lite and 4-pixel 80-column modes (firmware 3.15+ context): <https://github.com/xahmol/u64-bbcbasic/blob/main/docs/manual/08_GRAPHICS.md>
- OpenSSH `chacha20-poly1305@openssh.com` description: <https://github.com/openssh/openssh-portable/blob/master/PROTOCOL>
- SSH transport protocol (RFC 4253): <https://www.rfc-editor.org/rfc/rfc4253>
- SSH ECDSA/ECDH (RFC 5656): <https://www.rfc-editor.org/rfc/rfc5656>
- Curve25519/448 SSH KEX (RFC 8731): <https://www.rfc-editor.org/rfc/rfc8731>
- Ed25519/Ed448 SSH keys (RFC 8709): <https://www.rfc-editor.org/rfc/rfc8709>
- OpenSSH default algorithm list (for negotiation context): <https://man.openbsd.org/ssh_config>
