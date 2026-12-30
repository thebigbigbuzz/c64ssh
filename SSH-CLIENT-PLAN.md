# C64SSH — original software plan

**Historical design record:** first written 2026-12-28 and updated during
implementation. It preserves the agreed product direction, scope and major
design choices. It is **not** the as-built reference.

Current documentation:

- [README.md](README.md) — installation and use;
- [docs/CLIENT.md](docs/CLIENT.md) — current architecture and limitations;
- [docs/CRYPTO-KEX-AUTH.md](docs/CRYPTO-KEX-AUTH.md) — cryptographic design;
- [docs/CHANGELOG.md](docs/CHANGELOG.md) — implementation history;
- [docs/ROADMAP.md](docs/ROADMAP.md) — remaining work.

## 1. Product decision

Build a **native SSH-2 client in 6502 assembly**, running entirely on the
Commodore 64 Ultimate. A PC may act as a test server or oracle, but no PC,
Raspberry Pi or host-side SSH proxy is part of the runtime product.

The design depends on three C64U facilities:

| Facility | Reason |
|---|---|
| 64 MHz turbo | Makes X25519 and P-256 verification practical |
| Ultimate Command Interface (UCI) | Supplies TCP sockets, palette control and random bytes |
| RAM Expansion Unit (REU) | Stores the P-256 table, known-host records and scrollback |

Two display targets were first-class requirements from the outset:

- **40×25 full color:** 8×8 glyphs with independent foreground/background
  nibbles per cell;
- **80×25 monochrome:** 4×8 glyphs in the same 320×200 bitmap, with green,
  amber and white themes.

The amber option redefines C64 color 7 to RGB `FF B0 00` through UCI and
restores the saved palette entry afterward.

## 2. Original V1 acceptance scope and outcome

| Original goal | Outcome at v0.4.13 |
|---|---|
| Boot from the Ultimate file browser | Met by two self-contained PRGs; the proposed bootstrap/sidecar package was not needed |
| Connect directly to OpenSSH over Ethernet or Wi-Fi | Met for servers offering the supported algorithms |
| Curve25519 KEX, ECDSA P-256 host key, OpenSSH ChaCha20-Poly1305 | Implemented and tested |
| Verify and remember host keys | Implemented with TOFU and sixteen volatile REU records; changed keys warn and require a decision |
| Public-key, password and keyboard-interactive authentication | Public-key code is implemented but hidden; password is the UI method; keyboard-interactive is deferred |
| Select 40-column color or 80-column monochrome | Implemented as separate PRGs rather than one runtime-selectable binary |
| Matching pty size and interactive shell | Implemented at 40×24 or 80×24; row 0 belongs to the local command bar |
| Useful C64 keyboard mapping | Implemented; see the current keyboard reference |
| Server-initiated rekeying | Deferred; a mid-session KEXINIT ends the session |
| Handshake under 60 seconds, echo under 300 ms, sustained 2 KB/s | Warm-cache LAN handshakes meet the handshake goal; the other formal performance acceptance targets remain unmeasured |

The narrow algorithm profile remains intentional. It avoids shipping multiple
large cryptographic implementations in a nearly full 64 KB address space.

## 3. Architecture principles

- **Native state machines.** Networking, SSH messages, authentication and
  terminal processing are driven by client routines rather than a host bridge.
- **Small platform boundary.** UCI socket operations sit behind `net_open`,
  `net_poll`, `net_write` and `net_close`; the emulator supplies a test backend.
- **Terminal independence.** The parser updates a cell grid and the renderer
  consumes that grid. Neither needs to know about SSH cryptography.
- **Bounded data.** Wire readers, packet lengths, CSI parameters and keyboard
  queues have fixed limits. Malformed input must not become a memory write
  outside its buffer.
- **Assembly where it matters.** The entire client uses ca65 assembly; cc65 is
  only the assembler/linker toolchain.

The original design proposed loading crypto overlays from REU and streaming
32 KB AEAD packets through REU rings. Implementation instead keeps the code in
two contiguous PRGs, streams the KEXINIT exchange hash, and uses bounded main-
RAM packet buffers with a larger post-auth receive window. This is simpler and
sufficient for the tested OpenSSH flows, but it is not general 32 KB packet
support.

## 4. Protocol profile

| Area | Selected profile |
|---|---|
| Key exchange | `curve25519-sha256`, `curve25519-sha256@libssh.org` |
| Host key | `ecdsa-sha2-nistp256` |
| Cipher | `chacha20-poly1305@openssh.com` in both directions |
| Compression | `none` |
| Extensions | `ext-info-c`, `kex-strict-c-v00@openssh.com` |
| User authentication | Password UI; retained RFC 6979 ECDSA P-256 public-key implementation |
| Channel | One `session`, `pty-req` with `TERM=xterm`, then `shell` |

Important protocol decisions retained by the implementation:

1. Encode the X25519 shared secret as an unsigned SSH mpint.
2. Compute
   `H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)` and keep
   the first `H` as the session identifier.
3. Verify the server's ECDSA signature before sending credentials.
4. Derive RFC 4253 keys A–F and use the OpenSSH 64-byte-per-direction ChaCha
   key layout.
5. Authenticate the encrypted packet length and body with Poly1305 before
   parsing plaintext.
6. Reset sequence numbers at initial NEWKEYS when strict KEX is negotiated.
7. Honor `first_kex_packet_follows`, including discarding a wrong guessed
   packet.
8. Compute `Q_C` before opening TCP to reduce exposure to short
   `LoginGraceTime` settings.

The original plan required rekeying, keyboard-interactive authentication and a
warning when strict KEX was unavailable. Those policies were not implemented;
current behavior is documented rather than implied by this plan.

## 5. Display design

### Why one hires bitmap supports both targets

Standard VIC-II hires bitmap mode provides 320×200 pixels, an 8000-byte bitmap
and a 1000-byte color matrix. Each matrix byte contains a foreground and
background nibble for an 8×8 cell.

At 40 columns, one glyph fills each color cell. At 80 columns, two 4-pixel
glyphs share that cell. Independent per-character color is therefore impossible
in the 80-column layout without changing the display technique; a screen-wide
monochrome theme avoids clashes while retaining per-glyph reverse, bold and
underline.

### Hardware assistance

- 64 MHz and disabled badline/sprite stalls make rendering and cryptography
  practical.
- REU holds scrollback and crypto data but cannot feed the VIC directly.
- HDMI presents the existing bitmap clearly; it does not add resolution or a
  new text mode.
- UCI palette control provides real amber rather than stock yellow.

The M0 spike measured an unoptimized full redraw at about 6.9 ms for 40 columns
and 26.6 ms for 80 columns at 64 MHz. The production design consequently uses
incremental dirty-row rendering, not M0's blank-and-repaint approach. Proposed
VIC double buffering was not needed.

### Rejected full-color 80-column approach

An Upic-style software framebuffer could provide more flexible color, but it
consumes most of the CPU with beam racing and makes network/DMA timing visible
on screen. That conflicts with an interactive SSH loop. Turbo and REU also do
not change the VIC-II's eight-pixel color-cell width. Full-color 80 therefore
remained outside the product scope; see the
[Upic hardware notes](https://github.com/chrisgleissner/c64bridge/blob/main/data/ultimate/upic.md)
for the underlying technique.

## 6. Memory, storage and user interface

The original map reserved a 16 KB overlay window and proposed REU-loaded code,
profile files and a `known_hosts` file through UCI DOS. The as-built client made
different trade-offs:

- two link-time variants carry only the font, renderer and grid each needs;
- the PRGs occupy `$0801`–`$CFFF`, with runtime BSS under KERNAL RAM;
- `$01 = $35` keeps I/O visible while exposing RAM at `$A000`–`$BFFF` and
  `$E000`–`$FFFF`;
- REU bank 2 holds the integrity-checked P-256 table, bank 3 holds known-host
  records, and banks 4–63 form the scrollback ring;
- Host, Port, User and Password are edited directly in the login form;
- accepted host keys and the crypto cache survive resets/PRG reloads, not
  power-off;
- saved connection profiles, UCI DOS persistence and `known_hosts` import were
  deferred.

The original broad terminal scope included alternate-screen buffers, scroll
regions, tab controls and several xterm modes. The current implementation is a
smaller useful subset with cursor movement, erase/edit operations, SGR color,
DEC graphics, selected UTF-8 mappings, a protected command bar and scrollback.
Full-screen applications outside that subset are not claimed as compatible.

## 7. Security model

The client aims to protect transport confidentiality and integrity, verify the
server signature, and make host-key changes visible. It cannot protect against
a compromised machine, a malicious server, physical instrumentation or a user
who accepts an incorrect key.

Security constraints carried into implementation:

- AEAD only; no CBC, separate-MAC or compression path;
- strict bounds checks for packets, strings, mpints and terminal sequences;
- TOFU storage only after user acceptance;
- no agent, X11 or port forwarding;
- private configuration and built PRGs treated as secret because they contain
  the retained user-key scalar;
- passwords masked and RAM-only, with no protected-memory guarantee.

UCI `GET_RANDOM` is preferred. The current client automatically falls back to
SID/CIA/VIC entropy expanded with SHA-256; the original idea of requiring an
explicit weak-entropy warning was not implemented.

The pinned P-256 library documents secret scalar multiplication as
non-constant-time. This is a pragmatic retro-computing implementation, not a
side-channel-hardened or independently audited replacement for a modern SSH
client.

## 8. Verification strategy

The plan called for independent vectors, protocol integration and real-device
testing. That strategy produced the current harnesses:

1. **CPU correctness:** Klaus Dormann's 6502 functional suite validates the
   development emulator, with a wrong-trap negative control.
2. **Primitive and transcript oracles:** standard-library Python checks
   SHA-256, X25519, ECDSA, KEX, KDF, RFC 6979 signing and secret wiping.
3. **Record-cipher oracle:** OpenSSH framing, worked vectors and tampered tags.
4. **Mock SSH peer:** deterministic password/public-key flows, fragmentation,
   malformed values, channel windows and large post-auth messages.
5. **Real OpenSSH:** pinned and stock-config `sshd` sessions, including a
   KEXINIT larger than 1 KB.
6. **Real C64 Ultimate:** REST-driven PRG runs, VIC/bitmap checks, login input,
   shell traffic and REU scrollback for both builds.

The original acceptance matrix also called for long soak tests, PAL/NTSC and
Ethernet/Wi-Fi coverage, forced rekeys and broad terminal differential tests
against applications such as vim, tmux and htop. Those remain validation work,
not completed claims.

## 9. Milestone record

| Milestone | Original purpose | Result |
|---|---|---|
| M0 | Video, UCI and crypto feasibility | Video/UCI spikes built and mock-tested; production display/network later verified on hardware |
| M1 | Platform skeleton | Evolved into the two-PRG memory map, keyboard, renderer, UCI and REU services; UCI DOS omitted |
| M2 | Crypto and packet layer | Implemented with bounded packets rather than general 32 KB streaming |
| M3 | KEX and host key | Initial KEX, TOFU and strict-KEX negotiation implemented; rekey deferred |
| M4 | Authentication and session | Password UI and hidden public-key path implemented; keyboard-interactive deferred |
| M5 | Terminal and renderer | Useful subset, both profiles, command bar and scrollback implemented; broad xterm compatibility not claimed |
| M6 | UX and persistence | Login form and volatile REU known hosts implemented; profiles/file persistence deferred |
| M7 | Hardening and release | Repeated host/hardware regression cycles through v0.4.13; wider validation remains open |

## 10. Deferred scope

- Rekeying and keyboard-interactive authentication;
- Ed25519/RSA host keys and additional user-key types;
- A supported public-key selection UI;
- Persistent profiles and `known_hosts` import;
- Alternate-screen buffers, scroll regions and broader xterm behavior;
- Dynamic resize, exec, SFTP/SCP, forwarding, agent and multiple sessions;
- Compression, mouse reporting, exact 24-bit color and full-color 80 columns.

## Primary protocol references

- [RFC 4253 — SSH transport](https://www.rfc-editor.org/rfc/rfc4253)
- [RFC 4252 — SSH authentication](https://www.rfc-editor.org/rfc/rfc4252)
- [RFC 5656 — ECDSA/ECDH integration](https://www.rfc-editor.org/rfc/rfc5656)
- [RFC 8731 — Curve25519 key exchange](https://www.rfc-editor.org/rfc/rfc8731)
- [OpenSSH protocol extensions](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL)
- [Ultimate UCI documentation](https://1541u-documentation.readthedocs.io/en/latest/uci/core_uci_architecture.html)
- [Ultimate turbo documentation](https://1541u-documentation.readthedocs.io/en/latest/config/turbo_mode.html)
