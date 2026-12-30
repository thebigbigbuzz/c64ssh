# C64SSH development and verification history

This log records significant releases and the findings that changed the
implementation. Current behavior belongs in [CLIENT.md](CLIENT.md); build and
test commands are in [BUILDING.md](BUILDING.md).

## Feasibility work

- **M0 video spike:** proved 40×25 color and 80×25 monochrome rendering from
  one VIC-II hires bitmap, including the amber UCI palette option. py65 tests
  compared the emulated bitmap and color matrix byte-for-byte with the card
  model. See [M0.md](M0.md).
- **M0(a) UCI spike:** exercised UCI detection, TCP open/write/read/close and
  error paths against a mock command-interface state machine. See
  [M0-UCI.md](M0-UCI.md).
- **Crypto and transport:** added SHA-256, X25519, ECDSA P-256 verification,
  the SSH exchange transcript and KDF, RFC 6979 public-key signing, and the
  OpenSSH ChaCha20-Poly1305 record format. Independent Python oracles and
  Klaus Dormann's 6502 functional test validate the code and emulator.

## Releases

- **v0.1.0 — integrated native client.** Initial end-to-end assembly client:
  UCI networking, curve25519 KEX, ECDSA host-key verification, TOFU,
  authentication, encrypted transport, terminal rendering and keyboard input.
- **v0.2.0 — REU crypto cache.** Cached the deterministic 16 KB P-256 comb
  table in REU bank 2 with format/library metadata and a full SHA-256 integrity
  check, avoiding the roughly 32-second cold rebuild on a valid warm cache.
- **v0.2.1 — two display builds and streamed KEXINIT.** Split the client into
  `c64ssh40.prg` and `c64ssh80.prg` to recover memory. Streamed the server
  KEXINIT into the exchange hash instead of copying it into a 1024-byte
  buffer, allowing stock OpenSSH KEXINIT packets larger than 1 KB.
- **v0.2.2 — login-only UI.** Made the four-field Host/Port/User/Password form
  the startup workflow, removed the settings and Auth rows, and forced
  password authentication in the UI. The 40-column build dropped its display
  chooser; the 80-column build retained green/amber/white profiles. Host and
  port remained editable at runtime.
- **v0.2.3 — clean retries.** Cleared unread UCI receive data on open and
  close so an aborted attempt could not replay old bytes as the next server's
  banner.
- **v0.4.0 — release checkpoint.** Published the two-PRG, password-form client
  as v0.4.0.
- **v0.4.1 — handshake timing and known hosts.** Computed `Q_C` before opening
  TCP, reset transport state for every connection, and added sixteen
  known-host slots in REU bank 3. These changes addressed short
  `LoginGraceTime` servers, stale cipher state on retries and repeated TOFU
  prompts.
- **v0.4.2 — known-host slot policy.** Updating or adding a host uses its
  matching slot or the first empty slot; accepting unrelated servers no longer
  displaces an existing record until the table is full.
- **v0.4.3 — large post-auth packets.** Added a 3040-byte post-auth receive
  window by reusing the dead KEX/auth scratch union. This accepts OpenSSH
  10.6's roughly 2 KB `hostkeys-00@openssh.com` GLOBAL_REQUEST after a
  successful password login.
- **v0.4.4 — channel window and fish startup.** Corrected the advertised
  channel window from 256 to 65,536 bytes. Added DCS/private-query handling
  and a DA1 response so fish 4.x neither leaks startup queries to the screen
  nor stalls after its first 256 bytes of output.
- **v0.4.5 — color parsing.** Fixed CSI semicolon handling, added bounded
  eight-parameter parsing, and added 256-color/truecolor SGR mapping through
  the ANSI-to-C64 table. Improved bright-gray and yellow mappings.
- **v0.4.6 — prompt glyphs.** Mapped common UTF-8 right-pointing prompt arrows,
  including `❯`, to `>` instead of `?`.
- **v0.4.7 — handshake idle deadline.** Added a 60-second CIA1-TOD idle timeout
  for handshake/auth/channel setup and fixed `NO DATA` polling so a temporary
  empty read no longer aborts a connection. Interactive sessions do not use
  this idle timeout.
- **v0.4.8 — visible form commands.** Moved the login form's editing and
  connect commands directly below the title.
- **v0.4.9 — session command bar.** Reserved grid row 0 for disconnect and
  scrollback commands. The terminal and requested pty now use 24 rows; erase,
  scroll and reset operations leave the bar intact.
- **v0.4.10 — REU scrollback and mpint robustness.** Added whole-line
  scrollback in REU banks 4–63, with paging, ring wrap and automatic return to
  live output. Fixed canonical P-256 mpints that use a leading zero sign byte
  at lengths below 33, and added fragmented-KEX and signature-width tests.
- **v0.4.11 — public re-release.** Version-only functional change. Repository
  history was rewritten to remove personal/network data before publication;
  the confirmed v0.4.10 code was republished under a fresh tag.
- **v0.4.12 — debug-harness fixes.** Corrected DCH blanking, validated UCI
  write counts and short-write accounting, restored SID voice 3 after entropy
  sampling, and initialized the session screen before channel setup so early
  shell output is not erased. Strengthened terminal, hardware and fixture
  tests.
- **v0.4.13 — line editing and KEX guesses.** Added IL/DL, swallowed CSI
  parameters beyond the eighth instead of merging them into parameter eight,
  and implemented RFC 4253 `first_kex_packet_follows` handling. Added IL/DL,
  overflow and wrong/correct-guess regression tests.

Documentation-only commits after v0.4.13 added real-hardware screenshots,
rewrote the README as a user guide, and organized the technical references
without changing the client version.

## Verification milestones

- **Emulator validation:** Klaus Dormann's NMOS 6502 suite reaches the success
  self-trap at `$3469`; a deliberately wrong trap is the negative control.
- **Independent crypto oracles:** T1–T8 cover SHA-256, X25519, ECDSA, the full
  exchange hash and KDF, RFC 6979 signing, invalid keys and scratch wiping.
  Cipher tests include the OpenSSH worked example and tag-tamper rejection.
- **Protocol integration:** the mock server exercises password success and
  failure, fragmented packets, canonical mpint widths, KEX guesses, channel
  windows, large post-auth packets and fish startup traffic. Separate layers
  run against a real `sshd`, including a stock configuration with a KEXINIT
  larger than 1 KB.
- **Real C64 Ultimate:** `tests/test_hw_c64u.py` checks both PRGs, VIC registers
  and all 1000 bitmap cells, drives the login form, completes KEX/TOFU/shell
  flows, verifies the hidden public-key path through a test-only RAM patch,
  and checks user-facing password login against the LAN mock server.
- **Real-hardware REU tests:** both widths capture and page scrollback, wrap
  the ring, and return to live output when new data arrives. Known-host data
  survives the PRG reload used by the harness.
- **Hardware-driven fixes:** on-device testing corrected the character-major
  bitmap layout, `$01 = $35` CPU-port banking, advancing REU registers,
  reconnect buffering, handshake timing, large post-auth packets and channel
  window behavior. These findings are now represented in emulator regression
  tests where possible.

The M0 PRGs remain standalone feasibility proofs. They are not required to
build or run the current client.
