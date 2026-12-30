# Building C64SSH

## Requirements

- **cc65 2.19** (`ca65` + `ld65` on `PATH`, or pass
  `CA65=/path/to/ca65 LD65=/path/to/ld65`) — assembler/linker only; the
  client is pure assembly.
- **Python 3** (standard library only) for the tools and test harnesses.
- Optional: `py65` (`python3 -m pip install py65`) for the M0 tests;
  `sshd` + `ssh-keygen` for the end-to-end tests (skipped when absent).
  The real-hardware harness also needs `curl` and a LAN connection.

## Make targets

```sh
make          # client PRGs, M0 PRGs, crypto/cipher test PRGs, emu6502, previews
make client   # just build/c64ssh40.prg and build/c64ssh80.prg
make test     # every host harness
make test-hw  # find a C64 Ultimate on the LAN and run the client on it
make crypto   # just build/crypto_test.prg
make ciphers  # just build/cipher_test.prg
make emu      # just build/emu6502
make clean
```

## Configure the client

`src/ssh_config.inc` holds the **boot-default** Host/Port/User and the user
private key. Generate it with `tools/sshconfig.py` rather than editing it by
hand. It is **git-ignored** because of the key; `make` creates a
default (placeholder host, fresh random key) on first build.

```sh
python3 tools/sshconfig.py --host 192.0.2.10 --port 22 --user alice --new-key \
        --pub authorized_keys          # or --show
make client
```

| Option | Meaning |
|---|---|
| `--host`, `--port`, `--user` | Boot defaults (IPv4 dotted quad ≤ 15 chars, port 1–65535). All editable at runtime in the login form. |
| `--new-key` / `--key FILE` | Fresh ECDSA P-256 key / import a raw 32-byte (64 hex) scalar. |
| `--output FILE` | Where to write the include (default `src/ssh_config.inc`). |
| `--pub FILE` / `--show` | Write / print the matching `authorized_keys` line. |
| `--if-missing` | Leave an existing include alone. |

The include and both built PRGs contain the private key (used only by the
hidden public-key path): treat them as secrets and never commit them.
Password login needs no key setup — the login form edits everything at
runtime. There is no supported public-key UI. The `--pub`/`--show` output is
for development of the retained implementation; the real-`sshd` test layers
enable that path with a test-only RAM patch.

The C64 Ultimate settings the client needs (Command Interface, REU, 64 MHz
turbo) are listed in [../README.md](../README.md#what-you-need) and explained
in [C64U-HARDWARE.md](C64U-HARDWARE.md).

## Host verification

`make test` runs the following host harnesses (real hardware is a separate
target):

| Harness | What it proves |
|---|---|
| `tests/test_emu6502.py` | The emulator itself, with **Klaus Dormann's 6502 functional test suite** (`tests/kd6502/`, GPL-3.0 fixture): every official opcode/addressing mode, binary+decimal ADC/SBC, flags, stack, BRK/RTI. Success = self-trap at `$3469` after 30,646,176 instructions; a wrong trap address is the negative control. A missing fixture is fetched from the pinned upstream URL; failure to obtain it fails the test. |
| `tests/test_m0_video.py` | M0 renderer: byte-exact bitmap + screen matrix against the model in `tools/gen_cards.py`, VIC registers, amber palette paths (py65). |
| `tests/test_m0_uci.py` | M0 UCI spike against a mock UCI state machine: exact commands issued, screen text for present/EOF/absent paths (py65). |
| `tests/test_crypto.py` | `build/crypto_test.prg` under `emu6502`: SHA-256, X25519, ECDSA verify, full KEX transcript + tampered signature, KDF A–F, RFC 6979 signing, invalid-key rejection, scalar wiping — against a dependency-free Python oracle. |
| `tests/test_cipher.py` | `build/cipher_test.prg`: OpenSSH `chacha20-poly1305@openssh.com` record framing against a Python oracle, incl. the draft-ietf-sshm-chacha20-poly1305 worked example and tampered-tag rejection. |
| `tests/test_client.py` | The full client in `emu6502` with a mock UCI device (see below). |

`tests/test_client.py` builds whichever variant each layer needs
(`build_client(..., "40"|"80")` with a temporary `ssh_config.inc` — the real
one is never touched) and runs it against a stdlib **mock SSH server**
(`MockSshd`: curve25519-sha256 + strict KEX, ECDSA P-256 host key,
chacha20-poly1305, password method, one session channel). Layers:

- **Hardware checks** — `--no-turbo --no-reu` simulates a default C64U: the
  turbo hint appears and RETURN shows the REU setup instructions instead of
  attempting KEX.
- **Profiles** — 40-col boots straight into the login form (no chooser, no
  settings menu, palette untouched); 80-col chooser `2/3/4`, amber sets UCI
  palette colour 7 to `FF B0 00` and restores it on exit.
- **Login form / server address** — field editing, masked password,
  validation errors (`! Bad IP`, `! Port 1-65535`), and a connection that
  really opens TCP to the edited host:port.
- **VIC display** — the emulator's picture-level VIC-II model renders the
  bitmap a real chip would fetch; it must match the terminal model pixel for
  pixel and decode back to readable text (catches bitmap-layout bugs).
- **CPU port** — `$01 = $35` is required; forcing `$34` must hide I/O
  (frozen picture, dead keyboard) and `$35` restores it.
- **Password auth** — exactly one `USERAUTH_REQUEST` (method `password`,
  boolean FALSE), public-key derivation skipped, echo works, rejection shows
  `Authentication failed.` The mock also sends OpenSSH 10.6's ~2 KB
  `hostkeys-00@openssh.com` GLOBAL_REQUEST after `USERAUTH_SUCCESS` and a
  fish-4.x startup batch (DCS/XTGETTCAP, XTVERSION, kitty, DA1 + >256 B of
  output), honouring the client's advertised channel window.
- **Reconnect / known hosts** — after a TOFU reject the UCI receive buffer
  is cleared and a retry works without reloading the PRG; accepted keys are
  remembered per host:port (16 slots), a new host does not displace an old
  one, a changed key warns.
- **REU cache** — cold/warm/stale/garbage/corrupted bank-2 contents; a warm
  cache must skip the precompute and every saved header is checked with
  Python SHA-256.
- **Terminal** — SGR colours (incl. 256-colour/truecolour, malformed
  sequences, 9-parameter overflow), UTF-8 arrows, ICH/DCH/ECH, IL/DL,
  session command bar, DEC graphics.
- **Scrollback** — both builds, paging/clamp/keys, REU sizes
  4/8/16/32/64/128 banks, ring wrap-around, output arriving while viewing.
- **KEX robustness** — `MockSshd(send_chunk=7|13|64)` fragments the
  handshake across UCI reads; `sig_shape` produces every canonical host
  signature mpint width; `kex_algs`/`hostkey_algs`/
  `first_kex_packet_follows`/`guess_payload` exercise RFC 4253 §7.1.
- **Timeouts** — a silent server (`stall_after_newkeys`) must end in
  `Protocol error / link lost.` after the 60 s idle window; a delayed banner
  (`banner_delay`) must not abort the handshake.
- **End-to-end** — a real `sshd` on 127.0.0.1 (pinned algorithms, and a
  stock-config variant with ed25519+ecdsa+rsa host keys so its KEXINIT
  exceeds 1 KB): full login → shell → echo → disconnect, with
  `Accepted publickey` in the sshd log. The UI is password-only, so these
  layers enable the retained public-key path with a RAM-only
  `lg_method = 0` write. Skipped when no `sshd`/`ssh-keygen` is found;
  `--no-e2e` runs all non-server layers.

## Emulator harness (`build/emu6502`)

`tools/emu6502.c` is a fast NMOS 6502 + minimal REU emulator with a mock UCI
device, a picture-level VIC-II model, a CIA1 keyboard matrix + TOD clock and
the `$01` PLA gate. Test-only; not a general C64 emulator.

- `--uci` — mock UCI at `$DF1C`–`$DF1F`: IDENTIFY, Network target backed by
  real POSIX sockets, Control target palette.
- `--ctl` — stdin commands: `tap <key> [hold]`, `down`/`up <key>`,
  `type <text>`, `dump ADDR:LEN:FILE`, `palette FILE`, `poke ADDR HEX`,
  `watch ADDR:LEN`, `frame FILE`, `quit`.
- `--no-reu` / `--no-turbo` — simulate a default C64U (registers read `$FF`).
- `--reu-banks N` — REU size (banks alias modulo N × 64 KB);
  `--reu-load ADDR:FILE` / `--reu-save ADDR:LEN:FILE` — model warm reloads.
- `--trap ADDR`, `--max N`, `--load ADDR`, `--trace`, `--quiet`.
- Environment: `EMU_UCI_DEBUG`, `EMU_TRACE_RESP`, `EMU_WATCH`,
  `EMU_RAND_HEX` (deterministic GET_RANDOM), `EMU_TOD_REAL=1` (wall-clock
  TOD, used by the real-sshd end-to-end layers).

Timing note: the emulator runs at a 1 MHz-equivalent instruction rate
(100k instructions per TOD tenth), so the tests type one key at a time and
confirm the client consumed it (the remote channel window shrinks) before
sending the next.

## Real-hardware harness (`make test-hw`)

`tests/test_hw_c64u.py [--host c64u.local]` finds a C64 Ultimate (UDP ident
on port 64, broadcast + ARP sweep via `tools/c64u_find.py`) and drives it
over the REST API: `runners:run_prg`, `machine:readmem`/`writemem`,
`machine:input`. It boots both PRGs, checks VIC registers and all 1000
bitmap cells, drives the login form (including validation errors), completes
KEX + TOFU + a shell against a local sshd and the LAN `MockSshd` (password
flow, OpenSSH 10.6 hostkeys packet), and exercises REU scrollback on both
builds. It skips when no device or local `sshd` is available. The 80-col run
gets its own sshd (fresh host:port) because the 40-col run's accepted key is
remembered in REU bank 3 across the PRG reload.

`tools/screenshots.py` uses the same machinery to render the documentation
screenshots from device RAM.
