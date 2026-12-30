# C64SSH — SSH client for the Commodore 64 Ultimate

Log in to real SSH servers **from your Commodore 64 Ultimate** — no PC, no
Raspberry Pi, no proxy in the middle. The 64 itself does the key exchange,
checks the server's host-key signature, encrypts the session and draws the
terminal, all in 6502 assembly at 64 MHz.

Two programs, so each display mode gets its own memory layout:

| Program | Screen | Colours |
|---|---|---|
| **`c64ssh40.prg`** | 40×25, 8×8 font | full colour — 16 foreground × 16 background per cell |
| **`c64ssh80.prg`** | 80×25, 4×8 font | monochrome — green, **amber** or white theme |

<p>
  <img src="docs/screenshots/session-40.png" width="49%" alt="40-column colour SSH session on a C64 Ultimate">
  <img src="docs/screenshots/session-80-amber.png" width="49%" alt="80-column amber SSH session on a C64 Ultimate">
</p>

## Screenshots

All captured from a real C64 Ultimate (the VIC-II bitmap and colour matrix
read straight out of the machine — see
[tools/screenshots.py](tools/screenshots.py)). The fingerprint below belongs
to a throwaway test server; `192.0.2.10` is the RFC 5737 documentation
address, not a real host.

| 40-column colour | 80-column monochrome |
|---|---|
| ![Login form](docs/screenshots/login-40.png) **Login form** — edit Host / Port / User / Password, key commands on top | ![Profile chooser](docs/screenshots/chooser-80.png) **Boot screen** — pick `2` green, `3` amber, `4` white |
| ![TOFU prompt](docs/screenshots/tofu-40.png) **First-connect prompt** — check the SHA-256 fingerprint once, it is remembered | ![Amber login form](docs/screenshots/login-80-amber.png) **Amber login form** — real amber RGB, not yellow |
| ![Colour session](docs/screenshots/session-40.png) **A session** — colours, bold, 256-colour/truecolour mapped to the C64 palette | ![Amber session](docs/screenshots/session-80-amber.png) **An 80-column session** — UTF-8 `❯` prompts shown as `>` |
| ![Scrollback](docs/screenshots/scrollback-40.png) **Scrollback** — pages of earlier output, colours kept | |

## What you get

- **A real SSH-2 client**: encrypted login and an interactive shell on
  OpenSSH servers that offer the supported algorithms.
- **Safety on first contact**: the server's SHA-256 fingerprint is shown once
  (trust on first use); accepted keys are remembered in REU until power-off,
  and a changed key triggers a loud warning.
- **A friendly login form**: Host, Port, User and Password editable on the
  64 itself — no recompiling to try another server.
- **A usable terminal**: colours, bold/reverse/underline, insert/delete
  characters and lines, erase functions, box-drawing glyphs, and prompt
  arrows like `❯` shown as `>`. Works with fish 4.x out of the box.
- **Scrollback**: lines that scroll off are kept in the REU — up to ~32,760
  lines (40-col) or ~24,540 lines (80-col) with a 4 MB REU — and paged back
  with the Commodore and cursor keys.
- **Keys where you can see them**: a command bar in the top row, and the
  form's key commands right under the title.

## What you need

- A **Commodore 64 Ultimate** with Ethernet or Wi-Fi connected.
- These Ultimate menu settings, saved with `Y`:
  1. **Command Interface** = Enabled — *C64 and Cartridge Settings*
  2. **RAM Expansion Unit** = Enabled, size **256 KB minimum** — *Memory &
     ROMs* (512 KB+ enables scrollback; 4 MB+ gives the full ring)
  3. **Turbo Control** = **C64U Turbo Registers** — *U64 Specific Settings*
     (the client runs at 64 MHz)
  4. Network connected.
- An **SSH server** to talk to. Stock OpenSSH needs no changes.

## Getting started

1. Download `c64ssh40.prg` and/or `c64ssh80.prg` from
   [Releases](https://github.com/thebigbigbuzz/c64ssh/releases) and copy
   them to a USB stick or SD card.
2. Run one from the Ultimate file browser (or `SYS 2061` after loading).
3. The 40-col build opens the login form immediately; the 80-col build first
   asks for a display profile (`2` green, `3` amber, `4` white).
4. Check **Host** / **Port** / **User**, type your **Password** (shown as
   `*`), press **RETURN**.
5. On the first connect, compare the fingerprint with
   `ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub` on the server and press
   **Y**. Next time the same server is remembered.
6. You are at a shell. `C=`+`RUN/STOP` disconnects when you are done.

The first connection after power-off can take about a minute (a one-time
crypto table is built and cached in the REU); after that a login is typically
~15–20 s.

## Keys

| Where | Key | What it does |
|---|---|---|
| Login form | `CRSR ↑/↓` | move between Host / Port / User / Password |
| | `DEL` | erase in the active field |
| | `RETURN` | check the fields and connect |
| Session | `C=`+`RUN/STOP` | disconnect |
| | `C=`+`SHIFT`+`CRSR ↓` | open scrollback / page back |
| | `C=`+`CRSR ↓` | page forward / close at the newest page |
| | `RUN/STOP` | back to the live screen |
| | `SHIFT`+`HOME` | clear the terminal (shown in the 80-col command bar) |

## Server compatibility

The client negotiates `curve25519-sha256` key exchange,
`ecdsa-sha2-nistp256` host keys and `chacha20-poly1305@openssh.com`
encryption (tested against OpenSSH 10.6). A stock server with an enabled
ECDSA host key normally needs no changes; a server offering only Ed25519 or
RSA host keys is not compatible.

If your server sets a very short `LoginGraceTime`, use the normal 120 seconds
or more: the 64's warm-cache handshake takes ~15–20 s, and the first-connect
fingerprint prompt also needs time.

**Current limits:** password login in the UI (public-key code exists but is
hidden for now); interactive shell only — no `exec`, sftp/scp, port
forwarding or rekeying yet; ecdsa-sha2-nistp256 host keys only; IPv4 and a
numeric port; a 64 MHz C64 Ultimate, not a 1 MHz machine. The terminal is a
practical subset, not full xterm: no alternate-screen buffer or scroll
regions, and only selected UTF-8 punctuation/prompt glyphs are translated.

## Troubleshooting

| What you see | What to do |
|---|---|
| A **C64U Turbo Registers** hint on the form | Enable *Turbo Control = C64U Turbo Registers* in U64 Specific Settings and save with `Y`. |
| **REU setup instructions** instead of a connection | Enable the *RAM Expansion Unit* (256 KB minimum; 512 KB+ for scrollback) in Memory & ROMs, save, and press RETURN again. |
| **Closed during handshake.** / **Protocol error / link lost.** | Just press RETURN again — every attempt starts from a clean state. If it persists, check that the server offers the three algorithms above and that `LoginGraceTime` is not tiny. |
| **Authentication failed.** | Check the user/password, retype and press RETURN. Passwords are never written to disk. |
| **WARNING: host key changed!** | The server presents a different key than the one you accepted. Verify it on the server before accepting — this is the warning that protects you. |
| Scrollback does nothing | The REU needs at least 512 KB; at 256 KB the ring stays off. |
| Everything is slow | Turbo is off. The client is built for 64 MHz. |

## Building from source

```sh
git clone https://github.com/thebigbigbuzz/c64ssh.git
cd c64ssh
make client        # needs cc65 (ca65/ld65) and Python 3
```

Server defaults, the config tool, and the full test suites (including the
Klaus Dormann 6502 functional test and the real-hardware harness) are in
[docs/BUILDING.md](docs/BUILDING.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/CLIENT.md](docs/CLIENT.md) | Client architecture, memory map, protocol details, keyboard map |
| [docs/C64U-HARDWARE.md](docs/C64U-HARDWARE.md) | C64 Ultimate settings and what the hardware does for 80-column mode |
| [docs/BUILDING.md](docs/BUILDING.md) | Building, configuring, and every host/hardware test harness |
| [docs/CHANGELOG.md](docs/CHANGELOG.md) | Development and verification history, release by release |
| [docs/REPOSITORY.md](docs/REPOSITORY.md) | Source tree layout |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Next steps and open items |
| [docs/CRYPTO-KEX-AUTH.md](docs/CRYPTO-KEX-AUTH.md) | Crypto / KEX / authentication design and verification |
| [docs/M0.md](docs/M0.md), [docs/M0-UCI.md](docs/M0-UCI.md) | The original video and UCI feasibility spikes |
| [SSH-CLIENT-PLAN.md](SSH-CLIENT-PLAN.md) | Original design decisions, scope and milestone record |

## Licence

C64SSH is free software under the **GNU General Public License, version 3 or
(at your option) any later version** — see [LICENSE](LICENSE).
Copyright (C) 2026 The Big Big Buzz.

Bundled fonts, vendored crypto libraries and the Klaus Dormann test fixture
keep their own licences; see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
