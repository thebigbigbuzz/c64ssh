# Commodore 64 Ultimate hardware notes

This document records the C64 Ultimate (C64U) features C64SSH uses, the
settings it needs, and the hardware findings that affect the implementation.
It applies to v0.4.13. Menu names and measurements refer mainly to firmware
1.2.x; current behavior is defined by the source and the test harnesses.

For client architecture see [CLIENT.md](CLIENT.md); for the commands used to
drive a device see [BUILDING.md](BUILDING.md#real-hardware-harness-make-test-hw).

## Required setup

Open the Ultimate menu with the Multi Function Switch, use `F2` for *All
settings*, and save changes with `Y` when leaving the menu.

| Setting | Location | Value | Purpose |
|---|---|---|---|
| Command Interface | *C64 and Cartridge Settings* | **Enabled** | UCI TCP sockets, palette control and random bytes |
| RAM Expansion Unit | *Memory & ROMs* | **Enabled** | Crypto table, known-host records and scrollback |
| REU Size | *Memory & ROMs* | **256 KB minimum; 512 KB+ for scrollback** | 4 MB or more gives the full 60-bank scrollback ring |
| Turbo Control | *U64 Specific Settings* | **C64U Turbo Registers** | Lets the client select 64 MHz and disable CPU stalls |
| Network | Ultimate network settings | Ethernet or Wi-Fi connected | TCP transport; Wi-Fi also enables the ESP32 random source |

The client checks UCI and REU bank 2 on every connection attempt. A failed
REU check produces setup instructions rather than a later crypto failure.
The turbo check is advisory: *Manual* mode with CPU Speed 64 can run the
client, but `$D031` is not writable in that mode and the startup hint remains.

## Relevant hardware capabilities

| Area | What the C64U provides | Consequence for C64SSH |
|---|---|---|
| CPU | FPGA 6510, 1–64 MHz; `$D031` speed/stall control | 64 MHz makes X25519 and P-256 practical |
| Memory | 64 KB CPU address space plus emulated REU up to 16 MB | REU adds storage, not directly executable or VIC-visible memory |
| Video | Standard VIC-II output over HDMI/analog; no second VIC or extended text mode | Both profiles are software renderers in a 320×200 hires bitmap |
| Network | Ethernet and Wi-Fi through UCI | No C64-side TCP/IP stack is needed |
| Expansion | REU registers at `$DF00`–`$DF0A`; UCI at `$DF1C`–`$DF1F` | DMA storage and network/palette services |
| Keyboard | Direct CIA1 matrix access | The client performs its own scan and chord decoding |

The machine's large DDR2 memory does not remove the 6502's 64 KB addressing
limit. The client therefore uses two separate PRGs and a carefully packed
[memory map](CLIENT.md#2-memory-map).

## Turbo registers

In *C64U Turbo Registers* mode, `$D031` bits 3–0 select the CPU speed and
bit 7 disables badline/sprite CPU stalls. Index 15 selects 64 MHz. The boot
stub writes:

```asm
lda #$8F
sta $D031
```

The available speed indices are 1, 2, 3, 4, 6, 8, 10, 12, 14, 16, 20, 24,
32, 40, 48 and 64 MHz. `$D030`, `$D07A` and `$D07B` belong to other turbo
control modes and are not used by C64SSH.

A cold P-256 comb-table build is about 32 seconds at 64 MHz. A valid REU
cache skips that work; the remaining handshake is normally about 15–20
seconds on a LAN. At 1 MHz the cryptography is impractical.

## REU use and register behavior

### Allocation

| REU address | Use |
|---|---|
| Bank 0 | Live terminal grid parked while scrollback is viewed |
| Bank 2, `$020000`–`$023FFF` | 16 KB P-256 Lim-Lee comb table |
| Bank 2, `$024000`–`$02402F` | Versioned 48-byte SHA-256 cache header |
| Bank 2, `$027FFC`–`$027FFF` | Four-byte prerequisite probe |
| Bank 3 | Sixteen 128-byte known-host slots |
| Banks 4–63 | Scrollback ring, subject to detected REU size |

The ring uses at most 60 banks (3.75 MB). Records never cross a bank:
40-column lines use 120 bytes and fit 546 per bank; 80-column lines use 160
bytes and fit 409 per bank. Sizes below 512 KB disable scrollback without
preventing a session.

REU contents survive C64 resets and PRG reloads on the tested C64U. They are
**volatile**: neither the crypto cache nor accepted host keys should be
expected to survive power-off. The cache is integrity-checked before reuse,
so stale or damaged contents cause a rebuild rather than silent reuse.

### DMA rules that matter

- `$DF01` commands used by the client are `$90` (STASH) and `$91` (FETCH);
  `$B0`/`$B1` are the corresponding autoload forms.
- The C64 address, REU address and length registers **advance during a
  transfer**. Afterward the addresses point past the block and the length
  register reads 1. Rewrite the complete register set before each command,
  or deliberately use autoload/fixed-address mode.
- `$DF0A` bit 7 fixes the C64 address and bit 6 fixes the REU address.
- The length is a byte count; zero encodes 65,536.
- REU DMA stalls the CPU. Field arithmetic uses the on-chip multiply
  profiles; REU is used for the comb table, cache validation, known hosts
  and scrollback, not for inner-loop field multiplication.

The address-advance behavior was measured on firmware 1.2.1 and is modeled
by `build/emu6502`. The prerequisite probe at `$027FFC` rewrites all registers
between STASH and FETCH for this reason.

## Ultimate Command Interface (UCI)

| Register | Role |
|---|---|
| `$DF1C` | Control writes / interface status reads |
| `$DF1D` | Command-byte writes / identification reads (`$C9`) |
| `$DF1E` | Response-data FIFO |
| `$DF1F` | Status-line FIFO |

C64SSH uses Network target 3 for `OPEN_TCP`, `READ_SOCKET`, `WRITE_SOCKET`,
`CLOSE_SOCKET` and `GET_RANDOM`, and Control target 4 for palette operations.
The production driver requests 256-byte reads and sends 128-byte write
chunks. UCI commands have a 25-second wall-clock timeout; handshake receives
also have a 60-second idle deadline.

An empty `READ_SOCKET` on firmware 1.2.1 can take about 40 ms before returning
`02,NO DATA`. The session loop treats this as a poll result, not a closed
socket. `net_open` and `net_close` discard unread buffered bytes so one
connection cannot consume a previous attempt's data.

`GET_RANDOM` uses the ESP32 hardware random source when Wi-Fi is available.
If it fails, `rng_fill` automatically falls back to SHA-256 expansion of SID
noise, CIA time-of-day and VIC raster samples. That fallback is weaker and is
not presented as side-channel- or cryptographic-grade hardening.

The amber 80-column profile saves C64 color 7 with `GET_PALETTE`, changes it
to RGB `FF B0 00` with `SET_PALETTE_COLOR`, and restores it on exit. These
palette changes are runtime-only. Without palette support the profile uses
stock yellow.

## Video and 80-column mode

The C64U exposes the normal VIC-II display, not an additional 80-column text
device. C64SSH uses the same 320×200 hires bitmap for both builds:

| Build | Glyph | Color model |
|---|---|---|
| 40-column | 8×8 | Each 8×8 cell has independent 4-bit foreground and background |
| 80-column | 4×8 | Two glyphs share each color cell, so one screen-wide monochrome theme avoids color clashes |

The VIC fetches bitmap data in character-major order. Pixel row `py` of cell
`(row, col)` is at:

```text
$2000 + row*320 + col*8 + py
```

The screen matrix at `$0400` supplies `(foreground << 4) | background`; color
RAM is not used in hires bitmap mode. The production renderer updates dirty
rows rather than blanking and repainting the whole display. For comparison,
the original M0 full-card redraw took about 6.9 ms at 40 columns and 26.6 ms
at 80 columns at 64 MHz.

### CPU-port requirement

The boot stub sets **`$01 = $35`**: LORAM=1, HIRAM=0, CHAREN=1. This maps RAM
at `$A000`–`$BFFF` and `$E000`–`$FFFF` while keeping I/O visible at
`$D000`–`$DFFF`.

`$34` is not equivalent: with LORAM and HIRAM both clear, CHAREN is ignored
and the I/O area reads as RAM. That hides the VIC, CIA, REU and UCI registers.
The emulator models this PLA behavior and has a regression test for it.

### What improves 80 columns—and what does not

- **64 MHz and stall disable** make crypto and bitmap updates practical.
- **REU** supplies scrollback and crypto storage, but cannot feed the VIC.
- **HDMI** presents the 320×200 pixels clearly; it does not add a new text
  mode or increase the VIC's resolution.
- **UCI palette control** supplies the amber theme.
- **No hardware path provides independent color for adjacent 4-pixel
  glyphs.** Full-color 80-column output would require a different FPGA video
  mode or a beam-racing framebuffer, neither of which fits this client's
  interactive workload.

## Discovering and driving a C64U

`tools/c64u_find.py`, `tests/test_hw_c64u.py` and `tools/screenshots.py` use
the Ultimate Ident Service and REST API. No device address or account data is
stored in the repository.

| Purpose | Interface |
|---|---|
| Discover | UDP port 64 ident request; broadcast/unicast discovery |
| Device information | `GET /v1/info` |
| Read memory | `GET /v1/machine:readmem?address=XXXX&length=N` |
| Write memory | `PUT /v1/machine:writemem?address=XXXX&data=HHHH…` |
| Run a PRG | `POST /v1/runners:run_prg` with the PRG body |
| Keyboard input | `POST /v1/machine:input` with keyboard events |

Memory requests follow the active CPU banking configuration. The hardware
harness uses these calls to check VIC registers and bitmap cells, drive the
login form, complete SSH sessions and exercise REU scrollback on both builds.
See [BUILDING.md](BUILDING.md#real-hardware-harness-make-test-hw) for its
requirements and limitations.

## Sources

- [Commodore product specifications](https://commodore.net/computer)
- [C64U User's Guide](https://downloads.commodore.net/documentation/C64U/c64u-user-guide-1st-edition.pdf)
- [C64C Ultimate User's Guide 1.2](https://downloads.commodore.net/documentation/C64U/c64cu-user-guide-1.2.pdf)
- [Ultimate turbo-mode documentation](https://1541u-documentation.readthedocs.io/en/latest/config/turbo_mode.html)
- [UCI architecture](https://1541u-documentation.readthedocs.io/en/latest/uci/core_uci_architecture.html), [Network target](https://1541u-documentation.readthedocs.io/en/latest/uci/network_target.html) and [Control target](https://1541u-documentation.readthedocs.io/en/latest/uci/control_target.html)
- [Ultimate discovery](https://1541u-documentation.readthedocs.io/en/latest/howto/discovery.html) and [REST API](https://1541u-documentation.readthedocs.io/en/latest/api/api_calls.html)
- [C64 memory management](https://codebase64.org/doku.php?id=base:memory_management)
- [REU programming reference](https://codebase64.net/doku.php?id=base:reu_programming)
- [c64bridge hardware notes and measurements](https://github.com/chrisgleissner/c64bridge/tree/main/data/ultimate)
