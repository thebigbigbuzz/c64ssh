# Commodore 64 Ultimate hardware and what it means for C64SSH

Research summary of the **Commodore 64 Ultimate (C64U)** hardware and firmware
features that C64SSH can use, what it cannot use, and the settings the client
requires. Sources are listed at the end; measurements taken by others are
marked as such.

## 1. Specification summary

| Component | C64U |
|---|---|
| Core | AMD Xilinx Artix-7 FPGA implementing the C64 (6510 + VIC-II + SID + CIA) |
| Turbo | CPU speed 1 MHz … **64 MHz** (index 15), register-controlled in the *C64U Turbo Registers* mode |
| Memory | 128 MB DDR2 (16 MB system RAM, 16 MB REU, 16 MB GeoRAM, remainder RAM disk); 16 MB NOR flash |
| Video | HDMI 1080p (50 Hz PAL / 60 Hz NTSC), DVI-compatible, "virtually zero-lag"; analog 8-pin DIN (CVBS / S-Video / RGB). **No second VIC, no extra video mode, no extended VIC registers** |
| Audio | 2× SID sockets plus UltiSID (FPGA SID); 3.5 mm line-out (not a headphone amp per the manual) and optical S/PDIF |
| Keyboard | 66-key mechanical (Gateron Pro 3.0), **N-key rollover**, macros, RGB lighting |
| Storage | 3× USB-A 2.0, 1× USB-C (~10 MB/s), microSD (1-bit SPI, 25 Mbit/s), FAT/FAT32/exFAT; .D64/.D71/.D81/.G64/.T64/.TAP/.PRG/.ROM/ISO-9660; Ultimate-II+ functionality, DMA loader |
| Network | 100 Mbps Ethernet (measured: about **600 kB/s over TCP**), built-in Wi-Fi (FPGA link limited to 5 Mbit/s, measured about **300 kB/s over TCP**) |
| Expansion emulation | REU (1700/1764/1750 register set at `$DF00`–`$DF0A`, 128 KB … 16 MB), Command Interface (UCI, `$DF1C`–`$DF1F`), 6551 ACIA mapping, runtime 16-colour palette |

The only 6502-visible memory is still the 64 KB C64 address space plus the REU
and the I/O registers; the 128 MB of DDR2 is split internally (system, REU,
GeoRAM, RAM disk).

## 2. Settings C64SSH requires (all off by default)

| C64U menu setting | Default | Required value | Why | Client check |
|---|---|---|---|---|
| **Command Interface** (`C64 and Cartridge Settings`) | Disabled | **Enabled** | Network target (TCP), Control target (amber palette), `GET_RANDOM` | `$DF1D == $C9`; failure → result code 1 with setup text |
| **RAM Expansion Unit** (`Memory & ROMs`) | Disabled | **Enabled** | P-256 Lim-Lee comb table and cache live in REU bank 2 | 4-byte STASH/FETCH probe at REU `$027FFC`; failure → result code 12 with setup text |
| **REU Size** (`Memory & ROMs`) | 2 MB | **256 KB or larger** (2 MB default is fine) | Table is REU bank 2 offset `$0000`–`$3FFF` (needs addresses ≥ `$020000`) | same probe |
| **Turbo Control** (`U64 Specific Settings`) | Off | **C64U Turbo Registers** | Client writes `$D031 = $8F` = 64 MHz + badline/sprite stalls off; the write is ignored unless a registers mode is selected | `$D031` readback ≠ `$FF` after the write; failure → hint on the boot menu |

Menu paths follow the C64U firmware 1.2.x naming: the C64U menu opens with
the Multi Function Switch (tap up); `F2` opens *All settings*; after changing
an option, exit the menu and press `Y` to save. The **Command Interface** and
**RAM Expansion Unit** items are in the *C64 and Cartridge Settings* /
*Memory & ROMs* groups; **Turbo Control** is in the *U64 Specific Settings*
store (the C64U 1.2.1 label for the registers mode is **`C64U Turbo
Registers`**, not `U64 Turbo Registers`).

Notes:

- The menu can be opened while the client is running. The REU probe runs on
  **every connection attempt** (`check_prereqs` in [src/hwcheck.s](../src/hwcheck.s)),
  so enabling the REU and re-selecting a profile works without reloading the PRG.
  The turbo hint is evaluated once at boot.
- **Turbo Control = Manual** with **CPU Speed = 64** also runs the client at
  64 MHz, but `$D031` reads `$FF` in that mode, so the client cannot disable
  badline/sprite stalls and shows the turbo hint on the menu. The connection
  still works.
- REU contents **survive C64 resets** on the C64U. The client now uses this
  for an integrity-checked comb-table cache; warm reloads are emulator-tested,
  while persistence through a real reset and a full power-off/power-on cycle
  remains a hardware check.

## 3. Turbo registers (`$D031`)

- `$D031` (read/write, only in *C64U Turbo Registers* / *TurboEnable Bit*
  modes; otherwise reads `$FF`): **bits 3–0 = CPU speed index**, **bit 7 = 1
  disables badline and sprite CPU stalls**, bits 6–4 write 0.
- C64U speed table: index 0 = 1 MHz, 1 = 2, 2 = 3, 3 = 4, 4 = 6, 5 = 8, 6 = 10,
  7 = 12, 8 = 14, 9 = 16, 10 = 20, 11 = 24, 12 = 32, 13 = 40, 14 = 48,
  **15 = 64 MHz**.
- After a reset in registers mode `$D031` reads `$00` (1 MHz) and the CPU runs
  at 1 MHz until a program writes it — the client's boot stub writes `$8F`
  before anything else.
- `$D030` bit 0 is the turbo enable bit in *TurboEnable Bit* mode only;
  `$D07A` / `$D07B` are the SuperCPU-compatible normal/turbo speed select
  registers. C64SSH uses none of these.
- Badline timing has no effect on cartridge-port accesses (external bus runs
  at 1 MHz), but the UCI and REU registers are internal FPGA resources.

The client relies on 64 MHz: a cold or invalid P-256 comb table build
(`ec_precompute_256`) is about 2,061 M cycles ≈ 32 s at 64 MHz; at 1 MHz it
would take over half an hour. A valid cached table skips that precompute and
is instead validated in full with SHA-256. `make test` runs the same code in the 1 MHz
instruction-rate emulator (about 1 G instructions for the emulated handshake).

## 4. REU

- Registers `$DF00`–`$DF0A` (status `$DF00`, command `$DF01`, C64 address
  `$DF02/$DF03`, REU address `$DF04–$DF06`, length `$DF07/$DF08`, IRQ mask
  `$DF09`, address control `$DF0A`). `$DF01` bits 1–0 select the operation
  (0 STASH, 1 FETCH, 2 SWAP, 3 COMPARE), bit 7 executes and bit 6 is the
  FF00 autoload flag: `$90` STASH, `$91` FETCH, `$B0`/`$B1` the same with
  autoload. `$DF00` bit 6 = END OF BLOCK.
- REU DMA stalls the CPU. At 64 MHz a DMA moves roughly 7.8 B/µs (stash) or
  4.3 B/µs (fetch), while the CPU can fill memory at about 15.75 B/µs, so the
  on-chip crypto profiles deliberately avoid REU DMA for field arithmetic and
  use the REU **only** for the P-256 comb table (`ec_precompute_256`, 16 KB at
  REU bank 2 offset `$0000`). The client additionally FETCHes that table in
  256-byte pages for cache validation; no REU DMA is used for field arithmetic.
- The REU address wraps at the configured size; large transfers should be
  split so `(addr & $07FFFF) + len <= $080000`.
- REU bank 2 uses `$020000`–`$023FFF` for the table, `$024000`–`$02402F`
  for a 48-byte format/library-version/SHA-256 cache header, and
  `$027FFC`–`$027FFF` for probe scratch. `src/reu_cache.s` validates every
  table byte before reuse and rebuilds on any mismatch.
- REU bank 3 (`$030000`–`$0307FF`, 2 KB) holds the known-host table
  (`src/hostkeys.s`): 16 fixed 128-byte slots (slot `i` at `$030000 + i*128`)
  whose 92-byte record is magic `C64KHOST`, format version, `srv_host` text,
  port, SHA-256 of the accepted host key `K_S`, and a SHA-256 over the
  preceding 60 bytes. A slot is written with STASH only when the user
  accepts a host key with `Y` (matching slot updated in place, else first
  empty slot, else slot 0) and read with FETCH at the TOFU prompt on every
  connection. REU contents survive C64U resets and PRG reloads (the bank-2
  cache does), so accepted host keys are remembered across power-off as long
  as the REU is enabled; banks 0–2 are used by c64-nist-curves.
- **The address and length registers advance during a transfer and keep the
  advanced values.** After a block the C64 address (`$DF02/$DF03`) and the REU
  address (`$DF04-$DF06`) point one past the last byte and the length register
  (`$DF07/$DF08`) reads 1; only the autoload flag (command bit 5, `$B0`/`$B1`)
  restores the values last written. `$DF0A` bit 7 fixes the C64 address and
  bit 6 the REU address. Measured on a C64 Ultimate 1.2.1: a STASH with length
  `$0F` moves 15 bytes (the length register is the count, `0` = 65536), and a
  FETCH issued without rewriting `$DF02-$DF08` reads from the advanced REU
  address instead of the block just stashed.
- C64SSH's probe (`hwcheck.s`) writes a 4-byte signature to REU `$027FFC`,
  clears the RAM buffer, reads it back and compares. It rewrites the whole
  register set (`reu_probe_setup`) before **each** command, because the STASH
  advances the addresses and leaves the length at 1 - on real hardware the
  probe without that reported "REU disabled" on a machine with the REU enabled
  (`REU Size 16 MB`), while the emulator passed because its REU model did not
  advance the registers. `build/emu6502` now models the advance, the fixed
  address bits and the autoload reload, so the emulator tests catch this class
  of bug. With the REU disabled the registers are open bus, the DMA does
  nothing, and the probe fails cleanly. Because the probe tests the exact bank
  the comb table uses, it also accepts a 128 KB REU if the firmware aliases
  bank 2 into bank 0 and rejects any configuration where the table could not
  be stored.

## 5. Command Interface (UCI)

- Registers `$DF1C`–`$DF1F`: `$DF1C` control (write `$01` PUSH_CMD, `$02`
  DATA_ACC, `$04` ABORT, `$08` CLR_ERR), `$DF1D` ID (`$C9`), `$DF1E` response
  data, `$DF1F` status data. Status strings such as `00,OK`,
  `01,CONNECTION CLOSED BY HOST`, `84,CONNECTION FAILED`.
- Targets: 1/2 DOS, **3 Network**, **4 Control**, 5 SoftwareIEC, 6 HTTP.
  Command length limit 895 bytes.
- C64SSH uses Network (IDENTIFY, OPEN_TCP, READ_SOCKET, WRITE_SOCKET,
  CLOSE_SOCKET, GET_RANDOM) and Control (palette: `$04 $51` GET_PALETTE,
  `$04 $53` SET_PALETTE_COLOR, `$04 $54` RESET_PALETTE).
- The palette commands are runtime-only (not saved to flash). At 64 MHz a
  SET_PALETTE takes ≈ 0.37 ms and GET_PALETTE ≈ 0.32 ms, so the amber profile
  switch and restore are effectively instantaneous.
- `READ_SOCKET` should not be issued per frame unless data is expected; the
  client polls once per session-loop iteration, which is fine at the measured
  network throughput (next section). An empty read can take about 40 ms on
  firmware 1.2.1 — the client's `net_poll` handles `NODATA` and retries.

## 6. Networking throughput and what it means

Measured on C64U hardware (third-party benchmarks, see sources):

| Link | TCP throughput |
|---|---|
| Ethernet 100 Mbps | ≈ 600 kB/s (≈ 4.8 Mbit/s; the rest is software/firmware overhead) |
| Wi-Fi (5 Mbit/s FPGA link) | ≈ 300 kB/s |

For C64SSH this is far more than interactive text needs: a full 40×25 screen
is 2 KB, an SSH record is a few dozen bytes of header/padding per keystroke or
echo, and the whole handshake is a handful of KB. The 64 MHz CPU is the
bottleneck, not the network: a single `CHANNEL_DATA` encrypt + echo decrypt +
80-column redraw is up to ~235k cycles (~4 ms at 64 MHz), and a cold-cache
table build dominates connection setup.

## 7. Video and the 80-column question

The C64U video output is a standard VIC-II picture upscaled/emulated to HDMI
1080p at 50 or 60 Hz (plus the analog DIN outputs). The firmware exposes **no
second VIC, no additional video mode and no extended VIC registers**, so the
80-column mode remains a software bitmap job:

- 80×25 with 4×8 glyphs in the 320×200 hires bitmap (`$2000`), one screen-wide
  colour theme — the colour cell is 8 pixels wide, so per-cell colour is
  impossible by construction in this mode.
- 40×25 with 8×8 glyphs and per-cell foreground/background colour through the
  1000-byte colour matrix at `$0400`.

The hires bitmap is stored the way the VIC-II fetches it: the chip reuses its
character fetch for bitmap cells, so a cell is **8 consecutive bytes**, one per
pixel row — pixel row `py` of cell `(row, col)` lives at
`$2000 + row*320 + col*8 + py` (`r_cell_ptr`/`r_blit8` in `src/render.s`).
That is character-major, the same addressing as the character modes. A
40-byte-per-pixel-row layout ("row-interleaved") looks tidier in a memory dump
but every glyph comes out sliced across cells on real hardware — the
second C64U photo showed exactly that: the correct menu layout with the ink
of each row smeared into full-width bands, which is what a character-major
fetch of a row-interleaved bitmap produces. `build/emu6502` models the VIC-II
picture (`frame FILE`) with the character-major fetch, and `test_vic_display`
also pins the bitmap bytes in memory so the emulator and the renderer cannot
drift together again.

### The CPU-port (`$01`) trap — real-hardware only

The 6510 port at `$01` is the PLA bank select: bit 0 LORAM, bit 1 HIRAM, bit 2
CHAREN. The I/O block at `$D000-$DFFF` (VIC, SID, CIA1/CIA2, the REU at
`$DF00-$DF0F`, the UCI at `$DF1C-$DF1F`) is only reachable when **CHAREN = 1
and at least one of LORAM/HIRAM is set**. With `$01 = $34` (LORAM = HIRAM = 0)
CHAREN is *ignored* and the CPU sees plain RAM across the whole I/O area.
That was the real-hardware failure: the emulator had no `$01` model, tests
passed, but on the C64U every VIC register write, CIA1 key read, REU/UCI
access and `$D031` write landed in RAM, so the screen kept the VIC state the
loader left behind (the Ultimate menu's text mode and font showing the
client's own screen matrix bytes — which is why the photo looked like a grid
of `F`s with a `U` at the cursor cell rather than the menu).

C64SSH's boot stub therefore writes **`$01 = $35`** (LORAM = 1, HIRAM = 0,
CHAREN = 1) before it touches any I/O: RAM at `$A000-$BFFF` (the BANK
segment belongs there; with HIRAM = 0 the PLA keeps BASIC banked out, so
LORAM alone does not map BASIC in), I/O at `$D000-$DFFF`, RAM at
`$E000-$FFFF` (BSS and the IRQ/NMI vectors). `build/emu6502` now models this
gate (`$01` starts at `$37`, the KERNAL boot state) and `tests/test_client.py`
has a regression layer that fails with `$34` and passes with `$35`.

Sources: <https://codebase64.org/doku.php?id=base:memory_management>,
<https://github.com/bdgscotland/c64-kb/blob/main/pitfalls/banking.md>,
`C64 PLA Dissected` (Table A.4/A.5).

What the C64U hardware *does* contribute:

| Feature | Effect on C64SSH |
|---|---|
| 64 MHz CPU (`$D031` index 15) + no badline/sprite stalls | The main enabler: full 80-column redraw is ~1.70 M cycles ≈ 26.6 ms at 64 MHz (vs ~1.7 s at 1 MHz). The renderer still updates only dirty rows, so typing is fast. |
| REU | Not a display device: it cannot feed the VIC and DMA stalls the CPU. Used only for the P-256 comb table. |
| HDMI 1080p | 320×200 is doubled to 640×400 with plenty of resolution to spare, but there is no higher-resolution text mode to program. 4×8 glyph legibility on HDMI remains a hardware-check item. |
| UCI palette (`SET_PALETTE_COLOR`) | The amber CRT theme (profile `3`): redefines C64 colour 7 to `FF B0 00` for the duration of the session and restores the saved RGB afterwards. |
| NKRO mechanical keyboard | No key ghosting in the direct CIA1 matrix scan; rollover is handled by the scan, not the firmware. |
| Ethernet / Wi-Fi | Ample for interactive SSH (see section 6). |

## 8. Finding and driving a device from a host (REST API)

`tools/c64u_find.py` and `tests/test_hw_c64u.py` talk to the machine
directly; verified against **C64 Ultimate, firmware 1.2.1s2p24, FPGA 126,
core 1.50** (`/v1/info`: `git_commit_hash 800f9579`, hostname
`C64-Ultimate-XXXXXX`).

| Purpose | How |
|---|---|
| Find the device | Ultimate Ident Service, **UDP port 64**: send `json<token>` (token ≤ 32 bytes) to the /24 broadcast or unicast; reply is JSON with `product`, `firmware_version`, `fpga_version`, `core_version`, `hostname`, `unique_id` (see `tools/c64u_find.py`) |
| Identity | `GET /v1/info` → product, firmware, git hash, FPGA/core, hostname, `unique_id`, `ethernet_mac`, `wifi_mac` (200, no password on this unit) |
| Read the C64 | `GET /v1/machine:readmem?address=XXXX&length=N` → raw bytes (`application/octet-stream`); banked like the CPU, so with `$01 = $35` it reads VIC/CIA/REU/UCI registers, `$A000-$BFFF` and `$E000-$FFFF` RAM. `$0000/$0001` read RAM below the 6510 port, not the port latch |
| Write the C64 | `PUT /v1/machine:writemem?address=XXXX&data=HHHH…` (decoded through the bank configuration in force; works for `$DF00-$DF0A` REU registers) |
| Run a PRG | `POST /v1/runners:run_prg` with the PRG as the request body: resets the machine, DMA-loads and runs it |
| Keystrokes | `POST /v1/machine:input` with `{"events":[{"kind":"keyboard","inputs":["3"],"transition":"tap"}]}`. Verified key names on firmware 1.2.1: single chars (`0`–`9`, `a`–`z`), `space`, `return`, `period`, `inst_del` (DEL), `cursor_up_down` (cursor down; hold `left_shift` for cursor up), `run_stop`, `left_shift`, `commodore`, …; `down`/`del` are rejected. A batched burst can drop characters against a client that also services the network between matrix scans - space taps ~0.35 s apart |
| Login form | Verified on the device (40-col build boots into it; 80-col build after profile key `3`): `cursor_up_down` to Port, `inst_del` to erase, digits + `return` validates and connects; `99999` shows `! Port 1-65535`, `10.0.0.` shows `! Bad IP` (form stays open, `srv_port_num` kept); `PUT /v1/machine:writemem` can flip `lg_method` in RAM for test use |
| Menu screen | `GET /v1/machine:menu_screen` (1000 char + 1000 colour bytes) - answers `404 {"errors":["Menu screen unavailable."]}` while the Ultimate menu is closed |
| Other probes | `GET /v1/machine:debugreg` → `{"value":"00"}`; `/v1/configs` lists categories and items (`C64 and Cartridge Settings` → `RAM Expansion Unit`, `REU Size`, `Command Interface`, `Map Ultimate Audio $DF20-DFFF`). `machine:info`, `machine:screenshot` and `GET runners:run_prg` answered 404 on 1.2.1s2p24; `/openapi.yaml` on the device lists only configs/drives/help/info/version |

Real-hardware verification done this way (`make test-hw`, both client builds,
against a **stock-config** OpenSSH 10.5 sshd on the LAN — ed25519 + ecdsa +
rsa host keys, no algorithm pinning):

- **c64ssh40.prg** (40×25 colour): boots straight into the **login form** at
  40 columns with **no profile chooser** and no settings menu — title, `Host:` /
  `Port:` / `User:` / `Password:` (no `Auth:` row, Host active, `lg_method =
  1` password-only), `RETURN connect`
  (VIC `D011=$3B` — bit 7 reads back as the live raster line's bit 8, so
  the test masks it (`$3B` and `$BB` are the same mode) — `D018=$19` read
  back = `$18 | 1`, `DD00=$97` → bank 0,
  `D031=$8F` turbo accepted, matrix `$F0` with `0x0F` for the reverse-video
  Host field and the cursor cell, all 1000 bitmap cells == `font8`
  character-major); `RETURN` → KEX + TOFU prompt
  ≈ 30 s after boot; `y` → public-key auth (enabled for the test by writing
  `lg_method = 0` in RAM; the UI is password-only) → interactive shell at
  ≈ 32 s; `echo hello123` output at ≈ 38 s; sshd log `Accepted publickey`.
- **c64ssh80.prg** (80×25 monochrome): profile chooser at 80 columns (matrix
  `$D0` green, keys `2=80x25 green / 3=80x25 amber / 4=80x25 white`, no
  settings block); `3` → matrix `$70` amber **login form** (Host active,
  no Auth row), `RETURN` → KEX + TOFU prompt ≈ 30 s; public-key auth + shell
  ≈ 33 s; `echo hello123` at ≈ 38 s; sshd log `Accepted publickey`.

**KEXINIT size finding (fixed):** the first single-binary client capped the
server KEXINIT at 1024 payload bytes (`SSH_KEXINIT_MAX` / `is_buf`). A stock
OpenSSH 10.x server sends a ~1035-byte KEXINIT (ed25519 + ecdsa + rsa host
keys, unpinned lists), which the cap rejected before parsing: the device
stopped on `KEX/host key failed.` with `kex_err = KEX_ERR_WIRE`. The test
rig's sshd had only ever pinned tiny algorithm lists, so the emulator suite
missed it. The client now streams the exchange hash (`sha256_init` +
`V_C‖V_S‖I_C‖I_S` while parsing KEXINIT, continued in `ssh_kex_ecdh_reply`
with `K_S‖Q_C‖Q_S‖K`) and bounds a server KEXINIT only by `RX_MAX_PLEN`
(1452). `tests/test_client.py` now has a stock-config e2e layer whose
`kexinit_probe` asserts the server KEXINIT payload is >1024 bytes
(measured 1035 on OpenSSH 10.5).

**LoginGraceTime 20 finding (fixed):** OpenSSH ends any connection whose
authentication has not finished within `LoginGraceTime` (default 120 s;
`server.local` had ~20 s). The C64 handshake took ~22–24 s from `net_open`
(X25519 base ~7 s + X25519 scalarmult/ECDSA verify ~15 s), so the server
hung up before the password was sent: `Protocol error / link lost.` /
`Closed during handshake.` Three fixes (see [CLIENT.md](CLIENT.md#short-logingracetime-servers-q_c-precompute-and-known-host-memory)):
(1) `ssh_kex_ecdh_prepare` computes `Q_C` *before* `net_open` (only ~15.5 s
of KEX remains after TCP connect); (2) `transport_reset` clears per-connection
transport state before each connection (a retry after an accepted host key
otherwise sent its KEXINIT encrypted with the previous connection's keys);
(3) the accepted host key is stored in REU bank 3 so the next connection to
the same host:port prints ` (known host)` and skips the TOFU prompt (no
key-press race inside the grace window; a changed key prints `WARNING: host
key changed!`). Verified on hardware: local LAN sshd with `LoginGraceTime
20` — TOFU prompt 15.5 s after connect, `y`, `Failed password` in the sshd
log (no `Timeout before authentication`); `server.local:22` — prompt at
24.25 s after RETURN, `Authentication failed.` at 26.87 s; second connect
skipped the prompt (`(known host)`). If a server's grace time is still too
short for the first connect, set `LoginGraceTime 120` in `sshd_config` and
reload sshd.

**OpenSSH 10.6 post-auth hostkeys-00 finding (fixed in 0.4.3):** the user's
"attempt failed" after typing the password on the device was *not* an auth
failure. `server.local` runs OpenSSH 10.6, which enables the hybrid
post-quantum host key `ssh-mldsa44-ed25519` by default. Right after
`USERAUTH_SUCCESS` sshd's `notify_hostkeys()` sends `SSH2_MSG_GLOBAL_REQUEST
"hostkeys-00@openssh.com"` (want_reply 0) carrying **all** host keys — rsa
(407 B) + ecdsa (104 B) + ed25519 (51 B) + ML-DSA-44 (~1.4 KB) → payload
~1974 B, `packet_length` ~1984, ~2004 B on the wire. The transport's fixed
`RX_MAX_PLEN` (1452) rejected that packet (`RX_BADPKT` → result 9 `Protocol
error / link lost.`) even though the password had already been accepted
(device RAM right after the failure: `rx_seq = tx_seq = 3`, `chan_open =
0`, no MAC/KEX error; a bogus-user probe to the same server stopped at
`rx_seq = 3` on the auth reply itself). Local tests never saw it because
the local OpenSSH 10.5 sshds have no ML-DSA host key (~603 B hostkeys
packet) and real-sshd layers only used public-key auth. Fix: `rx_pkt` is
now the last BSS item immediately before `BSS_UNION` (linker assert), and
after `auth_phase` sets `auth_done` `transport_recv` accepts
`packet_length` up to `RX_MAX_PLEN_BIG` (3040), so `rx_pkt` grows into the
KEX/auth union, which is dead post-auth (1472 + 1602 = 3074 B available).
`transport_reset` clears `auth_done` so a new connection starts with the
small window again. `MockSshd` now sends a 2 KB hostkeys-00 request after
`USERAUTH_SUCCESS` (emulator password layer; verified that restoring the
1452 limit reproduces `Protocol error / link lost.`), and
`tests/test_hw_c64u.py` adds a real-hardware **password** stage against a
LAN `MockSshd` that sends the same packet.

**Channel window 256 + fish startup queries finding (fixed in 0.4.4):**
monitoring the first live password login to `server.local` on the C64U
(0.4.3) showed authentication succeeding (`auth_done = 1`, channel open,
`fish` 4.x running) and then a stall: the screen showed fish's DCS
XTGETTCAP query as text (`0q+q696e646e+q71756572792d6f732d6e616d65`), 173
bytes of fish's "could not read response to Primary Device Attribute query"
warning, and then nothing — `tx_seq = 6`, `rx_seq = 10`, no errors,
`rem_win` = 2 MB − 1 (one user key sent), `kbd_last_tod` still ticking (the
client loop was alive). Root cause: `channel_phase` sent the `CHANNEL_OPEN`
initial window as `lda #1 / ldx #0 / jsr w_u32`, but `w_u32` only encodes
16 bits (`00 00 A X`), so the wire carried `00 00 01 00` = **256** instead
of 65536 (`00 01 00 00`). sshd honoured that 256-byte window, sent 81 bytes
of fish's query batch + 173 bytes of the warning = 254 bytes, and stopped;
the client's `loc_win` started at 65536, so it never sent a
`CHANNEL_WINDOW_ADJUST`. All earlier tests stayed under 256 bytes of shell
output, which is why the emulator and mock tests never saw it. Fix:
`w_u32_win64k` in `CLIENT_BANK` writes `00 01 00 00`. `MockSshd` now
honours the client's advertised window like a real server (splits
`CHANNEL_DATA`, waits for `CHANNEL_WINDOW_ADJUST`), sends a fish-style
startup batch (DCS/XTGETTCAP, XTVERSION, kitty, DA1 + >256 B of output) and
the client now also skips DCS strings, keeps parsing CSI after `$3A-$3F`,
ignores private-marker CSI (`ESC [ ? ...`) and answers DA1 (`ESC [ 0 c`)
with `ESC [ ? 1 ; 2 c`, so fish starts without its 10 s wait/warning and
the query text never reaches the screen. Verified in the emulator (old
window 256 → `BIGEND` never arrives; with the fix the whole batch arrives)
and on the real C64U (`tests/test_hw_c64u.py` password stage, same batch).

**Two-build split:** to recover memory the client is built as
`build/c64ssh40.prg` (40×25 colour: `font8` 1 KB, 3 × 1000-byte grids,
no amber module, no display-profile chooser — boots into the login form) and
`build/c64ssh80.prg` (80×25 monochrome: `font4` 512 B, 2 × 2000-byte grids,
amber CRT, profile chooser keys `2/3/4` → login form), from the same sources
with `-D BUILD40` / `-D BUILD80`. See the memory table in
[CLIENT.md](CLIENT.md#2-memory-map-srcc64sshcfg).

## 9. Sources

Primary / official:

- Commodore product page and specification table: <https://commodore.net/computer>
- C64U User's Guide (1st edition): <https://downloads.commodore.net/documentation/C64U/c64u-user-guide-1st-edition.pdf>
- C64C Ultimate User's Guide 1.2 (REU default disabled and menu path, network, etc.): <https://downloads.commodore.net/documentation/C64U/c64cu-user-guide-1.2.pdf>
- C64U wiki, technical specifications: <https://c64u.org/dokuwiki/technical_specifications>
- Ultimate documentation — turbo mode settings and `$D031`/`$D030`/`$D07A`/`$D07B`: <https://1541u-documentation.readthedocs.io/en/latest/config/turbo_mode.html>
- Ultimate documentation — UCI architecture, Network target, Control target: <https://1541u-documentation.readthedocs.io/en/latest/uci/core_uci_architecture.html>, <https://1541u-documentation.readthedocs.io/en/latest/uci/network_target.html>, <https://1541u-documentation.readthedocs.io/en/latest/uci/control_target.html>

Measurement-rich third-party notes (cross-checked against the public
1541ultimate source and C64U 1.2.1 measurements by their author):

- chrisgleissner/c64bridge hardware notes: <https://github.com/chrisgleissner/c64bridge/blob/main/data/ultimate/hardware.md>
- REU notes: <https://github.com/chrisgleissner/c64bridge/blob/main/data/ultimate/reu.md>
- UCI notes: <https://github.com/chrisgleissner/c64bridge/blob/main/data/ultimate/uci.md>
- Benchmarks: <https://github.com/chrisgleissner/c64bridge/blob/main/bench/results/summary.md>
- Turbo library manual: <https://github.com/xahmol/ultimate-uci-oscar64/blob/main/docs/TURBOCONTROL_MANUAL.md>
- Community C64U guide (menu paths, Wi-Fi/Ethernet, firmware release history): <https://myc64u.com/all.html>
- Ultimate Ident Service (UDP port 64) and REST API: <https://1541u-documentation.readthedocs.io/en/latest/howto/discovery.html>, <https://1541u-documentation.readthedocs.io/en/latest/api/api_calls.html>
- REU register behaviour (address advance, autoload, fixed-address bits): <https://github.com/bdgscotland/c64-kb/blob/main/docs/hardware/reu-reference.md>, <https://codebase64.net/doku.php?id=base:reu_programming>
