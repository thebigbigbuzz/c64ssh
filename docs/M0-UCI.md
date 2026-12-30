# M0(a) UCI socket spike — results

Date: 2026-12-28
Status: **assembled and mock-verified in py65**; real-hardware run pending.

## What it proves

`src/m0_uci.s` is a pure `ca65` 6502 program that exercises the C64 Ultimate
UCI Network target from assembly end to end:

1. **UCI detection** — reads the identification register `$DF1D`; `$C9` means
   the Command Interface is enabled. Otherwise it shows setup instructions.
2. **OPEN_TCP** — `$03 $07 <port_lo> <port_hi> <host> $00`.
3. **WRITE_SOCKET** — `$03 $11 <handle> <request bytes>`.
4. **READ_SOCKET loop** — `$03 $10 <handle> <len_lo> <len_hi>` with 512-byte
   requests, repeated until the screen fills, the peer closes (`01,...`), a
   non-`00` status appears, or 8 reads have run. Each response's 2-byte
   length header is parsed and clamped to the bytes actually returned.
5. **CLOSE_SOCKET** — `$03 $09 <handle>`.

Status lines and the first 18 lines of response text are shown on the 40×25
full-colour bitmap screen (white on black, blue header bar) using the same
8×8 font as the M0 video card.

`build/m0_uci.prg` is 6,145 bytes, load address `$0801`, BASIC `10 SYS 2061`.

## Configuration

Edit `src/m0_uci_config.inc`, then `make`:

```asm
.define UCI_HOST "example.com"
.define UCI_PORT 80
.define UCI_REQUEST_PATH "/"
```

Defaults issue `GET / HTTP/1.0` with `Host: <UCI_HOST>` to prove DNS, TCP,
write, multi-chunk read, and close. To smoke-test an SSH server, set
`UCI_PORT 22`; the server's `SSH-2.0-...` banner arrives immediately after
`OPEN_TCP` (the spike will still send the HTTP GET bytes, which the SSH server
will reject after printing the banner; that is fine for a spike).

## Hardware requirements

- A C64 Ultimate with firmware 1.2.1 or later.
- **Command Interface = Enabled** (UCI is off by default).
- Network connected (Ethernet or Wi-Fi).
- Optional: **Turbo Control = C64U Turbo Registers** for 64 MHz
  (`$D031 = $8F` is written at start; ignored otherwise).

If UCI is disabled, the program displays:

```
UCI NOT DETECTED, ID=$xx
Enable Command Interface in C64U menu:
  C64/Cartridge Settings ->
  Command Interface = Enabled
Then reset and run this PRG again.
```

## UCI transport notes

These follow the documented UCI register API and the proven timing pattern in
`JC-000/c64-https` (MIT; see `THIRD-PARTY-NOTICES.md`):

- Registers: `$DF1C` status (read) / control (write), `$DF1D` command queue
  (write) / ID (read, `$C9`), `$DF1E` response-data queue (read), `$DF1F`
  status-line queue (read).
- Control bits: `$01` PUSH_CMD, `$02` DATA_ACC, `$04` ABORT, `$08` CLR_ERR.
- Status bits: `$80` DATA_AV, `$40` STAT_AV, `$30` STATE, `$20`
  reply-valid (state `10`/`11`), `$08` ERROR, `$04` ABORT_PENDING, `$01`
  CMD_BUSY.
- **Fence after UCI register writes:** `uci_settle` is a 5 × 217 loop
  (~5,455 cycles, ~85 µs at 64 MHz, ~5.5 ms at 1 MHz). The FPGA needs this
  gap to latch command bytes and control writes; the value matches c64-https's
  empirically tuned minimum with margin.
- **Push/reply:** clear ERROR, write PUSH_CMD, wait until
  `(status & $28) != 0` — STATE bit 5 means the reply is staged (an empty
  reply still sets it); ERROR means the push was rejected.
- **Queues:** reading `$DF1E`/`$DF1F` auto-advances the FIFO. Do **not** pulse
  DATA_ACC per byte; exactly one DATA_ACC pulse after draining response data
  and the status line ends the transaction and resets both queues.
- **Status line:** the status queue carries ASCII such as `00,OK` or
  `84,UNRESOLVED HOST`; it is captured into `status_buf` (max 63 bytes) and
  NUL-terminated.
- **Timeouts:** wall-clock 25 s (`UCI_TIMEOUT_TENTHS = 250`) using the CIA1
  Time-of-Day tenths register, which is independent of CPU turbo speed. This
  covers `OPEN_TCP`'s blocking DNS lookup (about 18 s to an unreachable host
  per the plan's measurements).
- **Reads:** the response FIFO is drained with `DATA_AV` polled before every
  byte; reads are not fenced (matching c64-https's default).
- **REU overlap:** UCI registers `$DF1C–$DF1F` overlap REU register mirrors.
  The spike only addresses UCI and does not touch REU registers.

## Memory layout

| Range | Contents |
|---|---|
| `$0801–$080C` | BASIC stub (`10 SYS 2061`) |
| `$080D–$0FDE` | code (1,996 bytes) |
| `$0FDF–$1265` | strings and message tables (647 bytes) |
| `$1266–$1A65` | 8×8 font (2,048 bytes) |
| `$1A66–$1FFF` | zero fill in the load image |
| `$2000–$3FFF` | VIC bitmap (filled at runtime, not in the file) |
| `$0400–$07E7` | VIC screen matrix (filled at runtime) |
| `$4000–$4647` | BSS: `screenbuf` 1000 B, `resp_buf` 544 B, `status_buf` 64 B |
| `$0380` | test-harness sentinel (`$A5` written before final halt; harmless cassette-buffer byte) |

## Verification (mock UCI in py65)

`tests/test_m0_uci.py` loads `build/m0_uci.prg`, runs the real 6502 code on
py65, and mocks the UCI register state machine at `$DF1C–$DF1F` plus a
scripted Network target.

Scripted response: an HTTP/1.0 response of 596 bytes (longer than one
512-byte read, with lines short enough to fit the 18 response rows).

Result: **PASS**

- `OPEN_TCP` received host `example.com`, port `80`.
- `WRITE_SOCKET` received the exact 37-byte request:
  `GET / HTTP/1.0\r\nHost: example.com\r\n\r\n`.
- `READ_SOCKET` requested `[512, 512]` bytes; 596 bytes displayed over two reads.
- `CLOSE_SOCKET` called once; UCI queues empty and idle after the program halts.
- The entire 1000-byte text screen matches the reference, including:
  ```
  C64SSH UCI SOCKET SPIKE - M0(a)
  UCI: present, ID=$C9
  HOST: example.com:80
  OPEN_TCP: 00,OK handle=1
  WRITE_SOCKET: 00,OK sent 37/37
  READS: 2  BYTES: 596
  CLOSE: 00,OK  SPIKE DONE - RESET C64
  ```
  followed by the wrapped HTTP response on rows 7–24.
- A short-response scenario (40 bytes) is also run: the first READ returns the
  whole body, the second READ receives `01,CONNECTION CLOSED BY HOST`, and the
  summary shows `READS: 1  BYTES: 40  EOF` (the closed branch is exercised).
- The no-UCI path (`$DF1D` reads `$FF`) displays the setup instructions and
  issues no UCI commands.
- Emulated run cost (mock replies are immediate): 631,854 instructions /
  1,974,277 cycles for the present path (≈31 ms of local CPU at 64 MHz before
  network latency); 87,056 instructions for the no-UCI path.
- `build/preview/emu_uci_spike.png` is rendered from the emulated VIC RAM.

## What still needs real hardware

The mock validates command framing, queue handling, response parsing, screen
output, and the no-UCI path. It cannot validate:

- real DNS/TCP timing (`OPEN_TCP` blocks; 18 s worst-case DNS),
- the ~40 ms empty-`READ_SOCKET` behaviour on firmware 1.2.1,
- UCI fence timing at 64 MHz and 1 MHz on the C64U FPGA,
- exact state-bit timing around PUSH_CMD/reply-valid,
- whether firmware returns the two-byte READ_SOCKET length header on a
  `01,CONNECTION CLOSED BY HOST` reply (the spike treats `01` as EOF and does
  not parse data for it),
- `GET_RANDOM` (`$03 $20`) and REU DMA with the display active.

## Hardware validation checklist

1. Enable Command Interface and network; copy `build/m0_uci.prg` to USB/SD.
2. Run it; confirm `UCI: present, ID=$C9` and `HOST: example.com:80` appear
   immediately (drawn before the blocking DNS/TCP call).
3. Wait for `OPEN_TCP: 00,OK handle=N` (up to ~20 s worst case).
4. Confirm `WRITE_SOCKET`, `READS`, `BYTES`, and `CLOSE` results, and that
   HTTP response text appears on rows 7–24.
5. Try `UCI_PORT 22` against a local OpenSSH server to see the `SSH-2.0-...`
   banner.
6. Test with Command Interface disabled: should show the setup message.
7. Test at 64 MHz and 1 MHz; note the 1 MHz timing (the fast-path local code
   was ~2 s of emulated cycles; real network waits dominate).
8. Capture a screenshot / photo of the screen.

## Next steps after hardware validation

- Port the `m0_uci` primitives into the M1 platform skeleton as `net_open`,
  `net_read_async`, `net_write`, `net_close`, `net_poll` (non-blocking
  scheduler rather than the spike's blocking sequence).
- Add UCI `GET_RANDOM` and UCI DOS persistence spikes.
- Begin M1 memory-map/loader work (fonts near `$C000`, REU rings/overlays).

## Run the UCI socket spike on a C64 Ultimate

1. In the Ultimate menu enable **Command Interface** and connect the network.
2. Copy `build/m0_uci.prg` to USB/SD and run it.
3. It shows `UCI: present, ID=$C9`, connects to `example.com:80`, sends
   `GET / HTTP/1.0`, reads the response in 512-byte `READ_SOCKET` requests, closes
   the socket, and displays the status lines plus the first 18 lines of text.
4. To change host/port/path edit [src/m0_uci_config.inc](../src/m0_uci_config.inc)
   and run `make` again. Setting `UCI_PORT 22` against an SSH server displays its
   `SSH-2.0-...` banner.
5. With Command Interface disabled it shows the exact menu setup instructions.

On real hardware the program writes `$0380 = $A5` immediately before halting (a
cassette-buffer test sentinel); everything else is normal C64 memory.
