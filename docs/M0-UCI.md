# M0(a) UCI socket spike

**Historical result, 2026-12-28:** the standalone spike was assembled and
mock-verified with py65. The production UCI driver has since been exercised on
real C64U hardware as part of the full client. This document records the
original experiment; it is not the current network architecture.

## What it demonstrates

[`src/m0_uci.s`](../src/m0_uci.s) exercises the Ultimate Command Interface
Network target from assembly:

1. Read `$DF1D` and require identification value `$C9`.
2. `OPEN_TCP` to the configured host and port.
3. `WRITE_SOCKET` with an HTTP/1.0 request.
4. Repeat 512-byte `READ_SOCKET` requests, parsing the two-byte response
   length and stopping on EOF, error, a full screen or eight reads.
5. `CLOSE_SOCKET`.

Status lines and up to 18 lines of response text appear on a 40×25 color
bitmap screen. `build/m0_uci.prg` is 6,145 bytes, loads at `$0801`, and starts
with `SYS 2061`.

## Configuration

Edit [`src/m0_uci_config.inc`](../src/m0_uci_config.inc), then rebuild:

```asm
.define UCI_HOST "example.com"
.define UCI_PORT 80
.define UCI_REQUEST_PATH "/"
```

The defaults send `GET / HTTP/1.0` with a matching Host header. Setting port
22 against an SSH server displays its banner, although the spike still sends
the HTTP request and is not an SSH client.

## UCI implementation notes

- Registers are `$DF1C` control/status, `$DF1D` command/ID, `$DF1E` response
  data and `$DF1F` status data.
- `uci_settle` supplies a roughly 5,455-cycle fence after register writes,
  following the empirically tuned c64-https pattern.
- A command is pushed with `PUSH_CMD`; the code waits for reply-valid or ERROR.
- Response and status FIFOs advance on reads. One `DATA_ACC` pulse after both
  queues are drained ends the transaction; it is not pulsed per byte.
- Status strings such as `00,OK`, `01,CONNECTION CLOSED BY HOST` and
  `84,UNRESOLVED HOST` are captured and NUL-terminated.
- CIA1 time-of-day provides a 25-second wall-clock timeout independent of CPU
  turbo speed.
- UCI registers overlap REU mirrors at `$DF1C`–`$DF1F`; the spike does not
  touch REU registers.

The production driver later reduced reads to 256 bytes and writes to 128-byte
chunks, and added per-connection buffer resets. See
[CLIENT.md](CLIENT.md#1-source-map).

## Mock verification

`tests/test_m0_uci.py` runs the real PRG on py65 with a scripted UCI register
state machine.

The principal scenario returned a 596-byte HTTP response and verified:

- `OPEN_TCP` received `example.com`, port 80;
- `WRITE_SOCKET` received the exact 37-byte request;
- two 512-byte reads returned and displayed 596 bytes;
- `CLOSE_SOCKET` ran once and both UCI queues were empty;
- the complete 1000-cell text screen matched the reference.

A 40-byte scenario exercised EOF on the following read. A no-UCI scenario
showed setup instructions and issued no commands. These tests validate command
framing, queue handling and screen output; they do not establish real DNS/TCP
or FPGA timing.

## Run the spike

1. Enable **Command Interface** and connect the C64U network.
2. Optionally enable **Turbo Control = C64U Turbo Registers** for 64 MHz.
3. Copy `build/m0_uci.prg` to USB/SD and run it.
4. The screen shows UCI detection, connection/write/read/close status and the
   first response lines.

With Command Interface disabled, the program displays the menu setup steps.
It writes `$A5` to `$0380` immediately before its test halt; this sentinel is
harmless cassette-buffer RAM on hardware.

For current real-hardware networking and test procedures, use
[BUILDING.md](BUILDING.md#real-hardware-harness-make-test-hw) and
[C64U-HARDWARE.md](C64U-HARDWARE.md#ultimate-command-interface-uci).
