# Roadmap and next steps

1. **Hardware checks still open on `build/c64ssh40.prg` / `build/c64ssh80.prg`**:
   enable Command Interface, the RAM Expansion Unit (RAM & ROMs) and Turbo
   Control = C64U Turbo Registers (64 MHz), connect to an OpenSSH server,
   confirm the TOFU fingerprint matches `ssh-keygen -lf`, public-key login,
   interactive typing and 40-column colour / 80-column monochrome legibility
   over HDMI, the amber palette override (`3`) and restore, and measure the
   on-hardware timings (cold P-256 table build ≈ 32 s at 64 MHz, cached rebuild
   avoidance, KEX, per-keystroke latency). Verify cache survival over a real
   C64U reset and a full power cycle.
2. Known-host table holds 16 `(host, port, key)` slots in REU bank 3
   (accepted keys skip the TOFU prompt and a changed key warns). A
   `known_hosts` import or more slots would be a natural extension.
3. Optional protocol width: rekeying, Ed25519/RSA host and user keys,
   `known_hosts` import, or keyboard-interactive auth (scrollback is done,
   REU ring up to 3.75 MB, and IL/DL landed in v0.4.13).
4. Run `m0_uci.prg` on hardware as well if a standalone UCI timing check is
   wanted (real DNS/TCP timing, FPGA fence timing, READ_SOCKET 40 ms empty
   read, `GET_RANDOM`, UCI DOS, REU DMA).
