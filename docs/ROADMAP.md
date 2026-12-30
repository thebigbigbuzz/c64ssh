# Roadmap

C64SSH v0.4.13 is a working client, not a complete xterm or general-purpose
OpenSSH replacement. The items below are options for future work, not release
commitments. Current limitations are listed in
[CLIENT.md](CLIENT.md#9-known-limitations).

## Protocol and security

1. **Rekeying:** preserve the session and channel across a later KEXINIT, with
   strict sequence-number and packet-state handling.
2. **Broader server compatibility:** evaluate Ed25519 and RSA-SHA2 host-key
   verification, balanced against the nearly full memory map.
3. **Authentication options:** keyboard-interactive prompts and, if desired,
   a supported UI for the retained public-key implementation.
4. **Persistent host memory:** optional `known_hosts` import or file-backed
   storage. The current sixteen REU records are volatile and use slot 0 as the
   final eviction policy when full.
5. **Entropy review:** make weak-fallback use visible and evaluate stronger
   entropy/session hygiene without implying side-channel resistance.

## Terminal and UX

- Add alternate-screen handling, scroll regions and other xterm features only
  with regression tests and a memory plan.
- Consider `window-change` and terminal reflow; the current pty is fixed at
  40×24 or 80×24.
- Improve UTF-8/glyph coverage where common shell applications need it.
- Measure sustained output, typing latency and long-session stability before
  claiming the original performance targets.
- Keep both PRGs linkable: some memory areas have only a few bytes free.

## Hardware validation

- Repeat the real-hardware harness on current firmware and across Ethernet and
  Wi-Fi, PAL and NTSC where available.
- Review 4×8 glyph legibility on physical HDMI displays and the amber palette
  restore path.
- Exercise sustained typing/output, disconnects at each stage and longer soak
  sessions.
- Check UCI `GET_RANDOM` independently on supported Wi-Fi firmware.
- Confirm expected recovery after power-off: the REU cache and known-host
  records are volatile, so the client must rebuild/re-prompt cleanly.

The standalone M0 UCI spike can still be used for low-level timing experiments,
but it is not a prerequisite for the current client.
