# Crypto, KEX, and public-key authentication — verified

Date: 2026-12-29
Status: **implemented in 6502 assembly and emulator-verified against an
independent pure-Python oracle; the full client also passes against a real
OpenSSH `sshd` in the emulator.** Real C64U hardware validation remains pending.

This document covers the SSH-2 cryptographic building blocks behind the V1
profile: key exchange (`curve25519-sha256`), host-key verification
(`ecdsa-sha2-nistp256`), key derivation (RFC 4253 §7.2), and public-key user
authentication (`ecdsa-sha2-nistp256` with RFC 6979 deterministic nonces).

## What is implemented

| File | Contents |
|---|---|
| [src/ssh_defs.inc](../src/ssh_defs.inc) | SSH message IDs, buffer limits, status codes |
| [src/ssh_zp.s](../src/ssh_zp.s) | Application zero page at `$84–$BA` |
| [src/ssh_data.s](../src/ssh_data.s) | KEX transcript, auth, signing, and HMAC/DRBG buffers (APP segment) |
| [src/ssh_strings.s](../src/ssh_strings.s) | Version/algorithm strings, P-256 `n`, `p`, `n/2` |
| [src/ssh_wire.s](../src/ssh_wire.s) | SSH wire encoders/decoders, canonical mpint parser |
| [src/ssh_kex.s](../src/ssh_kex.s) | KEXINIT build/parse, X25519 ECDH, exchange hash H, host-key/signature verification, NEWKEYS, KDF A–F |
| [src/ssh_pubkey.s](../src/ssh_pubkey.s) | Public key derivation, RFC 6979 ECDSA P-256 signing, signed `SSH_MSG_USERAUTH_REQUEST` |
| [src/crypto_test.s](../src/crypto_test.s) | Vector-driven test harness (T1–T8) |
| [tests/test_crypto.py](../tests/test_crypto.py) | Pure-Python oracle and emulator runner |
| [tools/emu6502.c](../tools/emu6502.c) | Fast NMOS 6502 emulator with a minimal REU model (dev/test only) |

### Key exchange (`src/ssh_kex.s`)

- Client KEXINIT: cookie, `curve25519-sha256`, `curve25519-sha256@libssh.org`,
  `ext-info-c`, `kex-strict-c-v00@openssh.com`; host key
  `ecdsa-sha2-nistp256`; cipher `chacha20-poly1305@openssh.com` (both
  directions); MAC `hmac-sha2-256`; compression `none`.
- Server KEXINIT parser validates the server name-lists, records strict-KEX
  negotiation in `kex_flags` bit 0, and rejects trailing bytes. It also
  **starts the exchange hash**: `sha256_init`, then absorbs `V_C`, `V_S`,
  `I_C` and `I_S` (the server KEXINIT is hashed in place from `rx_pkt`). There
  is no server-KEXINIT copy buffer and no size cap any more: a stock OpenSSH
  10.x server sends a ~1035-byte KEXINIT payload (ed25519 + ecdsa + rsa host
  keys, unpinned algorithm lists), which the old 1024-byte `is_buf` rejected
  with `kex_err = KEX_ERR_WIRE` (the real-hardware 'KEX/host key failed.').
  Now only the transport packet limit (`RX_MAX_PLEN`, 1452) bounds it.
- `ssh_kex_ecdh_prepare` derives `Q_C` with X25519 (`x25519_base` on the raw
  private scalar `x25_priv_copy`) and stores it in `qc_pre` (32 B in BSS); it
  rejects the all-zero result. The client calls it **before** opening the TCP
  socket so the ~7 s base-point multiply at 64 MHz does not count against the
  server's `LoginGraceTime` (see CLIENT.md). The crypto harness T4 calls it
  before `ssh_kex_ecdh_init` as well.
- `ssh_kex_ecdh_init` copies `qc_pre` → `qc_buf` (rejecting all-zero) and
  builds `SSH_MSG_KEX_ECDH_INIT` (37 bytes).
- `ssh_kex_ecdh_reply` parses `K_S`, `Q_S`, and the signature blob; rejects
  zero/oversized/non-canonical mpints; computes the shared secret and rejects
  all-zero output; builds the SSH mpint `K`; continues the same SHA-256
  stream with `K_S`, `Q_C`, `Q_S` and `K` and calls `sha256_final` to get
  `H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)`; sets
  `session_id` on the first KEX only; parses `K_S` as
  `ecdsa-sha2-nistp256` / `nistp256` / `0x04||X||Y` (65 bytes); parses the
  signature blob (`string alg`, `string (mpint r || mpint s)`); verifies the
  ECDSA signature over `SHA-256(H)` with `ecdsa_verify_256`.
- `ssh_kex_build_newkeys` emits `SSH_MSG_NEWKEYS`; `ssh_kex_derive_keys`
  produces keys A–F (64 bytes each: two SHA-256 blocks per letter).
- Error codes (`kex_err`): `KEX_ERR_WIRE` (1), `KEX_ERR_ALG` (2),
  `KEX_ERR_SHARED` (3), `KEX_ERR_HOSTKEY` (4), `KEX_ERR_HOSTSIG` (5),
  `KEX_ERR_STATE` (6), `KEX_ERR_MPINT` (7).

### Public-key authentication (`src/ssh_pubkey.s`)

Entry points (all return C=0 / `ssh_status = AUTH_OK` on success):

| Routine | Behaviour |
|---|---|
| `ssh_pubkey_prepare` | Validates `1 <= d < n` from `auth_priv` (32-byte big-endian); computes `Q = d·G`; writes the SSH public-key blob to `pubkey_blob`/`pubkey_blob_len` (`string "ecdsa-sha2-nistp256" || string "nistp256" || string 0x04||Qx||Qy`) |
| `ssh_pubkey_sign` | Validates `d`; signs `sig_hash` (32-byte SHA-256) with RFC 6979 HMAC-SHA256 deterministic nonces and low-S normalization; outputs `sig_r`, `sig_s`, `sig_blob`/`sig_blob_len` (`string alg || string (mpint r || mpint s)`) |
| `ssh_pubkey_build_request` | Builds `SSH_MSG_USERAUTH_REQUEST` (method `publickey`, boolean TRUE) in `tx_buf`/`tx_len`, signs `string(session_id) || request-prefix` with SHA-256 and `ssh_pubkey_sign`, and appends `string(sig_blob)` |

Status codes (`ssh_status`): `AUTH_OK` (0), `AUTH_ERR_KEY` (1),
`AUTH_ERR_WIRE` (2), `AUTH_ERR_SIGN` (3).

Secret hygiene: after signing, `ssh_pubkey_sign` wipes the RFC 6979 DRBG
state, private scalar copies, HMAC key block, and message staging; both
`ssh_pubkey_prepare` and `ssh_pubkey_sign` also clear the library's `cm_k`
copy of the scalar. `auth_priv` itself belongs to the caller.

### Password authentication (`src/login.s`, RFC 4252 §8)

Selected at runtime in the boot menu's *Connection settings* screen (`5`), which
writes `lg_method` (0 = public key, 1 = password) and edits `auth_user` /
`lg_pass` in BSS2. No extra cryptography is involved; the password is sent
inside the encrypted transport:

| Field | Wire encoding |
|---|---|
| message | `byte 50` (`SSH_MSG_USERAUTH_REQUEST`) |
| user name | `string auth_user` (NUL-terminated, edited in the settings screen) |
| service | `string "ssh-connection"` |
| method | `string "password"` |
| change | `boolean FALSE` (no password-change request) |
| password | `string lg_pass` (NUL-terminated, RAM only) |

`login_build_request` writes this into `tx_buf`/`tx_len` exactly as
`ssh_pubkey_build_request` does for public-key auth; `auth_phase` then sends it
and waits for `SSH_MSG_USERAUTH_SUCCESS`. `SSH_MSG_USERAUTH_FAILURE` (51), and
message 60 in password mode (`SSH_MSG_USERAUTH_PASSWD_CHANGEREQ`, which C64SSH
cannot answer), return result code 6 (`Authentication failed.`).
`SSH_MSG_USERAUTH_BANNER` (53) is ignored. In password mode the client skips
`ssh_pubkey_prepare` (the ~12 s `d·G` derivation) and never uses `auth_priv`.
The mock server in `tests/test_client.py` (`MockSshd`) verifies the exact
bytes on the wire; see the *Password auth layer* in [CLIENT.md](CLIENT.md).

## Verification

`make test` builds `build/crypto_test.prg` and runs it under
`build/emu6502`; `tests/test_crypto.py` compares every output with the
pure-Python oracle. It needs **only the Python standard library** (P-256
affine arithmetic, X25519, RFC 6979, SHA-256/HMAC, SSH wire encoding).

| Test | What is checked |
|---|---|
| T1 | SHA-256("abc") |
| T2 | X25519 RFC 7748 §6.1 basepoint and shared-secret vectors |
| T3 | `ecdsa_verify_256` accepts a valid P-256 signature and rejects one with a flipped bit in `r` |
| T4 | Full KEX transcript: `I_C`, `I_S`, `V_S`, `K_S`, `Q_C`, `Q_S`, `K` mpint, `H`, `session_id`, NEWKEYS payload, and all 384 KDF bytes (A–F) |
| T4b | Same transcript (the harness re-parses KEXINIT first, restarting the streamed exchange hash) with a tampered host signature in `ECDH_REPLY` is rejected with `KEX_ERR_HOSTSIG` |
| T5 | Public key derivation (`Q = d·G`) and RFC 6979 ECDSA signing against RFC 6979 A.2.5 ("sample", SHA-256) with low-S normalization |
| T6 | Signed `SSH_MSG_USERAUTH_REQUEST` over the T4 `session_id`: parsed field-by-field, signature verified independently by the pure-Python verifier |
| T7 | Invalid private keys `d = 0` and `d = n` are rejected with `AUTH_ERR_KEY` |
| T8 | Private key / DRBG / HMAC / scalar scratch and `cm_k` are zero at halt |

Result: **PASS** (all outputs match; the full harness executes ~2.06 billion
emulated 6502 instructions, about 9 s in `build/emu6502`).

Run it directly:

```sh
make crypto
python3 tests/test_crypto.py
```

## Memory map (`src/ssh_client.cfg`)

| Range | Contents |
|---|---|
| `$0801–$9BFF` | Single contiguous PRG load image (CODE, RODATA, APP, vendor library segments) |
| `$9C00–$9FFF` | Shared quarter-square multiply table, built at boot by `mul_tables_init` (nist-curves); not in the PRG |
| `$0084–$00BA` | Application zero page (`ssh_zp.s`) |
| library ZP | Default library slots: nist-curves `$02–$03`, `$22–$2F`, `$3B–$3C`, `$FB–$FF`; x25519 `$14–$16`, `$1C`, `$1E–$2F`, `$40–$7F`; sha2 `$80–$83` |
| `$D000–$DFFF` | I/O; `$DFFF` write is the emulator halt sentinel (test harness only) |

The current `crypto_test.prg` is 37,889 bytes, mostly because `MAIN` is filled
to `$9BFF` with zeros. The APP segment is ~8.3 KB; library segments follow it.

`ec_precompute_256` builds the 16 KB Lim-Lee comb table into **REU bank 2**
(`$020000–$023FFF`). The standalone crypto harness calls it once per run. The
production client first validates a persistent cache in `src/reu_cache.s` and
calls the precompute only when that cache is absent or invalid.

The C64 Ultimate ships with the **RAM Expansion Unit disabled by default**
(*Memory & ROMs* → *RAM Expansion Unit*; default REU Size 2 MB). Any size of
256 KB or more covers bank 2; the client probes REU `$020000` with a 4-byte
STASH/FETCH round trip in `src/hwcheck.s` (`check_prereqs`) before starting
crypto work and aborts with result code 12 and setup instructions if the probe
fails. See [C64U-HARDWARE.md](C64U-HARDWARE.md).

## Vendored libraries

All archives are in [vendor/crypto](../vendor/crypto); see
[vendor/crypto/README.md](../vendor/crypto/README.md) for provenance, commit
hashes, build flags, and rebuild instructions.

| Archive | Upstream | Profile / flags | Licence |
|---|---|---|---|
| `x25519.a` | [JC-000/c64-x25519](https://github.com/JC-000/c64-x25519) @ `1fbf967` | on-chip multiply; `SHARED_SQTAB_INIT=1`, `LIB_SHARED_SQTAB_BASE=0x9c00`, `LIB_NO_BARE_EXPORTS=1` | MIT |
| `sha2-sha256.a` | [JC-000/c64-sha2](https://github.com/JC-000/c64-sha2) @ `846a49f` | SHA-256 only (`make lib-sha256`) | MIT |
| `nistcurves-p256-comb-onchip.a` | [JC-000/c64-nist-curves](https://github.com/JC-000/c64-nist-curves) @ `5b767d8` | `lib-p256-comb-onchip` + `LIB_NO_BARE_EXPORTS=1`; default sqtab base `$9C00` | no licence file in the upstream repo; see notices |

## Timing and REU cache

From the upstream library documentation (measured on C64 Ultimate hardware):

- `ec_precompute_256` (on-chip profile): ≈ 2,061 M cycles ≈ **32 s at 64 MHz**.
- ECDSA P-256 verify (on-chip profile): ≈ **11.8 s at 64 MHz**.
- X25519 scalar multiplication (on-chip profile): ≈ **7.0 s at 64 MHz**.
- Each ECDSA signing operation adds one fixed-base `k·G` scalar multiply (on
  top of the DRBG HMACs and one modular inversion). Public-key auth therefore
  costs one `d·G` multiply for `prepare` plus one `k·G` multiply per signature;
  the userauth request signs once.

The production client caches the deterministic comb table in REU bank 2.
A 48-byte header at `$024000` stores the cache format, library
major/minor/patch/ABI versions, table size, and SHA-256 of the complete 16 KB
table. `comb_cache_valid` FETCHes and hashes every page before a cached point
is used; `comb_cache_store` publishes a new header only after a rebuild and
hash complete. The prerequisite probe uses separate scratch at `$027FFC`, so
it cannot invalidate the table or header. A miss still shows the ~32 s
progress screen; a hit skips `ec_precompute_256`. REU contents survive C64
resets on the C64U according to the hardware research, but actual reset/full
power-cycle persistence still needs an on-hardware check.

## Known limitations and open items

- **Non-constant-time secret scalar multiplication.** c64-nist-curves states
  that both fixed-base and variable-base scalar multiplies are not
  constant-time and are intended for public scalars. This implementation uses
  them for secret scalars (`d·G` and `k·G`). The scalar scratch is wiped after
  use, but timing/power side channels are not addressed. On a standalone C64
  this is a pragmatic trade-off; do not treat it as side-channel hardened.
- **Transport integration:** done — the packet layer (`src/ssh_transport.s`),
  `chacha20-poly1305@openssh.com` record cipher (`src/ssh_cipher.s`) and the
  UCI Network driver (`src/ssh_net.s`) are wired into `src/c64ssh.s`; the
  full client runs in `build/emu6502` against OpenSSH 10.5 (see
  [CLIENT.md](CLIENT.md)). Rekeying is not supported (`SSH_MSG_KEXINIT`
  during a session is refused).
- **Strict KEX policy:** `kex-strict-c-v00@openssh.com` is advertised and the
  sequence numbers are reset at NEWKEYS as OpenSSH does.
- **No password / keyboard-interactive auth implementation.** Only the
  public-key path exists in assembly.
- **Host keys:** ECDSA P-256 only (no Ed25519 or RSA).
- **Compatibility:** the ECDSA signature verifier accepts both high-S and
  low-S signatures; our signer always emits low-S. The canonical mpint parser
  rejects non-canonical encodings (matching OpenSSH's behavior).
- **Hardware validation:** the client has been verified against a real
  OpenSSH `sshd` in `build/emu6502`, not yet on a real C64 Ultimate over UCI.
  `build/emu6502` is a functional instruction-level emulator, not a
  cycle-accurate C64. The C64U hardware prerequisites (UCI, REU, turbo
  registers) are described in [C64U-HARDWARE.md](C64U-HARDWARE.md).
- **Cache hardware validation:** cold builds, warm reuse, stale metadata,
  garbage, and table corruption are emulator-tested, including correct public-
  key derivation on a warm hit. Persistence through real C64U resets and full
  power cycles has not been measured.
