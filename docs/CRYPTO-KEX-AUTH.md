# Cryptography, key exchange and authentication

This is the cryptographic reference for C64SSH v0.4.13. The implementation is
6502 assembly. Its primitives and transcripts are checked against independent
Python oracles, the integrated client is tested with OpenSSH, and both display
builds have been exercised on a real C64 Ultimate.

For packet framing and connection flow see [CLIENT.md](CLIENT.md); for test
commands see [BUILDING.md](BUILDING.md#host-verification).

## Algorithm profile

| Purpose | Algorithm / behavior |
|---|---|
| Key exchange | `curve25519-sha256` and `curve25519-sha256@libssh.org` |
| Server host key | `ecdsa-sha2-nistp256`, with ECDSA signature verification |
| Record cipher | `chacha20-poly1305@openssh.com` |
| Compression | `none` |
| Extensions | `ext-info-c`; strict-KEX client marker |
| User authentication | Password in the UI; retained ECDSA P-256 public-key path hidden from the UI |
| Session | One interactive `session` channel with pty and shell |

The narrow profile is deliberate. A server must offer a compatible key
exchange, an ECDSA P-256 host key and the OpenSSH AEAD cipher.

## Key exchange

The main implementation is in
[`src/ssh_kex.s`](../src/ssh_kex.s), with wire helpers in
[`src/ssh_wire.s`](../src/ssh_wire.s).

1. `ssh_kex_build_kexinit` sends the algorithm lists, a random cookie and
   `first_kex_packet_follows = FALSE`.
2. `ssh_kex_parse_kexinit` negotiates the narrow profile, records strict KEX
   when acknowledged, and handles the server's first-packet guess according
   to RFC 4253 §7.1.
3. `ssh_kex_ecdh_prepare` computes the ephemeral public value `Q_C` **before
   TCP connects**. This moves roughly seven seconds of work outside the
   server's `LoginGraceTime` window.
4. The client sends `KEX_ECDH_INIT`, receives `KEX_ECDH_REPLY`, validates
   `K_S` and `Q_S`, computes the X25519 shared secret and rejects an all-zero
   result.
5. The raw 32-byte X25519 result is interpreted as an unsigned big-endian
   integer and encoded as SSH mpint `K` (RFC 8731 §3.1).
6. The exchange hash is streamed:

   ```text
   H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)
   ```

   `I_S` is hashed directly from the receive packet; no separate server
   KEXINIT copy buffer is needed. The pre-auth transport packet limit is
   1452 bytes, which accommodates the stock OpenSSH 10.x KEXINIT cases in
   the test suite.
7. The P-256 host key and nested `(mpint r, mpint s)` signature are parsed
   with canonical, bounds-checked wire readers. ECDSA verifies the signature
   over the exchange hash using SHA-256.
8. The user checks the SHA-256 host-key fingerprint at the TOFU prompt.
   Accepted host:port records are kept in REU bank 3; a matching record skips
   later prompts and a changed key produces a warning.
9. After NEWKEYS, sequence numbers reset **when strict KEX was negotiated**.
   The KDF expands `K`, `H` and `session_id` into A–F; the production
   transport uses the client/server ChaCha keys derived from C and D.

`r_mpint32` accepts the canonical 31-, 32- and 33-byte forms needed for P-256
scalars, including a required leading zero sign byte. Zero, negative,
oversized and non-canonical values are rejected.

## Record protection

[`src/ssh_cipher.s`](../src/ssh_cipher.s) and
[`src/ssh_transport.s`](../src/ssh_transport.s) implement OpenSSH's
`chacha20-poly1305@openssh.com` construction, not the RFC 8439 AEAD interface:

- Each direction uses 64 bytes of key material: 32 bytes for the payload and
  32 for the encrypted packet length.
- The nonce is eight zero bytes followed by the 32-bit packet sequence number
  in big-endian form.
- The encrypted length is authenticated as additional data.
- The Poly1305 tag is verified before the body is decrypted or parsed.
- Packet length, padding and receive-buffer bounds are checked before use.

The receive window grows after authentication by reusing the then-dead
KEX/auth scratch union. This accepts OpenSSH 10.6's roughly 2 KB
`hostkeys-00@openssh.com` GLOBAL_REQUEST without allocating permanent storage
for it.

## Password authentication

The login form in [`src/login.s`](../src/login.s) edits Host, Port, User and
Password. It always selects password authentication in the user interface.
The request follows RFC 4252 §8:

```text
byte   SSH_MSG_USERAUTH_REQUEST
string user
string "ssh-connection"
string "password"
boolean FALSE
string password
```

The password is masked on screen and is not written to the PRG or generated
configuration. It remains RAM-resident so the form can retain its fields after
a session; the C64 provides no protected memory. Password-change requests and
keyboard-interactive authentication are not supported.

## Retained public-key implementation

[`src/ssh_pubkey.s`](../src/ssh_pubkey.s) remains linked and tested, but there
is no supported UI option to select it. The real-`sshd` test layers enable it
with a RAM-only test patch.

| Routine | Purpose |
|---|---|
| `ssh_pubkey_prepare` | Validate `1 <= d < n`, derive `Q = d·G`, build the SSH P-256 public-key blob |
| `ssh_pubkey_sign` | RFC 6979 HMAC-SHA256 deterministic ECDSA nonce, low-S normalization and SSH signature blob |
| `ssh_pubkey_build_request` | Build and sign `string(session_id) || USERAUTH_REQUEST` with `publickey = TRUE` |

Invalid private scalars are rejected. Signing wipes the RFC 6979 DRBG state,
temporary private-scalar copies, HMAC state and the library's `cm_k` scratch;
the caller-owned `auth_priv` is not automatically erased.

`tools/sshconfig.py` generates `src/ssh_config.inc`, including a private scalar
for this retained path. That include and every PRG built from it must be
treated as secret. Password-only use does not derive or sign with this key,
but the key bytes are still present in the build.

## Randomness and REU cache

Each connection requests 48 random bytes for the X25519 ephemeral scalar and
KEXINIT cookie. UCI `GET_RANDOM` is tried first. Failure automatically selects
a weaker fallback based on SID noise, CIA time and VIC raster state, expanded
with SHA-256. There is no persistent weak-entropy warning.

The deterministic 16 KB P-256 comb table occupies REU bank 2. A 48-byte header
contains format/library versions, table size and SHA-256 of the complete
table. Cache validation hashes every table page before use; missing, stale or
corrupt data triggers a rebuild. REU contents survive resets and PRG reloads
on the tested hardware, but are volatile across power-off.

## Verification

Run the primitive and transcript harness with:

```sh
make crypto
python3 tests/test_crypto.py
```

It uses only the Python standard library and compares the assembly running in
`build/emu6502` with an independent oracle.

| Test | Coverage |
|---|---|
| T1 | SHA-256 known-answer vector |
| T2 | X25519 RFC 7748 basepoint and shared-secret vectors |
| T3 | Valid P-256 signature and tampered-signature rejection |
| T4 / T4b | Complete exchange transcript, `H`, session ID, NEWKEYS, KDF A–F, and modified host signature |
| T5 | Public-key derivation and RFC 6979 A.2.5 signing with low-S |
| T6 | Field-by-field signed USERAUTH_REQUEST and independent signature verification |
| T7 | Rejection of `d = 0` and `d = n` |
| T8 | Secret and DRBG scratch wiping |

`tests/test_cipher.py` checks the OpenSSH record format and tampered-tag
rejection. `tests/test_client.py` adds fragmented KEX, canonical mpint widths,
KEX guesses, password acceptance/rejection and real-`sshd` sessions.
`tests/test_hw_c64u.py` exercises both builds on hardware, including the
user-facing password flow against the LAN mock server.

## Timing guide

Approximate 64 MHz timings from the pinned library profiles and hardware
runs:

| Operation | Typical cost |
|---|---:|
| Cold P-256 comb-table build | ~32 s; skipped on a valid cache |
| X25519 scalar multiplication | ~7 s each; key generation and shared secret require two |
| ECDSA P-256 host-signature verification | ~12 s |
| Public-key user derivation/signing | Additional fixed-base scalar work; not used by the password UI |

A warm-cache password connection normally reaches authentication in about
15–20 seconds on a LAN. Very short server `LoginGraceTime` values can still
expire before the user answers the first-connect fingerprint prompt.

## Vendored primitives

| Archive | Upstream | License / note |
|---|---|---|
| `x25519.a` | [JC-000/c64-x25519](https://github.com/JC-000/c64-x25519) | MIT; on-chip multiply, shared square table |
| `sha2-sha256.a` | [JC-000/c64-sha2](https://github.com/JC-000/c64-sha2) | MIT; SHA-256-only build |
| `nistcurves-p256-comb-onchip.a` | [JC-000/c64-nist-curves](https://github.com/JC-000/c64-nist-curves) | No upstream license file at the pinned commit; see notices |
| `chacha20poly1305-compact.a` | [JC-000/c64-ChaCha20-Poly1305](https://github.com/JC-000/c64-ChaCha20-Poly1305) | MIT; compact primitive profile |

Pinned commits, build flags and rebuild commands are in
[`vendor/crypto/README.md`](../vendor/crypto/README.md); legal notices are in
[`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md).

## Security limits

- The pinned P-256 library documents scalar multiplication as
  **non-constant-time and intended for public scalars**. The retained signing
  path uses it for secret scalars. Scratch wiping does not make this
  side-channel hardened.
- Strict KEX is advertised and honored when negotiated, but is not required.
- Rekeying is not supported; a mid-session KEXINIT ends the session.
- Only ECDSA P-256 host keys are accepted. There is no Ed25519 or RSA path.
- TOFU records are volatile REU data, not a persistent `known_hosts` file.
- The implementation and vendored primitives have not undergone an
  independent security audit. Use a modern maintained SSH client for
  security-critical administration.
