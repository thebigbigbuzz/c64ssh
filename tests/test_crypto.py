#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host verification of the SSH crypto / KEX assembly modules.

Builds deterministic vectors with a small, dependency-free pure-Python oracle
(P-256 point arithmetic, RFC 6979, X25519, SHA-256/HMAC) plus an independent
SSH wire encoder, injects them into build/crypto_test.prg, runs the real 6502
code under build/emu6502, and compares every output:

  T1  SHA-256("abc")
  T2  X25519 RFC 7748 section 6.1 basepoint and shared-secret vectors
  T3  ECDSA P-256 host-signature verification (valid + tampered)
  T4  full KEX transcript: client KEXINIT, server KEXINIT, ECDH init,
      ECDH reply, host-key parse, signature verify, exchange hash H,
      session id, and KDF keys A..F (64 bytes each)
  T4b tampered host signature in ECDH_REPLY rejected (KEX_ERR_HOSTSIG)
  T5  public-key auth: derive Q = d*G, RFC 6979 ECDSA P-256 signing
      (RFC 6979 A.2.5 "sample" vector, low-S normalized)
  T6  signed SSH_MSG_USERAUTH_REQUEST over the T4 session id, verified
      independently by the pure-Python ECDSA verifier
  T7  invalid private keys (d = 0, d = n) rejected
  T8  private key / DRBG / scalar scratch wiped after signing

Requires only the Python standard library.

Usage:
  python3 tests/test_crypto.py
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRG = ROOT / "build" / "crypto_test.prg"
MAP = ROOT / "build" / "crypto_test.map"
LABELS = ROOT / "build" / "crypto_test.lbl"
EMU = ROOT / "build" / "emu6502"
VEC = ROOT / "build" / "vectors"

V_C = b"SSH-2.0-C64U_SSH_0.4.13"
V_S = b"SSH-2.0-OpenSSH_9.6p1"
CIPHER = b"chacha20-poly1305@openssh.com"
HOSTKEY = b"ecdsa-sha2-nistp256"

# P-256 domain parameters (FIPS 186-4 / SEC 2)
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
# P-256 group order n (RFC 6979 A.2.5 / FIPS 186-4)
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
# RFC 6979 A.2.5 private key (also used for the T3 host-key vector)
RFC6979_D = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
# RFC 6979 A.2.5 SHA-256 / "sample" expected (pre low-S) signature
RFC6979_R = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
RFC6979_S = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8


def point_add(p1, p2):
    """Affine P-256 point addition; None is the point at infinity."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    p = P256_P
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def point_mul(k: int, pt=P256_G):
    """Scalar multiplication k*P on P-256 (double-and-add)."""
    acc = None
    addend = pt
    while k:
        if k & 1:
            acc = point_add(acc, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return acc


def ecdsa_verify_py(qx: int, qy: int, r: int, s: int, h1: bytes) -> bool:
    """Independent ECDSA P-256 verification (FIPS 186-4)."""
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    w = pow(s, -1, P256_N)
    e = int.from_bytes(h1, "big") % P256_N
    u1 = e * w % P256_N
    u2 = r * w % P256_N
    pt = point_add(point_mul(u1), point_mul(u2, (qx, qy)))
    return pt is not None and pt[0] % P256_N == r


X25519_P = (1 << 255) - 19


def x25519(k: bytes, u: bytes) -> bytes:
    """RFC 7748 X25519 scalar multiplication (pure Python)."""
    kb = bytearray(k)
    kb[0] &= 248
    kb[31] &= 127
    kb[31] |= 64
    kk = int.from_bytes(kb, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    p = X25519_P
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (kk >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) % p
        x3 = x3 * x3 % p
        z3 = (da - cb) % p
        z3 = x1 * z3 % p * z3 % p
        x2 = aa * bb % p
        z2 = e * (aa + 121665 * e) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def x25519_base(k: bytes) -> bytes:
    return x25519(k, (9).to_bytes(32, "little"))


def rfc6979_r_s(d: int, h1: bytes) -> tuple[int, int]:
    """Deterministic ECDSA P-256 nonce and signature (RFC 6979, SHA-256)."""
    x = d.to_bytes(32, "big")
    h1m = (int.from_bytes(h1, "big") % P256_N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1m, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1m, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        nonce = int.from_bytes(v, "big")
        if 1 <= nonce < P256_N:
            break
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()
    r = point_mul(nonce)[0] % P256_N
    s = (pow(nonce, -1, P256_N) * (int.from_bytes(h1, "big") + r * d)) % P256_N
    return r, s


def low_s(s: int) -> int:
    return s if s <= P256_N // 2 else P256_N - s


def parse_ssh_str(buf: bytes, off: int) -> tuple[bytes, int]:
    n = int.from_bytes(buf[off : off + 4], "big")
    return buf[off + 4 : off + 4 + n], off + 4 + n


def parse_auth_request(tx: bytes) -> dict:
    off = 0
    assert tx[off] == 50, "expected SSH_MSG_USERAUTH_REQUEST"
    off += 1
    user, off = parse_ssh_str(tx, off)
    service, off = parse_ssh_str(tx, off)
    method, off = parse_ssh_str(tx, off)
    has_sig = tx[off]
    off += 1
    alg, off = parse_ssh_str(tx, off)
    pub, off = parse_ssh_str(tx, off)
    sig, off = parse_ssh_str(tx, off)
    assert off == len(tx), f"trailing bytes in request: {off} != {len(tx)}"
    return {
        "user": user,
        "service": service,
        "method": method,
        "has_sig": has_sig,
        "alg": alg,
        "pub": pub,
        "sig": sig,
        "prefix": tx[: off - 4 - len(sig)],
    }


def ssh_str(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def mpint_int(n: int) -> bytes:
    """SSH mpint carrying an non-negative integer n (not length-prefixed)."""
    if n == 0:
        return b""
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b


def mpint(n: int) -> bytes:
    return ssh_str(mpint_int(n))


def mpint_len(n: int) -> int:
    """Canonical SSH mpint length (bytes, without the 4-byte string header)."""
    return len(mpint_int(n))


# (k, r) pairs for the shape-signing search below: r = x(k*G) mod n does not
# depend on the message hash, so it is computed once and reused.
_SIGN_CACHE: list[tuple[int, int]] = []


def warm_sign_cache(count: int = 8192) -> None:
    """Precompute (k, r) for k = 1..count so ecdsa_r_s_with_shape is fast.

    Each point_mul() takes ~0.2 ms in pure Python.  Searching for a nonce
    inside a MockSshd session can take hundreds of them, long enough for the
    6502 client's 60 s (emulated) receive idle timeout to expire while the
    server is still "thinking", so warm this before starting a login."""
    k = len(_SIGN_CACHE) + 1
    while len(_SIGN_CACHE) < count:
        r = point_mul(k)[0] % P256_N
        if r:
            _SIGN_CACHE.append((k, r))
        k += 1


def _r_s_shape_ok(r: int, sl: int, want: str) -> bool:
    rl, sll = mpint_len(r), mpint_len(sl)
    if want == "r31":          # 31-byte magnitude, top bit clear
        return rl == 31 and sll == 32
    if want == "s31":
        return rl == 32 and sll == 31
    if want == "r32z":         # 31-byte magnitude, top bit set -> 00 xx..
        return rl == 32 and r < (1 << 248) and sll == 32
    if want == "s32z":
        return rl == 32 and sll == 32 and sl < (1 << 248)
    if want == "r33":          # 32-byte magnitude, top bit set -> 00 xx..
        return rl == 33 and sll == 32
    raise ValueError(f"unknown signature shape {want!r}")


def ecdsa_r_s_with_shape(d: int, h1: bytes, want: str,
                         limit: int = 65536) -> tuple[int, int]:
    """ECDSA P-256 (low-s) signature whose r/s mpint has a chosen width.

    want (the other value stays a plain 32-byte mpint):
      "r31" / "s31"  magnitude 31 bytes, top bit clear -> 31-byte mpint
      "r32z" / "s32z" magnitude 31 bytes, top bit set -> 32-byte mpint
                      with the 0x00 sign byte (r in [2^247, 2^248))
      "r33"           magnitude 32 bytes, top bit set -> 33-byte mpint
                      with the 0x00 sign byte (r >= 2^255)
    Unlike rfc6979_r_s() the nonce is searched, so the signature is valid for
    the given h1 and d but not deterministic.  Call warm_sign_cache() first:
    this then scans the cached (k, r) pairs in a few milliseconds per login.
    """
    h1i = int.from_bytes(h1, "big")
    while True:
        warm_sign_cache(8192)
        for k, r in _SIGN_CACHE:
            s = (pow(k, -1, P256_N) * (h1i + r * d)) % P256_N
            if s == 0:
                continue
            sl = low_s(s)
            if _r_s_shape_ok(r, sl, want):
                return r, sl
        if len(_SIGN_CACHE) >= limit:
            raise RuntimeError(f"no ECDSA nonce found for signature shape {want!r}")
        warm_sign_cache(len(_SIGN_CACHE) * 2)


def encode_r_s(r: int, s: int) -> bytes:
    # RFC 5656 / RFC 4253: the ECDSA signature blob contains
    #   string "ecdsa-sha2-nistp256"
    #   string (mpint r || mpint s)
    inner = mpint(r) + mpint(s)
    return ssh_str(HOSTKEY) + ssh_str(inner)


def ecdsa_key(d: int) -> tuple[int, bytes, bytes]:
    """Return (d, Qx, Qy) with Q = d*G, coordinates big-endian 32-byte."""
    qx, qy = point_mul(d)
    return d, qx.to_bytes(32, "big"), qy.to_bytes(32, "big")


def parse_labels() -> dict[str, int]:
    labels: dict[str, int] = {}
    for line in LABELS.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "al":
            labels[parts[2].lstrip(".")] = int(parts[1], 16)
    return labels


def build_vectors() -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Return (injected files by label, expected output files by label)."""
    inj: dict[str, bytes] = {}
    exp: dict[str, bytes] = {}

    # --- RFC 7748 section 6.1 X25519 test vectors ---
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    pub_a = x25519_base(a)
    pub_b = x25519_base(b)
    shared = x25519(a, pub_b)
    assert shared == x25519(b, pub_a)
    # Cross-check the oracle against the RFC 7748 section 6.1 constants.
    assert pub_a == bytes.fromhex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    )
    assert pub_b == bytes.fromhex(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    )
    assert shared == bytes.fromhex(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    )
    inj["tin_xscalar_a"] = a
    inj["tin_xscalar_b"] = b
    exp["tout_xpub_a"] = pub_a
    exp["tout_xpub_b"] = pub_b
    exp["tout_xshared"] = shared
    exp["tout_sha"] = hashlib.sha256(b"abc").digest()

    # --- raw ECDSA verify vector (valid, then tampered) ---
    host_d, qx, qy = ecdsa_key(RFC6979_D)
    # RFC 6979 A.2.5 public key for RFC6979_D (independent known answer).
    assert qx == bytes.fromhex(
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    )
    assert qy == bytes.fromhex(
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
    )
    msg = b"c64ssh verify vector"
    hmsg = hashlib.sha256(msg).digest()
    r, s = rfc6979_r_s(host_d, hmsg)
    assert ecdsa_verify_py(int.from_bytes(qx, "big"), int.from_bytes(qy, "big"), r, s, hmsg)
    inj["tin_verify"] = (
        r.to_bytes(32, "big")
        + s.to_bytes(32, "big")
        + hmsg
        + qx
        + qy
    )
    exp["tout_verify1"] = b"\x00"  # C=0 -> stored 0 (VALID)
    exp["tout_verify2"] = b"\x01"  # tampered r -> stored 1 (INVALID)

    # --- KEX transcript ---
    client_priv = bytes.fromhex(
        "a8ab8b4c2f0f9c4d3f9c2f1a7f8e6d5c4b3a291807162534435261708192a3b4"
    )
    server_priv = bytes.fromhex(
        "6c3b2a1908f7e6d5c4b3a291807162534435261708192a3b4c5d6e7f8091a2b3"
    )
    q_c = x25519_base(client_priv)
    q_s = x25519_base(server_priv)
    k_raw = x25519(client_priv, q_s)
    assert k_raw == x25519(server_priv, q_c)
    # RFC 8731 section 3.1: the raw X25519 output octets are interpreted as
    # an unsigned big-endian integer and encoded as an SSH mpint (leading
    # zero octets stripped, 0x00 prefix when the MSB is set).
    k_int = int.from_bytes(k_raw, "big")
    k_mpint = mpint(k_int)

    cookie = bytes(range(16))
    server_cookie = bytes(range(0x10, 0x20))
    kex_algs_c = (
        b"curve25519-sha256,curve25519-sha256@libssh.org,"
        b"ext-info-c,kex-strict-c-v00@openssh.com"
    )
    kex_algs_s = (
        b"curve25519-sha256,curve25519-sha256@libssh.org,"
        b"ext-info-s,kex-strict-s-v00@openssh.com"
    )
    i_c = (
        bytes([20])
        + cookie
        + ssh_str(kex_algs_c)
        + ssh_str(HOSTKEY)
        + ssh_str(CIPHER)
        + ssh_str(CIPHER)
        + ssh_str(b"hmac-sha2-256")
        + ssh_str(b"hmac-sha2-256")
        + ssh_str(b"none")
        + ssh_str(b"none")
        + ssh_str(b"")
        + ssh_str(b"")
        + b"\x00"
        + b"\x00\x00\x00\x00"
    )
    i_s = (
        bytes([20])
        + server_cookie
        + ssh_str(kex_algs_s)
        + ssh_str(HOSTKEY)
        + ssh_str(CIPHER)
        + ssh_str(CIPHER)
        + ssh_str(b"hmac-sha2-256")
        + ssh_str(b"hmac-sha2-256")
        + ssh_str(b"none")
        + ssh_str(b"none")
        + ssh_str(b"")
        + ssh_str(b"")
        + b"\x00"
        + b"\x00\x00\x00\x00"
    )

    k_s = ssh_str(HOSTKEY) + ssh_str(b"nistp256") + ssh_str(b"\x04" + qx + qy)
    transcript = (
        ssh_str(V_C)
        + ssh_str(V_S)
        + ssh_str(i_c)
        + ssh_str(i_s)
        + ssh_str(k_s)
        + ssh_str(q_c)
        + ssh_str(q_s)
        + k_mpint
    )
    h_ex = hashlib.sha256(transcript).digest()
    # ecdsa-sha2-nistp256 signs SHA-256(H), not H itself (RFC 5656 §3.1).
    r, s = rfc6979_r_s(host_d, hashlib.sha256(h_ex).digest())
    sig_blob = encode_r_s(r, s)
    reply = (
        bytes([31]) + ssh_str(k_s) + ssh_str(q_s) + ssh_str(sig_blob)
    )

    inj["kex_cookie"] = cookie
    inj["x25_priv_copy"] = client_priv
    inj["tin_vs"] = V_S
    inj["tin_vs_len"] = len(V_S).to_bytes(2, "little")
    inj["tin_kexinit"] = i_s
    inj["tin_kexinit_len"] = len(i_s).to_bytes(2, "little")
    inj["tin_reply"] = reply
    inj["tin_reply_len"] = len(reply).to_bytes(2, "little")

    exp["ic_buf"] = i_c
    exp["ic_len"] = len(i_c).to_bytes(2, "little")
    exp["vs_buf"] = V_S
    exp["vs_len"] = len(V_S).to_bytes(2, "little")
    exp["ks_buf"] = k_s
    exp["ks_len"] = len(k_s).to_bytes(2, "little")
    exp["tout_qc_init"] = bytes([30]) + ssh_str(q_c) + b"\x00" * 3
    exp["tout_txlen"] = (37).to_bytes(2, "little")
    exp["tout_kex_status"] = b"\x00"
    exp["tout_kex_err"] = b"\x00"
    exp["tout_kex_final"] = b"\x01"
    exp["tout_newkeys"] = b"\x01"
    # T4b: tampered host signature in the reply -> KEX_ERR_HOSTSIG (5)
    reply_bad = bytearray(reply)
    reply_bad[-1] ^= 0x01
    inj["tin_reply_bad"] = bytes(reply_bad)
    inj["tin_reply_bad_len"] = len(reply_bad).to_bytes(2, "little")
    exp["tout_kex_bad"] = b"\x01"
    exp["h_buf"] = h_ex
    exp["session_id"] = h_ex
    exp["k_secret"] = k_raw
    exp["k_mpint"] = k_mpint
    exp["k_mpint_len"] = len(k_mpint).to_bytes(2, "little")
    exp["qs_buf"] = q_s
    exp["qc_buf"] = q_c

    # RFC 4253 KDF, letters A..F, 64 bytes each
    kdf_seq = b""
    for letter in b"ABCDEF":
        k1 = hashlib.sha256(k_mpint + h_ex + bytes([letter]) + h_ex).digest()
        k2 = hashlib.sha256(k_mpint + h_ex + k1).digest()
        kdf_seq += k1 + k2
    exp["keys"] = kdf_seq

    # --- T5/T6/T7: public-key auth ---
    d = RFC6979_D
    assert d == 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    h_sample = hashlib.sha256(b"sample").digest()
    r_s, s_s = rfc6979_r_s(d, h_sample)
    assert (r_s, s_s) == (RFC6979_R, RFC6979_S), "RFC 6979 A.2.5 vector mismatch"
    s_low = low_s(s_s)

    inj["auth_priv"] = d.to_bytes(32, "big")
    inj["sig_hash"] = h_sample
    auth_user = b"c64ssh"
    inj["auth_user"] = auth_user + b"\x00"

    exp["tout_auth_prep"] = b"\x00"
    exp["tout_auth_sign"] = b"\x00"
    exp["tout_auth_req"] = b"\x00"
    exp["tout_bad0"] = b"\x01"
    exp["tout_badn"] = b"\x01"

    pub_blob = ssh_str(HOSTKEY) + ssh_str(b"nistp256") + ssh_str(b"\x04" + qx + qy)
    exp["pubkey_blob"] = pub_blob
    exp["pubkey_blob_len"] = len(pub_blob).to_bytes(2, "little")
    exp["tout_t5_r"] = r_s.to_bytes(32, "big")
    exp["tout_t5_s"] = s_low.to_bytes(32, "big")
    sig_blob_t5 = encode_r_s(r_s, s_low)
    exp["tout_t5_sigblob"] = sig_blob_t5
    exp["tout_t5_sigblen"] = len(sig_blob_t5).to_bytes(2, "little")

    # T6: SSH_MSG_USERAUTH_REQUEST signed over string(session_id) || prefix
    prefix = (
        bytes([50])
        + ssh_str(auth_user)
        + ssh_str(b"ssh-connection")
        + ssh_str(b"publickey")
        + b"\x01"
        + ssh_str(HOSTKEY)
        + ssh_str(pub_blob)
    )
    h_req = hashlib.sha256(ssh_str(h_ex) + prefix).digest()
    r6, s6 = rfc6979_r_s(d, h_req)
    s6 = low_s(s6)
    sig_blob6 = encode_r_s(r6, s6)
    tx_req = prefix + ssh_str(sig_blob6)

    exp["sig_hash"] = h_req
    exp["sig_r"] = r6.to_bytes(32, "big")
    exp["sig_s"] = s6.to_bytes(32, "big")
    exp["sig_blob"] = sig_blob6
    exp["sig_blob_len"] = len(sig_blob6).to_bytes(2, "little")
    exp["tx_buf"] = tx_req
    exp["tx_len"] = len(tx_req).to_bytes(2, "little")

    # Independent protocol-level verification with pyca/cryptography.
    parsed = parse_auth_request(tx_req)
    assert parsed["user"] == auth_user
    assert parsed["service"] == b"ssh-connection"
    assert parsed["method"] == b"publickey"
    assert parsed["has_sig"] == 1
    assert parsed["alg"] == HOSTKEY
    assert parsed["pub"] == pub_blob
    sig_alg, sig_off = parse_ssh_str(parsed["sig"], 0)
    assert sig_alg == HOSTKEY
    inner, sig_off = parse_ssh_str(parsed["sig"], sig_off)
    assert sig_off == len(parsed["sig"])
    rb, off_r = parse_ssh_str(inner, 0)
    sb, off_s = parse_ssh_str(inner, off_r)
    assert off_s == len(inner)
    rv = int.from_bytes(rb, "big")
    sv = int.from_bytes(sb, "big")
    assert rv == r6 and sv == s6
    assert sv <= P256_N // 2, "signature is not low-S"
    assert ecdsa_verify_py(
        int.from_bytes(qx, "big"),
        int.from_bytes(qy, "big"),
        rv,
        sv,
        hashlib.sha256(ssh_str(h_ex) + prefix).digest(),
    )

    # T5/T6 wipe private material after use: these must be zero at halt.
    for name in (
        "rfc_v", "rfc_k", "rfc_x", "rfc_h1", "rfc_kout",
        "d_le", "k_le", "kinv_le", "cm_k",
    ):
        exp[name] = b"\x00" * 32
    exp["hm_kblk"] = b"\x00" * 64

    # output lengths for dumping
    exp_dump = {
        "tout_sha": 32,
        "tout_xpub_a": 32,
        "tout_xpub_b": 32,
        "tout_xshared": 32,
        "tout_verify1": 1,
        "tout_verify2": 1,
        "tout_qc_init": 40,
        "tout_txlen": 2,
        "tout_kex_status": 1,
        "tout_kex_err": 1,
        "tout_kex_final": 1,
        "tout_newkeys": 1,
        "tout_kex_bad": 1,
        "h_buf": 32,
        "session_id": 32,
        "k_secret": 32,
        "k_mpint": 40,
        "k_mpint_len": 2,
        "qs_buf": 32,
        "qc_buf": 32,
        "keys": 384,
        "ic_buf": 320,
        "ic_len": 2,
        "vs_buf": 64,
        "vs_len": 2,
        "ks_buf": 160,
        "ks_len": 2,
        "tout_auth_prep": 1,
        "tout_auth_sign": 1,
        "tout_auth_req": 1,
        "tout_bad0": 1,
        "tout_badn": 1,
        "tout_t5_r": 32,
        "tout_t5_s": 32,
        "tout_t5_sigblob": 160,
        "tout_t5_sigblen": 2,
        "pubkey_blob": 128,
        "pubkey_blob_len": 2,
        "sig_hash": 32,
        "sig_r": 32,
        "sig_s": 32,
        "sig_blob": 160,
        "sig_blob_len": 2,
        "tx_buf": 512,
        "tx_len": 2,
        "rfc_v": 32,
        "rfc_k": 32,
        "rfc_x": 32,
        "rfc_h1": 32,
        "rfc_kout": 32,
        "d_le": 32,
        "k_le": 32,
        "kinv_le": 32,
        "cm_k": 32,
        "hm_kblk": 64,
    }
    # attach lengths via a special key
    inj["__dump__"] = b""
    exp["__dump__"] = repr(exp_dump).encode()
    return inj, exp


def main() -> int:
    for p in (PRG, LABELS, EMU):
        if not p.exists():
            sys.stderr.write(f"missing {p}; run 'make' first\n")
            return 2
    labels = parse_labels()
    inj, exp = build_vectors()
    dump_spec: dict[str, int] = ast.literal_eval(exp.pop("__dump__").decode())
    VEC.mkdir(parents=True, exist_ok=True)

    args = [str(EMU), "--max", "6000000000"]
    for label, data in inj.items():
        if label.startswith("__"):
            continue
        path = VEC / f"{label}.bin"
        path.write_bytes(data)
        if label not in labels:
            raise AssertionError(f"label {label} not in {LABELS}")
        args += ["--inject", f"{labels[label]}:{path}"]
    out_files = {}
    for label, length in dump_spec.items():
        path = VEC / f"out_{label}.bin"
        out_files[label] = path
        args += ["--dump", f"{labels[label]}:{length}:{path}"]
    args.append(str(PRG))

    proc = subprocess.run(args, capture_output=True, text=True)
    if proc.stderr.strip():
        print(proc.stderr.strip().splitlines()[-1])
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        sys.stderr.write(f"emu6502 exited {proc.returncode}\n")
        return 1

    failures = 0
    for label, want in exp.items():
        got = out_files[label].read_bytes()
        # outputs shorter than the dump length are compared on their prefix
        cmp_len = len(want)
        if got[:cmp_len] != want:
            failures += 1
            print(f"FAIL {label}: got {got[:cmp_len].hex()}")
            print(f"     want {want.hex()}")
        else:
            print(f"  ok: {label} ({cmp_len} B)")
    if failures:
        print(f"FAIL: {failures} mismatched outputs")
        return 1
    print(
        "PASS: SHA-256, X25519, ECDSA verify, KEX transcript, KDF, "
        "RFC 6979 public-key auth all match"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
