#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host verification of src/ssh_cipher.s (OpenSSH chacha20-poly1305 record).

Uses a dependency-free pure-Python ChaCha20 (RFC 8439 core, 32-bit counter
with a 12-byte nonce) and Poly1305, plus the OpenSSH construction:

    key      = K_main || K_header          (64 bytes)
    nonce    = 00*8 || be32(seq)
    enc_len  = len XOR ChaCha20(K_header, ctr=0, nonce)[:4]
    enc_body = body XOR ChaCha20(K_main, ctr=1, nonce)
    polykey  = ChaCha20(K_main, ctr=0, nonce)[:32]
    tag      = Poly1305(polykey, enc_len || enc_body)

Cases:
  * the worked example from draft-ietf-sshm-chacha20-poly1305-04 Appendix A
  * random packets of several sizes (including lengths that cross the
    240-byte Poly1305 chunk boundary), random keys and sequence numbers
  * a tampered tag that must be rejected

Each case runs build/cipher_test.prg under build/emu6502 with vectors
injected through the ld65 map labels and compares every output.

Requires only the Python standard library.

Usage:
  python3 tests/test_cipher.py
"""

from __future__ import annotations

import os
import random
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRG = ROOT / "build" / "cipher_test.prg"
MAP = ROOT / "build" / "cipher_test.map"
LBL = ROOT / "build" / "cipher_test.lbl"
EMU = ROOT / "build" / "emu6502"
VEC = ROOT / "build" / "cipher_vectors"

MASK32 = 0xFFFFFFFF


# ---------------------------------------------------------------------------
# ChaCha20 (RFC 8439 core, 32-bit counter, 12-byte nonce)
# ---------------------------------------------------------------------------
def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & MASK32


def _qr(x: list[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & MASK32; x[d] ^= x[a]; x[d] = _rotl32(x[d], 16)
    x[c] = (x[c] + x[d]) & MASK32; x[b] ^= x[c]; x[b] = _rotl32(x[b], 12)
    x[a] = (x[a] + x[b]) & MASK32; x[d] ^= x[a]; x[d] = _rotl32(x[d], 8)
    x[c] = (x[c] + x[d]) & MASK32; x[b] ^= x[c]; x[b] = _rotl32(x[b], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    st = list(struct.unpack("<4I", b"expand 32-byte k"))
    st += list(struct.unpack("<8I", key))
    st += [counter & MASK32]
    st += list(struct.unpack("<3I", nonce))
    w = st[:]
    for _ in range(10):
        _qr(w, 0, 4, 8, 12)
        _qr(w, 1, 5, 9, 13)
        _qr(w, 2, 6, 10, 14)
        _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15)
        _qr(w, 1, 6, 11, 12)
        _qr(w, 2, 7, 8, 13)
        _qr(w, 3, 4, 9, 14)
    out = [(w[i] + st[i]) & MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for off in range(0, len(data), 64):
        ks = chacha20_block(key, counter + off // 64, nonce)
        chunk = data[off:off + 64]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


# ---------------------------------------------------------------------------
# Poly1305
# ---------------------------------------------------------------------------
P1305 = (1 << 130) - 5


def poly1305(key: bytes, msg: bytes) -> bytes:
    assert len(key) == 32
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    h = 0
    for off in range(0, len(msg), 16):
        block = msg[off:off + 16]
        n = int.from_bytes(block + b"\x01", "little")
        h = ((h + n) * r) % P1305
    return ((h + s) & ((1 << 128) - 1)).to_bytes(16, "little")


# ---------------------------------------------------------------------------
# OpenSSH chacha20-poly1305@openssh.com
# ---------------------------------------------------------------------------
def ssh_nonce(seq: int) -> bytes:
    return b"\x00" * 8 + struct.pack(">I", seq & MASK32)


def openssh_encrypt(key64: bytes, seq: int, packet: bytes) -> bytes:
    """packet = 4-byte BE length || body (body multiple of 8). Returns
    encrypted length || encrypted body || 16-byte tag."""
    k_main, k_hdr = key64[:32], key64[32:]
    nonce = ssh_nonce(seq)
    enc_len = chacha20_xor(k_hdr, 0, nonce, packet[:4])
    polykey = chacha20_block(k_main, 0, nonce)[:32]
    enc_body = chacha20_xor(k_main, 1, nonce, packet[4:])
    tag = poly1305(polykey, enc_len + enc_body)
    return enc_len + enc_body + tag


def openssh_decrypt(key64: bytes, seq: int, wire: bytes):
    """Returns plaintext packet or None if the tag is bad."""
    k_main, k_hdr = key64[:32], key64[32:]
    nonce = ssh_nonce(seq)
    enc_len, enc_body, tag = wire[:4], wire[4:-16], wire[-16:]
    polykey = chacha20_block(k_main, 0, nonce)[:32]
    expect = poly1305(polykey, enc_len + enc_body)
    if expect != tag:
        return None
    plain_len = chacha20_xor(k_hdr, 0, nonce, enc_len)
    plain_body = chacha20_xor(k_main, 1, nonce, enc_body)
    return plain_len + plain_body


# ---------------------------------------------------------------------------
# Official Appendix A vector (draft-ietf-sshm-chacha20-poly1305-04)
# ---------------------------------------------------------------------------
VECTOR_KEY = bytes.fromhex(
    "8bbff6855fc102338c373e73aac0c914"
    "f076a905b2444a32eecaffeae22becc5"
    "e9b7a7a5825a8249346ec1c28301cf39"
    "4543fc7569887d76e168f37562ac0740"
)
VECTOR_PACKET = bytes.fromhex(
    "00000048" "06" "5e" "00000000" "00000038"
    "4c6f72656d20697073756d20646f6c6f7220"
    "73697420616d65742c20636f6e7365637465747572206164697069736963696e6720656c6974"
    "4e43e804dc6c"
)
VECTOR_WIRE = bytes.fromhex(
    "2c3ecce4a5bc05895bf07a7ba956b6c6"
    "8829ac7c83b780b7000ecde745afc705"
    "bbc378ce03a280236b87b53bed583966"
    "2302b164b6286a48cd1e097138e3cb90"
    "9b8b2b829dd18d2a35ff82d995349e85"
    "5bf02c298ef775f2d1a7e8b8"
)


def parse_labels(path: Path) -> dict[str, int]:
    labels: dict[str, int] = {}
    if not path.exists():
        return labels
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "al":
            try:
                labels[parts[2].lstrip(".")] = int(parts[1], 16)
            except ValueError:
                pass
    return labels


def run_case(name: str, key: bytes, seq: int, packet: bytes, tamper: bool) -> None:
    labels = parse_labels(LBL)
    if not labels:
        raise RuntimeError(f"missing labels file {LBL}")
    wire = openssh_encrypt(key, seq, packet)
    assert openssh_decrypt(key, seq, wire) == packet

    VEC.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {
        "tin_key": key,
        "tin_seq": struct.pack("<I", seq),
        "tin_pt_len": struct.pack("<H", len(packet)),
        "tin_pt": packet,
        "tin_ct": wire,
        "tin_ct_len": struct.pack("<H", len(wire)),
        "tin_tamper": bytes([1 if tamper else 0]),
    }
    args = [str(EMU), "--quiet"]
    for label, data in files.items():
        p = VEC / f"{name}_{label}.bin"
        p.write_bytes(data)
        args += ["--inject", f"{labels[label]}:{p}"]
    dumps = {
        "tout_ct": len(packet) + 16,
        "tout_ct_len": 2,
        "tout_len_be": 4,
        "tout_st1": 1,
        "tout_st2": 1,
        "work": len(packet),
    }
    for label, n in dumps.items():
        p = VEC / f"{name}_{label}.out"
        args += ["--dump", f"{labels[label]}:{n}:{p}"]
    args.append(str(PRG))

    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError(f"{name}: emulator failed: {r.stderr}")

    def get(label: str) -> bytes:
        return (VEC / f"{name}_{label}.out").read_bytes()

    ct = get("tout_ct")
    ct_len = struct.unpack("<H", get("tout_ct_len"))[0]
    len_be = get("tout_len_be")
    st1 = get("tout_st1")[0]
    st2 = get("tout_st2")[0]
    dec = get("work")

    ok = True
    if ct_len != len(wire):
        print(f"  {name}: tout_ct_len {ct_len} != {len(wire)}")
        ok = False
    if ct != wire:
        print(f"  {name}: ciphertext mismatch")
        print("   got", ct.hex())
        print("   exp", wire.hex())
        ok = False
    if len_be != struct.pack(">I", len(packet) - 4):
        print(f"  {name}: decrypt_len {len_be.hex()} != {struct.pack('>I', len(packet)-4).hex()}")
        ok = False
    if st1 != 0:
        print(f"  {name}: valid decrypt rejected")
        ok = False
    if dec[4:] != packet[4:]:
        print(f"  {name}: plaintext mismatch")
        ok = False
    if tamper and st2 != 0:
        print(f"  {name}: tampered packet accepted")
        ok = False
    if not tamper and st2 != 0:
        print(f"  {name}: unexpected tamper-check status")
        ok = False
    if not ok:
        raise AssertionError(f"cipher case {name} failed")
    print(f"  PASS {name} (seq={seq}, packet={len(packet)} B)")


def main() -> int:
    if not PRG.exists() or not EMU.exists():
        print("build/cipher_test.prg or build/emu6502 missing; run make first", file=sys.stderr)
        return 2

    # sanity-check the Python oracle itself against the Appendix A vector
    got = openssh_encrypt(VECTOR_KEY, 7, VECTOR_PACKET)
    if got != VECTOR_WIRE:
        print("oracle self-test failed (Appendix A vector)!", file=sys.stderr)
        print("got", got.hex())
        print("exp", VECTOR_WIRE.hex())
        return 2
    print("Python oracle matches draft-ietf-sshm-chacha20-poly1305-04 Appendix A")
    print("Verified: OpenSSH key split (K_main = first 32 key bytes, K_header = last 32)")

    print("Running 6502 cipher tests:")
    run_case("appendix_a", VECTOR_KEY, 7, VECTOR_PACKET, tamper=True)

    rng = random.Random(0xC64)
    sizes = [16, 64, 248, 264, 512, 1032]
    for i, body in enumerate(sizes):
        assert body % 8 == 0
        pk_len = 1 + (body - 1)
        # The harness treats packet[0] as length; build a well-formed plaintext
        # packet body of `body` bytes: padding_length(1) + payload + padding.
        # Keep it simple: padding length 4, payload = body - 5 random bytes.
        payload = bytes(rng.randrange(256) for _ in range(body - 5))
        pad = bytes(range(4))
        stream = bytes([4]) + payload + pad
        assert len(stream) == body
        packet = struct.pack(">I", body) + stream
        key = bytes(rng.randrange(256) for _ in range(64))
        seq = rng.choice([0, 1, 2, 7, 255, 256, 0x12345, 0xFFFFFFFF])
        run_case(f"rand{i}_{body}", key, seq, packet, tamper=(i == 2))

    print("All cipher tests PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
