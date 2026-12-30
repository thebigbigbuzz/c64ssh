#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate src/ssh_config.inc for the C64SSH client.

The client keeps its connection settings and its ECDSA P-256 user private
key in one compile-time include, so the whole client is a single 6502 PRG:

    .define SSH_HOST "..."
    .define SSH_PORT 22
    .define SSH_PORT_STR "22"     ; the port as text for the login form
    .define SSH_USER "..."
    .macro  SSH_EMIT_KEY_D        ; 32 raw key bytes (big-endian)

The settings are only boot defaults: host, port and user are editable on
the C64 in the login form (the 40-col build's boot screen, shown after the
profile choice in the 80-col build); the password is typed there at
runtime (RAM only, never stored in this include) and authentication is
password-only for now.  SSH_HOST must be an IPv4 dotted quad of at most 15
characters and SSH_PORT 1..65535, because both fields are edited as text
on screen.

The tool also derives the matching public key Q = d*G (pure-Python P-256,
standard library only) and prints the OpenSSH authorized_keys line to paste
into ~/.ssh/authorized_keys on the server.

Usage:
  python3 tools/sshconfig.py                        # create default config
  python3 tools/sshconfig.py --host 10.0.0.5 --user c64
  python3 tools/sshconfig.py --if-missing           # no-op if file exists
  python3 tools/sshconfig.py --key mykey.hex --pub build/c64ssh.pub
  python3 tools/sshconfig.py --show                 # print public key line

If the output file already exists, its private key is reused (the identity
is stable across host/user edits) unless --key is supplied.  --new-key
forces a fresh key.
"""

from __future__ import annotations

import argparse
import base64
import re
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "src" / "ssh_config.inc"

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
HOSTKEY = b"ecdsa-sha2-nistp256"
CURVE = b"nistp256"


def point_add(p1, p2):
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
    acc = None
    addend = pt
    while k:
        if k & 1:
            acc = point_add(acc, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return acc


def ssh_str(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def public_key_line(key: bytes, comment: str) -> str:
    """authorized_keys line for the P-256 private scalar d (big-endian)."""
    d = int.from_bytes(key, "big")
    qx, qy = point_mul(d)
    blob = (
        ssh_str(HOSTKEY)
        + ssh_str(CURVE)
        + ssh_str(b"\x04" + qx.to_bytes(32, "big") + qy.to_bytes(32, "big"))
    )
    b64 = base64.b64encode(blob).decode("ascii")
    return f"{HOSTKEY.decode()} {b64} {comment}".rstrip()


def read_existing(path: Path) -> dict:
    """Extract host/port/user/key from an existing include, if parseable."""
    info: dict = {}
    try:
        text = path.read_text()
    except OSError:
        return info
    m = re.search(r'^\.define\s+SSH_HOST\s+"([^"]*)"', text, re.M)
    if m:
        info["host"] = m.group(1)
    m = re.search(r"^\.define\s+SSH_PORT\s+(\d+)", text, re.M)
    if m:
        info["port"] = int(m.group(1))
    m = re.search(r'^\.define\s+SSH_USER\s+"([^"]*)"', text, re.M)
    if m:
        info["user"] = m.group(1)
    m = re.search(r"\.macro\s+SSH_EMIT_KEY_D(.*?)\.endmacro", text, re.S)
    if m:
        vals = [int(v, 16) for v in re.findall(r"\$([0-9A-Fa-f]{2})", m.group(1))]
        if len(vals) == 32:
            info["key"] = bytes(vals)
    return info


def parse_key_file(path: Path) -> bytes:
    raw = path.read_bytes()
    if len(raw) == 32:
        return raw
    text = raw.decode("ascii", "ignore")
    hexs = re.sub(r"[^0-9A-Fa-f]", "", text)
    if len(hexs) >= 64:
        b = bytes.fromhex(hexs[:64])
        return b
    raise SystemExit(f"{path}: expected 32 raw bytes or 64 hex digits")


def valid_key(key: bytes) -> bool:
    d = int.from_bytes(key, "big")
    return 1 <= d < P256_N


def render_include(host: str, port: int, user: str, key: bytes) -> str:
    pub = public_key_line(key, f"c64ssh@{host}")
    hexbytes = ",".join(f"${b:02X}" for b in key)
    lines = [
        "; SPDX-License-Identifier: GPL-3.0-or-later",
        "; ===========================================================================",
        "; ssh_config.inc - C64SSH connection settings and user key",
        "; GENERATED by tools/sshconfig.py - edit the tool, not this file.",
        ";",
        "; This file holds the C64's SSH identity private key: treat it like a",
        "; secret and do not publish or commit it.",
        ";",
        "; OpenSSH authorized_keys line for this key:",
        f"; {pub}",
        "; ===========================================================================",
        "",
        f'.define SSH_HOST "{host}"',
        f".define SSH_PORT {port}",
        f'.define SSH_PORT_STR "{port}"',
        f'.define SSH_USER "{user}"',
        "",
        "; ECDSA P-256 private scalar d, 32 bytes big-endian (RFC 6979 signing)",
        ".macro SSH_EMIT_KEY_D",
        f"    .byte {hexbytes}",
        ".endmacro",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", help="SSH server hostname or IP")
    ap.add_argument("--port", type=int, help="SSH server port (default 22)")
    ap.add_argument("--user", help="SSH user name")
    ap.add_argument("--key", help="32-byte raw or 64-hex-digit private key file")
    ap.add_argument("--new-key", action="store_true", help="generate a fresh key")
    ap.add_argument("--output", default=str(DEFAULT_OUT), help="include to write")
    ap.add_argument("--pub", help="write authorized_keys line to this file")
    ap.add_argument("--if-missing", action="store_true",
                    help="exit without changes if the output file exists")
    ap.add_argument("--show", action="store_true",
                    help="print the authorized_keys line and exit")
    args = ap.parse_args(argv)

    out = Path(args.output)
    existing = read_existing(out)

    if args.if_missing and out.exists():
        return 0

    if args.show:
        if "key" not in existing:
            sys.stderr.write(f"{out}: no readable key\n")
            return 1
        print(public_key_line(existing["key"], f"c64ssh@{existing.get('host', 'c64')}"))
        return 0

    host = args.host if args.host is not None else existing.get("host", "192.168.1.100")
    port = args.port if args.port is not None else existing.get("port", 22)
    user = args.user if args.user is not None else existing.get("user", "c64")

    if args.key:
        key = parse_key_file(Path(args.key))
    elif args.new_key or "key" not in existing or not valid_key(existing["key"]):
        d = secrets.randbelow(P256_N - 1) + 1
        key = d.to_bytes(32, "big")
    else:
        key = existing["key"]

    if not valid_key(key):
        sys.stderr.write("private key is not in 1..n-1\n")
        return 1

    host = host.strip()
    if not (1 <= len(host) <= 15) or any(c in host for c in '"\\'):
        sys.stderr.write("host must be an IPv4 address of 1..15 characters\n")
        return 1
    if not 1 <= port <= 65535:
        sys.stderr.write("port must be 1..65535\n")
        return 1
    if len(user) > 40 or any(c in user for c in '"\\'):
        sys.stderr.write("user must be 1..40 characters without quotes\n")
        return 1

    text = render_include(host, port, user, key)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)

    line = public_key_line(key, f"c64ssh@{host}")
    if args.pub:
        pubp = Path(args.pub)
        pubp.parent.mkdir(parents=True, exist_ok=True)
        pubp.write_text(line + "\n")
    print(f"wrote {out}")
    print(f"host {host}:{port}, user {user}")
    print("authorized_keys line (add to ~/.ssh/authorized_keys on the server):")
    print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
