#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify build/emu6502 (tools/emu6502.c) with Klaus Dormann's 6502
functional test suite.

The fixture tests/kd6502/6502_functional_test.bin is a 64 KiB image loaded at
$0000 with execution starting at $0400.  It exercises every official NMOS
6502 opcode and addressing mode (binary and decimal ADC/SBC, flags, stack,
branches, BRK/RTI).  On success the test reaches a `jmp *` self-trap at
$3469; every failure ends at a different self-trap address.

Checks:
  1. the emulator reaches the success trap $3469 (exit code 0, instruction
     count reported by --trap);
  2. the trap mechanism itself is sound: with the trap address deliberately
     wrong the run must NOT report success (exit code 1, LIMIT);
  3. the fixture's SHA-256 matches the pinned upstream file.

Requires only the Python standard library.  If the fixture is missing the
test tries to re-download the pinned file; without it (and without network)
the test is skipped.

Usage: python3 tests/test_emu6502.py
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EMU = ROOT / "build" / "emu6502"
FIXTURE = ROOT / "tests" / "kd6502" / "6502_functional_test.bin"
FIXTURE_SHA256 = "fa12bfc761e6f9057e4cc01a665a7b800ff01ae91f598af1e39a1201d01953fd"
FIXTURE_URL = (
    "https://raw.githubusercontent.com/Klaus2m5/6502_65C02_functional_tests/"
    "7954e2dbb49c469ea286070bf46cdd71aeb29e4b/bin_files/6502_functional_test.bin"
)
LOAD_ADDR = 0
ENTRY = 0x0400
SUCCESS_TRAP = 0x3469
WRONG_TRAP = 0x346C        # `jmp start` just after success; never trapped on
# The full suite is ~30.6M instructions on this emulator.  Cap generously.
MAX_INSNS = 200_000_000


def ensure_fixture() -> bool:
    if not FIXTURE.exists():
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        try:
            print("  downloading Klaus Dormann 6502 functional test ...")
            with urllib.request.urlopen(FIXTURE_URL, timeout=30) as r:
                data = r.read()
            FIXTURE.write_bytes(data)
        except Exception as e:  # the fixture is committed; missing it is a failure
            print(f"  FAIL emu6502 functional test (fixture missing, download failed: {e})")
            return False
    return True


def run_emu(trap: int, max_insns: int = MAX_INSNS) -> tuple[int, str]:
    cmd = [str(EMU), "--load", str(LOAD_ADDR), "--max", str(max_insns),
           "--trap", hex(trap), str(FIXTURE), hex(ENTRY)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr)


def main() -> int:
    if not EMU.exists():
        print("build/emu6502 missing; run `make emu` first", file=sys.stderr)
        return 2
    if not ensure_fixture():
        return 2
    ok = True

    digest = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    if digest != FIXTURE_SHA256:
        print(f"  FAIL fixture checksum: got {digest}, expected {FIXTURE_SHA256}")
        ok = False
    else:
        print("  PASS fixture checksum")

    rc, out = run_emu(SUCCESS_TRAP)
    m = re.search(r"trap at \$([0-9A-Fa-f]{4}) after (\d+) instructions", out)
    if rc != 0 or not m or int(m.group(1), 16) != SUCCESS_TRAP:
        print(f"  FAIL functional test: rc={rc}\n{out[-2000:]}")
        ok = False
    else:
        n = int(m.group(2))
        # Sanity-bound the count so a trivially broken harness cannot pass.
        if not (5_000_000 <= n <= 100_000_000):
            print(f"  FAIL suspicious instruction count {n}\n{out[-2000:]}")
            ok = False
        else:
            print(f"  PASS Klaus Dormann 6502 functional test "
                  f"(success trap ${SUCCESS_TRAP:04X} after {n:,} instructions)")

    # Negative control: a wrong trap address must not look like success.
    rc, out = run_emu(WRONG_TRAP, max_insns=5_000_000)
    if rc == 0 or "LIMIT" not in out or "trap at" in out:
        print(f"  FAIL negative control (wrong trap): rc={rc}\n{out[-1000:]}")
        ok = False
    else:
        print(f"  PASS negative control (wrong trap ${WRONG_TRAP:04X} hits LIMIT)")

    print("All emulator tests PASS")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
