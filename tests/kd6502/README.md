# Klaus Dormann's 6502 functional test suite (test fixture)

`6502_functional_test.bin` is the pre-assembled NMOS 6502 functional test from
[Klaus2m5/6502_65C02_functional_tests](https://github.com/Klaus2m5/6502_65C02_functional_tests)
(`bin_files/6502_functional_test.bin`), pinned at commit
`7954e2dbb49c469ea286070bf46cdd71aeb29e4b`.

- SHA-256: `fa12bfc761e6f9057e4cc01a665a7b800ff01ae91f598af1e39a1201d01953fd`
- Size: 65536 bytes (image of the whole 64 KB address space)
- Load address `$0000`, execution starts at `$0400`.
- Success is the self-trap `jmp *` at `$3469` (`success` in the upstream
  listing); every failure is a different `jmp *` at another address.

The suite is licensed under the GNU General Public License v3.0 — see
`license.txt` (upstream `license.txt`) and `readme.txt` (upstream
`readme.txt`). It is used here only as a test fixture for the development
emulator `tools/emu6502.c`; it is not linked into, or distributed with, the
C64SSH client PRG.

`tests/test_emu6502.py` runs the binary under `build/emu6502` with
`--load 0 --trap 0x3469` and checks that execution stops at the success trap.
If the `.bin` is removed, the test attempts to download the pinned file and
fails if it cannot be obtained. A checksum mismatch also fails the test; a
missing fixture is never treated as a successful skip.
