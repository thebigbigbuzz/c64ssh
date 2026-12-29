#!/usr/bin/env python3
"""Host tests for the C64SSH client (build/c64ssh.prg).

Four layers:

  0. C64 Ultimate hardware prerequisites (no server needed): boots the client
     with a C64U's default settings simulated by build/emu6502 (--no-turbo:
     Turbo Control Off so $D031 reads $FF; --no-reu: RAM Expansion Unit
     Disabled so $DF00-$DF0A are open bus) and checks the turbo hint on the
     boot menu and the REU-disabled setup message (result code 12) after a
     profile is chosen; the client must not attempt KEX without a REU.

  1. Profiles (no server needed): boots the client in build/emu6502 with the
     mock UCI device and injected keyboard events, walks the boot menu's four
     display profiles and checks, for each one, the resulting terminal width
     (`t_cols`) and the C64 Ultimate palette state of the mock Control
     target: profile 3 (80x25 amber) must reprogram colour 7 to FF B0 00
     through SET_PALETTE_COLOR and selecting a non-amber profile again must
     restore the saved RGB.  Each profile then starts a connection attempt
     against a closed port, which must fail cleanly to the result screen
     ("Could not open the TCP connection." / "Press any key for menu.").

  2. P-256 REU cache (no server needed): builds the real Lim-Lee table on a
     cold boot, saves/reloads REU bank 2, verifies a warm boot skips the
     precompute and still derives the configured public key, and requires
     stale, garbage, and corrupted cache contents to be rebuilt safely.

  3. End-to-end (real OpenSSH sshd): starts sshd on 127.0.0.1 with an ECDSA
     host key, curve25519-sha256, ecdsa-sha2-nistp256, chacha20-poly1305 and a
     fresh user key; tests/test_client.py builds a client PRG with a
     temporary ssh_config.inc (never touching src/ssh_config.inc), runs the
     whole client in build/emu6502 against the real sshd and checks the boot
     menu, the 80-column amber profile, the TOFU host-key prompt, public-key
     authentication, an interactive shell command (`echo C64SSH_OK`), a clean
     C= + RUN/STOP disconnect back to the result screen and menu, and the
     sshd log ("Accepted publickey").

Requires only the Python standard library plus sshd/ssh-keygen for the
end-to-end part (skipped with a notice when no sshd is found).

Usage:
  python3 tests/test_client.py            # all layers (if sshd exists)
  python3 tests/test_client.py --no-e2e   # hardware, profiles, and REU cache
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
EMU = BUILD / "emu6502"
PRG = BUILD / "c64ssh.prg"
LBL = BUILD / "c64ssh.lbl"
SRC = ROOT / "src"
CRYPTO = ROOT / "vendor" / "crypto"
PY = sys.executable

# Default key hold for injected taps.  Must exceed one iteration of the
# client's session loop (one UCI READ_SOCKET transaction, ~50k instructions)
# and stay below the client's key-repeat delay (4 CIA1 TOD tenths = 400k
# instructions) so one tap is never auto-repeated.
TAP_HOLD = 200_000

# Mock UCI Control-target palette entry for C64 colour 7 (stock yellow) and
# the amber colour the client reprograms it to (src/amber.s AMBER_*).
PALETTE_INDEX_YELLOW = 7
PALETTE_YELLOW_DEFAULT = bytes((0xB8, 0xC7, 0x6F))
PALETTE_AMBER = bytes((0xFF, 0xB0, 0x00))


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def parse_labels(path: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in path.read_text().splitlines():
        m = re.match(r"al ([0-9A-Fa-f]+) \.(\w+)", line)
        if m:
            out[m.group(2)] = int(m.group(1), 16)
    return out


def grid_text(chars: bytes, cols: int) -> list[str]:
    """Decode the terminal glyph grid into 25 text rows."""
    def ch(g: int) -> str:
        if 0x20 <= g <= 0x7E:
            return chr(g)
        if g == 0:
            return " "
        return "#"
    return ["".join(ch(c) for c in chars[r * cols:(r + 1) * cols]).rstrip()
            for r in range(25)]


def flatten(txt: str) -> str:
    return " ".join(txt.split())


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def find_sshd() -> str | None:
    for cand in ("/usr/sbin/sshd", "/opt/homebrew/sbin/sshd", shutil.which("sshd")):
        if cand and os.path.exists(cand):
            return cand
    return None


def palette_entry(pal: bytes, idx: int) -> bytes:
    return pal[idx * 3: idx * 3 + 3]


# ---------------------------------------------------------------------------
# emulator driver
# ---------------------------------------------------------------------------
class EmuRun:
    """Runs build/emu6502 with --uci --ctl and drives it over stdin."""

    def __init__(self, prg: Path, lbl: Path, max_insns: int = 40_000_000_000,
                 uci: bool = True, no_reu: bool = False,
                 no_turbo: bool = False, reu_load: tuple[int, Path] | None = None,
                 reu_save: tuple[int, int, Path] | None = None) -> None:
        self.labels = parse_labels(lbl)
        self.tmp = Path(tempfile.mkdtemp(prefix="c64emu_"))
        args = [str(EMU), "--quiet", "--ctl", "--max", str(max_insns)]
        if uci:
            args.append("--uci")
        if no_reu:
            args.append("--no-reu")      # C64U default: RAM Expansion Unit Disabled
        if no_turbo:
            args.append("--no-turbo")    # C64U default: Turbo Control Off ($D031=FF)
        if reu_load is not None:
            addr, path = reu_load
            args.extend(("--reu-load", f"{addr}:{path}"))
        if reu_save is not None:
            addr, length, path = reu_save
            args.extend(("--reu-save", f"{addr}:{length}:{path}"))
        args.append(str(prg))
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE,
                                     stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE)
        self.seq = 0

    def send(self, line: str) -> None:
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write((line + "\n").encode())
            self.proc.stdin.flush()
        except BrokenPipeError:
            raise AssertionError(self._diag("emulator exited early"))

    def _diag(self, msg: str) -> str:
        rc = self.proc.poll()
        err = b""
        if self.proc.stderr is not None:
            try:
                err = self.proc.stderr.read() if rc is not None else b""
            except Exception:
                err = b""
        return f"{msg} (emulator rc={rc}) {err.decode(errors='replace')[-800:]}"

    def dump(self, addr: int, length: int) -> bytes:
        self.seq += 1
        path = self.tmp / f"d{self.seq}.bin"
        self.send(f"dump {addr}:{length}:{path}")
        deadline = time.time() + 60.0
        while time.time() < deadline:
            if path.exists():
                try:
                    data = path.read_bytes()
                    if len(data) == length:
                        return data
                except OSError:
                    pass
            if self.proc.poll() is not None:
                raise AssertionError(self._diag("emulator stopped during dump"))
            time.sleep(0.002)
        raise AssertionError("emulator dump timed out")

    def palette(self) -> bytes:
        """Read the mock UCI Control-target palette (48 bytes: 16 x RGB)."""
        self.seq += 1
        path = self.tmp / f"pal{self.seq}.bin"
        self.send(f"palette {path}")
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if path.exists():
                try:
                    data = path.read_bytes()
                    if len(data) == 48:
                        return data
                except OSError:
                    pass
            time.sleep(0.002)
        raise AssertionError("emulator palette dump timed out")

    def byte(self, name: str) -> int:
        return self.dump(self.labels[name], 1)[0]

    def screen(self) -> tuple[int, list[str]]:
        cols = self.byte("t_cols")
        if cols not in (40, 80):
            return cols, []
        chars = self.dump(self.labels["term_chars"], cols * 25)
        return cols, grid_text(chars, cols)

    def screen_text(self) -> str:
        _, rows = self.screen()
        return "\n".join(rows)

    def wait_until(self, pred, what: str, timeout: float = 120.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise AssertionError(self._diag(f"emulator stopped while waiting for {what}"))
            if pred():
                return
            time.sleep(0.01)
        raise AssertionError(
            f"timeout waiting for {what}\n{self.screen_text()}\n[{self.state()}]")

    def state(self) -> str:
        """One-line client state summary for failure messages."""
        parts = []
        for name in ("t_cols", "kbd_qlen", "kbd_disc", "sess_end", "err_code"):
            if name in self.labels:
                parts.append(f"{name}={self.byte(name)}")
        if "rem_win" in self.labels:
            parts.append(f"rem_win={self.rem_win()}")
        return " ".join(parts)

    def wait_for(self, needle: str, timeout: float = 180.0) -> str:
        deadline = time.time() + timeout
        last = ""
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise AssertionError(self._diag(
                    f"emulator stopped while waiting for {needle!r}\n{last}"))
            cols = self.byte("t_cols")
            if cols in (40, 80):
                chars = self.dump(self.labels["term_chars"], cols * 25)
                txt = "\n".join(grid_text(chars, cols))
                last = txt
                if needle in flatten(txt):
                    return txt
            time.sleep(0.01)
        raise AssertionError(
            f"timeout waiting for {needle!r}; screen was:\n{last}\n[{self.state()}]")

    def tap(self, key: str, hold: int = TAP_HOLD) -> None:
        self.send(f"tap {key} {hold}")

    def type(self, text: str) -> None:
        self.send("type " + text)

    def down(self, key: str) -> None:
        self.send(f"down {key}")

    def up(self, key: str) -> None:
        self.send(f"up {key}")

    def rem_win(self) -> int:
        """The client's view of the server's channel window (LE32).

        send_keys decrements it after every CHANNEL_DATA it transmits, so a
        decrease proves the client consumed and sent a queued key byte.
        """
        return int.from_bytes(self.dump(self.labels["rem_win"], 4), "little")

    def type_checked(self, text: str, per_char_timeout: float = 10.0) -> None:
        """Type text key by key, retrying a key the client did not consume.

        The emulator runs the firmware at a 1 MHz-equivalent instruction
        rate.  Encrypting a CHANNEL_DATA packet plus decrypting and redrawing
        the echoed line can take >200k instructions, which is longer than a
        tap hold that stays below the client's key-repeat delay (400k
        instructions).  A tap that lands entirely inside such a window is
        lost by the keyboard scanner (on the 64 MHz C64 Ultimate the same
        window is a few milliseconds, far shorter than a key press).  So
        after each tap, confirm the client actually sent the byte (the
        remote window shrank) and tap again if it was missed.

        Shifted characters (uppercase letters, `_` ...) must go through the
        emulator's `type` command: `tap` presses the bare key matrix position
        and does not hold LSHIFT.
        """
        for ch in text:
            if ch in ("\n", "\r"):
                cmd = "tap return"
            elif ch == " ":
                cmd = "tap space"
            elif ch == "\\":
                cmd = "type \\\\"
            else:
                cmd = "type " + ch
            before = self.rem_win()
            deadline = time.time() + per_char_timeout
            while time.time() < deadline:
                self.send(cmd)
                # The tap ends after TAP_HOLD (~2 ms of emulated time); if the
                # client were going to see it, it would already have sent it.
                settle = time.time() + 0.3
                while time.time() < settle:
                    if self.rem_win() < before:
                        break
                    time.sleep(0.005)
                else:
                    continue          # key was lost while the client was busy
                break
            else:
                raise AssertionError(f"the client never sent key {ch!r}")

    def disconnect_combo(self) -> None:
        """Press C= + RUN/STOP together until the client latches kbd_disc."""
        self.down("c=")
        self.down("runstop")
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if "Disconnected" in self.screen_text():
                break
            time.sleep(0.02)
        self.up("runstop")
        self.up("c=")

    def quit(self) -> int:
        try:
            self.send("quit")
        except AssertionError:
            pass
        try:
            rc = self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait()
        return rc

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        shutil.rmtree(self.tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# local sshd
# ---------------------------------------------------------------------------
class LocalSshd:
    def __init__(self, workdir: Path) -> None:
        self.dir = workdir
        self.port = free_port()
        self.user = getpass.getuser()
        self.sshd = find_sshd()
        self.proc: subprocess.Popen | None = None
        self.inc = self.dir / "ssh_config.inc"
        self.key = None

    def setup(self) -> None:
        assert self.sshd is not None
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "",
             "-f", str(self.dir / "hostkey_ecdsa")],
            check=True)
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(self.port), "--user", self.user, "--new-key",
             "--output", str(self.inc), "--pub", str(self.dir / "authorized_keys")],
            capture_output=True, text=True, check=True)
        cfg = self.dir / "sshd_config"
        cfg.write_text(
            f"Port {self.port}\n"
            "ListenAddress 127.0.0.1\n"
            f"HostKey {self.dir / 'hostkey_ecdsa'}\n"
            f"PidFile {self.dir / 'sshd.pid'}\n"
            "KexAlgorithms curve25519-sha256\n"
            "HostKeyAlgorithms ecdsa-sha2-nistp256\n"
            "PubkeyAcceptedAlgorithms ecdsa-sha2-nistp256\n"
            "Ciphers chacha20-poly1305@openssh.com\n"
            "MACs hmac-sha2-256\n"
            "PubkeyAuthentication yes\n"
            f"AuthorizedKeysFile {self.dir / 'authorized_keys'}\n"
            "PasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\n"
            "UsePAM no\n"
            "StrictModes no\n"
            "LogLevel VERBOSE\n"
            "UseDNS no\n"
            "AllowTcpForwarding no\n"
            "X11Forwarding no\n"
            "PrintMotd no\n"
            "PerSourcePenalties no\n")
        self.log = open(self.dir / "sshd.log", "wb")
        self.proc = subprocess.Popen(
            [self.sshd, "-D", "-e", "-f", str(cfg)],
            stdout=self.log, stderr=self.log)
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("sshd exited: " + (self.dir / "sshd.log").read_text())
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("sshd did not start listening")

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        try:
            self.log.close()
        except Exception:
            pass

    def log_text(self) -> str:
        try:
            return (self.dir / "sshd.log").read_text(errors="replace")
        except OSError:
            return ""

    def wait_log(self, needle: str, timeout: float = 120.0) -> str:
        deadline = time.time() + timeout
        log = ""
        while time.time() < deadline:
            log = self.log_text()
            if needle in log:
                return log
            time.sleep(0.05)
        raise AssertionError(f"timeout waiting for sshd log {needle!r}; log was:\n{log[-2000:]}")


# ---------------------------------------------------------------------------
# build a client with an alternate ssh_config.inc
# ---------------------------------------------------------------------------
CLIENT_OBJS = ["c64ssh", "ssh_transport", "terminal", "render", "keyboard",
               "client_data", "client_buffers", "client_zp", "chacha_zp",
               "ssh_net", "hwcheck", "reu_cache", "amber", "ssh_cipher", "ssh_kex",
               "ssh_pubkey", "ssh_wire", "ssh_strings", "ssh_zp"]
CLIENT_LIBS = ["nistcurves-p256-comb-onchip.a", "x25519.a", "sha2-sha256.a",
               "chacha20poly1305-compact.a"]


def build_client(inc_dir: Path, out_dir: Path) -> tuple[Path, Path]:
    """Assemble and link the client with ssh_config.inc from inc_dir.

    ca65 resolves `.include "ssh_config.inc"` relative to the including source
    file first, so `-I inc_dir` alone does not override src/ssh_config.inc.
    The two sources that include the config (c64ssh.s, ssh_net.s) are copied
    next to the alternate ssh_config.inc and assembled from there; all other
    objects come from build/ (built by `make`).
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    objs: list[str] = []
    for name in CLIENT_OBJS:
        if name in ("c64ssh", "ssh_net"):
            src = inc_dir / f"{name}.s"
            shutil.copyfile(SRC / f"{name}.s", src)
            obj = out_dir / f"{name}.o"
            cmd = ["ca65", "-I", str(inc_dir), "-I", str(SRC), "-I", str(CRYPTO),
                   "-o", str(obj), str(src)]
            subprocess.run(cmd, check=True)
        else:
            obj = BUILD / f"{name}.o"
            if not obj.exists():
                raise SystemExit(f"missing {obj}; run `make` first")
        objs.append(str(obj))
    prg = out_dir / "c64ssh.prg"
    lbl = out_dir / "c64ssh.lbl"
    cmd = ["ld65", "-C", str(SRC / "c64ssh.cfg"), "-m", str(out_dir / "c64ssh.map"),
           "-Ln", str(lbl), "-o", str(prg)] + objs + \
          [str(CRYPTO / lib) for lib in CLIENT_LIBS]
    subprocess.run(cmd, check=True)
    return prg, lbl


# ---------------------------------------------------------------------------
# layer 0: C64 Ultimate hardware prerequisites (default settings)
# ---------------------------------------------------------------------------
def test_hw_checks() -> None:
    """A default C64U has Turbo Control = Off and the REU disabled.

    The client must still boot to its menu, show the turbo hint, and refuse
    the connection with the REU setup message (result code 12) instead of
    failing later inside KEX because the P-256 comb table could not be
    stored in REU bank 2.
    """
    work = Path(tempfile.mkdtemp(prefix="c64hw_"))
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        dead_port = free_port()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(dead_port), "--user", getpass.getuser(), "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")

        emu = EmuRun(prg, lbl, no_reu=True, no_turbo=True)
        t0 = time.time()
        emu.wait_for("Select display profile", timeout=60)
        # The hint is printed after the menu text; wait for it explicitly
        # (wait_for returns as soon as the first matching line is in the grid).
        txt = emu.wait_for("C64U Turbo Registers", timeout=30)
        assert "Turbo off" in flatten(txt), f"missing turbo hint on the boot menu:\n{txt}"
        print(f"  PASS default C64U settings: turbo hint on the menu ({time.time() - t0:.1f}s)")

        # Choosing a profile hits the REU gate before any crypto work.
        emu.tap("1")
        emu.wait_for("Press any key for menu", timeout=60)
        txt = emu.screen_text()
        flat = flatten(txt)
        assert "REU (RAM Expansion Unit) is disabled" in flat, txt
        assert "F2 > Memory & ROMs > RAM Expansion" in flat, txt
        assert "Unit > Enabled (256 KB+)" in flat, txt
        print(f"  PASS REU disabled: setup message, no KEX attempt ({time.time() - t0:.1f}s)")

        emu.tap("x")
        emu.wait_for("Select display profile", timeout=60)
        emu.wait_for("C64U Turbo Registers", timeout=30)
        emu.quit()
        emu = None
        print("  PASS result screen returns to the menu")
    finally:
        if emu is not None:
            emu.close()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 1: display profiles + amber palette (no server)
# ---------------------------------------------------------------------------
def test_profiles() -> None:
    work = Path(tempfile.mkdtemp(prefix="c64prof_"))
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        dead_port = free_port()   # nobody listens here -> open fails at once
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(dead_port), "--user", getpass.getuser(), "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")

        emu = EmuRun(prg, lbl)
        t0 = time.time()
        txt = emu.wait_for("Select display profile", timeout=60)
        assert "C64SSH 0.1" in txt
        # The hint would be printed right after "Choice: "; give the client a
        # moment to finish printing the menu before checking it is absent.
        time.sleep(0.1)
        assert "Turbo off" not in flatten(emu.screen_text()), \
            f"turbo hint shown although $D031 is writable:\n{emu.screen_text()}"
        assert emu.byte("t_cols") == 40, "menu must start in the 40-column profile"
        pal = emu.palette()
        assert palette_entry(pal, PALETTE_INDEX_YELLOW) == PALETTE_YELLOW_DEFAULT, \
            f"unexpected default palette: {pal.hex()}"
        print(f"  PASS boot menu, 40 columns, stock palette ({time.time() - t0:.1f}s)")

        def dismiss_result() -> None:
            emu.wait_for("Could not open the TCP connection", timeout=120)
            emu.wait_for("Press any key for menu", timeout=30)
            emu.tap("x")
            emu.wait_for("Select display profile", timeout=60)

        # 3 = 80x25 amber: palette colour 7 becomes FF B0 00
        emu.tap("3")
        emu.wait_until(lambda: emu.byte("t_cols") == 80, "80 columns for profile 3", timeout=30)
        emu.wait_until(lambda: palette_entry(emu.palette(), PALETTE_INDEX_YELLOW) == PALETTE_AMBER,
                       "amber palette entry FF B0 00", timeout=30)
        dismiss_result()
        print(f"  PASS profile 3: 80 columns, colour 7 -> amber FF B0 00 ({time.time() - t0:.1f}s)")

        # back to 1 = 40x25 colour: 40 columns, palette restored
        emu.tap("1")
        emu.wait_until(lambda: emu.byte("t_cols") == 40, "40 columns for profile 1", timeout=30)
        emu.wait_until(lambda: palette_entry(emu.palette(), PALETTE_INDEX_YELLOW) == PALETTE_YELLOW_DEFAULT,
                       "palette restored after leaving amber", timeout=30)
        dismiss_result()
        print(f"  PASS profile 1: 40 columns, palette restored ({time.time() - t0:.1f}s)")

        for key, name in (("2", "green"), ("4", "white")):
            emu.tap(key)
            emu.wait_until(lambda: emu.byte("t_cols") == 80,
                           f"80 columns for profile {key} ({name})", timeout=30)
            dismiss_result()
            print(f"  PASS profile {key}: 80 columns ({name}) ({time.time() - t0:.1f}s)")

        emu.quit()
        emu = None
        print("  PASS display profiles")
    finally:
        if emu is not None:
            emu.close()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 2: P-256 Lim-Lee comb-table persistence in REU bank 2
# ---------------------------------------------------------------------------
REU_BANK2 = 0x020000
REU_BANK2_SIZE = 0x10000
COMB_TABLE_SIZE = 0x4000
COMB_HEADER_OFFSET = 0x4000
COMB_HEADER_SIZE = 48
COMB_CACHE_ID = b"C64P256\x01"


def check_cache_snapshot(path: Path) -> bytes:
    """The header digest must cover every byte of the 16 KiB comb table."""
    image = path.read_bytes()
    assert len(image) == REU_BANK2_SIZE
    header = image[COMB_HEADER_OFFSET:COMB_HEADER_OFFSET + COMB_HEADER_SIZE]
    assert header[:8] == COMB_CACHE_ID, \
        f"missing/stale cache identity: header={header.hex()} table_sha256={hashlib.sha256(image[:COMB_TABLE_SIZE]).hexdigest()}"
    assert header[16:48] == hashlib.sha256(image[:COMB_TABLE_SIZE]).digest(), \
        "cache digest does not cover the saved comb table"
    return image


def cache_attempt(prg: Path, lbl: Path, work: Path, name: str,
                  expected_pubkey: bytes, source: bytes | None,
                  expect_hit: bool) -> bytes:
    """Run through public-key derivation, then save the resulting REU bank."""
    source_path = work / f"{name}-input.reu"
    saved_path = work / f"{name}-output.reu"
    reu_load = None
    if source is not None:
        source_path.write_bytes(source)
        reu_load = (REU_BANK2, source_path)
    emu = EmuRun(prg, lbl, reu_load=reu_load,
                 reu_save=(REU_BANK2, REU_BANK2_SIZE, saved_path))
    try:
        emu.wait_for("Select display profile", timeout=60)
        emu.tap("1")
        # Wait for a cache decision (or an old/broken client reaching the
        # result screen) before show_result clears the progress display.
        emu.wait_until(
            lambda: any(s in flatten(emu.screen_text()) for s in
                        ("Using cached P-256 table", "Preparing P-256 tables",
                         "Could not open the TCP connection")),
            "P-256 cache decision", timeout=120)
        progress = flatten(emu.screen_text())
        if expect_hit:
            assert "Using cached P-256 table" in progress, progress
            assert "Preparing P-256 tables" not in progress, progress
        else:
            assert "Preparing P-256 tables" in progress, progress
        emu.wait_for("Could not open the TCP connection", timeout=120)
        emu.wait_for("Press any key for menu", timeout=30)

        # A cache hit is useful only if the reused table computes the right
        # public key.  sshconfig.py's base64 blob is an independent expected
        # value for the real client's d*G derivation.
        n = int.from_bytes(emu.dump(emu.labels["pubkey_blob_len"], 2), "little")
        actual_pubkey = emu.dump(emu.labels["pubkey_blob"], n)
        assert actual_pubkey == expected_pubkey, \
            f"{name}: cached/rebuilt comb table derived the wrong public key"
        emu.quit()
        emu = None
    finally:
        if emu is not None:
            emu.close()
    return check_cache_snapshot(saved_path)


def test_reu_cache() -> None:
    work = Path(tempfile.mkdtemp(prefix="c64cache_"))
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        dead_port = free_port()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(dead_port), "--user", getpass.getuser(), "--new-key",
             "--output", str(cfg / "ssh_config.inc"),
             "--pub", str(cfg / "authorized_keys")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")
        expected_pubkey = base64.b64decode(
            (cfg / "authorized_keys").read_text().split()[1])

        cold = cache_attempt(prg, lbl, work, "cold", expected_pubkey,
                             source=None, expect_hit=False)
        print("  PASS cold zeroed REU: table rebuilt, hashed, and saved")

        warm = cache_attempt(prg, lbl, work, "warm", expected_pubkey,
                             source=cold, expect_hit=True)
        assert warm == cold, "warm cache hit modified the saved bank unexpectedly"
        print("  PASS warm REU: precompute skipped, public key still correct")

        stale = bytearray(cold)
        stale[COMB_HEADER_OFFSET + 8] ^= 1  # library major version
        cache_attempt(prg, lbl, work, "stale", expected_pubkey,
                      source=bytes(stale), expect_hit=False)
        print("  PASS stale library version: cache rebuilt")

        garbage = bytes((i * 73 + 19) & 0xFF for i in range(REU_BANK2_SIZE))
        cache_attempt(prg, lbl, work, "garbage", expected_pubkey,
                      source=garbage, expect_hit=False)
        print("  PASS garbage REU contents: cache rebuilt")

        corrupt = bytearray(cold)
        corrupt[0x123] ^= 0x80            # table changes; saved digest does not
        cache_attempt(prg, lbl, work, "corrupt", expected_pubkey,
                      source=bytes(corrupt), expect_hit=False)
        print("  PASS corrupted table with valid header: cache rebuilt")
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 3: end-to-end against a real sshd
# ---------------------------------------------------------------------------
def test_e2e() -> None:
    work = Path(tempfile.mkdtemp(prefix="c64e2e_"))
    server = LocalSshd(work)
    emu: EmuRun | None = None
    try:
        print("  starting local sshd ...")
        server.setup()
        print(f"  sshd on 127.0.0.1:{server.port} (user {server.user})")
        prg, lbl = build_client(work, work / "build")

        emu = EmuRun(prg, lbl)
        t0 = time.time()

        # 1. boot menu, 40-column colour profile
        txt = emu.wait_for("Select display profile", timeout=60)
        assert "C64SSH 0.1" in txt
        assert emu.byte("t_cols") == 40
        print(f"  PASS boot menu ({time.time() - t0:.1f}s)")

        # 2. choose profile 3 = 80x25 amber; the client connects immediately
        emu.tap("3")
        emu.wait_until(lambda: emu.byte("t_cols") == 80,
                       "80-column profile", timeout=30)
        emu.wait_until(lambda: palette_entry(emu.palette(), PALETTE_INDEX_YELLOW) == PALETTE_AMBER,
                       "amber palette entry FF B0 00", timeout=30)
        print(f"  PASS profile 3 -> 80 columns, amber palette ({time.time() - t0:.1f}s)")

        # 3. connect: KEX + TOFU prompt
        txt = emu.wait_for("Trust this host key?", timeout=300)
        flat = flatten(txt)
        assert "SHA256:" in flat, txt
        print(f"  PASS TOFU prompt ({time.time() - t0:.1f}s)")

        # 4. accept the host key; public-key auth + shell
        emu.tap("y")
        server.wait_log("Starting session", timeout=300)
        # The client clears the terminal right before entering its interactive
        # session loop and then renders the shell's greeting/prompt.  Wait
        # until the pre-session text (TOFU prompt, status lines) is gone and
        # shell output is on screen, so keystrokes are only injected once
        # session_loop is scanning the keyboard matrix.
        def session_ready() -> bool:
            s = emu.screen_text()
            f = flatten(s)
            return (bool(s.strip())
                    and "Trust this host key" not in f
                    and "Opening session channel" not in f
                    and "Authenticating" not in f)

        emu.wait_until(session_ready, "interactive shell prompt", timeout=300)
        print(f"  PASS public-key auth + shell ({time.time() - t0:.1f}s)")

        # 5. type a command and look for its output
        emu.type_checked("echo C64SSH_OK\n")
        txt = emu.wait_for("C64SSH_OK", timeout=180)
        assert "C64SSH_OK" in flatten(txt)
        print(f"  PASS shell echo ({time.time() - t0:.1f}s)")

        # 6. C= + RUN/STOP disconnects -> result screen
        emu.disconnect_combo()
        txt = emu.wait_for("Disconnected", timeout=120)
        assert "Press any key for menu" in flatten(txt)
        print(f"  PASS disconnect -> result screen ({time.time() - t0:.1f}s)")

        # 7. the result screen returns to the menu
        emu.tap("x")
        txt = emu.wait_for("Select display profile", timeout=60)
        assert "C64SSH 0.1" in txt
        print(f"  PASS result -> menu ({time.time() - t0:.1f}s)")

        # 8. sshd log should show a successful publickey login
        log = server.wait_log("Accepted publickey", timeout=10)
        assert "Accepted publickey" in log
        print("  PASS sshd accepted the public key")

        emu.quit()
        emu = None
        print("  PASS end-to-end")
    finally:
        if emu is not None:
            emu.close()
        server.stop()
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    if not EMU.exists() or not PRG.exists():
        print("build/emu6502 or build/c64ssh.prg missing; run make first", file=sys.stderr)
        return 2
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    no_e2e = "--no-e2e" in sys.argv
    ok = True
    try:
        test_hw_checks()
    except AssertionError as e:
        print(f"  FAIL hardware checks layer: {e}")
        ok = False
    if ok:
        try:
            test_profiles()
        except AssertionError as e:
            print(f"  FAIL profile layer: {e}")
            ok = False
    if ok:
        try:
            test_reu_cache()
        except AssertionError as e:
            print(f"  FAIL REU cache layer: {e}")
            ok = False
    if ok:
        if no_e2e:
            pass
        elif find_sshd() is None or shutil.which("ssh-keygen") is None:
            print("  SKIP end-to-end (no sshd / ssh-keygen found)")
        else:
            try:
                test_e2e()
            except AssertionError as e:
                print(f"  FAIL end-to-end: {e}")
                ok = False
    if ok:
        print("All client tests PASS")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
