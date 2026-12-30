#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host tests for the C64SSH client (build/c64ssh40.prg, build/c64ssh80.prg).

The client is built as two separate PRGs so each one only carries its own
display profile and gets the memory back:

  * build/c64ssh40.prg - 40x25 full colour (8x8 font, 1000-byte cells;
    boots in 40 columns, menu key 1 only)
  * build/c64ssh80.prg - 80x25 monochrome (4x8 font, 2000-byte cells;
    boots in 80 columns, menu keys 2 green / 3 amber / 4 white)

Every layer builds whichever variant it needs with build_client() from a
temporary ssh_config.inc (never touching src/ssh_config.inc).

Layers (some have sub-layers; see the section comments):

  0. C64 Ultimate hardware prerequisites (no server needed): boots the 40-col
     client with a C64U's default settings simulated by build/emu6502
     (--no-turbo: Turbo Control Off so $D031 reads $FF; --no-reu: RAM Expansion Unit
     Disabled so $DF00-$DF0A are open bus) and checks the turbo hint on the
     login form and the REU-disabled setup message (result code 12) after
     RETURN; the client must not attempt KEX without a REU.

  1. Profiles (no server needed): boots each build in build/emu6502 with the
     mock UCI device and injected keyboard events and checks the terminal
     width (`t_cols`), the boot screen and the C64 Ultimate palette state
     of the mock Control target.  The 40-col build has NO display-profile
     chooser (40x25 colour is its only mode) and NO connection-settings
     menu: it boots straight into the login form (Host / Port / User /
     Password, no Auth row, password-only: lg_method = 1) with the Host
     field active; RETURN connects in 40 columns and the palette is never
     touched.  The 80-col build's landing screen is the profile chooser
     ('2=80x25 green / 3=80x25 amber / 4=80x25 white', ignores key 1) which
     leads to the same login form; profile 3 must reprogram colour 7 to
     FF B0 00 through SET_PALETTE_COLOR and selecting a non-amber profile
     again must restore the saved RGB.  Each profile then starts a connection
     attempt against a closed port, which must fail cleanly to the result
     screen ("Could not open the TCP connection." / "Press any key to
     continue.").

  1b. VIC-II picture (no server needed): the emulator renders the 320x200
     picture the VIC-II would show (`frame FILE`) and it must equal the
     terminal model pixel-for-pixel and decode to the readable text, for the
     40-column colour build's login form and result screen and the 80-column
     build's green/amber/white profiles.

  1c. CPU port ($01) PLA banking (no server needed): the client must leave
     $01 = $35; forcing $01 = $34 through the control interface's `poke`
     must hide the I/O area (VIC register writes dropped, CIA1 keys dead)
     and $35 must restore it.  $34 was the real-hardware failure: the whole
     $D000-$DFFF area is plain RAM, so the screen froze in the loader's
     VIC state.

  2. Login form (no server needed): the 40-col build's boot screen is the
     four-field login form Host, Port, User, Password (no Auth row, no
     connection-settings menu, public-key auth hidden: lg_method = 1): DEL
     + typing edit the user name, the password is typed and shown masked
     (stars only), cursor up/down moves between fields, RETURN validates
     (IPv4, port 1..65535) and connects, lone ESC (RUN/STOP) does the same,
     C= + RUN/STOP is ignored, and the fields are kept when the form is
     shown again after a session.

  2d. Runtime server address (no server needed): edits the Host (IPv4) and
     Port fields of the login form: invalid values ('99999', '10.0.0.') are
     rejected with an on-screen error and the form stays open; a valid
     host/port is used by the next connection attempt (a listener on that
     address accepts it, the 'Server:' header shows host:port).

  3. Password authentication (mock SSH server, no sshd needed): a tiny
     stdlib SSH-2 server (MockSshd, built on the pure-Python X25519/P-256 and
     chacha20-poly1305 oracles in tests/test_crypto.py and tests/test_cipher.py)
     accepts the KEX, checks the SSH_MSG_USERAUTH_REQUEST carries method
     "password", user "alice", the RFC 4252 boolean FALSE and the password
     "s3cret!", confirms the client skipped its public-key derivation
     (pubkey_blob_len == 0), and echoes channel data in the session.  A server
     that rejects the password must leave the client on the "Authentication
     failed." result screen.

  3h. IL/DL line editing (mock SSH server): CSI Ps L (insert lines) and
     CSI Ps M (delete lines) on both builds: 1 and 2 lines inserted above /
     deleted at the cursor row inside the terminal area (the session command
     bar is never touched), Ps clamped to the rows left below the cursor,
     new lines blank, cursor moved to column 0.

  3i. KEX guess (mock SSH server): first_kex_packet_follows (RFC 4253 7.1).
     A wrong kex guess or a wrong host-key guess (the server's first entry in
     each name-list) sends a junk type-31 packet before the real reply: the
     client must discard it and still reach TOFU with kex_err = 0; with a
     correct guess the next packet is the real KEX_ECDH_REPLY and must be
     used.

  3g. REU scrollback (mock SSH server): every session line that scrolls
     off grid row 1 is captured into the REU ring (banks 4..sb_last, sized
     by the REU size probe; 4/8/16/32/64/128 banks -> sb_last 3/7/15/31/
     63/63, 4 banks = disabled), C=+SHIFT+CRSR opens a 24-line view of the
     lines above live and pages back (clamped at the oldest line),
     C=+CRSR pages forward / leaves the view from the newest page,
     RUN/STOP leaves it, typed keys are dropped while viewing, output
     arriving during the view closes it first, and the ring wraps on an
     8-bank (512 KB) REU.  Covers the 40- and 80-column builds.

  3d. Handshake idle timeout (mock SSH server): a server that stops
     answering after KEX while keeping the TCP connection open (what a C64
     Ultimate sees when sshd's LoginGraceTime expired during the TOFU
     prompt: READ_SOCKET keeps reporting "02,NO DATA") must not hang at
     "Authenticating..." — after RX_IDLE_TENTHS (60 s) the client shows
     "Protocol error / link lost." and returns to the login form.

  3f. Session command bar (mock SSH server): once the interactive channel
     is open the client reserves grid row 0 for a reverse-video command
     bar ("C=+RUN/STOP quit  C=+CRSR scroll") and the terminal uses
     the 24 rows 1..24 (pty-req asks for 24 rows).  Scrolling 30 lines,
     ESC[2J clear and CSI cursor positioning (row 25 clamps to grid row 24)
     must leave the bar intact; C= + RUN/STOP returns to the full 25-row
     result screen with the bar gone (t_bar = 0).

  3e. Receive waits through "02,NO DATA" (mock SSH server): a server whose
     SSH banner arrives a moment after the TCP connection is accepted makes
     the client's receive loop see NET_NODATA before any data.  The handshake
     must keep waiting (not treat the status as an error: rx_wait_poll must
     preserve NET_NODATA after rx_idle_expired clobbers A), then reach the
     TOFU prompt once the banner arrives — the 0.4.7 'Closed during
     handshake.' regression.

  3c. UTF-8 prompt glyphs (mock SSH server): 3-byte `E2 xx yy` sequences
     (U+2000..U+2FFF) are decoded in BANK: right-pointing prompt arrows
     (❯ U+276F, ➜ U+279C, → U+2192, ⇒ U+21D2, ▶ U+25B6, ▸ U+25B8, ➔ U+2794,
     ➡ U+27A1, ➤ U+27A4, ⟶ U+27F6, ⮕ U+2B95, › U+203A) and » (U+00BB) render
     as '>', other E2 codepoints (box drawing ─) and malformed sequences
     as '?'.

  3a. Host-signature framing and mpint widths (mock SSH server): the reply is
     delivered 7, 13 and 64 bytes per TCP write (it must be reassembled across
     UCI socket reads, UCI_READ_CHUNK = 256) and signed with nonces chosen so
     r or low-s has a 31-byte mpint, a 32-byte mpint with the 0x00 sign byte
     (00 a4 68 ...) or r needs the 33-byte 0x00-prefixed form; kex_err must be
     0 (signature parsed and verified) in every case.  Regression for the rare
     'KEX/host key failed.' (kex_err=7): a canonical 32-byte mpint with a
     leading 0x00 sign byte was rejected as a 'leading zero'.

  3b. SGR colour mapping (mock SSH server): the 40-col build receives
     multi-parameter SGR (ESC[1;33m and ESC[33;1m, reset, 22, 39),
     30-37/90-97, 40-47/100-107, 256-colour (38;5;N) and truecolor
     (38;2;R;G;B) foreground/background sequences and an eza-style
     ".rw-r--r--" permission string, and every cell's term_color /
     term_attr must match the C64 palette mapping (regression: ';' was
     dropped by the CSI parser, so ESC[1;33m became 200 -> ignored).  The
     80-col monochrome build must consume extended colour parameters
     silently and keep the bold attribute.

  4. P-256 REU cache (no server needed): builds the real Lim-Lee table on a
     cold boot, saves/reloads REU bank 2, verifies a warm boot skips the
     precompute and still derives the configured public key, and requires
     stale, garbage, and corrupted cache contents to be rebuilt safely.

  5. End-to-end (real OpenSSH sshd): starts a pinned-algorithm sshd on
     127.0.0.1 with an ECDSA host key, curve25519-sha256,
     ecdsa-sha2-nistp256, chacha20-poly1305 and a fresh user key; runs the
     40-column colour build in build/emu6502 against it and checks the boot
     login form, the 40-column profile, the TOFU host-key prompt, public-key
     authentication, an interactive shell command (`echo C64SSH_OK`), a clean
     C= + RUN/STOP disconnect back to the result screen and login form, and
     the sshd log ("Accepted publickey").  The UI is password-only, so these
     real-sshd layers exercise the retained (hidden) public-key path by
     writing lg_method = 0 in RAM (see _force_pubkey); the user-facing
     password login is covered by MockSshd (layer 3).

  6. End-to-end against a stock-config OpenSSH server: same sshd, but with
     ed25519 + ecdsa + rsa host keys and no algorithm restrictions, so its
     KEXINIT is the big stock one (>1024 payload bytes) that the old fixed
     is_buf cap rejected with 'KEX/host key failed'.  Runs the 80-column
     build (chooser key 3, amber, then the login form) through TOFU, public-
     key auth, `echo C64SSH_OK` and a clean disconnect.

Requires only the Python standard library plus sshd/ssh-keygen for the
end-to-end part (skipped with a notice when no sshd is found).

Usage:
  python3 tests/test_client.py            # all layers (if sshd exists)
  python3 tests/test_client.py --no-e2e   # all but the real-sshd layer
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import os
import queue
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import test_cipher as tcipher     # pure-Python chacha20-poly1305 oracle
import test_crypto as tcrypto     # pure-Python X25519 / P-256 oracle

BUILD = ROOT / "build"
EMU = BUILD / "emu6502"
PRG40 = BUILD / "c64ssh40.prg"       # 40x25 full-colour client
PRG80 = BUILD / "c64ssh80.prg"       # 80x25 monochrome client

# Boot-screen markers.  Both builds use the same login form ("RETURN
# connect" is its last line): the 40-col build boots straight into it (no
# display-profile chooser, no connection-settings menu); the 80-col build
# shows the profile chooser first and the form follows the profile choice.
LOGIN_FORM = "RETURN connect"
CHOOSER80 = "Select display profile"
RESULT_KEY = "Press any key to continue"
# Reverse-video command bar on grid row 0 of an interactive session (0.4.10):
# the terminal itself uses rows 1..24 (t_bar = 1).  The bar text is
# build-specific: 40 columns has room for the two session keys, 80 columns
# adds SHIFT+HOME (clear) as well.
SESSION_BAR = "C=+RUN/STOP quit  C=+CRSR scroll"
SESSION_BAR80 = "C=+RUN/STOP quit  C=+CRSR scroll  SHIFT+HOME clear"
# The scrollback view replaces the bar while it is open (0.4.10).
SCROLLBAR = "C=+CRSR page  STOP live"
SCROLLBAR80 = "C=+CRSR page  RUN/STOP live"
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
                 reu_save: tuple[int, int, Path] | None = None,
                 reu_banks: int | None = None,
                 env: dict[str, str] | None = None) -> None:
        self.labels = parse_labels(lbl)
        self.tmp = Path(tempfile.mkdtemp(prefix="c64emu_"))
        args = [str(EMU), "--quiet", "--ctl", "--max", str(max_insns)]
        if uci:
            args.append("--uci")
        if no_reu:
            args.append("--no-reu")      # C64U default: RAM Expansion Unit Disabled
        if no_turbo:
            args.append("--no-turbo")    # C64U default: Turbo Control Off ($D031=FF)
        if reu_banks is not None:
            args.extend(("--reu-banks", str(reu_banks)))
        if reu_load is not None:
            addr, path = reu_load
            args.extend(("--reu-load", f"{addr}:{path}"))
        if reu_save is not None:
            addr, length, path = reu_save
            args.extend(("--reu-save", f"{addr}:{length}:{path}"))
        args.append(str(prg))
        run_env = None
        if env:
            run_env = dict(os.environ)
            run_env.update(env)
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE,
                                     stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, env=run_env)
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
        for name in ("t_cols", "kbd_qlen", "kbd_disc", "sess_end", "err_code",
                     "kex_err", "rx_msg"):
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
def kexinit_probe(host: str, port: int) -> tuple[bytes, bytes]:
    """Read the server's banner and first binary packet (its KEXINIT).

    Returns (V_S, payload).  Used to prove a stock-config sshd really sends
    the big KEXINIT (>1024 payload bytes) the old client cap rejected."""
    def recvn(sock: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise AssertionError("server closed the connection")
            buf += chunk
        return buf

    with socket.create_connection((host, port), timeout=10) as sock:
        # OpenSSH sends its KEXINIT only after it has seen the client banner.
        sock.sendall(b"SSH-2.0-C64SSH_probe\r\n")
        banner = b""
        while not banner.endswith(b"\n"):
            banner += recvn(sock, 1)
        plen = struct.unpack(">I", recvn(sock, 4))[0]
        body = recvn(sock, plen)
        padlen = body[-1]
        payload = body[:-1 - padlen] if padlen else body[:-1]
        return banner.strip(), payload


class LocalSshd:
    """A throwaway sshd (curve25519-sha256, ecdsa host key, chacha20-poly1305,
    one generated user key) and the matching ssh_config.inc.

    bind defaults to 127.0.0.1 (emulator tests); pass the LAN address to let
    a real C64 Ultimate connect to it (tests/test_hw_c64u.py).

    stock=True instead configures the server like a stock OpenSSH install:
    ed25519 + ecdsa + rsa host keys and no KexAlgorithms / HostKeyAlgorithms /
    PubkeyAcceptedAlgorithms / Ciphers / MACs pinning, so KEXINIT is the big
    real-world one (measured >1024 payload bytes on OpenSSH 10.5)."""

    def __init__(self, workdir: Path, bind: str = "127.0.0.1",
                 stock: bool = False) -> None:
        self.dir = workdir
        self.bind = bind
        self.stock = stock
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
        hostkeys = ["HostKey " + str(self.dir / "hostkey_ecdsa") + "\n"]
        algo_pins = (
            "KexAlgorithms curve25519-sha256\n"
            "HostKeyAlgorithms ecdsa-sha2-nistp256\n"
            "PubkeyAcceptedAlgorithms ecdsa-sha2-nistp256\n"
            "Ciphers chacha20-poly1305@openssh.com\n"
            "MACs hmac-sha2-256\n")
        if self.stock:
            for kind, bits, name in (("ed25519", None, "hostkey_ed25519"),
                                     ("rsa", 3072, "hostkey_rsa")):
                args = ["ssh-keygen", "-q", "-t", kind]
                if bits:
                    args += ["-b", str(bits)]
                subprocess.run(args + ["-N", "", "-f", str(self.dir / name)],
                               check=True)
                hostkeys.append(f"HostKey {self.dir / name}\n")
            algo_pins = ""               # stock sshd: its own default lists
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", self.bind,
             "--port", str(self.port), "--user", self.user, "--new-key",
             "--output", str(self.inc), "--pub", str(self.dir / "authorized_keys")],
            capture_output=True, text=True, check=True)
        cfg = self.dir / "sshd_config"
        cfg.write_text(
            f"Port {self.port}\n"
            f"ListenAddress {self.bind}\n"
            + "".join(hostkeys) +
            f"PidFile {self.dir / 'sshd.pid'}\n"
            + algo_pins +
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
            if "Server listening" in self.log_text():
                return
            time.sleep(0.05)
        try:  # --verbose not honoured by some builds: fall back to a connect
            with socket.create_connection((self.bind, self.port), timeout=0.2):
                return
        except OSError:
            pass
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
# minimal SSH-2 server for password-auth tests (stdlib only)
# ---------------------------------------------------------------------------
class MockSshd:
    """A tiny SSH-2 server that speaks exactly what the client needs.

    KEX curve25519-sha256 with kex-strict-s-v00@openssh.com (so both sides
    reset their sequence numbers at NEWKEYS), an ecdsa-sha2-nistp256 host
    key, chacha20-poly1305@openssh.com, the ssh-userauth service (password
    method) and one session channel with pty-req/shell.  The server side is
    implemented with the pure-Python oracles in tests/test_crypto.py and
    tests/test_cipher.py, so it is independent of the 6502 code under test.
    """

    V_S = b"SSH-2.0-MockSSH_0.1"
    X25519_SECRET = bytes(range(0x40, 0x60))

    def __init__(self, user: str = "alice", password: str = "s3cret!",
                 accept: bool = True, connections: int = 1,
                 post_auth_hostkeys: bool = True,
                 bind: str = "127.0.0.1", big_banner: bool = False,
                 shell_output: bytes | None = None,
                 shell_timed: list[tuple[float, bytes]] | None = None,
                 stall_after_newkeys: bool = False,
                 banner_delay: float = 0.0,
                 send_chunk: int = 0,
                 sig_shape: str | None = None,
                 kex_algs: bytes | None = None,
                 hostkey_algs: bytes | None = None,
                 first_kex_packet_follows: bool = False,
                 guess_payload: bytes | None = None) -> None:
        # RFC 4253 7.1 guess handling: kex_algs / hostkey_algs override the
        # server name-lists (their FIRST entry is the server's guess).
        # first_kex_packet_follows sets the KEXINIT boolean, and
        # guess_payload (if given) is sent as the next packet right after
        # KEXINIT, before the client's KEX_ECDH_INIT is even read.
        self.kex_algs = kex_algs or (
            b"curve25519-sha256,curve25519-sha256@libssh.org,"
            b"kex-strict-s-v00@openssh.com")
        self.hostkey_algs = hostkey_algs or b"ecdsa-sha2-nistp256"
        self.first_kex_packet_follows = first_kex_packet_follows
        self.guess_payload = guess_payload
        self.port = free_port()
        # Fragment every send into send_chunk-byte TCP writes (0 = whole
        # buffers).  Forces the client's receive path to reassemble the
        # banner, KEXINIT, KEX_ECDH_REPLY and NEWKEYS across arbitrary UCI
        # socket read boundaries.
        self.send_chunk = send_chunk
        # Sign the exchange hash with a nonce chosen so r or s has a
        # particular canonical mpint width ("r31" / "s31" / "r33");
        # None = RFC 6979 (r is 32 or 33 bytes, low-s 31 or 32 bytes).
        self.sig_shape = sig_shape
        self.bind = bind           # LAN address for the hardware test
        # fish 4.x-style shell startup: DCS XTGETTCAP queries, XTVERSION,
        # kitty-keyboard query, a DA1 query (ESC [ 0 c) and >256 bytes of
        # output (the old client advertised a 256-byte CHANNEL_OPEN window,
        # so everything past byte 256 stalled forever).
        self.big_banner = big_banner
        # Extra bytes queued right after the prompt (arbitrary terminal
        # payloads for the SGR/colour tests).
        self.shell_output = shell_output
        # (delay, data) pairs queued once the shell is open, delay in seconds
        # from `shell`; and push() for data delivered on demand.
        self.shell_timed = shell_timed or []
        self._timed: list[tuple[float, bytes]] = []
        self._timed_idx = 0
        self._push: queue.Queue[bytes] = queue.Queue()
        # Silent server: complete KEX (through receiving the client's
        # NEWKEYS) and then never send another byte while keeping the TCP
        # connection open - the state a C64U sees after sshd's
        # LoginGraceTime expires (READ_SOCKET keeps reporting "02,NO DATA").
        self.stall_after_newkeys = stall_after_newkeys
        # Seconds to wait before sending the server's SSH banner, so the
        # client's receive loop must poll through NET_NODATA ("02,NO DATA")
        # before the first byte of the handshake arrives.
        self.banner_delay = banner_delay
        # OpenSSH >= 10.6 sshd notifies the client of all host keys right
        # after USERAUTH_SUCCESS (hostkeys-00@openssh.com GLOBAL_REQUEST).
        # With the hybrid ML-DSA-44 key the packet is ~2 KB on the wire,
        # past the pre-auth RX_MAX_PLEN (1452) but inside the post-auth
        # window (RX_MAX_PLEN_BIG).
        self.post_auth_hostkeys = post_auth_hostkeys
        self.user = user.encode()
        self.password = password.encode()
        self.accept = accept
        self.connections = connections
        self.connections_served = 0
        self.sessions_ok = 0
        self.auth_requests: list[dict] = []
        self.shell_rx = b""
        self.echo = b"C64SSH_PW_OK"
        # ANSI green prompt: exercises SGR colour handling in the 40-column
        # renderer (ESC[32m ... ESC[0m).
        self.prompt = b"\x1b[32mmock$ \x1b[0m"
        self.error: BaseException | None = None
        self.done = threading.Event()
        self._stop = False
        self._sock: socket.socket | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def push(self, data: bytes) -> None:
        """Send channel data to the interactive shell now (thread-safe).

        The shell loop polls with a 50 ms select() timeout, so data pushed
        while the client is idle (no key presses) is delivered promptly."""
        self._push.put(data)

    def stop(self) -> None:
        self._stop = True
        try:
            if self._sock is not None:
                self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=5)

    def _run(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.bind, self.port))
        srv.listen(1)
        srv.settimeout(300)
        self._sock = srv
        try:
            for i in range(self.connections):
                conn, _ = srv.accept()
                conn.settimeout(300)
                try:
                    self._session(conn)
                except (EOFError, ConnectionError, OSError) as e:
                    # The client may abort an attempt (TOFU reject, auth
                    # failure, disconnect) and reconnect.  Only an abort on
                    # the last accepted connection is a test failure.
                    if i == self.connections - 1 and not self._stop:
                        self.error = e
                except BaseException as e:  # surfaced by the test via self.error
                    if not self._stop:
                        self.error = e
                else:
                    self.sessions_ok += 1
                finally:
                    conn.close()
                    self.connections_served += 1
        except BaseException as e:
            if not self._stop:
                self.error = e
        finally:
            srv.close()
            self.done.set()

    def _session(self, conn: socket.socket) -> None:
        buf = bytearray()

        def rd(n: int) -> bytes:
            while len(buf) < n:
                chunk = conn.recv(4096)
                if not chunk:
                    raise EOFError("client closed the connection")
                buf.extend(chunk)
            out = bytes(buf[:n])
            del buf[:n]
            return out

        def send_raw(data: bytes) -> None:
            if not self.send_chunk:
                conn.sendall(data)
                return
            for i in range(0, len(data), self.send_chunk):
                conn.sendall(data[i:i + self.send_chunk])
                time.sleep(0.001)

        def send_plain(payload: bytes) -> None:
            padlen = 4
            while (4 + 1 + len(payload) + padlen) % 8 != 0:
                padlen += 1
            plen = 1 + len(payload) + padlen
            send_raw(plen.to_bytes(4, "big") + bytes([padlen])
                     + payload + bytes(padlen))

        def recv_plain() -> bytes:
            plen = int.from_bytes(rd(4), "big")
            body = rd(plen)
            return body[1:plen - body[0]]

        # --- version exchange -------------------------------------------
        line = b""
        while not line.endswith(b"\n"):
            line += rd(1)
        v_c = line.rstrip(b"\r\n")
        if self.banner_delay:
            time.sleep(self.banner_delay)
        send_raw(self.V_S + b"\r\n")

        # --- KEXINIT (plaintext, seq 0) ----------------------------------
        i_s = (bytes([20]) + bytes(range(16))
               + tcrypto.ssh_str(self.kex_algs)
               + tcrypto.ssh_str(self.hostkey_algs)
               + tcrypto.ssh_str(b"chacha20-poly1305@openssh.com")
               + tcrypto.ssh_str(b"chacha20-poly1305@openssh.com")
               + tcrypto.ssh_str(b"hmac-sha2-256")
               + tcrypto.ssh_str(b"hmac-sha2-256")
               + tcrypto.ssh_str(b"none")
               + tcrypto.ssh_str(b"none")
               + tcrypto.ssh_str(b"")
               + tcrypto.ssh_str(b"")
               + bytes([1 if self.first_kex_packet_follows else 0])
               + b"\x00" * 4)
        send_plain(i_s)
        if self.first_kex_packet_follows and self.guess_payload is not None:
            # the server's guessed (wrong) KEX packet, sent without waiting
            send_plain(self.guess_payload)
        i_c = recv_plain()                       # client KEXINIT, seq 0
        assert i_c[0] == 20, f"expected KEXINIT, got {i_c[0]}"

        # --- KEX_ECDH_INIT (seq 1) ---------------------------------------
        ecdh = recv_plain()
        assert ecdh[0] == 30, f"expected KEX_ECDH_INIT, got {ecdh[0]}"
        q_c, _ = tcrypto.parse_ssh_str(ecdh, 1)
        q_s = tcrypto.x25519_base(self.X25519_SECRET)
        k_raw = tcrypto.x25519(self.X25519_SECRET, q_c)
        host_d, qx, qy = tcrypto.ecdsa_key(tcrypto.RFC6979_D)
        k_s = (tcrypto.ssh_str(tcrypto.HOSTKEY)
               + tcrypto.ssh_str(b"nistp256")
               + tcrypto.ssh_str(b"\x04" + qx + qy))
        k_mpint = tcrypto.mpint(int.from_bytes(k_raw, "big"))
        h = hashlib.sha256(
            tcrypto.ssh_str(v_c) + tcrypto.ssh_str(self.V_S)
            + tcrypto.ssh_str(i_c) + tcrypto.ssh_str(i_s)
            + tcrypto.ssh_str(k_s) + tcrypto.ssh_str(q_c)
            + tcrypto.ssh_str(q_s) + k_mpint).digest()
        if self.sig_shape:
            r, s = tcrypto.ecdsa_r_s_with_shape(host_d, hashlib.sha256(h).digest(),
                                                self.sig_shape)
            sig_blob = tcrypto.encode_r_s(r, s)
        else:
            r, s = tcrypto.rfc6979_r_s(host_d, hashlib.sha256(h).digest())
            sig_blob = tcrypto.encode_r_s(r, tcrypto.low_s(s))

        # --- KEX_ECDH_REPLY (seq 1) + NEWKEYS (seq 2) ---------------------
        send_plain(bytes([31]) + tcrypto.ssh_str(k_s)
                   + tcrypto.ssh_str(q_s) + tcrypto.ssh_str(sig_blob))
        send_plain(bytes([21]))
        nk = recv_plain()                        # client NEWKEYS, seq 2
        assert nk[0] == 21, f"expected NEWKEYS, got {nk[0]}"
        if self.stall_after_newkeys:
            try:
                while not self._stop:
                    if not conn.recv(4096):
                        break
            except OSError:
                pass
            return

        # --- transport keys: C = client->server, D = server->client -------
        def kdf(letter: bytes) -> bytes:
            k1 = hashlib.sha256(k_mpint + h + letter + h).digest()
            k2 = hashlib.sha256(k_mpint + h + k1).digest()
            return k1 + k2

        key_c2s = kdf(b"C")
        key_s2c = kdf(b"D")
        seq_in = 0
        seq_out = 0

        def recv_enc() -> bytes:
            nonlocal seq_in
            enc_len = rd(4)
            plain_len = tcipher.chacha20_xor(key_c2s[32:], 0,
                                             tcipher.ssh_nonce(seq_in), enc_len)
            plen = int.from_bytes(plain_len, "big")
            rest = rd(plen + 16)
            plain = tcipher.openssh_decrypt(key_c2s, seq_in, enc_len + rest)
            if plain is None:
                raise ValueError("bad MAC on a client packet")
            seq_in = (seq_in + 1) & 0xFFFFFFFF
            padlen = plain[4]
            return plain[5:4 + plen - padlen]

        def send_enc(payload: bytes) -> None:
            nonlocal seq_out
            padlen = 4
            while (1 + len(payload) + padlen) % 8 != 0:
                padlen += 1
            plen = 1 + len(payload) + padlen
            pkt = (plen.to_bytes(4, "big") + bytes([padlen]) + payload
                   + bytes(padlen))
            send_raw(tcipher.openssh_encrypt(key_s2c, seq_out, pkt))
            seq_out = (seq_out + 1) & 0xFFFFFFFF

        def u32(v: int) -> bytes:
            return struct.pack(">I", v)

        # --- service request --------------------------------------------
        svc = recv_enc()
        assert svc[0] == 5, f"expected SERVICE_REQUEST, got {svc[0]}"
        name, _ = tcrypto.parse_ssh_str(svc, 1)
        assert name == b"ssh-userauth", name
        send_enc(bytes([6]) + tcrypto.ssh_str(b"ssh-userauth"))

        # --- userauth -----------------------------------------------------
        req = recv_enc()
        assert req[0] == 50, f"expected USERAUTH_REQUEST, got {req[0]}"
        user, off = tcrypto.parse_ssh_str(req, 1)
        service, off = tcrypto.parse_ssh_str(req, off)
        method, off = tcrypto.parse_ssh_str(req, off)
        entry: dict = {"user": user, "service": service, "method": method}
        ok = False
        if method == b"password":
            change = req[off]
            password, off = tcrypto.parse_ssh_str(req, off + 1)
            assert off == len(req), "trailing bytes in USERAUTH_REQUEST"
            entry.update(change=change, password=password)
            ok = (change == 0 and user == self.user
                  and password == self.password and self.accept)
        self.auth_requests.append(entry)
        if not ok:
            # name-list of methods + boolean partial success
            send_enc(bytes([51]) + tcrypto.ssh_str(b"publickey,password") + b"\x00")
            return
        send_enc(bytes([52]))                    # USERAUTH_SUCCESS
        if self.post_auth_hostkeys:
            send_enc(self.hostkeys_payload())

        # --- session channel ---------------------------------------------
        pkt = recv_enc()
        assert pkt[0] == 90, f"expected CHANNEL_OPEN, got {pkt[0]}"
        ctype, off = tcrypto.parse_ssh_str(pkt, 1)
        assert ctype == b"session", ctype
        client_chan = int.from_bytes(pkt[off:off + 4], "big")
        # The window and max-packet the client advertised in CHANNEL_OPEN:
        # like a real server, never send more channel data than the client's
        # window allows; wait for CHANNEL_WINDOW_ADJUST for the rest.
        client_win = int.from_bytes(pkt[off + 4:off + 8], "big")
        client_maxpkt = max(1, int.from_bytes(pkt[off + 8:off + 12], "big"))
        send_enc(bytes([91]) + u32(client_chan) + u32(0)
                 + u32(65536) + u32(32768))     # window, max packet

        pending = bytearray()

        def flush_chan() -> None:
            nonlocal client_win
            while pending and client_win > 0:
                n = min(len(pending), client_win, client_maxpkt)
                chunk = bytes(pending[:n])
                del pending[:n]
                client_win -= n
                send_enc(bytes([94]) + u32(client_chan) + tcrypto.ssh_str(chunk))

        def queue_chan(data: bytes) -> None:
            pending.extend(data)
            flush_chan()

        while True:
            pkt = recv_enc()
            if pkt[0] == 93:                     # CHANNEL_WINDOW_ADJUST
                inc = int.from_bytes(pkt[9:13], "big")
                client_win += inc
                flush_chan()
                continue
            if pkt[0] != 98:                     # CHANNEL_REQUEST
                continue
            rtype, off = tcrypto.parse_ssh_str(pkt, 5)
            want_reply = pkt[off]
            if want_reply:
                send_enc(bytes([99]) + u32(client_chan))  # CHANNEL_SUCCESS
            if rtype == b"shell":
                break

        t_shell = time.monotonic()
        self._timed = sorted((t_shell + delay, data)
                             for delay, data in self.shell_timed)
        queue_chan(self.prompt)
        if self.shell_output:
            queue_chan(self.shell_output)
        if self.big_banner:
            batch = (b"\x1bP+q696e646e\x1b\\"          # DCS XTGETTCAP "indn"
                     b"\x1bP+q71756572792d6f732d6e616d65\x1b\\"  # query-os-name
                     b"\x1b[>0q"                      # XTVERSION query
                     b"\x1b[?u"                       # kitty keyboard query
                     b"\x1b[0c"                       # DA1 query (must answer)
                     b"BIG:" + b"." * 500 + b":BIGEND\r\n")
            queue_chan(batch)
        try:
            while True:
                # Deliver pushed / timed channel data.  select() with a
                # short timeout replaces the blocking recv so data can be
                # injected while the client is idle (window adjusts and
                # key presses are still read the moment they arrive).
                try:
                    while True:
                        queue_chan(self._push.get_nowait())
                except queue.Empty:
                    pass
                while (self._timed_idx < len(self._timed)
                       and self._timed[self._timed_idx][0] <= time.monotonic()):
                    queue_chan(self._timed[self._timed_idx][1])
                    self._timed_idx += 1
                if not buf:
                    wait = 0.05
                    if self._timed_idx < len(self._timed):
                        wait = min(wait, max(0.0, self._timed[self._timed_idx][0]
                                             - time.monotonic()))
                    ready, _, _ = select.select([conn], [], [], wait)
                    if not ready:
                        continue
                pkt = recv_enc()
                if pkt[0] == 94:                 # CHANNEL_DATA -> echo
                    data, off = tcrypto.parse_ssh_str(pkt, 5)
                    self.shell_rx += data
                    if data == b"\x1b[?1;2c":
                        continue                 # DA1 reply: recorded only
                    queue_chan(b"\r\n" + self.echo + b"\r\n" + self.prompt)
                elif pkt[0] == 93:               # CHANNEL_WINDOW_ADJUST
                    inc = int.from_bytes(pkt[9:13], "big")
                    client_win += inc
                    flush_chan()
                elif pkt[0] == 1:                # DISCONNECT
                    return
        except EOFError:
            # C= + RUN/STOP makes the client close the socket without a
            # DISCONNECT message; that is a clean end of the session.
            pass

    def hostkeys_payload(self) -> bytes:
        """SSH2_MSG_GLOBAL_REQUEST "hostkeys-00@openssh.com" (want_reply=0)
        carrying rsa (407 B) + ecdsa (104 B) + ed25519 (51 B) + a fake
        ssh-mldsa44-ed25519 blob (1400 B), i.e. ~2 KB like an OpenSSH 10.6
        server that has the new post-quantum host key enabled."""
        def blob(keytype: bytes, size: int) -> bytes:
            return tcrypto.ssh_str(keytype + b" " + bytes([0x5A]) * (size - len(keytype) - 1))
        keys = [blob(b"ssh-rsa", 407),
                blob(b"ecdsa-sha2-nistp256", 104),
                blob(b"ssh-ed25519", 51),
                blob(b"ssh-mldsa44-ed25519", 1400)]
        payload = (bytes([80]) + tcrypto.ssh_str(b"hostkeys-00@openssh.com")
                   + b"\x00" + b"".join(tcrypto.ssh_str(k) for k in keys))
        assert len(payload) > 1900, len(payload)
        return payload


# ---------------------------------------------------------------------------
# build a client with an alternate ssh_config.inc
# ---------------------------------------------------------------------------
CLIENT_OBJS = ["c64ssh", "ssh_transport", "terminal", "render", "keyboard",
               "client_data", "client_buffers", "client_zp", "chacha_zp",
               "ssh_net", "hwcheck", "reu_cache", "hostkeys", "amber",
               "ssh_cipher", "ssh_kex", "ssh_pubkey", "ssh_wire",
               "ssh_strings", "login", "ssh_zp", "scrollback"]
CLIENT_LIBS = ["nistcurves-p256-comb-onchip.a", "x25519.a", "sha2-sha256.a",
               "chacha20poly1305-compact.a"]


def build_client(inc_dir: Path, out_dir: Path,
                 variant: str = "40") -> tuple[Path, Path]:
    """Assemble and link a client variant with ssh_config.inc from inc_dir.

    variant "40" = 40x25 full-colour build (-D BUILD40, objects build/40/,
    no amber palette module); variant "80" = 80x25 monochrome build
    (-D BUILD80, objects build/80/).

    ca65 resolves `.include "ssh_config.inc"` relative to the including source
    file first, so `-I inc_dir` alone does not override src/ssh_config.inc.
    The two sources that include the config (c64ssh.s, ssh_net.s) are copied
    next to the alternate ssh_config.inc and assembled from there; all other
    objects come from build/<variant>/ (built by `make`).
    """
    assert variant in ("40", "80")
    define = f"BUILD{variant}"
    vdir = BUILD / variant
    out_dir.mkdir(parents=True, exist_ok=True)
    objs: list[str] = []
    for name in CLIENT_OBJS:
        if variant == "40" and name == "amber":
            continue                      # amber CRT is an 80-column feature
        if name in ("c64ssh", "ssh_net"):
            src = inc_dir / f"{name}.s"
            shutil.copyfile(SRC / f"{name}.s", src)
            obj = out_dir / f"{name}.o"
            cmd = ["ca65", "-I", str(inc_dir), "-I", str(SRC), "-I", str(CRYPTO),
                   "-D", define, "--bin-include-dir", str(BUILD / "fonts"),
                   "-o", str(obj), str(src)]
            subprocess.run(cmd, check=True)
        else:
            obj = vdir / f"{name}.o"
            if not obj.exists():
                raise SystemExit(f"missing {obj}; run `make` first")
        objs.append(str(obj))
    prg = out_dir / f"c64ssh{variant}.prg"
    lbl = out_dir / f"c64ssh{variant}.lbl"
    cmd = ["ld65", "-C", str(SRC / "c64ssh.cfg"),
           "-m", str(out_dir / f"c64ssh{variant}.map"),
           "-Ln", str(lbl), "-o", str(prg)] + objs + \
          [str(CRYPTO / lib) for lib in CLIENT_LIBS]
    subprocess.run(cmd, check=True)
    return prg, lbl


# ---------------------------------------------------------------------------
# layer 0: C64 Ultimate hardware prerequisites (default settings)
# ---------------------------------------------------------------------------
def test_hw_checks() -> None:
    """A default C64U has Turbo Control = Off and the REU disabled.

    The client must still boot to its login form, show the turbo hint, and
    refuse the connection with the REU setup message (result code 12) instead
    of failing later inside KEX because the P-256 comb table could not be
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
        emu.wait_for(LOGIN_FORM, timeout=60)
        # The hint is printed after the form text; wait for it explicitly
        # (wait_for returns as soon as the first matching line is in the grid).
        txt = emu.wait_for("C64U Turbo Registers", timeout=30)
        assert "Turbo off" in flatten(txt), f"missing turbo hint on the login form:\n{txt}"
        print(f"  PASS default C64U settings: turbo hint on the login form ({time.time() - t0:.1f}s)")

        # RETURN connects: it hits the REU gate before any crypto work.
        emu.tap("return")
        emu.wait_for(RESULT_KEY, timeout=60)
        txt = emu.screen_text()
        flat = flatten(txt)
        assert "REU (RAM Expansion Unit) is disabled" in flat, txt
        assert "F2 > Memory & ROMs > RAM Expansion" in flat, txt
        assert "Unit > Enabled (256 KB+)" in flat, txt
        print(f"  PASS REU disabled: setup message, no KEX attempt ({time.time() - t0:.1f}s)")

        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        emu.wait_for("C64U Turbo Registers", timeout=30)
        emu.quit()
        emu = None
        print("  PASS result screen returns to the login form")
    finally:
        if emu is not None:
            emu.close()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 1: display profiles + amber palette (no server)
# ---------------------------------------------------------------------------
def _profile_cfg(work: Path, dead_port: int) -> tuple[Path, Path, Path]:
    cfg = work / "cfg"
    cfg.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
         "--port", str(dead_port), "--user", getpass.getuser(), "--new-key",
         "--output", str(cfg / "ssh_config.inc")],
        capture_output=True, text=True, check=True)
    return cfg, cfg / "ssh_config.inc", cfg


def test_profiles() -> None:
    """The two client builds carry only their own display profile and boot
    into the password-only login form (Host / Port / User / Password, no
    Auth row, no connection-settings menu):

    * c64ssh40 (40x25 full colour): boots in 40 columns straight into the
      login form (no 'Select display profile', no '1=40x25', no 'Choice:',
      no '5 = Connection settings', no 'Auth:'), Host active; RETURN
      connects in 40 columns to the dead port, the palette is never touched,
      and the result screen returns to the login form with fields kept;
    * c64ssh80 (80x25 monochrome): boots in 80 columns with '2=80x25 green /
      3=80x25 amber / 4=80x25 white' (no key 1, no settings block); a
      profile choice opens the login form; key 3 turns C64 colour 7 into
      FF B0 00 via SET_PALETTE_COLOR, leaving amber restores it."""
    work = Path(tempfile.mkdtemp(prefix="c64prof_"))
    emu: EmuRun | None = None
    try:
        dead_port = free_port()   # nobody listens here -> open fails at once
        cfg, _, _ = _profile_cfg(work / "a", dead_port)
        prg, lbl = build_client(cfg, work / "build40", "40")

        emu = EmuRun(prg, lbl)
        t0 = time.time()
        txt = emu.wait_for(LOGIN_FORM, timeout=60)
        assert "C64SSH 0.4" in txt
        # The turbo hint would be printed after the form text; give the
        # client a moment to finish printing before checking it is absent.
        time.sleep(0.1)
        assert "Turbo off" not in flatten(emu.screen_text()), \
            f"turbo hint shown although $D031 is writable:\n{emu.screen_text()}"
        assert emu.byte("t_cols") == 40, "40-col build must boot in 40 columns"
        assert emu.byte("lg_method") == 1, \
            "login must be password-only (public key hidden)"
        menu = emu.screen_text()
        assert "Select display profile" not in menu, menu
        assert "1=40x25" not in menu, menu
        assert "2=80x25" not in menu and "3=80x25" not in menu, menu
        assert "Choice:" not in menu, menu
        assert "5 = Connection settings" not in menu, menu
        assert "Auth:" not in menu, menu
        assert "Host:     127.0.0.1" in menu, menu
        assert f"Port:     {dead_port}" in menu, menu
        assert "User:     " in menu, menu
        assert "Password: (none)" in menu, menu
        assert " RETURN connect" in menu, menu
        fr = _field_rows(emu)
        assert _reverse_rows(emu)[fr[0]], "Host field must be active on boot"
        assert not any(_reverse_rows(emu)[r] for r in fr[1:]), \
            f"only the Host field may be highlighted on boot: {_reverse_rows(emu)}"
        pal = emu.palette()
        assert palette_entry(pal, PALETTE_INDEX_YELLOW) == PALETTE_YELLOW_DEFAULT, \
            f"unexpected default palette: {pal.hex()}"
        print(f"  PASS 40-col build: boots into the login form, Host active, "
              f"40 columns, stock palette ({time.time() - t0:.1f}s)")

        # RETURN connects in 40 columns to the dead port; the result returns
        # to the login form with the fields kept.
        emu.tap("return")
        emu.wait_for("Could not open the TCP connection", timeout=120)
        emu.wait_for(RESULT_KEY, timeout=30)
        assert emu.byte("t_cols") == 40, "40-col build connects in 40 columns"
        assert palette_entry(emu.palette(), PALETTE_INDEX_YELLOW) == \
            PALETTE_YELLOW_DEFAULT, "40-col build must not reprogram the palette"
        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        assert "Select display profile" not in emu.screen_text()
        assert "Host:     127.0.0.1" in emu.screen_text()
        print(f"  PASS 40-col build: RETURN connects in 40 columns, result returns to "
              f"the login form ({time.time() - t0:.1f}s)")
        emu.quit()
        emu = None

        # --- 80-column monochrome build -------------------------------------
        cfg, _, _ = _profile_cfg(work / "b", dead_port)
        prg, lbl = build_client(cfg, work / "build80", "80")
        emu = EmuRun(prg, lbl)
        t1 = time.time()
        txt = emu.wait_for(CHOOSER80, timeout=60)
        assert "C64SSH 0.4" in txt
        assert emu.byte("t_cols") == 80, "80-col build must boot in 80 columns"
        menu = emu.screen_text()
        assert "2=80x25 green" in menu, menu
        assert "3=80x25 amber" in menu, menu
        assert "4=80x25 white" in menu, menu
        assert "1=40x25" not in menu, menu
        assert "5 = Connection settings" not in menu, menu
        assert "Auth:" not in menu, menu
        assert "Host:" not in menu, menu
        pal = emu.palette()
        assert palette_entry(pal, PALETTE_INDEX_YELLOW) == PALETTE_YELLOW_DEFAULT, \
            f"unexpected default palette: {pal.hex()}"
        print(f"  PASS 80-col build: chooser 2/3/4, 80 columns green, stock palette "
              f"({time.time() - t1:.1f}s)")

        def run_profile() -> None:
            """The profile choice opens the login form; RETURN connects to
            the dead port; the result returns to the chooser."""
            emu.wait_for(LOGIN_FORM, timeout=30)
            assert emu.byte("lg_method") == 1, "password-only login"
            raw = emu.screen_text()
            assert "Host:     127.0.0.1" in raw, raw
            assert "Auth:" not in raw, raw
            emu.tap("return")
            emu.wait_for("Could not open the TCP connection", timeout=120)
            emu.wait_for(RESULT_KEY, timeout=30)
            emu.tap("x")
            emu.wait_for("Select display profile", timeout=60)

        # key 1 (40-column colour) does nothing in the 80-col build
        emu.tap("1")
        time.sleep(0.5)
        assert "Select display profile" in emu.screen_text(), \
            "key 1 must be ignored by the 80-col build"
        print("  PASS 80-col build: 40-column key 1 ignored")

        # 3 = 80x25 amber: palette colour 7 becomes FF B0 00
        emu.tap("3")
        emu.wait_until(lambda: palette_entry(emu.palette(), PALETTE_INDEX_YELLOW) == PALETTE_AMBER,
                       "amber palette entry FF B0 00", timeout=30)
        run_profile()
        print(f"  PASS profile 3: 80 columns, colour 7 -> amber FF B0 00 ({time.time() - t1:.1f}s)")

        # 2 = green: palette restored after leaving amber
        emu.tap("2")
        emu.wait_until(lambda: palette_entry(emu.palette(), PALETTE_INDEX_YELLOW) == PALETTE_YELLOW_DEFAULT,
                       "palette restored after leaving amber", timeout=30)
        run_profile()
        print(f"  PASS profile 2: 80 columns green, palette restored ({time.time() - t1:.1f}s)")

        # 4 = white
        emu.tap("4")
        emu.wait_until(lambda: emu.byte("t_theme") == 0xF0, "white theme", timeout=30)
        run_profile()
        print(f"  PASS profile 4: 80 columns white ({time.time() - t1:.1f}s)")

        emu.quit()
        emu = None
        print("  PASS display profiles (40-col and 80-col builds)")
    finally:
        if emu is not None:
            emu.close()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# connection settings screen helpers (layers 2b / 2c / 2d)
# ---------------------------------------------------------------------------
def _ui_wait(emu: EmuRun, pred, what: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return
        time.sleep(0.005)
    raise AssertionError(f"login UI: timed out waiting for {what}\n{emu.screen_text()}")


def _ui_tap(emu: EmuRun, key: str, pred, what: str,
            attempts: int = 4, timeout: float = 2.0) -> None:
    """Tap one key (explicit hold, so it never auto-repeats) and wait for
    the expected state change.  A tap that lands while the previous hold of
    the same key is still scheduled (the emulator is fast: TAP_HOLD is a
    few ms of wall time) coalesces into that hold and produces no new key
    edge, so a lost tap is retried."""
    for _ in range(attempts):
        emu.send(f"tap {key} {TAP_HOLD}")
        deadline = time.time() + timeout
        while time.time() < deadline:
            if pred():
                return
            time.sleep(0.005)
    raise AssertionError(f"login UI: timed out waiting for {what}\n{emu.screen_text()}")


def _ui_type_char(emu: EmuRun, ch: str, pred, what: str) -> None:
    """Type one character; a key press that landed while the client was
    repainting is retried until the expected length appears."""
    for _ in range(8):
        emu.send("type " + ch)
        deadline = time.time() + 1.0
        while time.time() < deadline:
            if pred():
                return
            time.sleep(0.005)
    raise AssertionError(f"login UI: timed out typing {what}\n{emu.screen_text()}")


def _cstr_len(emu: EmuRun, name: str, maxlen: int) -> int:
    """Length of the NUL-terminated text buffer label `name`."""
    b = emu.dump(emu.labels[name], maxlen)
    i = b.find(0)
    return i if i >= 0 else maxlen


def _ui_open_login(emu: EmuRun) -> None:
    """Wait for the login form (the 40-col build's boot screen, or after
    the 80-col profile chooser) with the Host field active."""
    emu.wait_for(LOGIN_FORM, timeout=30)
    _ui_wait(emu, lambda: emu.byte("lg_field") == 0, "login form (Host)")


def _force_pubkey(emu: EmuRun) -> None:
    """The UI is password-only (login_init forces lg_method = 1).  The
    public-key code is still linked (src/ssh_pubkey.s); the real-sshd layers
    exercise it by setting lg_method = 0 in RAM before RETURN, so the hidden
    path stays verified against OpenSSH.  Not reachable from the UI."""
    emu.send(f"poke {emu.labels['lg_method']:x} 00")
    _ui_wait(emu, lambda: emu.byte("lg_method") == 0, "lg_method = 0")


def _ui_clear_field(emu: EmuRun, name: str, maxlen: int) -> None:
    """DEL every character of the active text field."""
    while _cstr_len(emu, name, maxlen) > 0:
        n = _cstr_len(emu, name, maxlen)
        _ui_tap(emu, "del", lambda n=n: _cstr_len(emu, name, maxlen) == n - 1,
                f"DEL in {name}")


def _ui_set_field(emu: EmuRun, name: str, maxlen: int, text: str) -> None:
    """Clear the active text field and type `text` into it."""
    _ui_clear_field(emu, name, maxlen)
    for i, ch in enumerate(text):
        _ui_type_char(emu, ch,
                      lambda i=i: _cstr_len(emu, name, maxlen) == i + 1,
                      f"{name} char {ch!r}")


def _ui_set_login(emu: EmuRun, user: str, password: str) -> None:
    """On the login form: set user and password (fields Host=0, Port=1,
    User=2, Password=3; authentication is password-only), then RETURN to
    validate and connect."""
    for f in (1, 2):
        _ui_tap(emu, "down", lambda f=f: emu.byte("lg_field") == f,
                f"down to field {f}")
    _ui_set_field(emu, "auth_user", 41, user)
    _ui_tap(emu, "down", lambda: emu.byte("lg_field") == 3, "down to Password")
    for i, ch in enumerate(password):
        _ui_type_char(emu, ch,
                      lambda i=i: _cstr_len(emu, "lg_pass", 33) == i + 1,
                      f"password char #{i + 1}")
    assert emu.dump(emu.labels["lg_pass"], len(password) + 1) == \
        password.encode() + b"\x00"
    emu.tap("return")


def _password_row_mask(emu: EmuRun) -> str | None:
    """Return the Password row's value (stars or '(none)') on screen."""
    for row in emu.screen_text().splitlines():
        row = row.strip()
        if row.startswith("Password:"):
            return row[len("Password:"):].strip()
    return None


def _reverse_rows(emu: EmuRun) -> list[bool]:
    """For each of the 25 rows: does any cell carry the reverse-video bit?"""
    cols = emu.byte("t_cols")
    attrs = emu.dump(emu.labels["term_attr"], cols * 25)
    return [any(b & 1 for b in attrs[r * cols:(r + 1) * cols])
            for r in range(25)]


def _field_rows(emu: EmuRun) -> list[int]:
    """Row index of the login-form fields Host, Port, User, Password,
    looked up from the on-screen labels (independent of the form layout)."""
    rows = emu.screen_text().split("\n")
    out = []
    for lbl in ("Host:", "Port:", "User:", "Password:"):
        out.append(next(i for i, r in enumerate(rows)
                        if r.lstrip().startswith(lbl)))
    return out


def _cell_colors(emu: EmuRun, needle: str) -> list[int] | None:
    """term_color ((fg<<4)|bg) of the cells spelling needle (40-col)."""
    cols, rows = emu.screen()
    color = emu.dump(emu.labels["term_color"], cols * 25)
    for r, row in enumerate(rows):
        c = row.find(needle)
        if c >= 0:
            base = r * cols + c
            return list(color[base:base + len(needle)])
    return None


# ---------------------------------------------------------------------------
# layer 1b: VIC-II picture (the emulator renders what the hardware shows)
# ---------------------------------------------------------------------------
# build/emu6502 models the VIC-II at picture level ($D011/$D016/$D018/$DD00
# and `frame FILE` renders the 320x200 hires bitmap the chip would fetch).
# These helpers compare that picture with the client's terminal model and
# decode the text the user actually sees, so a wrong bitmap layout (a hires
# cell is 8 contiguous bytes, bitmap + row*320 + col*8 + py, exactly like a
# character fetch) or a wrong VIC mode fails the test instead of only
# checking term_chars.  The emulator's VIC model and the renderer could drift
# together, so test_vic_display also pins the bitmap bytes in memory.
FONT8_BIN = BUILD / "fonts" / "font8x8_c64_128.bin"
FONT4_BIN = BUILD / "fonts" / "font4x8_c64_128.bin"


def _vic_frame(emu: EmuRun) -> list[list[int]]:
    """Render the VIC-II picture (emulator `frame`) -> 200x320 palette indices."""
    emu.seq += 1
    path = emu.tmp / f"frame{emu.seq}.ppm"
    emu.send(f"frame {path}")
    deadline = time.time() + 10.0
    parsed = None
    while time.time() < deadline:
        if path.exists():
            try:
                hdr, rest = path.read_bytes().split(b"\n255\n", 1)
                if len(rest) == 320 * 200 * 3:
                    parsed = (hdr, rest)
                    break
            except ValueError:
                pass
        time.sleep(0.002)
    assert parsed is not None, "emulator frame dump timed out"
    assert parsed[0].split(b"\n")[0] == b"P6", "frame is not a binary PPM"
    pal = emu.palette()
    lut = {pal[i * 3:i * 3 + 3]: i for i in range(16)}
    px = parsed[1]
    out = []
    for y in range(200):
        base = y * 320 * 3
        row = []
        for x in range(320):
            rgb = px[base + x * 3:base + x * 3 + 3]
            assert rgb in lut, f"frame pixel ({x},{y}) is not a palette colour: {rgb.hex()}"
            row.append(lut[rgb])
        out.append(row)
    return out


def _expected_vic(emu: EmuRun) -> list[list[int]]:
    """The 200x320 picture the client's terminal model should produce on a
    VIC-II in hires bitmap mode (matrix $0400, bitmap $2000)."""
    cols, _ = emu.screen()
    chars = emu.dump(emu.labels["term_chars"], cols * 25)
    attrs = emu.dump(emu.labels["term_attr"], cols * 25)
    matrix = emu.dump(0x0400, 1000)
    t_row, t_col = emu.byte("t_row"), emu.byte("t_col")
    f8 = FONT8_BIN.read_bytes()
    f4 = FONT4_BIN.read_bytes()
    pic = [[0] * 320 for _ in range(200)]
    if cols == 40:
        for r in range(25):
            for c in range(40):
                cell = r * 40 + c
                ch, at = chars[cell], attrs[cell]
                idx = ch - 0x20 if 0x20 <= ch <= 0x9F else 0x7F
                glyph = list(f8[idx * 8:idx * 8 + 8])
                if at & 2:          # bold thickens pixels
                    glyph = [(v | (v >> 1)) & 0xFF for v in glyph]
                if at & 4:          # underline
                    glyph[7] = 0xFF
                m = matrix[cell]     # already carries reverse / cursor swap
                fg, bg = m >> 4, m & 0x0F
                for py in range(8):
                    row = pic[r * 8 + py]
                    for pxx in range(8):
                        row[c * 8 + pxx] = fg if glyph[py] & (0x80 >> pxx) else bg
    else:
        fg, bg = matrix[0] >> 4, matrix[0] & 0x0F   # uniform theme byte
        for r in range(25):
            for c in range(40):
                left, right = [], []
                for cc, dst in ((2 * c, left), (2 * c + 1, right)):
                    cell = r * 80 + cc
                    ch, at = chars[cell], attrs[cell] & 3
                    if r == t_row and cc == t_col:
                        at ^= 1
                    gi = ch - 0x20 if 0x20 <= ch <= 0x9F else 0x7F
                    for byte in f4[gi * 4:gi * 4 + 4]:
                        for n in (byte >> 4, byte & 0x0F):
                            if at & 1:
                                n ^= 0x0F
                            if at & 2:
                                n |= n >> 1
                            dst.append(n)
                for py in range(8):
                    byte = (left[py] << 4) | right[py]
                    row = pic[r * 8 + py]
                    for pxx in range(8):
                        row[c * 8 + pxx] = fg if byte & (0x80 >> pxx) else bg
    return pic


def _vic_text(emu: EmuRun, frame: list[list[int]]) -> list[str]:
    """Decode the text a viewer reads off the VIC-II picture."""
    cols, _ = emu.screen()
    matrix = emu.dump(0x0400, 1000)
    f8 = FONT8_BIN.read_bytes()
    f4 = FONT4_BIN.read_bytes()
    rows: list[str] = []
    if cols == 40:
        table: dict[tuple[int, ...], str] = {}
        for i in range(128):
            g = list(f8[i * 8:i * 8 + 8])
            for bold in (0, 2):
                for under in (0, 4):
                    gg = list(g)
                    if bold:
                        gg = [(v | (v >> 1)) & 0xFF for v in gg]
                    if under:
                        gg[7] = 0xFF
                    table.setdefault(tuple(gg), chr(0x20 + i))
        for r in range(25):
            s = ""
            for c in range(40):
                fg = matrix[r * 40 + c] >> 4
                pat = []
                for py in range(8):
                    b = 0
                    for pxx in range(8):
                        b = (b << 1) | (1 if frame[r * 8 + py][c * 8 + pxx] == fg else 0)
                    pat.append(b)
                s += table.get(tuple(pat), "?")
            rows.append(s.rstrip())
    else:
        table4: dict[tuple[int, ...], str] = {}
        for i in range(128):
            for combo in range(4):
                vals = []
                for byte in f4[i * 4:i * 4 + 4]:
                    for n in (byte >> 4, byte & 0x0F):
                        if combo & 1:
                            n ^= 0x0F
                        if combo & 2:
                            n |= n >> 1
                        vals.append(n)
                table4.setdefault(tuple(vals), chr(0x20 + i))
        fg = matrix[0] >> 4
        for r in range(25):
            s = ""
            for c in range(40):
                cells = ""
                for half in (0, 1):
                    pat = []
                    for py in range(8):
                        b = 0
                        for pxx in range(4):
                            x = c * 8 + half * 4 + pxx
                            b = (b << 1) | (1 if frame[r * 8 + py][x] == fg else 0)
                        pat.append(b)
                    cells += table4.get(tuple(pat), "?")
                s += cells
            rows.append(s.rstrip())
    return rows


def _vic_settle(emu: EmuRun) -> list[list[int]]:
    """Wait for a stable screen and assert the VIC picture matches it."""
    last = None
    for _ in range(40):
        frame = _vic_frame(emu)
        exp = _expected_vic(emu)
        frame2 = _vic_frame(emu)
        if frame != frame2:
            time.sleep(0.05)
            continue
        last = (frame, exp)
        if frame == exp:
            return frame
    assert last is not None, "VIC frame never became stable"
    frame, exp = last
    bad = [(r, c) for r in range(25) for c in range(40)
           if any(frame[r * 8 + py][c * 8 + pxx] != exp[r * 8 + py][c * 8 + pxx]
                  for py in range(8) for pxx in range(8))]
    raise AssertionError(
        f"VIC picture differs from the terminal model in {len(bad)} cells "
        f"(first: {bad[:8]}); VIC text:\n" +
        "\n".join(_vic_text(emu, frame)))


def test_vic_display() -> None:
    """The VIC-II picture the emulator renders from the client's memory and
    registers is the terminal screen: hires bitmap mode on (D011=$3B),
    $D016=$08, $D018=$18, VIC bank 0, bitmap stored character-major (8
    contiguous bytes per cell).

    40-col colour build: boots into the login form (no profile chooser, no
    settings menu: Host/Port/User/Password, Host highlighted), bitmap layout
    pinned byte for byte, result screen readable on the VIC.
    80-col monochrome build: green profile chooser, then profiles 2/3/4
    (green/amber/white) with the login form on the screen matrix set to the
    theme, amber palette FF B0 00 and colour-7 pixels; every screen decodes
    to the readable text."""
    work = Path(tempfile.mkdtemp(prefix="c64vic_"))
    emu: EmuRun | None = None
    try:
        dead_port = free_port()
        cfg, _, _ = _profile_cfg(work / "a", dead_port)
        prg, lbl = build_client(cfg, work / "build40", "40")

        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        # VIC mode registers: hires bitmap, display on, 25 rows; 40 columns,
        # hires; screen $0400, bitmap $2000; VIC bank 0 (CIA2 DD00 bits 0-1)
        assert emu.dump(0xD011, 1)[0] == 0x3B, f"D011={emu.dump(0xD011, 1)[0]:#04x}"
        assert emu.dump(0xD016, 1)[0] == 0x08, f"D016={emu.dump(0xD016, 1)[0]:#04x}"
        assert emu.dump(0xD018, 1)[0] == 0x18, f"D018={emu.dump(0xD018, 1)[0]:#04x}"
        assert emu.dump(0xDD00, 1)[0] & 3 == 3, "VIC not in bank 0"
        frame = _vic_settle(emu)
        txt = "\n".join(_vic_text(emu, frame))
        assert "C64SSH 0.4" in txt, f"title not readable on the VIC picture:\n{txt}"
        assert LOGIN_FORM in txt, f"login help line missing on the VIC picture:\n{txt}"
        assert "Host:     127.0.0.1" in txt, \
            f"Host line missing on the VIC picture:\n{txt}"
        assert f"Port:     {dead_port}" in txt, \
            f"Port line missing on the VIC picture:\n{txt}"
        assert "User:     " in txt, f"User line missing on the VIC picture:\n{txt}"
        assert "Password: (none)" in txt, \
            f"Password line missing on the VIC picture:\n{txt}"
        assert "Select display profile" not in txt, \
            f"profile chooser on the 40-col build's VIC picture:\n{txt}"
        assert "1=40x25" not in txt and "2=80x25" not in txt, \
            f"profile line on the 40-col build's VIC picture:\n{txt}"
        assert "Choice:" not in txt, \
            f"chooser prompt on the 40-col build's VIC picture:\n{txt}"
        assert "5 = Connection settings" not in txt, \
            f"settings entry on the 40-col build's VIC picture:\n{txt}"
        assert "Auth:" not in txt, \
            f"Auth row on the 40-col build's VIC picture:\n{txt}"
        print("  PASS 40-col VIC picture matches the terminal and is readable")

        # The layout itself, independent of the emulator's VIC model: the VIC
        # reuses its character fetch for hires bitmaps, so a cell is 8
        # consecutive bytes (bitmap + row*320 + col*8 + py).  A 40-bytes-per-
        # pixel-row layout scrambles every glyph on the real chip.  Pin the
        # whole title row byte for byte.
        f8 = FONT8_BIN.read_bytes()
        chars = emu.dump(emu.labels["term_chars"], 40 * 25)
        attrs = emu.dump(emu.labels["term_attr"], 40 * 25)
        want = bytearray()
        for c in range(40):
            ch, at = chars[40 + c], attrs[40 + c]
            idx = ch - 0x20 if 0x20 <= ch <= 0x9F else 0x7F
            g = list(f8[idx * 8:idx * 8 + 8])
            if at & 2:
                g = [(v | (v >> 1)) & 0xFF for v in g]
            if at & 4:
                g[7] = 0xFF
            want += bytes(g)
        got = emu.dump(0x2000 + 320, 320)
        assert got == bytes(want), (
            "bitmap row 1 is not character-major (bitmap + row*320 + col*8 + "
            "py): the VIC-II fetches a hires cell as 8 consecutive bytes, like "
            "a character; got " + got[:32].hex() + " want " + bytes(want)[:32].hex())
        print("  PASS bitmap layout: cell = 8 contiguous bytes (character-major)")

        # RETURN connects in 40 columns to the dead port; the result screen is
        # readable on the VIC picture and returns to the login form.
        emu.tap("return")
        emu.wait_for("Could not open the TCP connection", timeout=180)
        emu.wait_for(RESULT_KEY, timeout=30)
        assert emu.byte("t_cols") == 40, "40-col build stays in 40 columns"
        frame = _vic_settle(emu)
        assert emu.dump(0xD011, 1)[0] == 0x3B
        txt = "\n".join(_vic_text(emu, frame))
        assert "Could not open the TCP connection" in txt, txt
        assert RESULT_KEY in txt, txt
        print("  PASS 40-col result screen: VIC picture matches the terminal")
        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        frame = _vic_settle(emu)
        assert LOGIN_FORM in "\n".join(_vic_text(emu, frame))
        emu.quit()
        emu = None

        # --- 80-col monochrome build -----------------------------------
        cfg, _, _ = _profile_cfg(work / "b", dead_port)
        prg, lbl = build_client(cfg, work / "build80", "80")
        emu = EmuRun(prg, lbl)
        emu.wait_for(CHOOSER80, timeout=60)
        assert emu.byte("t_cols") == 80, "80-col build boots in 80 columns"
        frame = _vic_settle(emu)
        txt = "\n".join(_vic_text(emu, frame))
        assert "C64SSH 0.4" in txt, f"80-col menu title not readable:\n{txt}"
        assert "2=80x25 green" in txt, f"80-col green line missing:\n{txt}"
        assert "3=80x25 amber" in txt, f"80-col amber line missing:\n{txt}"
        assert "4=80x25 white" in txt, f"80-col white line missing:\n{txt}"
        assert "1=40x25" not in txt, f"40-col line on the 80-col build:\n{txt}"
        assert "5 = Connection settings" not in txt, txt
        assert "Auth:" not in txt, txt
        matrix = emu.dump(0x0400, 1000)
        assert set(matrix) == {0xD0}, \
            f"80-col boot menu: matrix bytes {sorted(set(matrix))}, want 0xd0"
        print("  PASS 80-col green chooser: VIC picture matches the terminal")

        # 80-col profiles: green, amber, white; each opens the login form.
        for key, theme, label in (("2", 0xD0, "green"), ("3", 0x70, "amber"),
                                  ("4", 0xF0, "white")):
            emu.tap(key)
            emu.wait_for(LOGIN_FORM, timeout=30)
            assert emu.byte("t_cols") == 80, f"80 columns for profile {key}"
            frame = _vic_settle(emu)
            matrix = emu.dump(0x0400, 1000)
            assert set(matrix) == {theme}, \
                f"80-col {label}: matrix bytes {sorted(set(matrix))}, want {theme:#04x}"
            txt = "\n".join(_vic_text(emu, frame))
            assert "C64SSH 0.4" in txt and LOGIN_FORM in txt, \
                f"80-col {label}: login form not readable on the VIC picture:\n{txt}"
            assert "Host:     127.0.0.1" in txt, txt
            assert f"Port:     {dead_port}" in txt, txt
            assert "Password: (none)" in txt, txt
            assert "Auth:" not in txt, txt
            if label == "amber":
                assert palette_entry(emu.palette(), 7) == PALETTE_AMBER
            print(f"  PASS 80-col {label}: login form on the VIC picture "
                  f"(theme {theme:#04x})")
            emu.tap("return")
            emu.wait_for("Could not open the TCP connection", timeout=180)
            emu.wait_for(RESULT_KEY, timeout=30)
            frame = _vic_settle(emu)
            matrix = emu.dump(0x0400, 1000)
            assert set(matrix) == {theme}, \
                f"80-col {label}: result matrix bytes {sorted(set(matrix))}, want {theme:#04x}"
            txt = "\n".join(_vic_text(emu, frame))
            assert "Could not open the TCP connection" in txt, \
                f"80-col {label}: result text not readable on the VIC picture:\n{txt}"
            assert RESULT_KEY in txt
            if label == "amber":
                assert any(v == 7 for row in frame for v in row), \
                    "amber profile: no colour-7 pixels in the VIC picture"
            print(f"  PASS 80-col {label}: result screen on the VIC picture "
                  f"(theme {theme:#04x})")
            emu.tap("x")
            emu.wait_for("Select display profile", timeout=60)
            frame = _vic_settle(emu)
            txt = "\n".join(_vic_text(emu, frame))
            assert "Select display profile" in txt, \
                f"80-col {label} menu not readable on the VIC picture:\n{txt}"
    finally:
        if emu is not None:
            emu.close()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 1c: CPU port ($01) PLA banking - real-hardware regression
# ---------------------------------------------------------------------------
# With LORAM=0 and HIRAM=0 ($01 = $34) CHAREN is ignored on a real C64/C64U and
# the whole I/O area ($D000-$DFFF: VIC, CIA1/CIA2, REU, UCI, $D031) is plain
# RAM.  The client's boot stub once wrote $34, so on the hardware every register
# access landed in RAM and the screen kept the VIC state the Ultimate loader
# left behind; the emulator had no $01 model and passed anyway.  This layer
# pins both the fix and the emulator model.
def test_cpu_port_banking() -> None:
    """The client leaves $01 = $35, and the emulator models the PLA gate."""
    work = Path(tempfile.mkdtemp(prefix="c64port_"))
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        dead_port = free_port()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(dead_port), "--user", "portuser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")

        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        port = emu.dump(0x0001, 1)[0]
        assert port == 0x35, (
            f"boot stub leaves $01 = ${port:02X}; it must be $35 (LORAM=1, "
            "HIRAM=0, CHAREN=1): $34 makes $D000-$DFFF plain RAM on a real "
            "C64/C64U, so the VIC, CIA1, REU and UCI are unreachable")
        frame = _vic_settle(emu)
        assert LOGIN_FORM in "\n".join(_vic_text(emu, frame))
        print("  PASS boot stub leaves $01 = $35: VIC picture and keys are live")

        # Hide the I/O area like an $01 = $34 stub would, and park "no key
        # pressed" in the RAM that now shadows CIA1 ($DC01) so the client's
        # scan loop stays idle.
        emu.send("poke 1 34 dc01 ff")
        time.sleep(0.2)
        emu.tap("down")                 # key must be lost: field stays Host
        time.sleep(0.5)
        assert emu.byte("lg_field") == 0, \
            "a key still reached CIA1 with $01 = $34"
        emu.send("poke d011 0b")        # text mode, display off -> RAM only
        time.sleep(0.2)
        frame = _vic_settle(emu)
        assert LOGIN_FORM in "\n".join(_vic_text(emu, frame)), \
            "with $01 = $34 a write to $D011 still reached the VIC"
        print("  PASS $01 = $34 hides I/O: VIC writes dropped, CIA1 keys ignored")

        # Restore I/O: the keyboard and the VIC respond again.
        emu.send("poke 1 35")
        time.sleep(0.2)
        emu.tap("down")
        _ui_wait(emu, lambda: emu.byte("lg_field") == 1, "down to Port")
        print("  PASS $01 = $35 restores I/O: keyboard moves to the Port field")
    finally:
        if emu is not None:
            emu.close()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 2b: connection settings screen (no server)
# ---------------------------------------------------------------------------
def test_login_ui() -> None:
    """The 40-col build boots into the password-only login form: four fields
    Host, Port, User, Password (no Auth row, no connection-settings menu,
    public-key auth hidden); the active field is highlighted in reverse
    video; DEL + typed characters edit the user name; the password is typed
    and shown masked (stars only); cursor up/down moves between fields;
    RETURN validates and connects; lone ESC (RUN/STOP) does the same; C= +
    RUN/STOP is ignored; the fields are kept when the form returns after a
    session."""
    work = Path(tempfile.mkdtemp(prefix="c64login_"))
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        dead_port = free_port()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(dead_port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")

        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        raw = emu.screen_text()
        assert "C64SSH 0.4.13 - C64 Ultimate SSH" in raw, raw
        assert "Host:     127.0.0.1" in raw, raw
        assert f"Port:     {dead_port}" in raw, raw
        assert "User:     cfguser" in raw, raw
        assert "Password: (none)" in raw, raw
        assert " UP/DN field  DEL erase" in raw, raw
        assert " RETURN connect" in raw, raw
        # 0.4.8: the key commands are listed at the TOP of the screen,
        # under the title and above the Host/Port/User/Password fields
        rows = [ln for ln in raw.split("\n")]
        r_help = next(i for i, ln in enumerate(rows) if "UP/DN field" in ln)
        r_conn = next(i for i, ln in enumerate(rows) if "RETURN connect" in ln)
        r_host = next(i for i, ln in enumerate(rows) if ln.lstrip().startswith("Host:"))
        r_title = next(i for i, ln in enumerate(rows) if "C64SSH 0.4.13" in ln)
        assert r_title < r_help < r_conn < r_host, \
            f"commands must be at the top of the login form:\n{raw}"
        for gone in ("Auth:", "5 = Connection settings", "Select display profile",
                     "RUN/STOP back", "Settings"):
            assert gone not in raw, \
                f"{gone!r} should be gone from the boot screen:\n{raw}"
        assert emu.byte("lg_method") == 1, "password-only: public key hidden"
        assert emu.byte("lg_field") == 0, "Host is the first/active field"
        print("  PASS boot screen is the login form: Host / Port / User / Password, no Auth")

        # --- the active field is highlighted (SGR 7 reverse video) --------
        # Regression test: the SGR parser used to treat the unused zero-filled
        # parameter slots as explicit 0 (reset) values, so ESC[7m was undone
        # immediately and the form had no visible cursor/active field.
        fr = _field_rows(emu)
        _ui_wait(emu, lambda: _reverse_rows(emu)[fr[0]], "Host field reverse video")
        rev = _reverse_rows(emu)
        assert not any(rev[r] for r in fr[1:]), \
            f"inactive fields must not be highlighted: {rev}"
        flat = flatten(emu.screen_text())
        for leak in ("[7m", "[0m", "[", "]"):
            assert leak not in flat, f"escape text {leak!r} leaked to the screen"
        print("  PASS active Host field highlighted in reverse video")

        ulen = lambda: _cstr_len(emu, "auth_user", 41)
        plen = lambda: _cstr_len(emu, "lg_pass", 33)
        # --- move down to User (Host, Port, User) --------------------------
        _ui_tap(emu, "down", lambda: emu.byte("lg_field") == 1, "down to Port")
        _ui_wait(emu, lambda: _reverse_rows(emu)[fr[1]], "Port field reverse video")
        _ui_tap(emu, "down", lambda: emu.byte("lg_field") == 2, "down to User")
        _ui_wait(emu, lambda: _reverse_rows(emu)[fr[2]], "User field reverse video")
        rev = _reverse_rows(emu)
        assert not rev[fr[0]] and not rev[fr[1]] and not rev[fr[3]], \
            f"highlight did not follow the cursor to User: {rev}"

        # --- edit the user name: DEL, DEL, 'x' ---------------------------
        _ui_tap(emu, "del", lambda: ulen() == 6, "DEL #1")
        _ui_tap(emu, "del", lambda: ulen() == 5, "DEL #2")
        assert emu.dump(emu.labels["auth_user"], 8) == b"cfgus\x00\x00\x00"
        _ui_type_char(emu, "x", lambda: ulen() == 6, "'x'")
        assert emu.dump(emu.labels["auth_user"], 8) == b"cfgusx\x00\x00"
        _ui_wait(emu, lambda: "User:     cfgusx" in emu.screen_text(),
                 "User row shows cfgusx")
        print("  PASS user name edited with DEL + typed character")

        # --- Password field (User -> Password; there is no Auth row) ------
        _ui_tap(emu, "down", lambda: emu.byte("lg_field") == 3, "down to Password")
        _ui_wait(emu, lambda: _reverse_rows(emu)[fr[3]], "Password field reverse video")
        assert not _reverse_rows(emu)[fr[2]], "User field still highlighted"
        print("  PASS highlight follows the cursor to the Password field")
        for i, ch in enumerate("s3cret!"):
            _ui_type_char(emu, ch, lambda i=i: plen() == i + 1,
                          f"password char #{i + 1}")
        assert emu.dump(emu.labels["lg_pass"], 8) == b"s3cret!\x00"
        _ui_wait(emu, lambda: _password_row_mask(emu) == "*******", "7-star mask")
        assert "s3cret" not in emu.screen_text(), "password shown in clear text"
        print("  PASS password field shows 7 stars, never the password")

        # --- cursor up (SHIFT + cursor key) returns to the User field -----
        emu.down("lshift")
        _ui_tap(emu, "down", lambda: emu.byte("lg_field") == 2, "shift+cursor = up")
        emu.up("lshift")
        time.sleep(0.05)
        print("  PASS cursor up selects the previous field")

        # --- RETURN validates and connects (dead port -> result) ----------
        emu.tap("return")
        emu.wait_for("Could not open the TCP connection", timeout=120)
        emu.wait_for(RESULT_KEY, timeout=30)
        assert emu.byte("lg_method") == 1, "authentication stays password-only"
        print("  PASS RETURN validates the form and connects (dead port -> result)")

        # --- the result returns to the form with the edits kept -----------
        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        time.sleep(0.1)
        raw = emu.screen_text()
        assert "User:     cfgusx" in raw, raw
        assert _password_row_mask(emu) == "*******", raw
        assert "s3cret" not in raw, "password shown on the form"
        print("  PASS result returns to the form with User + masked password kept")

        # --- DEL in Password; C= + RUN/STOP is ignored ---------------------
        while emu.byte("lg_field") != 3:
            f = emu.byte("lg_field")
            _ui_tap(emu, "down", lambda f=f: emu.byte("lg_field") == f + 1,
                    f"down to field {f + 1}")
        _ui_tap(emu, "del", lambda: plen() == 6, "DEL in Password")
        _ui_wait(emu, lambda: _password_row_mask(emu) == "******", "6-star mask")
        # hold C= across a full scan (the emulator applies down/up at once:
        # releasing C= before the CPU scans would look like RUN/STOP alone)
        emu.down("c=")
        time.sleep(0.05)
        emu.tap("runstop")
        time.sleep(0.3)
        emu.up("c=")
        time.sleep(0.1)
        assert emu.dump(emu.labels["lg_pass"], 8) == b"s3cret\x00\x00", \
            "C= + RUN/STOP must be ignored in the login form"
        assert LOGIN_FORM in emu.screen_text(), "form must stay open"
        print("  PASS DEL in Password; C= + RUN/STOP ignored in the form")

        # --- lone ESC (RUN/STOP) validates and connects -------------------
        emu.tap("runstop")
        emu.wait_for("Could not open the TCP connection", timeout=120)
        emu.wait_for(RESULT_KEY, timeout=30)
        assert emu.dump(emu.labels["lg_pass"], 8) == b"s3cret\x00\x00"
        assert emu.byte("lg_method") == 1, "authentication stays password-only"
        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        print("  PASS lone ESC validates and connects; edits kept")

        emu.quit()
        emu = None
        print("  PASS login form UI")
    finally:
        if emu is not None:
            emu.close()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 2d: runtime server host + port (no server needed)
# ---------------------------------------------------------------------------
class _TcpProbe:
    """A plain TCP listener that records connections, reads the client's SSH
    banner line, then closes (so the client fails the handshake cleanly)."""

    @staticmethod
    def _lan_ip() -> str | None:
        """This machine's LAN IPv4 (no packet is sent; UDP connect only
        selects a route)."""
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("192.0.2.1", 1))
            ip = s.getsockname()[0]
            return ip if ip and not ip.startswith("127.") else None
        except OSError:
            return None
        finally:
            if s is not None:
                s.close()

    def __init__(self) -> None:
        # Prefer an address that differs from the compiled default
        # (127.0.0.1) so the test proves the edited Host is really used.
        cands = [ip for ip in (self._lan_ip(), "127.0.0.2") if ip]
        cands.append("127.0.0.1")
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.host = cands[-1]
        for ip in cands:
            try:
                self.sock.bind((ip, 0))
                self.host = ip
                break
            except OSError:
                continue
        self.port = self.sock.getsockname()[1]
        self.sock.listen(4)
        self.sock.settimeout(0.2)
        self.peers: list[str] = []
        self.banners: list[bytes] = []
        self._stop = False
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self) -> None:
        while not self._stop:
            try:
                c, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.peers.append(addr[0])
            try:
                c.settimeout(1.0)
                data = b""
                while b"\n" not in data and len(data) < 256:
                    chunk = c.recv(256 - len(data))
                    if not chunk:
                        break
                    data += chunk
                self.banners.append(data)
            except OSError:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop = True
        self._t.join(timeout=3)
        try:
            self.sock.close()
        except OSError:
            pass


def test_server_ui() -> None:
    """Runtime server IP + port in the login form (the 40-col boot screen):

    * the login form shows the configured Host and Port (no connection-
      settings menu: '5 = Connection settings' is gone);
    * Host and Port are the first two fields (Host highlighted first);
    * a port outside 1..65535 (99999) is rejected with '! Port 1-65535', the
      form stays open and the previously parsed port is kept;
    * a malformed host ('10.0.0.') is rejected with '! Bad IP' and the form
      stays open;
    * a valid host/port is accepted by RETURN (which also starts connecting)
      and stored in srv_host / srv_port / srv_port_num;
    * the connection attempt opens TCP to the edited target: the 'Server:'
      header shows host:port and a listener bound to that exact address
      receives the connection and the client's SSH banner."""
    work = Path(tempfile.mkdtemp(prefix="c64srv_"))
    probe: _TcpProbe | None = None
    emu: EmuRun | None = None
    try:
        probe = _TcpProbe()
        # a different, closed port as the compile-time default
        dead_port = free_port()
        while dead_port == probe.port:
            dead_port = free_port()
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(dead_port), "--user", "srvuser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")

        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        raw = emu.screen_text()
        assert "5 = Connection settings" not in raw, raw
        assert "Auth:" not in raw, raw
        assert "Host:     127.0.0.1" in raw, raw
        assert f"Port:     {dead_port}" in raw, raw
        # boot defaults parsed from ssh_config.inc
        assert emu.dump(emu.labels["srv_host"], 10) == b"127.0.0.1\x00"
        assert emu.dump(emu.labels["srv_port"], 6) == \
            str(dead_port).encode() + b"\x00" + b"\x00" * (5 - len(str(dead_port)))
        assert emu.dump(emu.labels["srv_port_num"], 2) == \
            dead_port.to_bytes(2, "little")
        print(f"  PASS boot defaults: Host 127.0.0.1, Port {dead_port} "
              f"(srv_port_num={dead_port})")

        _ui_open_login(emu)
        fr = _field_rows(emu)
        _ui_wait(emu, lambda: _reverse_rows(emu)[fr[0]], "Host field reverse video")
        assert not any(_reverse_rows(emu)[r]
                       for r in range(25) if r != fr[0]), \
            "only the Host field may be highlighted on entry"
        print("  PASS form opens with Host highlighted as the first field")

        # --- Port field: digits only, range checked on RETURN -------------
        _ui_tap(emu, "down", lambda: emu.byte("lg_field") == 1, "down to Port")
        _ui_wait(emu, lambda: _reverse_rows(emu)[fr[1]], "Port field reverse video")
        _ui_set_field(emu, "srv_port", 6, "99999")
        assert emu.dump(emu.labels["srv_port"], 6) == b"99999\x00"
        emu.tap("return")
        emu.wait_for("! Port 1-65535", timeout=20)
        assert emu.byte("lg_field") == 1, "form must stay on the Port field"
        assert LOGIN_FORM in emu.screen_text(), \
            "invalid port must not close the form"
        assert emu.dump(emu.labels["srv_port_num"], 2) == \
            dead_port.to_bytes(2, "little"), \
            "rejected port must not overwrite srv_port_num"
        print("  PASS Port 99999 rejected: '! Port 1-65535', form stays open, port kept")

        # --- fix the port: the next key clears the error, keep valid port --
        _ui_set_field(emu, "srv_port", 6, str(probe.port))
        _ui_wait(emu, lambda: "! Port 1-65535" not in emu.screen_text(),
                 "error cleared after typing")
        print(f"  PASS valid port {probe.port} typed, error cleared")

        # --- Host field: malformed address rejected on RETURN -------------
        # cursor down wraps around: Port(1) -> User -> Password -> Host
        for f in (2, 3, 0):
            _ui_tap(emu, "down", lambda f=f: emu.byte("lg_field") == f,
                    f"down to field {f}")
        _ui_set_field(emu, "srv_host", 16, "10.0.0.")
        emu.tap("return")
        emu.wait_for("! Bad IP", timeout=20)
        assert emu.byte("lg_field") == 0, "form must stay on the Host field"
        assert LOGIN_FORM in emu.screen_text(), \
            "bad host must not close the form"
        assert emu.dump(emu.labels["srv_host"], 8) == b"10.0.0.\x00"
        print("  PASS Host '10.0.0.' rejected: '! Bad IP', form stays open")

        # --- finish the address: typing clears the error, then RETURN -----
        _ui_type_char(emu, "5", lambda: _cstr_len(emu, "srv_host", 16) == 8,
                      "'5' completes 10.0.0.5")
        _ui_wait(emu, lambda: "Host:     10.0.0.5" in emu.screen_text(),
                 "Host row shows 10.0.0.5")
        assert "! Bad IP" not in emu.screen_text(), "error should be cleared"
        print("  PASS typing after the error clears it and appends to the Host")

        # --- set the real target (probe.host:probe.port) and RETURN --------
        _ui_set_field(emu, "srv_host", 16, probe.host)
        emu.tap("return")
        # RETURN validates the form and connects straight to the edited target
        emu.wait_for(f"Server: {probe.host}:{probe.port}", timeout=60)
        assert emu.dump(emu.labels["srv_host"], 16).split(b"\x00")[0] == \
            probe.host.encode()
        assert emu.dump(emu.labels["srv_port"], 6).split(b"\x00")[0] == \
            str(probe.port).encode()
        assert emu.dump(emu.labels["srv_port_num"], 2) == \
            probe.port.to_bytes(2, "little")
        print(f"  PASS RETURN saves Host {probe.host} / Port {probe.port}; "
              f"srv_host/srv_port/srv_port_num updated")
        print(f"  PASS connection header shows Server: {probe.host}:{probe.port}")
        emu.wait_for("Closed during handshake", timeout=120)
        emu.wait_for(RESULT_KEY, timeout=30)
        assert probe.peers, "listener on the edited host:port received no connection"
        assert probe.peers[0] == probe.host, probe.peers
        assert any(b.startswith(b"SSH-2.0-") for b in probe.banners), probe.banners
        print(f"  PASS TCP connection reached the edited target ({probe.host}:"
              f"{probe.port}); client sent its SSH banner")

        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        time.sleep(0.1)
        raw = emu.screen_text()
        assert f"Host:     {probe.host}" in raw, raw
        assert f"Port:     {probe.port}" in raw, raw
        print("  PASS edited host/port persist on the login form after a session")

        emu.quit()
        emu = None
        print("  PASS runtime server address UI")
    finally:
        if emu is not None:
            emu.close()
        if probe is not None:
            probe.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 2c: password authentication against the mock SSH server
# ---------------------------------------------------------------------------
def test_password_auth() -> None:
    """End-to-end username/password login (MockSshd, no sshd required):

    * the login form sets user alice / password s3cret! (password-only: the
      Auth row is gone and lg_method is forced to 1);
    * the client must NOT derive its public key (pubkey_blob_len stays 0),
      must send SSH_MSG_USERAUTH_REQUEST with method "password", the
      RFC 4252 boolean FALSE and the password, and then open the session
      channel, where channel data is echoed by the server;
    * the mock sends a fish 4.x-style startup batch after the shell opens
      (DCS XTGETTCAP + XTVERSION + kitty + DA1 queries, then >256 bytes of
      output): the queries must not leak to the screen, DA1 must be answered
      with ESC[?1;2c, and the big output must arrive (regression: the client
      advertised a 256-byte CHANNEL_OPEN window, so the shell stalled after
      256 bytes and never sent a WINDOW_ADJUST);
    * the mock sends the OpenSSH 10.6 post-auth hostkeys-00 GLOBAL_REQUEST
      (~2 KB with the ML-DSA-44 host key) right after USERAUTH_SUCCESS;
      the client must parse and ignore it and still open the channel
      (regression: it used to trip RX_MAX_PLEN 1452 -> result 9
      "Protocol error / link lost.");
    * a rejected password must end on the "Authentication failed." result
      screen (result code 6).
    """
    work = Path(tempfile.mkdtemp(prefix="c64pw_"))
    mock = MockSshd(user="alice", password="s3cret!", big_banner=True)
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")

        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        assert "Auth:" not in emu.screen_text()
        _ui_set_login(emu, "alice", "s3cret!")   # ends with RETURN = connect
        assert emu.byte("lg_method") == 1

        t0 = time.time()
        emu.wait_for("Trust this host key?", timeout=240)
        assert emu.dump(emu.labels["pubkey_blob_len"], 2) == b"\x00\x00", \
            "password mode must not derive C64SSH's public key"
        print(f"  PASS KEX + TOFU prompt without public-key derivation ({time.time() - t0:.1f}s)")

        emu.tap("y")
        emu.wait_for("mock$", timeout=240)
        # fish 4.x-style startup batch: the DCS/private CSI queries must be
        # swallowed (no raw query text on screen), the DA1 query must be
        # answered (ESC [ ? 1 ; 2 c), and >256 bytes of output must arrive
        # (the old 256-byte CHANNEL_OPEN window stalled at byte 256).
        emu.wait_for("BIGEND", timeout=240)
        flat = flatten(emu.screen_text())
        for junk in ("q696e646e", "query-os-name", ">0q", "+q"):
            assert junk not in flat, f"terminal query leaked to screen: {junk!r}"
        deadline = time.time() + 30
        while b"\x1b[?1;2c" not in mock.shell_rx and time.time() < deadline:
            time.sleep(0.05)
        assert b"\x1b[?1;2c" in mock.shell_rx, mock.shell_rx
        print("  PASS >256 B shell output received; DCS/XTVERSION/kitty queries "
              "swallowed; DA1 answered with ESC[?1;2c")
        # The mock prompt is ESC[32mmock$ ESC[0m: in the 40-column colour
        # profile the prompt cells must carry fg 5 (green) and no raw escape
        # text may leak to the grid.
        colors = _cell_colors(emu, "mock$")
        assert colors is not None, emu.screen_text()
        assert all((c >> 4) == 5 for c in colors), \
            f"prompt not green (term_color={['%02x' % c for c in colors]})"
        flat = flatten(emu.screen_text())
        assert "[32m" not in flat and "[0m" not in flat, emu.screen_text()
        print(f"  PASS password login, green SGR prompt ({time.time() - t0:.1f}s)")

        assert len(mock.auth_requests) == 1, mock.auth_requests
        req = mock.auth_requests[0]
        assert req["user"] == b"alice", req
        assert req["service"] == b"ssh-connection", req
        assert req["method"] == b"password", req
        assert req["change"] == 0, req
        assert req["password"] == b"s3cret!", req
        print("  PASS server received USERAUTH_REQUEST user=alice method=password")
        hk = mock.hostkeys_payload()
        plen = 1 + len(hk) + (-(1 + len(hk)) % 8) + 4
        assert plen > 1452, plen     # outside the pre-auth receive window
        print(f"  PASS post-auth hostkeys-00 GLOBAL_REQUEST ({plen} B packet) ignored")

        emu.type_checked("hi\n")
        emu.wait_for("C64SSH_PW_OK", timeout=120)
        assert b"hi\r" in mock.shell_rx, mock.shell_rx
        print("  PASS channel data sent through the password-authenticated session")

        emu.disconnect_combo()
        emu.wait_for("Disconnected", timeout=60)
        assert RESULT_KEY in flatten(emu.screen_text())
        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        time.sleep(0.1)
        flat = flatten(emu.screen_text())
        assert "User: alice" in flat, emu.screen_text()
        assert _password_row_mask(emu) == "*******", emu.screen_text()
        assert "Auth:" not in flat, emu.screen_text()
        emu.quit()
        emu = None
        mock.stop()
        assert mock.error is None, f"mock server error: {mock.error!r}"
        print("  PASS password-authenticated end-to-end session")
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)

    # --- rejected password: result code 6 --------------------------------
    work = Path(tempfile.mkdtemp(prefix="c64pwbad_"))
    mock = MockSshd(user="alice", password="s3cret!", accept=False)
    emu = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")

        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=240)
        emu.tap("y")
        emu.wait_for("Authentication failed.", timeout=240)
        emu.wait_for(RESULT_KEY, timeout=60)
        flat = flatten(emu.screen_text())
        assert "Check user/password." in flat, emu.screen_text()
        assert emu.byte("err_code") == 0   # result code is shown, not latched
        assert mock.auth_requests and mock.auth_requests[0]["method"] == b"password"
        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        emu.quit()
        emu = None
        mock.stop()
        assert mock.error is None, f"mock server error: {mock.error!r}"
        print("  PASS rejected password -> 'Authentication failed.' result screen")
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 3b: SGR colour mapping (40-column colour build + 80-column consent)
# ---------------------------------------------------------------------------
# The 40-col terminal maps ANSI SGR to C64 palette indices through one
# 256-entry table (src/terminal.s t_ansi_tab).  Regression under test: the
# CSI parser dropped ';' (it fell into @csi_high and was ignored), so every
# multi-parameter CSI concatenated its digits into p0 (ESC[1;33m -> 200 ->
# ignored).  eza's bold-yellow/red/grey permissions therefore lost their
# colours ("the color mapping is bad").  Also covers 256-colour and
# truecolor sequences, which must consume their sub-parameters instead of
# mis-reading them as SGR codes.
SGR_ROWS = [
    # (payload line, expected text, expected fg per cell, expected attr per cell)
    # multi-param SGR in both orders, ESC[0m reset, bold off (22), default fg (39)
    (b"\x1b[1;33mA\x1b[33;1mB\x1b[1m\x1b[33mC\x1b[0;1;33mD"
     b"\x1b[22;33mE\x1b[1;39mF\x1b[39;1mG\x1b[0m\r\n",
     "ABCDEFG", [7, 7, 7, 7, 7, 15, 15], [2, 2, 2, 2, 0, 2, 2]),
    # ANSI 30-37 then 90-97 (90 -> C64 12 grey readable on black, 93 -> 7 yellow)
    (b"\x1b[30mA\x1b[31mB\x1b[32mC\x1b[33mD\x1b[34mE\x1b[35mF\x1b[36mG\x1b[37mH"
     b"\x1b[90mI\x1b[91mJ\x1b[92mK\x1b[93mL\x1b[94mM\x1b[95mN\x1b[96mO\x1b[97mP\x1b[0m\r\n",
     "ABCDEFGHIJKLMNOP",
     [0, 2, 5, 7, 6, 4, 3, 15, 12, 10, 13, 7, 14, 4, 3, 1], [0] * 16),
    # backgrounds 40-47, 100-107, 49 (default bg) and a two-param bg switch
    (b"\x1b[41mA\x1b[42mB\x1b[104mC\x1b[103mD\x1b[49mE\x1b[43;44mF\x1b[0m\r\n",
     "ABCDEF", [15] * 6, [0] * 6),
    # 256-colour indices: base, cube, grey ramp
    (b"\x1b[38;5;1mA\x1b[38;5;196mB\x1b[38;5;21mC\x1b[38;5;46mD\x1b[38;5;201mE"
     b"\x1b[38;5;208mF\x1b[38;5;240mG\x1b[38;5;15mH\x1b[0m\r\n",
     "ABCDEFGH", [2, 2, 6, 5, 4, 10, 11, 1], [0] * 8),
    # truecolor: primaries, white, grey, magenta, near-black
    (b"\x1b[38;2;255;0;0mA\x1b[38;2;0;255;0mB\x1b[38;2;0;0;255mC"
     b"\x1b[38;2;255;255;255mD\x1b[38;2;128;128;128mE\x1b[38;2;255;0;255mF"
     b"\x1b[38;2;10;10;10mG\x1b[0m\r\n",
     "ABCDEFG", [2, 5, 6, 1, 12, 4, 0], [0] * 7),
    # extended backgrounds + extended colour between attributes
    (b"\x1b[48;5;21mA\x1b[48;2;255;0;0mB\x1b[1;38;5;196;4mC"
     b"\x1b[24;38;2;0;255;0mD\x1b[0m\r\n",
     "ABCD", [15, 15, 2, 5], [0, 0, 6, 2]),
    # truncated / malformed extended colour: swallowed, never read as SGR
    # (the trailing 1s must NOT turn bold on)
    (b"A\x1b[38;2;1mB\x1b[38;5mC\x1b[38;9;1mD\x1b[0m\r\n",
     "ABCD", [15] * 4, [0] * 4),
    # eza's ".rw-r--r--": punctuation/punctuation-with-DarkGray.bold,
    # user_read Yellow.bold, user_write Red.bold, group/other Yellow/Red
    (b"\x1b[1;34m.\x1b[0m\x1b[1;33mr\x1b[0m\x1b[1;31mw\x1b[0m\x1b[1;90m-\x1b[0m"
     b"\x1b[33mr\x1b[0m\x1b[1;90m--\x1b[0m\x1b[33mr\x1b[0m\x1b[1;90m--\x1b[0m\r\n",
     ".rw-r--r--", [6, 7, 2, 12, 7, 12, 12, 7, 12, 12],
     [2, 2, 2, 2, 0, 2, 2, 0, 2, 2]),
    # 9th + CSI parameter is swallowed, not merged into p7.  'A': p7 stays
    # 3 (ignored) and the 9th parameter (bold) is dropped -> black, no bold
    # (before the fix p7 = 3*10+1 = 31 -> red).  'B': p7 = 1 (bold) and the
    # 9th parameter (reverse) is dropped -> bold, not reverse (before the
    # fix p7 = 1*10+7 = 17 -> ignored, not even bold).
    (b"\x1b[30;30;30;30;30;30;30;3;1mA\x1b[0m"
     b"\x1b[30;30;30;30;30;30;30;1;7mB\x1b[0m\r\n",
     "AB", [0, 0], [0, 2]),
]
SGR_BG_ROWS = {2: [2, 5, 14, 7, 0, 6], 5: [6, 2, 2, 2]}


def _check_sgr_rows(emu: EmuRun) -> None:
    cols, rows = emu.screen()
    assert cols == 40
    color = emu.dump(emu.labels["term_color"], cols * 25)
    attr = emu.dump(emu.labels["term_attr"], cols * 25)
    assert rows[0] == SESSION_BAR, f"row 0 {rows[0]!r} != session command bar"
    assert all(a & 1 for a in attr[:cols]), "command bar must be reverse video"
    for r, (_, text, exp_fg, exp_attr) in enumerate(SGR_ROWS, start=2):
        row = rows[r]
        assert row == text, f"row {r}: {row!r} != {text!r}\n{emu.screen_text()}"
        cs = color[r * cols: r * cols + len(text)]
        at = attr[r * cols: r * cols + len(text)]
        fgs = [c >> 4 for c in cs]
        bgs = [c & 15 for c in cs]
        assert fgs == exp_fg, f"row {r} fg {fgs} != {exp_fg}"
        assert list(at) == exp_attr, f"row {r} attr {list(at)} != {exp_attr}"
        if r - 2 in SGR_BG_ROWS:
            assert bgs == SGR_BG_ROWS[r - 2], \
                f"row {r} bg {bgs} != {SGR_BG_ROWS[r - 2]}"
        else:
            assert bgs == [0] * len(text), f"row {r} bg {bgs} != 0"


def test_sgr_colors() -> None:
    """SGR parsing and the ANSI -> C64 colour mapping (40-col build), and
    that the 80-col monochrome build consumes extended colour parameters
    without leaking them to the grid."""
    # The mock sends its green prompt ("mock$ ") first; the leading CRLF
    # puts the SGR probe rows on screen rows 2..9 (row 0 is the session
    # command bar, row 1 is the prompt).
    payload = b"\r\n" + b"".join(row[0] for row in SGR_ROWS) + b"SGRDONE\r\n"
    assert max(len(row[1]) for row in SGR_ROWS) <= 40
    work = Path(tempfile.mkdtemp(prefix="c64sgr_"))
    mock = MockSshd(user="alice", password="s3cret!", shell_output=payload)
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")
        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=240)
        emu.tap("y")
        emu.wait_for("SGRDONE", timeout=240)
        _check_sgr_rows(emu)
        flat = flatten(emu.screen_text())
        assert "[0m" not in flat and "[38" not in flat, emu.screen_text()
        print("  PASS 40-col SGR: multi-param CSI, 256-colour, truecolor, eza permissions")
        emu.quit()
        emu = None
        mock.stop()
        assert mock.error is None, f"mock server error: {mock.error!r}"
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)

    # --- 80-column monochrome build: extended SGR is consumed silently ------
    work = Path(tempfile.mkdtemp(prefix="c64sgr80_"))
    mono_out = (b"A\x1b[1;38;5;196;4mBOLD\x1b[0m"
                b"\x1b[38;2;1;2;3mRGB\x1b[0m\x1b[48;5;21mBG\x1b[0m"
                b"SGRDONE\r\n")
    mock = MockSshd(user="alice", password="s3cret!", shell_output=mono_out)
    emu = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build80", "80")
        emu = EmuRun(prg, lbl)
        emu.wait_for(CHOOSER80, timeout=60)
        emu.tap("2")                      # 80x25 green
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=240)
        emu.tap("y")
        emu.wait_for("SGRDONE", timeout=240)
        flat = flatten(emu.screen_text())
        assert "ABOLDRGBBG" in flat, emu.screen_text()
        for junk in ("[38", "[48", "[0m", "38;2", "5;196"):
            assert junk not in flat, f"extended SGR leaked to the 80-col grid: {junk!r}"
        # BOLD keeps the bold attribute bit (2); RGB and BG are plain
        attr = emu.dump(emu.labels["term_attr"], 80 * 25)
        rows80 = emu.screen_text().splitlines()
        assert rows80[0] == SESSION_BAR80, rows80[0]
        row0 = rows80[1]
        base = 80
        bold_at = row0.find("BOLD")
        assert bold_at >= 0, row0
        assert all(attr[base + bold_at + i] & 2 for i in range(4)), row0
        rgb_at = row0.find("RGB")
        assert all(not (attr[base + rgb_at + i] & 2) for i in range(3)), row0
        print("  PASS 80-col monochrome consumes 38/48 extended SGR silently")
        emu.quit()
        emu = None
        mock.stop()
        assert mock.error is None, f"mock server error: {mock.error!r}"
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 3c: terminal editing sequences (DCH / ICH / ECH)
# ---------------------------------------------------------------------------
# t_dch (CSI P) added the copy loop's already-decremented counter (0) to the
# cursor index, so the n blanked cells landed at the cursor and wiped the
# just-shifted text: "ABCDEFGH" + ESC[2P rendered "  EFGH" instead of
# "CDEFGH".  These rows pin DCH (mid-line, clamped to end of line, default/0
# count, cursor stays put), ICH (CSI @) and ECH (CSI X).
EDIT_ROWS = [
    # (payload for the line, expected text once it is rendered)
    (b"\r\nABCDEFGH\x1b[2;1H\x1b[2P", "CDEFGH"),
    (b"\r\nX1234567\x1b[3;2H\x1b[2@", "X  1234567"),
    (b"\r\nABCDEFGH\x1b[4;3H\x1b[3X", "AB   FGH"),
    (b"\r\nABCDEFGH\x1b[5;1H\x1b[99P", ""),
    (b"\r\nWXYZ\x1b[6;1H\x1b[P", "XYZ"),
    (b"\r\nABCDEFGH\x1b[7;1H\x1b[0P", "BCDEFGH"),
    (b"\r\n0123456789\x1b[8;3H\x1b[2P", "01456789"),
    (b"\r\nABCDE\x1b[9;4H\x1b[9X", "ABC"),
    # DCH leaves the cursor in place: the following Z lands at column 0
    (b"\r\nPQRST\x1b[10;1H\x1b[2PZ", "ZST"),
]


def test_terminal_editing() -> None:
    """DCH/ICH/ECH editing sequences on the 40-column build (the parser is
    shared by both builds)."""
    payload = b"".join(row[0] for row in EDIT_ROWS) + b"\r\nEDITSOK\r\n"
    work = Path(tempfile.mkdtemp(prefix="c64edit_"))
    mock = MockSshd(user="alice", password="s3cret!", shell_output=payload)
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")
        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=240)
        emu.tap("y")
        emu.wait_for("EDITSOK", timeout=240)
        _, rows = emu.screen()
        for i, (_, want) in enumerate(EDIT_ROWS):
            row = rows[2 + i]   # grid row 0 = session bar, row 1 = 'mock$ '
            assert row == want, (f"edit row {i} (grid row {2 + i}): got "
                                 f"{row!r}, want {want!r}\n" + "\n".join(rows))
        print("  PASS terminal editing: DCH (mid-line, clamp, default, 0) "
              "keeps cursor, ICH, ECH")
        emu.quit()
        emu = None
        mock.stop()
        assert mock.error is None, f"mock server error: {mock.error!r}"
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 3d: IL (CSI L) / DL (CSI M) line editing, both builds
# ---------------------------------------------------------------------------
LINE_ROWS = {
    2: "AAA", 3: "X", 4: "BBB", 5: "CCC",
    7: "E1", 8: "E3", 9: "",
    12: "F1", 13: "F4", 14: "", 15: "",
    18: "D1", 19: "", 20: "", 21: "D2", 22: "", 23: "", 24: "",
}
# grid row 0 = session bar, row 1 = mock$ prompt, rows 2..24 below
LINE_PAYLOAD = (
    # IL 1 at grid row 3: BBB/CCC move down, row 3 goes blank; the cursor
    # lands in column 0, so 'X' is written at the start of the new line
    b"\x1b[2;1HAAA\x1b[3;1HBBB\x1b[4;1HCCC"
    b"\x1b[3;2H\x1b[LX"
    # DL 1 at grid row 8 (cursor was in column 3): E3 moves up, row 9 blank
    b"\x1b[7;1HE1\x1b[8;1HE2\x1b[9;1HE3"
    b"\x1b[8;4H\x1b[M"
    # DL 2 at grid row 13: F3/F4 move up two rows, rows 14/15 blank
    b"\x1b[12;1HF1\x1b[13;1HF2\x1b[14;1HF3\x1b[15;1HF4"
    b"\x1b[13;1H\x1b[2M"
    # IL 2 at grid row 19: D2..D4 move down two rows, rows 19/20 blank
    b"\x1b[18;1HD1\x1b[19;1HD2\x1b[20;1HD3\x1b[21;1HD4"
    b"\x1b[19;1H\x1b[2L"
    # IL 99 at grid row 22: clamped to the 3 rows left (22..24), all blank
    b"\x1b[22;1H\x1b[99L"
    b"\x1b[10;1HLINESDONE\r\n"
)


def test_terminal_lines() -> None:
    """IL (CSI Ps L) and DL (CSI Ps M) on both builds.

    Insert/delete 1 and 2 lines at the cursor row inside the terminal area
    (the session command bar in grid row 0 is never touched), clamp a huge
    Ps to the rows left below the cursor, and move the cursor to column 0.
    """
    for variant in ("40", "80"):
        work = Path(tempfile.mkdtemp(prefix=f"c64lines{variant}_"))
        mock = MockSshd(user="alice", password="s3cret!",
                        shell_output=LINE_PAYLOAD)
        emu: EmuRun | None = None
        try:
            cfg = work / "cfg"
            cfg.mkdir()
            subprocess.run(
                [PY, str(ROOT / "tools" / "sshconfig.py"), "--host",
                 "127.0.0.1", "--port", str(mock.port), "--user", "cfguser",
                 "--new-key", "--output", str(cfg / "ssh_config.inc")],
                capture_output=True, text=True, check=True)
            if variant == "40":
                prg, lbl = build_client(cfg, work / "build40")
            else:
                prg, lbl = build_client(cfg, work / "build80", "80")
            emu = EmuRun(prg, lbl)
            if variant == "80":
                emu.wait_for(CHOOSER80, timeout=60)
                emu.tap("2")                      # 80x25 green
            emu.wait_for(LOGIN_FORM, timeout=60)
            _ui_set_login(emu, "alice", "s3cret!")
            emu.wait_for("Trust this host key?", timeout=240)
            emu.tap("y")
            emu.wait_for("LINESDONE", timeout=240)
            _, rows = emu.screen()
            assert rows[0].startswith(SESSION_BAR if variant == "40"
                                      else SESSION_BAR80), \
                f"{variant}-col: command bar lost: {rows[0]!r}"
            for r, want in sorted(LINE_ROWS.items()):
                assert rows[r] == want, (f"{variant}-col IL/DL: grid row {r}: "
                                         f"got {rows[r]!r}, want {want!r}\n"
                                         + "\n".join(rows))
            print(f"  PASS {variant}-col IL/DL: insert/delete 1 and 2 lines, "
                  "clamped at the bottom, cursor column -> 0")
            emu.quit()
            emu = None
            mock.stop()
            assert mock.error is None, f"mock server error: {mock.error!r}"
        finally:
            if emu is not None:
                emu.close()
            mock.stop()
            shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 3e: first_kex_packet_follows guess handling (RFC 4253 7.1)
# ---------------------------------------------------------------------------
# A wrong-guess packet shaped like the real reply (type 31, SSH_MSG_KEXDH_REPLY
# shares the number with SSH_MSG_KEX_ECDH_REPLY): if it is not skipped the
# client parses it as the ECDH reply and fails with a KEX error.
WRONG_GUESS = b"\x1f" + b"\x00" * 8


def test_kex_guess() -> None:
    """first_kex_packet_follows: skip a wrong guess, keep a correct one.

    RFC 4253 7.1: when the server sets first_kex_packet_follows and its guess
    (its first kex algorithm + first host-key algorithm) is not what was
    negotiated, the next packet must be silently ignored; when the guess is
    correct that next packet IS the real KEX reply and must be used.
    """
    cases = [
        # (label, kex_algs, hostkey_algs, follows, guess payload)
        ("kex guess wrong",
         b"ecdh-sha2-nistp256,curve25519-sha256,"
         b"kex-strict-s-v00@openssh.com",
         b"ecdsa-sha2-nistp256", True, WRONG_GUESS),
        ("host-key guess wrong",
         b"curve25519-sha256,kex-strict-s-v00@openssh.com",
         b"ssh-ed25519,ecdsa-sha2-nistp256", True, WRONG_GUESS),
        ("follows with a correct guess keeps the real reply",
         b"curve25519-sha256,curve25519-sha256@libssh.org,"
         b"kex-strict-s-v00@openssh.com",
         b"ecdsa-sha2-nistp256", True, None),
    ]
    for label, kex_algs, hostkey_algs, follows, guess in cases:
        work = Path(tempfile.mkdtemp(prefix="c64kg_"))
        mock = MockSshd(user="alice", password="s3cret!",
                        shell_output=b"GUESSDONE\r\n",
                        kex_algs=kex_algs, hostkey_algs=hostkey_algs,
                        first_kex_packet_follows=follows,
                        guess_payload=guess)
        emu: EmuRun | None = None
        try:
            cfg = work / "cfg"
            cfg.mkdir()
            subprocess.run(
                [PY, str(ROOT / "tools" / "sshconfig.py"), "--host",
                 "127.0.0.1", "--port", str(mock.port), "--user", "cfguser",
                 "--new-key", "--output", str(cfg / "ssh_config.inc")],
                capture_output=True, text=True, check=True)
            prg, lbl = build_client(cfg, work / "build")
            emu = EmuRun(prg, lbl)
            emu.wait_for(LOGIN_FORM, timeout=60)
            _ui_set_login(emu, "alice", "s3cret!")
            emu.wait_for("Trust this host key?", timeout=240)
            ke = emu.byte("kex_err")
            assert ke == 0, f"{label}: kex_err={ke} [{emu.state()}]"
            emu.tap("y")
            emu.wait_for("GUESSDONE", timeout=240)
            print(f"  PASS first_kex_packet_follows: {label}")
            emu.quit()
            emu = None
            mock.stop()
            assert mock.error is None, f"mock server error: {mock.error!r}"
        finally:
            if emu is not None:
                emu.close()
            mock.stop()
            shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 3d: UTF-8 prompt glyphs -> '>'
# ---------------------------------------------------------------------------
UTF8_GT_GLYPHS = [
    b"\xe2\x9d\xaf",   # U+276F ❯
    b"\xe2\x9e\x9c",   # U+279C ➜
    b"\xe2\x86\x92",   # U+2192 →
    b"\xe2\x87\x92",   # U+21D2 ⇒
    b"\xe2\x96\xb6",   # U+25B6 ▶
    b"\xe2\x96\xb8",   # U+25B8 ▸
    b"\xe2\x9e\x94",   # U+2794 ➔
    b"\xe2\x9e\xa1",   # U+27A1 ➡
    b"\xe2\x9e\xa4",   # U+27A4 ➤
    b"\xe2\x9f\xb6",   # U+27F6 ⟶
    b"\xe2\xae\x95",   # U+2B95 ⮕
    b"\xc2\xbb",       # U+00BB » (2-byte path)
]


def test_utf8_glyphs() -> None:
    """Right-pointing prompt arrows render as '>' instead of '?'.

    3-byte E2 xx yy sequences are decoded in BANK by t_utf8_3b
    (s_utf8_gt_tab); box drawing ─ (U+2500) is not an arrow and still
    renders '?', and a broken sequence (E2 followed by a non-continuation)
    prints one '?' and is dropped."""
    payload = (b"".join(UTF8_GT_GLYPHS) + b"\xe2\x94\x80Z"
               + b"\xe2\x9d\xaf" + b"GLYPHDONE\r\n"
               + b"Q" + b"\xe2!" + b"R\r\n")
    work = Path(tempfile.mkdtemp(prefix="c64u8_"))
    mock = MockSshd(user="alice", password="s3cret!", shell_output=payload)
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")
        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=240)
        emu.tap("y")
        emu.wait_for("GLYPHDONE", timeout=240)
        rows = emu.screen_text().splitlines()
        want0 = "mock$ " + ">" * len(UTF8_GT_GLYPHS) + "?Z>GLYPHDONE"
        assert rows[0] == SESSION_BAR, f"row 0 {rows[0]!r} != session command bar"
        assert rows[1] == want0, f"row 1 {rows[1]!r} != {want0!r}"
        # Q + E2 (broken: '!' is not a continuation) + R -> "Q?R"
        assert rows[2] == "Q?R", f"row 2 {rows[2]!r} != 'Q?R'"
        print("  PASS UTF-8 prompt arrows (❯ ➜ → ▶ …) render as '>', others '?'")
        emu.quit()
        emu = None
        mock.stop()
        assert mock.error is None, f"mock server error: {mock.error!r}"
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 3f: session command bar (grid row 0 reserved while connected)
# ---------------------------------------------------------------------------
def test_session_bar() -> None:
    """The interactive session lists its commands at the top of the screen.

    term_session_bar draws a reverse-video bar in grid row 0
    (SESSION_BAR), pads it to the full width
    and reserves that row (t_bar = 1): the terminal's 24 rows map to grid
    rows 1..24.  Scrolling over 30 lines, ESC[2J and CSI H row positioning
    must leave the bar intact (CSI row 25 clamps to the last terminal row,
    grid row 24); disconnecting returns to the full 25-row result screen
    (t_bar = 0, bar gone).
    """
    # --- session 1: 30 lines scroll the 24-row terminal area -------------
    lines = b"".join(b"LINE%02d\r\n" % i for i in range(1, 31))
    work = Path(tempfile.mkdtemp(prefix="c64bar_"))
    mock = MockSshd(user="alice", password="s3cret!", shell_output=lines)
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")
        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=240)
        emu.tap("y")
        emu.wait_for("LINE30", timeout=240)
        rows = emu.screen_text().split("\n")
        assert len(rows) == 25, len(rows)
        assert rows[0] == SESSION_BAR, f"row 0 {rows[0]!r} != command bar"
        attr = emu.dump(emu.labels["term_attr"], 40 * 25)
        assert all(a & 1 for a in attr[:40]), "bar row must be reverse video"
        assert emu.byte("t_bar") == 1, "session must reserve grid row 0"
        # prompt + 30 lines on a 24-row terminal area: LINE01..LINE07 rolled
        # off the top (never into the bar), LINE08 is the first visible line
        # at grid row 1 and LINE30 the last at grid row 23 (its CRLF scrolled
        # once more, leaving grid row 24 blank)
        assert "LINE01" not in "\n".join(rows), "\n".join(rows)
        assert rows[1] == "LINE08", f"row 1 {rows[1]!r} != 'LINE08'"
        assert rows[23] == "LINE30", f"row 23 {rows[23]!r} != 'LINE30'"
        assert rows[24] == "", f"row 24 {rows[24]!r} != ''"
        print("  PASS session command bar in row 0 survives 30 lines of scroll")

        # C= + RUN/STOP -> result screen uses row 0 again (bar gone)
        emu.disconnect_combo()
        emu.wait_for("Disconnected", timeout=120)
        emu.wait_for(RESULT_KEY, timeout=60)
        rows = emu.screen_text().split("\n")
        assert SESSION_BAR not in emu.screen_text(), "bar still on result screen"
        assert "Disconnected." in rows[0] or "Disconnected." in rows[1], \
            "\n".join(rows[:4])
        assert emu.byte("t_bar") == 0, "t_bar must reset on the result screen"
        print("  PASS disconnect: command bar removed, full 25-row result screen")
        emu.quit()
        emu = None
        mock.stop()
        assert mock.error is None, f"mock server error: {mock.error!r}"
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)

    # --- session 2: ESC[2J clear screen keeps the bar; CSI row clamp ------
    payload = (b"BEFORE\r\n"
               b"\x1b[2J\x1b[HBARSTILL\r\n"
               b"\x1b[25;1HCLAMP")
    work = Path(tempfile.mkdtemp(prefix="c64bar2_"))
    mock = MockSshd(user="alice", password="s3cret!", shell_output=payload)
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")
        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=240)
        emu.tap("y")
        emu.wait_for("CLAMP", timeout=240)
        rows = emu.screen_text().split("\n")
        assert len(rows) == 25, len(rows)
        assert rows[0] == SESSION_BAR, f"bar lost after ESC[2J: {rows[0]!r}"
        assert "BEFORE" not in "\n".join(rows), "ESC[2J did not clear"
        assert rows[1] == "BARSTILL", f"row 1 {rows[1]!r} != 'BARSTILL'"
        assert rows[24] == "CLAMP", f"row 24 {rows[24]!r} != 'CLAMP'"
        print("  PASS ESC[2J keeps the bar; CSI row 25 clamps to grid row 24")
        emu.quit()
        emu = None
        mock.stop()
        assert mock.error is None or isinstance(mock.error, (EOFError, OSError)), \
            f"mock server error: {mock.error!r}"
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 3g: REU line scrollback and the C=+CRSR view
# ---------------------------------------------------------------------------
def _sb_cnt(emu: EmuRun) -> int:
    b = emu.dump(emu.labels["sb_cnt"], 2)
    return b[0] | (b[1] << 8)


def _sb_q(emu: EmuRun) -> int:
    b = emu.dump(emu.labels["sb_q"], 2)
    return b[0] | (b[1] << 8)


def _sb_press(emu: EmuRun, shift: bool, settle: float = 0.6) -> None:
    """Press C= (+ SHIFT) + CRSR down: the scrollback page-back (with SHIFT)
    or page-forward / open key (without).  The tap holds CRSR down long
    enough for the session loop's kbd_scan to see one clean edge; callers
    wait_until() the resulting state change."""
    emu.down("c=")
    if shift:
        emu.down("lshift")
    emu.tap("down", 400_000)
    time.sleep(settle)
    emu.up("lshift")
    emu.up("c=")
    time.sleep(0.05)


def _sb_open_work(work: Path, variant: str, mock: MockSshd,
                  reu_banks: int | None = None,
                  expect: str = "LINE060") -> EmuRun:
    """Build the client variant for mock's port (cached per work dir), boot
    it, log in through the password form, accept the TOFU prompt and wait
    until `expect` is on screen."""
    cfg = work / "cfg"
    if not cfg.exists():
        cfg.mkdir(parents=True)
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
    bdir = work / f"build-{variant}-{mock.port}"
    prg, lbl = bdir / f"c64ssh{variant}.prg", bdir / f"c64ssh{variant}.lbl"
    if not prg.exists():
        prg, lbl = build_client(cfg, bdir, variant)
    emu = EmuRun(prg, lbl, reu_banks=reu_banks)
    try:
        if variant == "80":
            emu.wait_for("Select display profile", timeout=60)
            emu.tap("2")
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=300)
        emu.tap("y")
        emu.wait_for(expect, timeout=300)
    except BaseException:
        emu.close()
        raise
    return emu


def _sb_teardown(emu: EmuRun | None, mock: MockSshd | None,
                 work: Path | None) -> None:
    if emu is not None:
        emu.close()
    if mock is not None:
        mock.stop()
    if work is not None:
        shutil.rmtree(work, ignore_errors=True)


def _sb_check_clean(mock: MockSshd) -> None:
    assert mock.error is None or isinstance(mock.error, (EOFError, OSError)), \
        f"mock server error: {mock.error!r}"


def test_kex_robust() -> None:
    """Host-signature framing: fragmented delivery and every canonical mpint width.

    UCI_READ_CHUNK is 256 bytes and the KEX_ECDH_REPLY packet is exactly 256
    bytes on the wire, and the banner + KEXINIT already arrive split when the
    server sends them back-to-back; TCP may still hand the reply over in any
    number of pieces.  send_chunk=7/13/64 forces every server write into tiny
    TCP segments, so the receive path must reassemble the 4-byte length, body
    and the trailing NEWKEYS byte-accurately.  The ECDSA signature carries r
    and s as SSH mpints whose canonical width varies with the leading bytes:
    a 31-byte magnitude with the top bit clear encodes in 31 bytes, one with
    the top bit set needs the 0x00 sign byte (a 32-byte mpint: 00 a4 68 ...),
    and r >= 2^255 needs the same sign byte in front of a 32-byte magnitude
    (33 bytes).  Every shape must parse and verify: kex_err stays 0 and the
    TOFU prompt appears.  (Regression: a 32-byte mpint with the 0x00 sign byte
    was rejected as a 'leading zero' -> 'KEX/host key failed.', kex_err=7, in
    about 1 in 170 logins.  send_chunk stays >= 7 so a trickled reply does not
    trip the 60 s emulated receive idle timeout.)
    """
    cases = [(7, None), (13, None), (64, None),
             (0, "r31"), (0, "s31"), (0, "r32z"), (0, "s32z"), (0, "r33")]
    # one-time nonce table (r = x(kG) does not depend on the message hash);
    # searching for a nonce inside the session would trip the client's 60 s
    # emulated receive idle timeout while the mock "thinks".
    tcrypto.warm_sign_cache(8192)
    for send_chunk, sig_shape in cases:
        label = f"chunk={send_chunk}" if send_chunk else f"sig={sig_shape}"
        work = Path(tempfile.mkdtemp(prefix="c64kx_"))
        # post_auth_hostkeys sends a ~2 KB GLOBAL_REQUEST; trickled at
        # send_chunk bytes per ms that alone would exceed the client's 60 s
        # emulated receive idle timeout, and it is not what this test covers.
        mock = MockSshd(user="alice", password="s3cret!",
                        shell_output=b"KEXDONE\r\n",
                        post_auth_hostkeys=False,
                        send_chunk=send_chunk, sig_shape=sig_shape)
        emu: EmuRun | None = None
        try:
            cfg = work / "cfg"
            cfg.mkdir()
            subprocess.run(
                [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
                 "--port", str(mock.port), "--user", "cfguser", "--new-key",
                 "--output", str(cfg / "ssh_config.inc")],
                capture_output=True, text=True, check=True)
            prg, lbl = build_client(cfg, work / "build")
            emu = EmuRun(prg, lbl)
            emu.wait_for(LOGIN_FORM, timeout=60)
            _ui_set_login(emu, "alice", "s3cret!")
            emu.wait_for("Trust this host key?", timeout=240)
            ke = emu.byte("kex_err")
            assert ke == 0, f"{label}: kex_err={ke} [{emu.state()}]"
            emu.tap("y")                       # accept the host key, finish
            emu.wait_for("KEXDONE", timeout=240)
            print(f"  PASS KEX {label}: host signature parsed and verified")
            emu.quit()
            emu = None
            mock.stop()
            assert mock.error is None, f"mock server error: {mock.error!r}"
        finally:
            if emu is not None:
                emu.close()
            mock.stop()
            shutil.rmtree(work, ignore_errors=True)


def test_scrollback() -> None:
    """REU line scrollback and the C=+CRSR view, both builds and REU sizes.

    Every session line that scrolls off the top of the 24-row terminal area
    is copied into the REU ring (banks 4..sb_last, sized by an REU size
    probe; up to 64 banks = 3.75 MB of line records).  C=+SHIFT+CRSR opens a
    24-line view of the lines above the live screen and pages back (clamped
    at the oldest line); C=+CRSR pages forward and leaves the view from the
    newest page; RUN/STOP leaves the view; typed keys are swallowed while
    viewing; channel data arriving while viewing closes the view first.

    Subtests: 40-col paging/keys, 80-col paging, the REU size probe for
    4/8/16/32/64/128 banks (4 banks = scrollback disabled, >= 64 capped at
    63), output during the view, and ring wrap-around on an 8-bank REU.
    """
    nlines = 60
    lines = b"".join(b"LINE%03d\r\n" % i for i in range(1, nlines + 1))

    # --- A: 40-column build, 60 lines, full-size REU ---------------------
    work = Path(tempfile.mkdtemp(prefix="c64sb40_"))
    mock = MockSshd(user="alice", password="s3cret!", shell_output=lines)
    emu: EmuRun | None = None
    try:
        emu = _sb_open_work(work, "40", mock)
        emu.wait_until(lambda: _sb_cnt(emu) == 37 and emu.byte("sb_last") == 63
                       and emu.byte("sb_mode") == 0,
                       "40-col ring to capture the 37 scrolled-off lines")
        rows = emu.screen_text().split("\n")
        assert rows[0] == SESSION_BAR, repr(rows[0])
        assert rows[1] == "LINE038", repr(rows[1])
        assert rows[23] == "LINE060", repr(rows[23])
        assert rows[24] == "", repr(rows[24])
        print("  PASS 40-col: 37 lines captured in the REU ring (sb_last = 63)")

        live_col = emu.byte("t_col")
        _sb_press(emu, shift=True)
        emu.wait_until(lambda: emu.byte("sb_mode") == 1,
                       "C=+SHIFT+CRSR to open the view")
        rows = emu.screen_text().split("\n")
        assert rows[0] == SCROLLBAR, repr(rows[0])
        assert rows[1] == "LINE014", repr(rows[1])
        assert rows[24] == "LINE037", repr(rows[24])
        assert _sb_q(emu) == 24, _sb_q(emu)
        assert emu.byte("t_col") == 0xFF, "live cursor must be hidden in the view"
        assert emu.byte("sb_col") == live_col
        attr = emu.dump(emu.labels["term_attr"], 40 * 25)
        assert all(a & 1 for a in attr[:40]), "view bar must stay reverse video"
        print("  PASS 40-col: C=+SHIFT+CRSR opens the 24 lines above live (LINE014..LINE037)")

        _sb_press(emu, shift=True)
        emu.wait_until(lambda: _sb_q(emu) == 37 and
                       emu.screen_text().split("\n")[1] == "mock$ LINE001",
                       "oldest page (clamped to sb_cnt = 37)")
        rows = emu.screen_text().split("\n")
        assert rows[0] == SCROLLBAR, repr(rows[0])
        assert rows[24] == "LINE024", repr(rows[24])
        print("  PASS 40-col: page back shows the oldest 24 lines (mock$ LINE001..LINE024)")

        # clamped at the oldest page: another page back changes nothing
        _sb_press(emu, shift=True)
        time.sleep(0.3)
        rows2 = emu.screen_text().split("\n")
        assert rows2 == rows, "page back past the oldest line changed the view"
        assert _sb_q(emu) == 37, _sb_q(emu)
        print("  PASS 40-col: page back clamps at the oldest page")

        _sb_press(emu, shift=False)
        emu.wait_until(lambda: _sb_q(emu) == 24 and
                       emu.screen_text().split("\n")[1] == "LINE014",
                       "page forward from the clamped oldest page")
        rows = emu.screen_text().split("\n")
        assert rows[0] == SCROLLBAR and rows[24] == "LINE037", rows[:2] + rows[23:]
        assert emu.byte("sb_mode") == 1
        print("  PASS 40-col: page forward returns to the newest page (LINE014..LINE037)")

        _sb_press(emu, shift=False)
        emu.wait_until(lambda: emu.byte("sb_mode") == 0 and
                       emu.screen_text().split("\n")[0] == SESSION_BAR,
                       "page forward off the newest page to live")
        rows = emu.screen_text().split("\n")
        assert rows[1] == "LINE038" and rows[23] == "LINE060" and rows[24] == "", rows
        assert emu.byte("t_col") == live_col, "live cursor not restored"
        print("  PASS 40-col: page forward from the newest page restores the live screen")

        # C=+CRSR (no shift) opens the view from the live session too
        _sb_press(emu, shift=False)
        emu.wait_until(lambda: emu.byte("sb_mode") == 1,
                       "C=+CRSR to open the view from the live session")
        rows = emu.screen_text().split("\n")
        assert rows[0] == SCROLLBAR and rows[1] == "LINE014" and rows[24] == "LINE037", \
            rows[:2] + rows[23:]
        # typed keys are swallowed while viewing (never sent to the shell)
        rx_before = len(mock.shell_rx)
        emu.tap("x")
        time.sleep(0.4)
        assert emu.byte("sb_mode") == 1, "a normal key closed the view"
        assert len(mock.shell_rx) == rx_before, "a key leaked to the shell while viewing"
        # RUN/STOP leaves the view back to the live screen
        emu.tap("runstop")
        emu.wait_until(lambda: emu.byte("sb_mode") == 0 and
                       emu.screen_text().split("\n")[0] == SESSION_BAR,
                       "RUN/STOP to leave the view")
        rows = emu.screen_text().split("\n")
        assert rows[1] == "LINE038" and rows[23] == "LINE060" and rows[24] == "", rows
        assert emu.byte("t_col") == live_col
        print("  PASS 40-col: C=+CRSR opens, typed keys are dropped, RUN/STOP returns live")

        emu.disconnect_combo()
        emu.wait_for("Disconnected", timeout=120)
        assert emu.byte("sb_last") == 0, "sb_stop must disable capture on the result screen"
        emu.quit()
        emu = None
        mock.stop()
        _sb_check_clean(mock)
        print("  PASS 40-col: disconnect disables scrollback capture")
    finally:
        _sb_teardown(emu, mock, work)

    # --- B: 80-column build, 60 lines, full-size REU ---------------------
    work = Path(tempfile.mkdtemp(prefix="c64sb80_"))
    mock = MockSshd(user="alice", password="s3cret!", shell_output=lines)
    emu = None
    try:
        emu = _sb_open_work(work, "80", mock)
        assert emu.byte("t_cols") == 80, emu.byte("t_cols")
        emu.wait_until(lambda: _sb_cnt(emu) == 37 and emu.byte("sb_last") == 63
                       and emu.byte("sb_mode") == 0,
                       "80-col ring to capture the 37 scrolled-off lines")
        rows = emu.screen_text().split("\n")
        assert rows[0] == SESSION_BAR80, repr(rows[0])
        assert rows[1] == "LINE038" and rows[23] == "LINE060" and rows[24] == "", \
            rows[:2] + rows[23:]
        live_col = emu.byte("t_col")

        _sb_press(emu, shift=True)
        emu.wait_until(lambda: emu.byte("sb_mode") == 1,
                       "80-col C=+SHIFT+CRSR to open the view")
        rows = emu.screen_text().split("\n")
        assert rows[0] == SCROLLBAR80, repr(rows[0])
        assert rows[1] == "LINE014" and rows[24] == "LINE037", rows[:2] + rows[23:]
        assert _sb_q(emu) == 24 and emu.byte("t_col") == 0xFF
        attr = emu.dump(emu.labels["term_attr"], 80 * 25)
        assert all(a & 1 for a in attr[:80]), "80-col view bar must be reverse video"
        print("  PASS 80-col: view opens with SCROLLBAR80 (160-byte REU records)")

        _sb_press(emu, shift=True)
        emu.wait_until(lambda: _sb_q(emu) == 37 and
                       emu.screen_text().split("\n")[1] == "mock$ LINE001",
                       "80-col oldest page")
        rows = emu.screen_text().split("\n")
        assert rows[24] == "LINE024", repr(rows[24])

        _sb_press(emu, shift=False)
        emu.wait_until(lambda: _sb_q(emu) == 24 and
                       emu.screen_text().split("\n")[1] == "LINE014",
                       "80-col page forward")
        _sb_press(emu, shift=False)
        emu.wait_until(lambda: emu.byte("sb_mode") == 0 and
                       emu.screen_text().split("\n")[0] == SESSION_BAR80,
                       "80-col page forward to live")
        rows = emu.screen_text().split("\n")
        assert rows[1] == "LINE038" and rows[23] == "LINE060" and rows[24] == "", \
            rows[:2] + rows[23:]
        assert emu.byte("t_col") == live_col
        print("  PASS 80-col: page back / forward and live restore")
        emu.quit()
        emu = None
        mock.stop()
        _sb_check_clean(mock)
    finally:
        _sb_teardown(emu, mock, work)

    # --- C: REU size probe on the 40-column build ------------------------
    sizes = [(4, 3), (8, 7), (16, 15), (32, 31), (64, 63), (128, 63)]
    work = Path(tempfile.mkdtemp(prefix="c64sb_banks_"))
    mock = MockSshd(user="alice", password="s3cret!", shell_output=lines,
                    connections=len(sizes))
    emu = None
    try:
        for banks, want in sizes:
            emu = _sb_open_work(work, "40", mock, reu_banks=banks)
            emu.wait_until(lambda want=want: emu.byte("sb_last") == want,
                           f"REU size probe for {banks} banks (sb_last = {want})")
            if want < 7:
                emu.wait_until(lambda: _sb_cnt(emu) == 0, "disabled ring count")
                rows = emu.screen_text().split("\n")
                assert rows[1] == "LINE038" and rows[23] == "LINE060", \
                    rows[:2] + rows[23:]
                _sb_press(emu, shift=True)
                time.sleep(0.3)
                assert emu.byte("sb_mode") == 0, "view opened without a ring"
                assert emu.screen_text().split("\n")[0] == SESSION_BAR
            else:
                emu.wait_until(lambda: _sb_cnt(emu) == 37 and emu.byte("sb_mode") == 0,
                               f"ring capture for {banks} banks")
                _sb_press(emu, shift=True)
                emu.wait_until(lambda: emu.byte("sb_mode") == 1,
                               f"view for {banks} banks")
                rows = emu.screen_text().split("\n")
                assert rows[0] == SCROLLBAR and rows[1] == "LINE014" \
                    and rows[24] == "LINE037", rows[:2] + rows[23:]
            print(f"  PASS REU {banks} banks: sb_last = {want}, "
                  + ("scrollback disabled" if want < 7 else "view works"))
            emu.quit()
            emu = None
        mock.stop()
        _sb_check_clean(mock)
    finally:
        _sb_teardown(emu, mock, work)

    # --- D: channel data arriving while the view is open ----------------
    work = Path(tempfile.mkdtemp(prefix="c64sb_feed_"))
    mock = MockSshd(user="alice", password="s3cret!", shell_output=lines)
    emu = None
    try:
        emu = _sb_open_work(work, "40", mock)
        emu.wait_until(lambda: _sb_cnt(emu) == 37 and emu.byte("sb_mode") == 0,
                       "40-col ring (feed test)")
        live_col = emu.byte("t_col")
        _sb_press(emu, shift=True)
        emu.wait_until(lambda: emu.byte("sb_mode") == 1,
                       "view open before the push")
        assert emu.screen_text().split("\n")[0] == SCROLLBAR
        mock.push(b"PUSHED\r\n")
        emu.wait_until(lambda: emu.screen_text().split("\n")[23] == "PUSHED"
                       and emu.byte("sb_mode") == 0,
                       "pushed output to close the view and reach the live screen")
        rows = emu.screen_text().split("\n")
        assert rows[0] == SESSION_BAR, repr(rows[0])
        assert rows[1] == "LINE039" and rows[22] == "LINE060", rows[:24]
        assert rows[24] == "", repr(rows[24])
        assert _sb_cnt(emu) == 38, _sb_cnt(emu)
        assert emu.byte("t_col") == live_col, "t_col not restored by sb_feed"
        print("  PASS: output during the view closes it first, then feeds the live screen")
        emu.quit()
        emu = None
        mock.stop()
        _sb_check_clean(mock)
    finally:
        _sb_teardown(emu, mock, work)

    # --- E: ring wrap-around on an 8-bank (512 KB) REU -------------------
    wrap_n = 2220
    wrap_cap = 4 * 546          # 4 ring banks x 546 forty-column records
    wrap_lines = b"".join(b"LINE%04d\r\n" % i for i in range(1, wrap_n + 1))
    work = Path(tempfile.mkdtemp(prefix="c64sb_wrap_"))
    mock = MockSshd(user="alice", password="s3cret!", shell_output=wrap_lines)
    emu = None
    try:
        t0 = time.time()
        emu = _sb_open_work(work, "40", mock, reu_banks=8,
                            expect="LINE%d" % wrap_n)
        emu.wait_until(lambda: _sb_cnt(emu) == wrap_cap
                       and emu.byte("sb_full") == 1 and emu.byte("sb_mode") == 0,
                       f"wrapped ring to saturate at {wrap_cap} lines",
                       timeout=600)
        dt = time.time() - t0
        rows = emu.screen_text().split("\n")
        assert rows[23] == "LINE%d" % wrap_n, repr(rows[23])
        assert rows[24] == "", repr(rows[24])

        _sb_press(emu, shift=True)
        emu.wait_until(lambda: emu.byte("sb_mode") == 1,
                       "view over the wrapped ring")
        rows = emu.screen_text().split("\n")
        assert rows[0] == SCROLLBAR, repr(rows[0])
        assert rows[1] == "LINE2174" and rows[24] == "LINE2197", \
            rows[:2] + rows[23:]

        _sb_press(emu, shift=True)
        emu.wait_until(lambda: _sb_q(emu) == 48 and
                       emu.screen_text().split("\n")[1] == "LINE2150",
                       "second-newest page across the wrap")
        rows = emu.screen_text().split("\n")
        assert rows[24] == "LINE2173", repr(rows[24])
        print(f"  PASS ring wrap: 8-bank REU saturates at {wrap_cap} lines ({dt:.0f} s); "
              "newest page LINE2174..LINE2197, page back LINE2150..LINE2173")
        emu.quit()
        emu = None
        mock.stop()
        _sb_check_clean(mock)
    finally:
        _sb_teardown(emu, mock, work)


# ---------------------------------------------------------------------------
# layer 3d: handshake receive idle timeout
# ---------------------------------------------------------------------------
def test_recv_idle_timeout() -> None:
    """A silent server must end the attempt instead of hanging.

    MockSshd(stall_after_newkeys=True) completes KEX through the client's
    NEWKEYS and then never sends another byte while the TCP connection stays
    open - exactly what the C64 Ultimate sees when sshd's LoginGraceTime
    expired while the user sat at the TOFU prompt (READ_SOCKET reports
    "02,NO DATA" forever, never "closed").  The handshake idle timer
    (RX_IDLE_TENTHS 600 = 60 s, checked in recv_msg) must abandon the wait
    with the standard "Protocol error / link lost." result screen, which
    must return to the login form like any other failed attempt.
    """
    work = Path(tempfile.mkdtemp(prefix="c64stall_"))
    mock = MockSshd(user="alice", password="s3cret!", stall_after_newkeys=True)
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")
        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=240)
        emu.tap("y")
        t0 = time.time()
        emu.wait_for("Protocol error", timeout=300)
        emu.wait_for(RESULT_KEY, timeout=60)
        flat = flatten(emu.screen_text())
        assert "Protocol error / link lost." in flat, emu.screen_text()
        print(f"  PASS handshake idle timeout -> 'Protocol error / link lost.' "
              f"({time.time() - t0:.1f}s)")
        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        emu.quit()
        emu = None
        mock.stop()
        assert mock.error is None, f"mock server error: {mock.error!r}"
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)


def test_nodata_wait() -> None:
    """Waiting through "02,NO DATA" must not abort the handshake.

    MockSshd(banner_delay=0.05) accepts the TCP connection and sends its
    SSH banner a moment later, so the client's receive loop gets NET_NODATA
    from READ_SOCKET before the first byte arrives.  rx_wait_poll calls
    rx_idle_expired, which clobbers A; the wait must still return NET_NODATA
    and keep polling until the banner arrives (0.4.7 regression: the
    clobbered status was treated as a socket error, ending every handshake
    that saw a single NO DATA poll with 'Closed during handshake.').
    """
    work = Path(tempfile.mkdtemp(prefix="c64nodata_"))
    mock = MockSshd(user="alice", password="s3cret!", banner_delay=0.05)
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")
        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        txt = emu.wait_for("Trust this host key?", timeout=240)
        assert "Closed during handshake" not in flatten(txt), txt
        print("  PASS receive polls through NO DATA to the TOFU prompt")
        emu.tap("n")
        emu.wait_for("Host key not trusted", timeout=120)
        emu.quit()
        emu = None
        mock.stop()
        # the client aborts this attempt at the TOFU prompt, so the mock's
        # peer closing (EOF or a reset) is expected, not a server failure
        assert mock.error is None or isinstance(mock.error, (EOFError, OSError)), \
            f"mock server error: {mock.error!r}"
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 2f: a second connection attempt after an aborted first one
# ---------------------------------------------------------------------------
def test_reconnect_after_abort() -> None:
    """Regression: an aborted attempt must not poison the next connection.

    The UCI receive buffer (resp_buf with net_pos/net_len) survives between
    connection attempts.  Attempt 1 stops at the TOFU prompt (user answers
    'n', leaving part of the server's KEXINIT unread in resp_buf); attempt 2
    from the same login form (same PRG, no reload) must perform a fresh
    version exchange, reach TOFU again, accept the host key, authenticate by
    password and open the session.  Before the fix the stale bytes were
    served as attempt 2's server banner, giving 'Closed during handshake.'
    or 'Protocol error / link lost.'
    """
    work = Path(tempfile.mkdtemp(prefix="c64reconn_"))
    mock = MockSshd(user="alice", password="s3cret!", connections=2)
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")

        emu = EmuRun(prg, lbl)
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=240)
        print("  PASS attempt 1 reaches the TOFU prompt")
        emu.tap("n")
        emu.wait_for("Host key not trusted.", timeout=120)
        emu.wait_for(RESULT_KEY, timeout=60)
        # net_close must discard the unread tail of the receive buffer
        assert emu.dump(emu.labels["net_pos"], 2) == b"\x00\x00", \
            "net_pos not reset after an aborted attempt"
        assert emu.dump(emu.labels["net_len"], 2) == b"\x00\x00", \
            "net_len not reset after an aborted attempt"
        print("  PASS TOFU reject clears net_pos/net_len")

        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        # same form, same PRG: RETURN reconnects with the kept fields
        emu.tap("return")
        emu.wait_for("Trust this host key?", timeout=240)
        flat = flatten(emu.screen_text())
        assert "Closed during handshake" not in flat, emu.screen_text()
        print("  PASS attempt 2 reaches the TOFU prompt with a fresh handshake")

        emu.tap("y")
        emu.wait_for("mock$", timeout=240)
        assert len(mock.auth_requests) == 1, mock.auth_requests
        assert mock.auth_requests[0]["method"] == b"password", mock.auth_requests
        assert mock.auth_requests[0]["password"] == b"s3cret!", mock.auth_requests
        print("  PASS attempt 2 authenticates and opens the session")
        emu.quit()
        emu = None
        mock.stop()
        assert mock.connections_served == 2, mock.connections_served
        assert mock.sessions_ok == 1, mock.sessions_ok
        assert mock.error is None, f"mock server error: {mock.error!r}"
        print("  PASS reconnect after an aborted attempt")
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 2g: known-host memory (REU bank 3) skips the repeat TOFU prompt
# ---------------------------------------------------------------------------
def test_known_host() -> None:
    """After the user accepts a host key at the TOFU prompt, (host, port,
    SHA-256 of K_S) is remembered in REU bank 3: the next connection to the
    same host:port with the same key from the login form (same PRG, no
    reload) skips the prompt and goes straight to authentication.  That keeps
    the handshake inside a server's short LoginGraceTime (the KEX already
    takes ~15 s on a 64 MHz C64).  The mock server accepts three connections
    on the same port with the same host key and rejects the password, so the
    second attempt proves the prompt was skipped only if it reaches
    USERAUTH (auth_requests == 2) with no key pressed.  A third attempt to a
    different port is a new host:port and must prompt again; accepting it
    stores a second slot, so a fourth attempt back on the first port must
    still skip the prompt (REU bank 3 is a 16-slot table, not one record).

    Together with attempt 2 this is also the regression test for the
    per-connection transport reset: after attempt 1 reached NEWKEYS,
    tx_enc/rx_enc are 1; without transport_reset the next connection would
    encrypt its plaintext KEXINIT with the old keys and die with
    'Protocol error / link lost.'."""
    work = Path(tempfile.mkdtemp(prefix="c64known_"))
    mock = MockSshd(user="alice", password="s3cret!", accept=False,
                    connections=3)
    mock2 = MockSshd(user="alice", password="s3cret!", accept=False,
                     connections=1)
    emu: EmuRun | None = None
    try:
        cfg = work / "cfg"
        cfg.mkdir()
        subprocess.run(
            [PY, str(ROOT / "tools" / "sshconfig.py"), "--host", "127.0.0.1",
             "--port", str(mock.port), "--user", "cfguser", "--new-key",
             "--output", str(cfg / "ssh_config.inc")],
            capture_output=True, text=True, check=True)
        prg, lbl = build_client(cfg, work / "build")

        bank3 = work / "bank3.reu"
        emu = EmuRun(prg, lbl, reu_save=(0x030000, 0x0800, bank3))
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_set_login(emu, "alice", "s3cret!")
        emu.wait_for("Trust this host key?", timeout=240)
        emu.tap("y")
        emu.wait_for("Authentication failed.", timeout=240)
        emu.wait_for(RESULT_KEY, timeout=60)
        print("  PASS attempt 1: TOFU accept remembers the host key")
        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)

        # same host:port, same host key: no prompt, straight to auth
        emu.tap("return")
        prompted = False
        deadline = time.time() + 240
        txt = ""
        while time.time() < deadline:
            txt = flatten(emu.screen_text())
            if "Trust this host key?" in txt:
                prompted = True
                break
            if "Authentication failed." in txt:
                break
            time.sleep(0.05)
        assert not prompted, \
            "TOFU prompt shown again for a remembered host:port"
        assert "Authentication failed." in txt, emu.screen_text()
        assert len(mock.auth_requests) == 2, mock.auth_requests
        assert mock.auth_requests[1]["method"] == b"password", mock.auth_requests
        print("  PASS attempt 2 skips the TOFU prompt and authenticates")

        # different port = new host:port: the prompt must come back
        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_tap(emu, "down", lambda: emu.byte("lg_field") == 1, "down to Port")
        _ui_set_field(emu, "srv_port", 6, str(mock2.port))
        emu.tap("return")
        emu.wait_for("Trust this host key?", timeout=240)
        emu.tap("y")
        emu.wait_for("Authentication failed.", timeout=240)
        assert len(mock2.auth_requests) == 1, mock2.auth_requests
        print("  PASS attempt 3 (new port) prompts again and authenticates")

        # back to the first server: its slot must have survived attempt 3's
        # store (the known-host table has KH_SLOTS = 16 records)
        emu.tap("x")
        emu.wait_for(LOGIN_FORM, timeout=60)
        _ui_tap(emu, "down", lambda: emu.byte("lg_field") == 1, "down to Port")
        _ui_set_field(emu, "srv_port", 6, str(mock.port))
        emu.tap("return")
        prompted = False
        deadline = time.time() + 240
        txt = ""
        while time.time() < deadline:
            txt = flatten(emu.screen_text())
            if "Trust this host key?" in txt:
                prompted = True
                break
            if "Authentication failed." in txt:
                break
            time.sleep(0.05)
        assert not prompted, \
            "accepting another host overwrote the first host's record"
        assert "Authentication failed." in txt, emu.screen_text()
        assert len(mock.auth_requests) == 3, mock.auth_requests
        print("  PASS attempt 4 (first host again) still skips the prompt")
        emu.quit()
        emu = None

        # Validate the REU bank-3 table image itself: two valid 92-byte
        # records in 128-byte slots 0 and 1, and zero bytes everywhere else
        # (a wrong slot address or an oversized DMA length - e.g. $80 left in
        # REU_LENHI for an odd slot - would clobber the slot tails / slots 2+).
        img = bank3.read_bytes()
        assert len(img) == 0x800, len(img)
        for i, port in ((0, mock.port), (1, mock2.port)):
            rec = img[i * 128:i * 128 + 92]
            assert rec[:8] == b"C64KHOST", (i, rec[:8])
            assert rec[8] == 1 and rec[9] == 0, (i, rec[8:10])
            assert rec[10:26] == b"127.0.0.1".ljust(16, b"\x00"), (i, rec[10:26])
            assert int.from_bytes(rec[26:28], "little") == port, (i, rec[26:28])
            assert rec[60:92] == hashlib.sha256(rec[:60]).digest(), i
            assert img[i * 128 + 92:i * 128 + 128] == b"\x00" * 36, i
        assert img[256:] == b"\x00" * (0x800 - 256), "slots 2+ not empty"
        print("  PASS REU bank 3 table: slots 0/1 valid, tails and slots 2+ zero")
        mock.stop()
        mock2.stop()
        assert mock.connections_served == 3, mock.connections_served
        assert mock.error is None, f"mock server error: {mock.error!r}"
        assert mock2.error is None, f"mock2 server error: {mock2.error!r}"
        print("  PASS known-host memory")
    finally:
        if emu is not None:
            emu.close()
        mock.stop()
        mock2.stop()
        shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# layer 3: P-256 Lim-Lee comb-table persistence in REU bank 2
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
        emu.wait_for(LOGIN_FORM, timeout=60)
        _force_pubkey(emu)      # derive the public key to validate the table
        emu.tap("return")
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
        emu.wait_for(RESULT_KEY, timeout=30)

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
    """40-column colour build against a pinned-algorithm local OpenSSH sshd."""
    work = Path(tempfile.mkdtemp(prefix="c64e2e_"))
    server = LocalSshd(work)
    emu: EmuRun | None = None
    try:
        print("  starting local sshd ...")
        server.setup()
        print(f"  sshd on 127.0.0.1:{server.port} (user {server.user})")
        prg, lbl = build_client(work, work / "build", "40")

        # real sshd + emulated CPU: the client's CIA1 TOD is a real-time
        # clock, so run the emulator's TOD on wall time (like the hardware)
        # rather than the default 100k-insn tenths that run ~120x faster
        emu = EmuRun(prg, lbl, env={"EMU_TOD_REAL": "1"})
        t0 = time.time()

        # 1. boot login form, 40-col colour build (no profile chooser)
        txt = emu.wait_for(LOGIN_FORM, timeout=60)
        assert "C64SSH 0.4" in txt
        assert "Select display profile" not in txt and "1=40x25" not in txt
        assert "5 = Connection settings" not in txt and "Auth:" not in txt
        assert emu.byte("t_cols") == 40
        assert emu.byte("lg_method") == 1, "password-only login form"
        print(f"  PASS boot login form: 40 columns, password-only, no chooser ({time.time() - t0:.1f}s)")

        # 2. the UI is password-only: the retained (hidden) public-key path is
        #    exercised against the real sshd by setting lg_method = 0 in RAM.
        _force_pubkey(emu)
        emu.tap("return")
        emu.wait_until(lambda: emu.byte("t_cols") == 40,
                       "40-column profile", timeout=30)
        print(f"  PASS login form connects in 40 columns (public-key path via RAM) ({time.time() - t0:.1f}s)")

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
            rows = s.split("\n")
            return (any(r.strip() for r in rows[1:])   # row 0 = session bar
                    and "Trust this host key" not in f
                    and "Opening channel" not in f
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
        assert RESULT_KEY in flatten(txt)
        print(f"  PASS disconnect -> result screen ({time.time() - t0:.1f}s)")

        # 7. the result screen returns to the login form
        emu.tap("x")
        txt = emu.wait_for(LOGIN_FORM, timeout=60)
        assert "C64SSH 0.4" in txt
        assert "Select display profile" not in txt
        print(f"  PASS result -> login form ({time.time() - t0:.1f}s)")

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


def test_e2e_stock() -> None:
    """80-column monochrome build against a stock-config OpenSSH sshd.

    The server has ed25519 + ecdsa + rsa host keys and no algorithm pinning,
    so its KEXINIT is the big stock one (>1024 payload bytes) - the exact
    thing the old fixed is_buf cap rejected with 'KEX/host key failed'.  The
    80-col build boots in green, key 3 selects amber, then the whole flow:
    TOFU prompt, public-key auth, shell, echo, disconnect, Accepted publickey."""
    work = Path(tempfile.mkdtemp(prefix="c64e2es_"))
    server = LocalSshd(work, stock=True)
    emu: EmuRun | None = None
    try:
        print("  starting stock-config local sshd ...")
        server.setup()
        print(f"  sshd on 127.0.0.1:{server.port} (user {server.user})")
        banner, kexinit = kexinit_probe("127.0.0.1", server.port)
        print(f"  server banner {banner.decode(errors='replace')!r}, "
              f"KEXINIT payload {len(kexinit)} bytes")
        assert len(kexinit) > 1024, (
            f"stock sshd KEXINIT is only {len(kexinit)} payload bytes; this "
            "test must exercise the >1024 case the old cap rejected")

        prg, lbl = build_client(work, work / "build", "80")
        # real sshd: TOD on wall time, as on the hardware (see test_e2e)
        emu = EmuRun(prg, lbl, env={"EMU_TOD_REAL": "1"})
        t0 = time.time()

        # 1. boot menu: 80 columns, green chooser, then key 3 = amber -> form
        txt = emu.wait_for("Select display profile", timeout=60)
        assert "C64SSH 0.4" in txt
        assert "3=80x25 amber" in txt
        assert emu.byte("t_cols") == 80, "80-col build boots in 80 columns"
        emu.tap("3")
        emu.wait_until(lambda: palette_entry(emu.palette(), PALETTE_INDEX_YELLOW) == PALETTE_AMBER,
                       "amber palette entry FF B0 00", timeout=30)
        txt = emu.wait_for(LOGIN_FORM, timeout=30)
        assert "Host:     127.0.0.1" in txt, txt
        assert "Auth:" not in txt and "5 = Connection settings" not in txt, txt
        assert emu.byte("lg_method") == 1, "password-only login form"
        print(f"  PASS 80-col build, profile 3 -> amber palette, login form ({time.time() - t0:.1f}s)")

        # 2. the retained (hidden) public-key path is enabled in RAM, RETURN
        #    connects: KEX against the big stock KEXINIT -> TOFU prompt
        _force_pubkey(emu)
        emu.tap("return")
        txt = emu.wait_for("Trust this host key?", timeout=300)
        flat = flatten(txt)
        assert "SHA256:" in flat, txt
        print(f"  PASS TOFU prompt after big KEXINIT ({time.time() - t0:.1f}s)")

        # 3. accept the host key; public-key auth + shell
        emu.tap("y")
        server.wait_log("Starting session", timeout=300)

        def session_ready() -> bool:
            s = emu.screen_text()
            f = flatten(s)
            rows = s.split("\n")
            return (any(r.strip() for r in rows[1:])   # row 0 = session bar
                    and "Trust this host key" not in f
                    and "Opening channel" not in f
                    and "Authenticating" not in f)

        emu.wait_until(session_ready, "interactive shell prompt", timeout=300)
        print(f"  PASS public-key auth + shell at 80 columns ({time.time() - t0:.1f}s)")

        # 4. type a command and look for its output
        emu.type_checked("echo C64SSH_OK\n")
        txt = emu.wait_for("C64SSH_OK", timeout=180)
        assert "C64SSH_OK" in flatten(txt)
        print(f"  PASS shell echo ({time.time() - t0:.1f}s)")

        # 5. C= + RUN/STOP disconnects -> result screen -> chooser
        emu.disconnect_combo()
        txt = emu.wait_for("Disconnected", timeout=120)
        assert RESULT_KEY in flatten(txt)
        emu.tap("x")
        txt = emu.wait_for("Select display profile", timeout=60)
        assert "C64SSH 0.4" in txt
        print(f"  PASS disconnect -> result -> chooser ({time.time() - t0:.1f}s)")

        # 6. sshd log should show a successful publickey login
        log = server.wait_log("Accepted publickey", timeout=10)
        assert "Accepted publickey" in log
        print("  PASS stock sshd accepted the public key")

        emu.quit()
        emu = None
        print("  PASS end-to-end (stock-config sshd, big KEXINIT)")
    finally:
        if emu is not None:
            emu.close()
        server.stop()
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    if not EMU.exists() or not PRG40.exists() or not PRG80.exists():
        print("build/emu6502 or build/c64ssh40.prg / build/c64ssh80.prg missing; "
              "run make first", file=sys.stderr)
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
            test_vic_display()
        except AssertionError as e:
            print(f"  FAIL VIC display layer: {e}")
            ok = False
    if ok:
        try:
            test_cpu_port_banking()
        except AssertionError as e:
            print(f"  FAIL CPU-port layer: {e}")
            ok = False
    if ok:
        try:
            test_login_ui()
        except AssertionError as e:
            print(f"  FAIL login UI layer: {e}")
            ok = False
    if ok:
        try:
            test_server_ui()
        except AssertionError as e:
            print(f"  FAIL server address layer: {e}")
            ok = False
    if ok:
        try:
            test_password_auth()
        except AssertionError as e:
            print(f"  FAIL password auth layer: {e}")
            ok = False
    if ok:
        try:
            test_sgr_colors()
        except AssertionError as e:
            print(f"  FAIL SGR colour layer: {e}")
            ok = False
    if ok:
        try:
            test_terminal_editing()
        except AssertionError as e:
            print(f"  FAIL terminal editing layer: {e}")
            ok = False
    if ok:
        try:
            test_terminal_lines()
        except AssertionError as e:
            print(f"  FAIL IL/DL line editing layer: {e}")
            ok = False
    if ok:
        try:
            test_kex_guess()
        except AssertionError as e:
            print(f"  FAIL KEX guess layer: {e}")
            ok = False
    if ok:
        try:
            test_utf8_glyphs()
        except AssertionError as e:
            print(f"  FAIL UTF-8 glyph layer: {e}")
            ok = False
    if ok:
        try:
            test_session_bar()
        except AssertionError as e:
            print(f"  FAIL session command bar layer: {e}")
            ok = False
    if ok:
        try:
            test_kex_robust()
        except AssertionError as e:
            print(f"  FAIL KEX framing layer: {e}")
            ok = False
    if ok:
        try:
            test_scrollback()
        except AssertionError as e:
            print(f"  FAIL REU scrollback layer: {e}")
            ok = False
    if ok:
        try:
            test_recv_idle_timeout()
        except AssertionError as e:
            print(f"  FAIL receive idle timeout layer: {e}")
            ok = False
    if ok:
        try:
            test_nodata_wait()
        except AssertionError as e:
            print(f"  FAIL NO DATA receive layer: {e}")
            ok = False
    if ok:
        try:
            test_reconnect_after_abort()
        except AssertionError as e:
            print(f"  FAIL reconnect-after-abort layer: {e}")
            ok = False
    if ok:
        try:
            test_known_host()
        except AssertionError as e:
            print(f"  FAIL known-host layer: {e}")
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
    if ok and not no_e2e and find_sshd() is not None and shutil.which("ssh-keygen"):
        try:
            test_e2e_stock()
        except AssertionError as e:
            print(f"  FAIL end-to-end (stock sshd): {e}")
            ok = False
    if ok:
        print("All client tests PASS")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
