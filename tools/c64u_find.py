#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Find Commodore 64 Ultimate / Ultimate 64 devices on the local network.

Uses the Ultimate Ident Service (UDP port 64, firmware >= 3.11, switchable
off from 3.12 under Network Settings -> Ultimate Ident Service): a datagram
reading `json<token>` is answered with a JSON object; any other payload gets
a comma separated line.  The service answers both broadcasts and direct
unicast, and it answers even when a Network Password is set.

The scan therefore does three things:
  1. broadcast  `json<token>` to 255.255.255.255:64 and to the /24 broadcast;
  2. ARP-sweep the local /24 (a ping to every host, 1 s timeout) so the
     kernel learns the MACs of devices that are up;
  3. unicast the same request to every host in the ARP table, which finds a
     device on a network where broadcast is filtered, or one whose Ident
     Service was switched off (falls back to GET /v1/info on TCP port 80).

Replies are keyed on `unique_id` (a device with Ethernet and Wi-Fi connected
answers on both addresses).

Usage:
  python3 tools/c64u_find.py                 # scan the local /24
  python3 tools/c64u_find.py --no-sweep      # broadcast + ARP table only
  python3 tools/c64u_find.py --subnet 10.0.0.0/24
  python3 tools/c64u_find.py --json          # machine readable
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

IDENT_PORT = 64
HTTP_PORT = 80


def local_ipv4() -> tuple[str, str]:
    """(address, netmask) of the interface holding the default route."""
    out = subprocess.run(["route", "-n", "get", "default"], capture_output=True,
                         text=True).stdout
    iface = re.search(r"interface:\s*(\S+)", out)
    if not iface:
        raise SystemExit("c64u_find: no default route; use --subnet")
    info = subprocess.run(["ifconfig", iface.group(1)], capture_output=True,
                          text=True).stdout
    addr = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", info)
    mask = re.search(r"netmask\s+(0x[0-9a-f]+)", info)
    if not addr:
        raise SystemExit(f"c64u_find: no IPv4 address on {iface.group(1)}")
    ip = addr.group(1)
    if mask:
        m = int(mask.group(1), 16)
        nm = ".".join(str((m >> s) & 0xFF) for s in (24, 16, 8, 0))
    else:
        nm = "255.255.255.0"
    return ip, nm


def ping_sweep(network: ipaddress.IPv4Network) -> None:
    """Ping every host in the network (parallel) to fill the ARP table."""
    hosts = [str(h) for h in network.hosts()]
    procs = []
    for h in hosts:
        try:
            procs.append(subprocess.Popen(
                ["ping", "-c", "1", "-W", "1000", h],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        except OSError:
            break
        if len(procs) >= 64:            # keep the process table bounded
            for p in procs:
                p.wait()
            procs = []
    for p in procs:
        p.wait()


def arp_hosts() -> list[str]:
    out = subprocess.run(["arp", "-an"], capture_output=True, text=True).stdout
    seen, hosts = set(), []
    for m in re.finditer(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]+)", out):
        ip, mac = m.group(1), m.group(2)
        if mac.startswith(("1:0:5e", "ff:ff:ff")) or ip.startswith("224."):
            continue
        if ip not in seen:
            seen.add(ip)
            hosts.append(ip)
    return hosts


def ident_request(token: str) -> bytes:
    return b"json" + token.encode()[:32]


def ident_collect(sock: socket.socket, token: str, wait: float) -> list[dict]:
    replies: list[dict] = []
    end = time.time() + wait
    while True:
        left = end - time.time()
        if left <= 0:
            break
        sock.settimeout(left)
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            break
        try:
            reply = json.loads(data.decode("latin-1"))
        except ValueError:
            continue
        if reply.get("your_string", "") != token:
            continue
        reply["_addr"] = addr[0]
        replies.append(reply)
    return replies


def http_info(ip: str, timeout: float = 1.5) -> dict | None:
    """GET /v1/info - used when the Ident Service is switched off."""
    try:
        with urllib.request.urlopen(f"http://{ip}/v1/info", timeout=timeout) as r:
            return json.loads(r.read().decode("latin-1"))
    except (urllib.error.URLError, OSError, ValueError):
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--subnet", help="network to sweep, e.g. 192.168.1.0/24")
    ap.add_argument("--no-sweep", action="store_true",
                    help="skip the ping sweep (broadcast + ARP table only)")
    ap.add_argument("--wait", type=float, default=2.5,
                    help="seconds to collect ident replies (default 2.5)")
    ap.add_argument("--json", action="store_true", help="print JSON")
    args = ap.parse_args()

    ip, netmask = local_ipv4()
    net = ipaddress.IPv4Network(args.subnet or f"{ip}/{netmask}", strict=False)
    token = f"c64ssh{os.getpid() % 100000:05d}"

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.bind(("", 0))

    targets = ["255.255.255.255", str(net.broadcast_address)]
    for t in targets:
        try:
            sock.sendto(ident_request(token), (t, IDENT_PORT))
        except OSError as e:
            print(f"c64u_find: broadcast to {t} failed: {e}", file=sys.stderr)

    if not args.no_sweep:
        print(f"c64u_find: ping sweep {net} ...", file=sys.stderr)
        ping_sweep(net)
    hosts = arp_hosts()
    for h in hosts:
        try:
            sock.sendto(ident_request(token), (h, IDENT_PORT))
        except OSError:
            pass

    replies = ident_collect(sock, token, args.wait)
    # unicast ping gave the kernel ARP entries; some stacks only answer the
    # first datagram of a burst, so repeat the unicast round once
    for h in hosts:
        try:
            sock.sendto(ident_request(token), (h, IDENT_PORT))
        except OSError:
            pass
    replies += ident_collect(sock, token, 1.0)

    devices: dict[str, dict] = {}
    for r in replies:
        key = r.get("unique_id") or r.get("hostname") or r["_addr"]
        d = devices.setdefault(key, {"addresses": [], "unique_id": key})
        if r["_addr"] not in d["addresses"]:
            d["addresses"].append(r["_addr"])
        d.update({k: v for k, v in r.items() if k not in ("_addr", "your_string")})

    if not devices:
        # Ident Service off (or filtered): fall back to GET /v1/info over HTTP
        for h in hosts:
            info = http_info(h)
            if info and "product" in info:
                key = info.get("unique_id") or info.get("hostname") or h
                devices[key] = {"addresses": [h], "unique_id": key, **info}

    if args.json:
        print(json.dumps(list(devices.values()), indent=2))
    elif not devices:
        print(f"c64u_find: no Ultimate found on {net} "
              f"({len(hosts)} ARP hosts probed)")
    else:
        for d in devices.values():
            print(f"Ultimate at {', '.join(d['addresses'])}")
            for k in ("product", "firmware_version", "git_commit_hash",
                      "fpga_version", "core_version", "hostname", "unique_id",
                      "ethernet_mac", "wifi_mac", "password_protected"):
                if k in d and d[k] not in ("", None):
                    print(f"  {k:18} {d[k]}")
    return 0 if devices else 1


if __name__ == "__main__":
    sys.exit(main())
