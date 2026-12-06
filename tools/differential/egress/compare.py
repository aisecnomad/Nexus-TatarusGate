#!/usr/bin/env python3
"""Compare ``tatarus_net::classify`` with Python's ``ipaddress`` on a large corpus.

The question is one of safety: is there an address that the Rust table calls
*public* (so a client may dial it) that Python, working from the IANA
special-purpose registries, says is not globally reachable? There must be
none. The other direction is allowed, because the Rust table is stricter on
purpose, but every address on which it is stricter must be explained by one
of the reasons below. An address with no reason is a finding.

Run from anywhere in the repository (needs Python 3.13 or later, whose
``is_global`` follows the registries, and a Rust toolchain)::

    python3 tools/differential/egress/compare.py

``CARGO_FLAGS=--offline`` is passed on to cargo. Exit status: 0 when both
checks hold, 1 when one fails, 2 when the tool cannot run.

Standard library only.
"""

from __future__ import annotations

import collections
import ipaddress
import os
import random
import shlex
import subprocess
import sys
from pathlib import Path

SEED = 20261206
MIN_PYTHON = (3, 13)

V4 = ipaddress.IPv4Address
V6 = ipaddress.IPv6Address
Net = ipaddress.IPv4Network | ipaddress.IPv6Network

# Networks whose edges matter, written down so that the corpus does not depend
# on this repository. Python's own private tables are added when they exist.
EDGE_NETWORKS = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "::ffff:0:0/96",
    "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
    "2001::/23", "2001:db8::/32", "2002::/16", "2000::/3", "3fff::/20",
    "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
]
# Addresses worth a line of their own.
NOTABLE = [
    "169.254.169.254", "169.254.170.2", "168.63.129.16", "100.100.100.200",
    "fd00:ec2::254", "192.0.0.9", "192.0.0.10", "255.255.255.255", "0.0.0.0",
    "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888",
]


def private_networks() -> list[Net]:
    found: list[Net] = []
    for cls in (V4, V6):
        constants = getattr(cls, "_constants", None)
        for name in ("_private_networks", "_private_networks_exceptions"):
            found.extend(getattr(constants, name, []))
    return found


def edges(network: Net, limit: int) -> list[int]:
    first = int(network.network_address)
    last = int(network.broadcast_address)
    points = (first - 2, first - 1, first, first + 1, last - 1, last, last + 1, last + 2)
    return [point for point in points if 0 <= point < limit]


def corpus() -> list[str]:
    rng = random.Random(SEED)
    found: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [
        ipaddress.ip_address(text) for text in NOTABLE
    ]
    for network in [ipaddress.ip_network(text) for text in EDGE_NETWORKS] + private_networks():
        limit = 2**32 if network.version == 4 else 2**128
        make = V4 if network.version == 4 else V6
        found.extend(make(point) for point in edges(network, limit))
    # Every /20 of IPv4, and three random addresses in every /16.
    found.extend(V4(start) for start in range(0, 2**32, 2**12))
    for block in range(2**16):
        found.extend(V4((block << 16) | rng.getrandbits(16)) for _ in range(3))
    # Three random addresses under every /16 prefix of the IPv6 space.
    for block in range(2**16):
        found.extend(V6((block << 112) | rng.getrandbits(112)) for _ in range(3))
    # An IPv4 address inside each of the three carriers of one.
    sample = [a for a in found if a.version == 4]
    rng.shuffle(sample)
    for address in sample[:20000]:
        value = int(address)
        found.append(V6((0xFFFF << 32) | value))  # IPv4-mapped, ::ffff:a.b.c.d
        found.append(V6((0xFFFF << 48) | value))  # IPv4-translated, ::ffff:0:a.b.c.d
        found.append(V6((0x0064FF9B << 96) | value))  # NAT64, 64:ff9b::a.b.c.d
    seen: set[str] = set()
    lines: list[str] = []
    for address in found:
        text = str(address)
        if text not in seen:
            seen.add(text)
            lines.append(text)
    return lines


def ask_rust(root: Path, lines: list[str]) -> dict[str, str]:
    command = ["cargo", "run", "--locked", "--quiet", "-p", "tatarus-net", "--example", "classify"]
    command[2:2] = shlex.split(os.environ.get("CARGO_FLAGS", ""))
    done = subprocess.run(
        command, cwd=root, input="\n".join(lines) + "\n", capture_output=True, text=True, check=False
    )
    if done.returncode != 0:
        sys.stderr.write(done.stderr)
        raise SystemExit(2)
    answers = dict(line.split("\t") for line in done.stdout.splitlines())
    if len(answers) != len(lines):
        sys.stderr.write(f"asked about {len(lines)} addresses, got {len(answers)} answers\n")
        raise SystemExit(2)
    return answers


def embedded_v4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 address that one of the three carriers holds, if it is one."""
    carriers = (
        ipaddress.ip_network("::ffff:0:0/96"),
        ipaddress.ip_network("::ffff:0:0:0/96"),
        ipaddress.ip_network("64:ff9b::/96"),
    )
    if any(address in carrier for carrier in carriers):
        return V4(int(address) & 0xFFFFFFFF)
    return None


def reason(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Why the Rust table may be stricter than Python for this address, or None."""
    if address.version == 4:
        if address in ipaddress.ip_network("224.0.0.0/4"):
            return "IPv4 multicast: no TCP connection goes to a group"
        if address in (V4("192.0.0.9"), V4("192.0.0.10")):
            return "PCP and TURN anycast inside the 192.0.0.0/24 block, refused with it"
        if address in ipaddress.ip_network("192.88.99.0/24"):
            return "the 6to4 relay anycast block, deprecated by RFC 7526: nothing to dial there"
        if address == V4("168.63.129.16"):
            return "a named cloud-metadata endpoint in public space"
        return None
    if address in ipaddress.ip_network("ff00::/8"):
        return "IPv6 multicast"
    carried = embedded_v4(address)
    if carried is not None:
        if not carried.is_global or reason(carried) is not None:
            return "carries an IPv4 address that is not public: the class of the carried one"
        return None
    if address in ipaddress.ip_network("64:ff9b:1::/48"):
        return "local-use NAT64: what it carries cannot be told"
    if address in ipaddress.ip_network("2001::/23"):
        return "the protocol-assignments block, with the anycast carve-outs inside it"
    if address not in ipaddress.ip_network("2000::/3"):
        return "IPv6 outside global unicast space: unallocated, refused"
    return None


def main() -> int:
    if sys.version_info < MIN_PYTHON:
        sys.stderr.write("this tool needs Python 3.13 or later: older is_global is not the registries'\n")
        return 2
    root = Path(__file__).resolve().parents[3]
    lines = corpus()
    answers = ask_rust(root, lines)

    unsafe: list[str] = []
    unexplained: list[str] = []
    explained: collections.Counter[str] = collections.Counter()
    classes: collections.Counter[str] = collections.Counter(answers.values())
    for text in lines:
        address = ipaddress.ip_address(text)
        public = answers[text] == "Public"
        if public and not address.is_global:
            unsafe.append(text)
        elif not public and address.is_global:
            why = reason(address)
            if why is None:
                unexplained.append(text)
            else:
                explained[why] += 1

    print(f"{len(lines):,} addresses, Python {sys.version.split()[0]}")
    print("classes: " + ", ".join(f"{name} {count:,}" for name, count in sorted(classes.items())))
    print(f"Public in Rust and not global in Python (must be 0): {len(unsafe)}")
    for text in unsafe[:20]:
        print(f"  UNSAFE {text} -> {answers[text]}")
    print(f"stricter in Rust than Python: {sum(explained.values()):,}, every one explained:")
    for why, count in explained.most_common():
        print(f"  {count:8,}  {why}")
    print(f"stricter with no reason (must be 0): {len(unexplained)}")
    for text in unexplained[:20]:
        print(f"  UNEXPLAINED {text} -> {answers[text]}")
    return 1 if unsafe or unexplained else 0


if __name__ == "__main__":
    sys.exit(main())
