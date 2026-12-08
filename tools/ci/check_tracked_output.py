#!/usr/bin/env python3
"""Fail when Cargo build output is tracked anywhere in the repository.

Two tests, because each misses something the other catches:

* any tracked path under the root ``target/`` directory, the workspace's own
  output directory, whatever it holds;
* Cargo's own markers under a ``target/`` directory at any depth: the
  ``CACHEDIR.TAG`` and ``.rustc_info.json`` files it writes into every output
  directory, and the ``debug/`` and ``release/`` profile directories. A nested
  workspace (a lab, a CLI with its own lock file) escapes the first test.

Usage: ``check_tracked_output.py`` reads ``git ls-files -z`` in the current
directory; with ``-`` it reads NUL-separated paths from standard input.
Standard library only.
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
ROOT_TARGET = re.compile(r"^target/")
CARGO_MARKERS = re.compile(
    r"(^|/)target/("
    r"CACHEDIR\.TAG$|"
    r"\.rustc_info\.json$|"
    r"\.cargo-lock$|"
    r"([^/]+/)?(debug|release)/|"
    r"(doc|package|tmp|llvm-cov-target|flycheck[^/]*)/"
    r")"
)


def offenders(paths: list[str]) -> list[str]:
    """The tracked paths that are, or sit inside, Cargo build output."""
    return sorted(
        path for path in paths if ROOT_TARGET.search(path) or CARGO_MARKERS.search(path)
    )


def tracked_paths(repo_root: Path = ROOT) -> list[str]:
    listing = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-z"], capture_output=True, check=True
    ).stdout.decode("utf-8", errors="surrogateescape")
    return [path for path in listing.split("\0") if path]


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "-":
        paths = [
            p
            for p in sys.stdin.buffer.read().decode("utf-8", errors="surrogateescape").split("\0")
            if p
        ]
    elif len(argv) == 1:
        paths = tracked_paths()
        if not paths:
            print("error: git ls-files returned no tracked paths", file=sys.stderr)
            return 1
    else:
        print(f"usage: {argv[0]} [-]", file=sys.stderr)
        return 2
    found = offenders(paths)
    if found:
        print("Cargo build output is tracked. Remove it from the Git index and keep target/ ignored:")
        for path in found[:50]:
            print(f"  {path}")
        if len(found) > 50:
            print(f"  ... and {len(found) - 50} more")
        return 1
    print(f"no tracked Cargo build output among {len(paths)} tracked paths")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
