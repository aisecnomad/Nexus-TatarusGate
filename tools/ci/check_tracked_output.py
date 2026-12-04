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

import re
import subprocess
import sys

ROOT_TARGET = re.compile(r"^target/")
CARGO_MARKERS = re.compile(r"(^|/)target/(CACHEDIR\.TAG$|\.rustc_info\.json$|debug/|release/)")


def offenders(paths: list[str]) -> list[str]:
    """The tracked paths that are, or sit inside, Cargo build output."""
    return sorted(
        path for path in paths if ROOT_TARGET.search(path) or CARGO_MARKERS.search(path)
    )


def tracked_paths() -> list[str]:
    listing = subprocess.run(
        ["git", "ls-files", "-z"], capture_output=True, check=True
    ).stdout.decode("utf-8", errors="surrogateescape")
    return [path for path in listing.split("\0") if path]


def main(argv: list[str]) -> int:
    if len(argv) > 1 and argv[1] == "-":
        paths = [p for p in sys.stdin.buffer.read().decode("utf-8", errors="surrogateescape").split("\0") if p]
    else:
        paths = tracked_paths()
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
