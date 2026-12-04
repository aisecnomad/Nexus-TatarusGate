#!/usr/bin/env python3
"""Refuse a change that switches a Verified CI lane off without saying so.

A lane runs only when its marker (``tools/ci/lanes.py``) exists in the tree
under test, and the aggregate job accepts a skipped lane. So a pull request
that deletes ``controller/go.mod`` would turn the Go lane off and still pass.

This script runs the *base* commit's own ``lanes.py`` on the base tree and the
head's ``lanes.py`` on the head tree, then fails when a lane that exists on the
base is reported absent on the head. The one way to retire a lane is to remove
it from ``lanes.py`` in the same change, which is then visible in the diff and
reviewed as such; that case is allowed and announced.

Usage: ``lanes_guard.py --base DIR --head DIR``. Standard library only.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

LANES_SCRIPT = Path("tools") / "ci" / "lanes.py"
LINE = re.compile(r"^has_([a-z_]+)=(true|false)$")


class InventoryError(Exception):
    """An inventory run did not produce the expected lines."""


def inventory(root: Path) -> dict[str, bool] | None:
    """The lanes a tree's own ``lanes.py`` reports for that tree.

    Returns ``None`` when the tree has no ``lanes.py`` (a base older than
    Verified CI), so the caller can skip rather than fail.
    """
    script = root / LANES_SCRIPT
    if not script.is_file():
        return None
    completed = subprocess.run(
        [sys.executable, "-I", str(script), str(root)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise InventoryError(f"{script} exited {completed.returncode}: {completed.stderr.strip()}")
    lanes: dict[str, bool] = {}
    for raw in completed.stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = LINE.match(line)
        if match is None:
            raise InventoryError(f"{script} printed an unexpected line: {line!r}")
        name, value = match.groups()
        if name in lanes:
            raise InventoryError(f"{script} reported lane {name!r} twice")
        lanes[name] = value == "true"
    return lanes


def compare(base: dict[str, bool], head: dict[str, bool]) -> tuple[list[str], list[str]]:
    """Problems and notices from a base inventory against a head inventory."""
    problems: list[str] = []
    notices: list[str] = []
    for lane, present in sorted(base.items()):
        if not present:
            continue
        if lane not in head:
            notices.append(
                f"lane {lane!r} exists on the base and is no longer defined in tools/ci/lanes.py: "
                "treated as a reviewed removal"
            )
        elif not head[lane]:
            problems.append(
                f"lane {lane!r} exists on the base and is absent on the head. "
                "Retiring a lane is its own change: remove it from tools/ci/lanes.py so the removal is reviewed."
            )
    return problems, notices


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, type=Path, help="checkout of the base commit")
    parser.add_argument("--head", required=True, type=Path, help="checkout under test")
    args = parser.parse_args(argv[1:])
    try:
        base = inventory(args.base)
        head = inventory(args.head)
    except InventoryError as error:
        print(f"::error::{error}")
        return 1
    if base is None:
        print("::notice::the base commit has no tools/ci/lanes.py; nothing to compare against")
        return 0
    if head is None:
        print("::error::the head has no tools/ci/lanes.py")
        return 1
    problems, notices = compare(base, head)
    for notice in notices:
        print(f"::notice::{notice}")
    for problem in problems:
        print(f"::error::{problem}")
    if problems:
        return 1
    print(f"lanes on the base are all present on the head: {', '.join(sorted(k for k, v in base.items() if v)) or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
