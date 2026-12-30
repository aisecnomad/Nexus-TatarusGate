#!/usr/bin/env python3
"""Print the SHA-256 of each commissioned scan and recovery file the receipt must bind."""

import hashlib
import json
from pathlib import Path
import sys


def digests(root: Path) -> dict[str, str]:
    found = {}
    recovery = root / "backend-recovery.json"
    scans = root / "commissioned-scans"
    if not recovery.is_file() or recovery.is_symlink() or not scans.is_dir() or scans.is_symlink():
        raise SystemExit("commissioned scan or recovery file is missing")
    paths = [recovery]
    for path in scans.rglob("*"):
        if path.is_symlink():
            raise SystemExit("commissioned scan or recovery file is not a regular file")
        if path.is_dir():
            continue
        paths.append(path)
    for path in paths:
        if path.is_symlink() or not path.is_file():
            raise SystemExit("commissioned scan or recovery file is not a regular file")
        found[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    if not any(name.startswith("commissioned-scans/") for name in found):
        raise SystemExit("commissioned scan or recovery file is missing")
    return found


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: commissioned_digests.py RUNNER_TEMP")
    print(json.dumps(digests(Path(sys.argv[1])), separators=(",", ":")))


if __name__ == "__main__":
    main()
