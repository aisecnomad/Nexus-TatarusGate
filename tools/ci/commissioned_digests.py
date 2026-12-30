#!/usr/bin/env python3
"""Print the SHA-256 of each commissioned scan and recovery file the receipt must bind."""

import hashlib
import json
import os
from pathlib import Path
import stat
import sys

MAX_FILE_BYTES = 64 * 1024 * 1024
_CHUNK_BYTES = 65_536


def _hash_regular_file(path: Path, max_bytes: int = MAX_FILE_BYTES) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise SystemExit("commissioned scan or recovery file is not a regular file") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SystemExit("commissioned scan or recovery file is not a regular file")
        if info.st_size > max_bytes:
            raise SystemExit("commissioned scan or recovery file exceeds maximum allowed size")
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as reader:
            while True:
                chunk = reader.read(_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise SystemExit("commissioned scan or recovery file exceeds maximum allowed size")
                digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def digests(root: Path, max_bytes: int = MAX_FILE_BYTES) -> dict[str, str]:
    found: dict[str, str] = {}
    recovery = root / "backend-recovery.json"
    scans = root / "commissioned-scans"
    if (root.is_symlink() or not recovery.is_file() or recovery.is_symlink()
            or not scans.is_dir() or scans.is_symlink()):
        raise SystemExit("commissioned scan or recovery file is missing")
    paths = [recovery]
    for dirpath, dirnames, filenames in os.walk(scans, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current = Path(dirpath)
        for dirname in dirnames:
            if (current / dirname).is_symlink():
                raise SystemExit("commissioned scan or recovery file is not a regular file")
        for filename in filenames:
            candidate = current / filename
            if candidate.is_symlink():
                raise SystemExit("commissioned scan or recovery file is not a regular file")
            paths.append(candidate)
    for path in sorted(paths, key=lambda item: item.relative_to(root).as_posix()):
        found[path.relative_to(root).as_posix()] = _hash_regular_file(path, max_bytes=max_bytes)
    if not any(name.startswith("commissioned-scans/") for name in found):
        raise SystemExit("commissioned scan or recovery file is missing")
    return found


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: commissioned_digests.py RUNNER_TEMP")
    print(json.dumps(digests(Path(sys.argv[1])), separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
