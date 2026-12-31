#!/usr/bin/env python3
"""Print the SHA-256 of each commissioned scan and recovery file the receipt must bind."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_FILE_BYTES = 32 << 20
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
DIR_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC


def _hash_regular(parent: int, name: str) -> str:
    fd = os.open(name, FILE_FLAGS, dir_fd=parent)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE_BYTES:
            raise SystemExit("commissioned scan or recovery file is not a bounded regular file")
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as handle:
            while chunk := handle.read(1 << 20):
                total += len(chunk)
                if total > MAX_FILE_BYTES:
                    raise SystemExit("commissioned scan or recovery file exceeds size limit")
                digest.update(chunk)
        after = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (not os.path.samestat(before, after) or total != before.st_size
                or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns
                or after.st_ctime_ns != before.st_ctime_ns):
            raise SystemExit("commissioned scan or recovery file changed while hashing")
        return digest.hexdigest()
    finally:
        os.close(fd)


def _scan(parent: int, name: str, prefix: str, found: dict[str, str]) -> None:
    # Open each component relative to its pinned parent. O_NOFOLLOW on a
    # full path alone would still follow a replaced intermediate directory.
    directory = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        before = os.fstat(directory)
        for child in os.listdir(directory):
            if not NAME_RE.fullmatch(child):
                raise SystemExit("commissioned scan or recovery file has an invalid name")
            relative = f"{prefix}/{child}"
            mode = os.stat(child, dir_fd=directory, follow_symlinks=False).st_mode
            if stat.S_ISDIR(mode):
                _scan(directory, child, relative, found)
            elif stat.S_ISREG(mode):
                found[relative] = _hash_regular(directory, child)
            else:
                raise SystemExit("commissioned scan or recovery file is not a regular file")
        after = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
            raise SystemExit("commissioned scan directory changed while hashing")
    finally:
        os.close(directory)


def digests(root: Path) -> dict[str, str]:
    recovery = "backend-recovery.json"
    scans = "commissioned-scans"
    try:
        parent = os.open(root, DIR_FLAGS)
        try:
            if not stat.S_ISREG(os.stat(recovery, dir_fd=parent, follow_symlinks=False).st_mode):
                raise SystemExit("commissioned recovery file is not a regular file")
            found = {recovery: _hash_regular(parent, recovery)}
            _scan(parent, scans, scans, found)
        finally:
            os.close(parent)
    except OSError as error:
        raise SystemExit(f"commissioned scan or recovery file unreadable: {error.strerror}") from error
    if "commissioned-scans/summary.json" not in found:
        raise SystemExit("commissioned scan or recovery file is missing")
    return dict(sorted(found.items()))


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: commissioned_digests.py RUNNER_TEMP")
    print(json.dumps(digests(Path(sys.argv[1])), separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
