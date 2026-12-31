#!/usr/bin/env python3
"""Print the SHA-256 of each commissioned scan and recovery file the receipt must bind."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_FILE_BYTES = 32 << 20
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY


@contextmanager
def _directory(name: str | Path, parent: int | None = None):
    """Keep ancestors pinned while opening and hashing their children."""
    fd = os.open(name, READ_FLAGS | os.O_DIRECTORY, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _hash_regular(parent: int, name: str) -> str:
    fd = os.open(name, READ_FLAGS, dir_fd=parent)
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
    with _directory(name, parent) as directory:
        before = os.fstat(directory)
        with os.scandir(directory) as entries:
            for entry in entries:
                child = entry.name
                if not NAME_RE.fullmatch(child):
                    raise SystemExit("commissioned scan or recovery file has an invalid name")
                relative = f"{prefix}/{child}"
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    _scan(directory, child, relative, found)
                elif stat.S_ISREG(mode):
                    found[relative] = _hash_regular(directory, child)
                else:
                    raise SystemExit("commissioned scan or recovery file is not a regular file")
        after = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
            raise SystemExit("commissioned scan directory changed while hashing")


def digests(root: Path) -> dict[str, str]:
    recovery = "backend-recovery.json"
    scans = "commissioned-scans"
    try:
        with _directory(root) as parent:
            if not stat.S_ISREG(os.stat(recovery, dir_fd=parent, follow_symlinks=False).st_mode):
                raise SystemExit("commissioned recovery file is not a regular file")
            found = {recovery: _hash_regular(parent, recovery)}
            _scan(parent, scans, scans, found)
            if not os.path.samestat(os.fstat(parent), os.stat(root, follow_symlinks=False)):
                raise SystemExit("commissioned root directory changed while hashing")
    except (OSError, RecursionError) as error:
        raise SystemExit("commissioned scan or recovery file unreadable") from error
    if "commissioned-scans/summary.json" not in found:
        raise SystemExit("commissioned scan or recovery file is missing")
    return dict(sorted(found.items()))


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: commissioned_digests.py RUNNER_TEMP")
    print(json.dumps(digests(Path(sys.argv[1])), separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
