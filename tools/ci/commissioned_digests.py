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
MAX_SCAN_FILES = 1024  # Includes the recovery file.
MAX_SCAN_DEPTH = 16
MAX_SCAN_DIRS = 1024  # Also bound work on trees of empty directories.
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


def _hash_regular(parent: int, name: str, expected: os.stat_result) -> str:
    fd = os.open(name, READ_FLAGS, dir_fd=parent)
    try:
        before = os.fstat(fd)
        if not os.path.samestat(expected, before):
            raise SystemExit("commissioned scan or recovery file changed before hashing")
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > MAX_FILE_BYTES:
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
        if (not os.path.samestat(before, after) or after.st_nlink != 1 or total != before.st_size
                or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns
                or after.st_ctime_ns != before.st_ctime_ns):
            raise SystemExit("commissioned scan or recovery file changed while hashing")
        return digest.hexdigest()
    finally:
        os.close(fd)


def _scan(parent: int, name: str, prefix: str, found: dict[str, str],
          expected: os.stat_result, depth: int, remaining_dirs: int) -> int:
    if depth > MAX_SCAN_DEPTH:
        raise SystemExit("commissioned scan directory nesting exceeds limit")
    if not remaining_dirs:
        raise SystemExit("commissioned scan directory count exceeds limit")
    remaining_dirs -= 1
    # Open each component relative to its pinned parent. O_NOFOLLOW on a
    # full path alone would still follow a replaced intermediate directory.
    with _directory(name, parent) as directory:
        before = os.fstat(directory)
        if not os.path.samestat(expected, before):
            raise SystemExit("commissioned scan directory changed before hashing")
        with os.scandir(directory) as entries:
            for index, entry in enumerate(entries):
                if index >= MAX_SCAN_FILES:
                    raise SystemExit("commissioned scan entry count exceeds limit")
                child = entry.name
                if not NAME_RE.fullmatch(child):
                    raise SystemExit("commissioned scan or recovery file has an invalid name")
                relative = f"{prefix}/{child}"
                observed = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(observed.st_mode):
                    remaining_dirs = _scan(directory, child, relative, found, observed,
                                           depth + 1, remaining_dirs)
                elif stat.S_ISREG(observed.st_mode):
                    if len(found) >= MAX_SCAN_FILES:
                        raise SystemExit("commissioned scan file count exceeds limit")
                    found[relative] = _hash_regular(directory, child, observed)
                else:
                    raise SystemExit("commissioned scan or recovery file is not a regular file")
        after = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
            raise SystemExit("commissioned scan directory changed while hashing")
    return remaining_dirs


def digests(root: Path) -> dict[str, str]:
    recovery = "backend-recovery.json"
    scans = "commissioned-scans"
    try:
        with _directory(root) as parent:
            rec_stat = os.stat(recovery, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(rec_stat.st_mode):
                raise SystemExit("commissioned recovery file is not a regular file")
            found = {recovery: _hash_regular(parent, recovery, rec_stat)}
            scans_stat = os.stat(scans, dir_fd=parent, follow_symlinks=False)
            _scan(parent, scans, scans, found, scans_stat, 0, MAX_SCAN_DIRS)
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
