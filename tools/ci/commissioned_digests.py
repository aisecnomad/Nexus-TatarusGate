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
NAME_RE = re.compile(r"[A-Za-z0-9._-]+")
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
    with os.fdopen(os.open(name, READ_FLAGS, dir_fd=parent), "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE_BYTES:
            raise SystemExit("commissioned scan or recovery file is not a bounded regular file")
        digest = hashlib.sha256()
        total = 0
        while chunk := handle.read(1 << 20):
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise SystemExit("commissioned scan or recovery file exceeds size limit")
            digest.update(chunk)
        after = os.fstat(handle.fileno())
        if (total != before.st_size or total != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns or before.st_ctime_ns != after.st_ctime_ns):
            raise SystemExit("commissioned scan or recovery file changed while hashing")
        return digest.hexdigest()


def _walk(directory: int, prefix: str, found: dict[str, str]) -> None:
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name in (".", "..") or not NAME_RE.fullmatch(entry.name):
                raise SystemExit("commissioned scan or recovery file has an invalid name")
            rel = f"{prefix}/{entry.name}"
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                with _directory(entry.name, directory) as child:
                    _walk(child, rel, found)
            elif stat.S_ISREG(info.st_mode):
                found[rel] = _hash_regular(directory, entry.name)
            else:
                raise SystemExit("commissioned scan or recovery file is not a regular file")


def digests(root: Path) -> dict[str, str]:
    try:
        with _directory(root) as folder:
            recovery = "backend-recovery.json"
            found = {recovery: _hash_regular(folder, recovery)}
            with _directory("commissioned-scans", folder) as scans:
                _walk(scans, "commissioned-scans", found)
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
