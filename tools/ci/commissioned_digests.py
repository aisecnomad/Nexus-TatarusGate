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
NAME_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")


def _hash_regular(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise SystemExit(f"commissioned scan or recovery file unreadable: {error.strerror}") from error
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
        if total != before.st_size:
            raise SystemExit("commissioned scan or recovery file changed while hashing")
        return digest.hexdigest()
    finally:
        os.close(fd)


def _walk_sorted(directory: Path, root: Path, out: list[Path]) -> None:
    if os.path.islink(directory):
        raise SystemExit("commissioned scan or recovery file is not a regular file")
    with os.scandir(directory) as entries:
        children = sorted(entries, key=lambda entry: entry.name)
    for entry in children:
        if entry.name in (".", "..") or entry.is_symlink():
            raise SystemExit("commissioned scan or recovery file is not a regular file")
        child = Path(entry.path)
        rel = child.relative_to(root).as_posix()
        if not NAME_RE.fullmatch(rel) or any(part in (".", "..") for part in rel.split("/")):
            raise SystemExit("commissioned scan or recovery file has an invalid name")
        st = entry.stat(follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            _walk_sorted(child, root, out)
        elif stat.S_ISREG(st.st_mode):
            out.append(child)
        else:
            raise SystemExit("commissioned scan or recovery file is not a regular file")


def digests(root: Path) -> dict[str, str]:
    recovery = root / "backend-recovery.json"
    scans = root / "commissioned-scans"
    if os.path.islink(root) or os.path.islink(recovery) or os.path.islink(scans):
        raise SystemExit("commissioned scan or recovery file is not a regular file")
    if not recovery.is_file() or not scans.is_dir():
        raise SystemExit("commissioned scan or recovery file is missing")
    paths = [recovery]
    _walk_sorted(scans, root, paths)
    found: dict[str, str] = {}
    for path in sorted(paths, key=lambda p: p.relative_to(root).as_posix()):
        found[path.relative_to(root).as_posix()] = _hash_regular(path)
    if "commissioned-scans/summary.json" not in found:
        raise SystemExit("commissioned scan or recovery file is missing")
    return found


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: commissioned_digests.py RUNNER_TEMP")
    print(json.dumps(digests(Path(sys.argv[1])), separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
