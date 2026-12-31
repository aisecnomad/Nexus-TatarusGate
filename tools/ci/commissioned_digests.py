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
MAX_SCAN_FILES = 1024
MAX_SCAN_DEPTH = 16
NAME_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
DIR_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
FILE_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_NOCTTY", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


def _hash_regular_at(dir_fd: int, name: str, expected_st: os.stat_result) -> str:
    try:
        fd = os.open(name, FILE_FLAGS, dir_fd=dir_fd)
    except OSError as error:
        raise SystemExit(f"commissioned scan or recovery file unreadable: {error.strerror}") from error
    try:
        before = os.fstat(fd)
        if (
            not os.path.samestat(before, expected_st)
            or not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size > MAX_FILE_BYTES
        ):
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


def _open_dir_at(name: str | Path, *, dir_fd: int | None = None) -> int:
    try:
        fd = os.open(name, DIR_FLAGS) if dir_fd is None else os.open(name, DIR_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError as error:
        raise SystemExit("commissioned scan or recovery file is missing") from error
    except OSError as error:
        raise SystemExit("commissioned scan or recovery file is not a regular file") from error
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise SystemExit("commissioned scan or recovery file is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _walk_pinned(dir_fd: int, prefix: str, found: dict[str, str], depth: int) -> None:
    if depth > MAX_SCAN_DEPTH:
        raise SystemExit("commissioned scan directory nesting exceeds limit")
    names: list[str] = []
    with os.scandir(dir_fd) as entries:
        for entry in entries:
            if len(names) >= MAX_SCAN_FILES:
                raise SystemExit("commissioned scan file count exceeds limit")
            names.append(entry.name)
    names.sort()
    for name in names:
        if name in (".", ".."):
            raise SystemExit("commissioned scan or recovery file is not a regular file")
        rel = f"{prefix}/{name}"
        if not NAME_RE.fullmatch(rel) or any(part in (".", "..") for part in rel.split("/")):
            raise SystemExit("commissioned scan or recovery file has an invalid name")
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as error:
            raise SystemExit(f"commissioned scan or recovery file unreadable: {error.strerror}") from error
        if stat.S_ISLNK(st.st_mode):
            raise SystemExit("commissioned scan or recovery file is not a regular file")
        if stat.S_ISDIR(st.st_mode):
            child_fd = _open_dir_at(name, dir_fd=dir_fd)
            try:
                _walk_pinned(child_fd, rel, found, depth + 1)
            finally:
                os.close(child_fd)
        elif stat.S_ISREG(st.st_mode):
            if len(found) >= MAX_SCAN_FILES:
                raise SystemExit("commissioned scan file count exceeds limit")
            found[rel] = _hash_regular_at(dir_fd, name, st)
        else:
            raise SystemExit("commissioned scan or recovery file is not a regular file")


def digests(root: Path) -> dict[str, str]:
    root_fd = _open_dir_at(root)
    try:
        try:
            rec_st = os.stat("backend-recovery.json", dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError as error:
            raise SystemExit("commissioned scan or recovery file is missing") from error
        if stat.S_ISLNK(rec_st.st_mode) or not stat.S_ISREG(rec_st.st_mode):
            raise SystemExit("commissioned scan or recovery file is not a regular file")
        found: dict[str, str] = {
            "backend-recovery.json": _hash_regular_at(root_fd, "backend-recovery.json", rec_st)
        }
        scans_fd = _open_dir_at("commissioned-scans", dir_fd=root_fd)
        try:
            _walk_pinned(scans_fd, "commissioned-scans", found, 0)
        finally:
            os.close(scans_fd)
    finally:
        os.close(root_fd)
    if "commissioned-scans/summary.json" not in found:
        raise SystemExit("commissioned scan or recovery file is missing")
    return dict(sorted(found.items()))


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: commissioned_digests.py RUNNER_TEMP")
    print(json.dumps(digests(Path(sys.argv[1])), separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
