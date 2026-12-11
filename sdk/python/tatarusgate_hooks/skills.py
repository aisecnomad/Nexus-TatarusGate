"""Load the exact bytes in a reviewed skill manifest before starting a session.

Inputs from the trusted host are open directory descriptors and complete maps of
relative file names to SHA-256 pins. The repository supplying the bytes is untrusted.
Consumers must use the returned bytes for the lifetime of the activation.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from types import MappingProxyType

MAX_ENTRIES = 512
MAX_DEPTH = 16
MAX_FILE_BYTES = 4 << 20
MAX_SESSION_BYTES = 16 << 20
MAX_SKILLS = 32


class ActivationError(ValueError):
    """The host must refuse session creation or reload."""


@contextmanager
def _open_at(parent: int, name: str, flags: int):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _relative_parts(name: str) -> list[str]:
    if not isinstance(name, str) or len(name) > 4096 or "\x00" in name:
        raise ActivationError("invalid activation path")
    parts = name.split("/")
    if len(parts) > MAX_DEPTH or any(part in ("", ".", "..") for part in parts):
        raise ActivationError("invalid activation path")
    return parts


def _read_regular(parent: int, name: str, available: int) -> bytes:
    if not stat.S_ISREG(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
        raise ActivationError("activation input must be a regular file")
    with _open_at(parent, name, os.O_RDONLY | os.O_NOCTTY) as fd:
        info = os.fstat(fd)
        limit = min(available, MAX_FILE_BYTES)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ActivationError("unsupported or oversized activation file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
    if len(data) > limit:
        raise ActivationError("oversized activation file")
    return data


def _load(root: int, approved: Mapping[str, str], available: int) -> dict[str, bytes]:
    if not 1 <= len(approved) <= MAX_ENTRIES or "SKILL.md" not in approved:
        raise ActivationError("missing or oversized skill manifest")
    pins = dict(approved)
    directories = set()
    for name, digest in pins.items():
        if not isinstance(name, str) or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ActivationError("invalid skill pin")
        parts = _relative_parts(name)
        directories.update("/".join(parts[:end]) for end in range(1, len(parts)))

    files: dict[str, bytes] = {}
    visited = 0

    def visit(fd: int, prefix: str) -> None:
        nonlocal available, visited
        with os.scandir(fd) as entries:
            for entry in entries:
                visited += 1
                if visited > MAX_ENTRIES:
                    raise ActivationError("skill directory too large")
                path = prefix + entry.name
                if path in directories:
                    with _open_at(fd, entry.name, os.O_RDONLY | os.O_DIRECTORY) as child:
                        visit(child, path + "/")
                    continue
                if path not in pins or not entry.is_file(follow_symlinks=False):
                    raise ActivationError("unexpected skill entry")
                data = _read_regular(fd, entry.name, available)
                if hashlib.sha256(data).hexdigest() != pins[path]:
                    raise ActivationError("skill content differs from approval")
                available -= len(data)
                files[path] = data

    try:
        # Opening "." gives scandir an independent position even if a host
        # reuses the same descriptor for a reload or in concurrent sessions.
        with _open_at(root, ".", os.O_RDONLY | os.O_DIRECTORY) as current:
            visit(current, "")
    except OSError as exc:
        raise ActivationError("cannot verify skill directory") from exc
    if files.keys() != pins.keys():
        raise ActivationError("incomplete skill directory")
    return files


def _load_skills(
    skills: Mapping[str, tuple[int, Mapping[str, str]]],
) -> tuple[Mapping[str, Mapping[str, bytes]], int]:
    if len(skills) > MAX_SKILLS:
        raise ActivationError("too many startup skills")
    result = {}
    remaining = MAX_SESSION_BYTES
    for name, (root, pins) in skills.items():
        files = _load(root, pins, remaining)
        remaining -= sum(map(len, files.values()))
        result[name] = MappingProxyType(files)
    return MappingProxyType(result), remaining


def start_session[T](
    skills: Mapping[str, tuple[int, Mapping[str, str]]],
    start: Callable[[Mapping[str, Mapping[str, bytes]]], T],
) -> T:
    """Invoke the host's start/mint callback once, after all startup skills pass."""
    packages, _ = _load_skills(skills)
    return start(packages)
