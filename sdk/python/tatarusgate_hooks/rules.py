"""Prepare rule files for review and load the approved text before session minting."""

from __future__ import annotations

import hashlib
import os
import re
import unicodedata
from collections.abc import Callable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass, field
from types import MappingProxyType

from . import skills
from .skills import ActivationError

# Unicode 15.1 DerivedCoreProperties.txt, Default_Ignorable_Code_Point.
# Checking this separately also catches printable variation selectors and fillers.
_DEFAULT_IGNORABLE = re.compile(
    r"[\u00ad\u034f\u061c\u115f-\u1160\u17b4-\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f"
    r"\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)


@dataclass(frozen=True, slots=True)
class RulePins:
    """Trusted SHA-256 pins for exact source bytes and the bytes shown in review."""

    source_sha256: str
    normalized_sha256: str

    def __post_init__(self) -> None:
        for digest in (self.source_sha256, self.normalized_sha256):
            if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
                raise ActivationError("invalid rule pin")


@dataclass(frozen=True, slots=True)
class PreparedRule:
    pins: RulePins
    content: bytes = field(repr=False)


def prepare_rule(source: bytes) -> PreparedRule:
    """Return the NFC UTF-8 content to display in review and both pins to approve."""
    if not isinstance(source, bytes) or len(source) > skills.MAX_FILE_BYTES:
        raise ActivationError("unsupported or oversized rule file")
    try:
        text = source.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        raise ActivationError("rule file must be UTF-8") from None
    if _DEFAULT_IGNORABLE.search(text):
        raise ActivationError("invisible or directional control in rule file")
    nonstarters = 0
    for char in text:
        if char not in "\t\n" and not char.isprintable():
            raise ActivationError("non-printing character in rule file")
        # A character with class zero can decompose entirely into combining
        # marks. Count the decomposed sequence before running NFC on the file.
        if char.isascii():
            nonstarters = 0
            continue
        for decomposed in unicodedata.normalize("NFD", char):
            nonstarters = nonstarters + 1 if unicodedata.combining(decomposed) else 0
            if nonstarters > 30:
                raise ActivationError("excessive combining sequence in rule file")
    content = unicodedata.normalize("NFC", text).encode("utf-8")
    if len(content) > skills.MAX_FILE_BYTES:
        raise ActivationError("normalized rule file too large")
    pins = RulePins(hashlib.sha256(source).hexdigest(), hashlib.sha256(content).hexdigest())
    return PreparedRule(pins, content)


def _read_rule(root: int, path: str, available: int) -> bytes:
    parts = skills._relative_parts(path)
    try:
        with ExitStack() as opened:
            parent = root
            for part in parts[:-1]:
                parent = opened.enter_context(skills._open_at(parent, part, os.O_RDONLY | os.O_DIRECTORY))
            return skills._read_regular(parent, parts[-1], available)
    except OSError:
        raise ActivationError("cannot open approved rule file") from None


def start_session_with_rules[T](
    packages: Mapping[str, tuple[int, Mapping[str, str]]],
    rules: Mapping[str, tuple[int, RulePins]],
    start: Callable[[Mapping[str, Mapping[str, bytes]], Mapping[str, bytes]], T],
) -> T:
    """Supply immutable snapshots to the mint callback after every input passes."""
    if len(rules) > skills.MAX_ENTRIES:
        raise ActivationError("too many startup rules")
    verified_skills, remaining = skills._load_skills(packages)
    return _start_verified(verified_skills, remaining, rules, start)


def _start_verified[T](
    verified_skills: Mapping[str, Mapping[str, bytes]],
    remaining: int,
    rules: Mapping[str, tuple[int, RulePins]],
    start: Callable[[Mapping[str, Mapping[str, bytes]], Mapping[str, bytes]], T],
) -> T:
    if len(rules) > skills.MAX_ENTRIES:
        raise ActivationError("too many startup rules")
    normalized = {}
    for path, (root, approved) in rules.items():
        source = _read_rule(root, path, remaining)
        prepared = prepare_rule(source)
        if prepared.pins != approved:
            raise ActivationError("rule content differs from approval")
        size = max(len(source), len(prepared.content))
        if size > remaining:
            raise ActivationError("session rules exceed shared byte budget")
        remaining -= size
        normalized[path] = prepared.content
    return start(verified_skills, MappingProxyType(normalized))
