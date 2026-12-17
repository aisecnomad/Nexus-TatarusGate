#!/usr/bin/env python3
"""Classify a tag the release workflow has already treated as non-final.

The SLSA release gate accepts only ``vMAJOR.MINOR.PATCH``. A prerelease or
build-metadata tag is not a release. This command exits 0 only for that
non-final shape, so the workflow can record the skip without calling
``release_gate.py``. A final release tag, or anything else, exits 1: this
step must not become a way past the gate.
"""

from __future__ import annotations

import re
import sys

FINAL = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+\Z")
# A prerelease suffix, a build suffix, or both. Identifiers are the semver
# set (alphanumerics, dot, hyphen). The build separator is a single plus.
PRERELEASE = re.compile(
    r"v[0-9]+\.[0-9]+\.[0-9]+"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"|\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)\Z"
)


def classify(tag: str) -> str:
    """Return ``final``, ``prerelease``, or ``refused``."""
    if FINAL.fullmatch(tag):
        return "final"
    if PRERELEASE.fullmatch(tag):
        return "prerelease"
    return "refused"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: release_tag_class.py TAG", file=sys.stderr)
        return 2
    kind = classify(argv[1])
    if kind == "prerelease":
        print("prerelease or build tag; release_gate.py is not applied")
        return 0
    if kind == "final":
        print("a final release tag was classified as a prerelease", file=sys.stderr)
        return 1
    print("tag is not a final release and not a prerelease or build tag", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
