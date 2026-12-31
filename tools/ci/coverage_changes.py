"""Select required coverage from committed trees, never an untrusted path filter.

Unknown paths require measurement. Only identical trees or changes confined to
the explicitly named root prose files may skip the instrumented workspace run.
On pull requests and merge groups, Verified CI runs this file from the base
checkout; a change cannot use its own selector to turn coverage off.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess


PROSE = frozenset({b"README.md", b"CONTRIBUTING.md", b"SECURITY.md", b"CODE_OF_CONDUCT.md"})


def tree(repository: Path) -> dict[bytes, bytes]:
    """Read names, modes and object IDs without path quoting or rename guesses."""
    raw = subprocess.check_output(
        ["git", "-C", str(repository), "ls-tree", "-rz", "--full-tree", "HEAD"],
        stderr=subprocess.DEVNULL, timeout=30,
    )
    return {entry.split(b"\t", 1)[1]: entry.split(b"\t", 1)[0]
            for entry in raw.split(b"\0") if entry}


def mode(repository: Path, base: Path | None = None) -> str:
    """A missing or unreadable base requires coverage, including first rollout."""
    current = tree(repository)
    if not current:
        raise ValueError("coverage candidate tree is empty")
    if base is None:
        return "measure"
    try:
        previous = tree(base)
    except (OSError, subprocess.SubprocessError):
        return "measure"
    if not previous:
        return "measure"
    changed = {path for path in current.keys() | previous.keys()
               if current.get(path) != previous.get(path)}
    for path in changed:
        if path not in PROSE:
            return "measure"
        # A symlink or submodule masquerading as a prose file is not prose.
        if any(entry is not None and not entry.startswith(b"100644 blob ")
               for entry in (current.get(path), previous.get(path))):
            return "measure"
    return "skip"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--head", type=Path, required=True)
    parser.add_argument("--base", type=Path)
    args = parser.parse_args()
    print("mode=" + mode(args.head, args.base))


if __name__ == "__main__":
    main()
