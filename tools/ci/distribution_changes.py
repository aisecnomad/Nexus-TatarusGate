"""Select the required engineering distribution build from committed trees.

An unavailable base causes a build, never a skip. The paths include the entire
Rust workspace because changes in library crates affect the service binaries.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess


PATHS = (
    ".github/workflows/engineering-distribution.yml",
    ".github/workflows/verified-ci.yml",
    "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "LICENSE", ".cargo",
    ".trivyignore", "trivy.yaml",
    "crates", "packaging", "deploy/distribution", "deploy/helm/tatarusgate", "deploy/rehearsal",
    "tools/ci", "tools/traceability", "tools/helm",
    "examples/release-1a", "examples/envoy-baseline/main.go",
)
SHA = re.compile(r"[0-9a-f]{40}")


def tree(repository: Path, revision: str) -> bytes:
    return subprocess.check_output(
        ["git", "-C", str(repository), "ls-tree", "-r", revision, "--", *PATHS],
        stderr=subprocess.DEVNULL, timeout=30,
    )


def mode(repository: Path, base: Path | None = None, before: str | None = None) -> str:
    """Only identical, readable committed inputs permit the expensive lane to skip."""
    current = tree(repository, "HEAD")
    if not current:
        raise ValueError("distribution source paths are absent")
    try:
        if base is not None and (base / ".git").exists():
            previous = tree(base, "HEAD")
        elif before is not None and SHA.fullmatch(before) and before != "0" * 40:
            previous = tree(repository, before)
        else:
            return "build"
    except (OSError, subprocess.SubprocessError):
        return "build"
    return "skip" if current == previous else "build"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--before")
    args = parser.parse_args()
    print("mode=" + mode(Path.cwd(), args.base, args.before))


if __name__ == "__main__":
    main()
