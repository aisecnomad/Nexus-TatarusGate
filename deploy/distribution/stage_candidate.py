"""Take a bounded snapshot of the five candidate programs before packaging.

This enforces the build recipe's inventory on the staged bytes. Use only a
trusted builder's output. A self-contained checksum list cannot prove origin.
"""

import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "traceability"))
import build_candidate as build  # noqa: E402


def stage(candidate, output, commit):
    if not build.gate.SHA1_RE.fullmatch(commit):
        raise ValueError("expected a full source revision")
    source = candidate / "binaries"
    names = build.candidate.BINARIES
    if (candidate.is_symlink() or source.is_symlink() or not source.is_dir()
            or {path.name for path in source.iterdir()} != set(names)):
        raise ValueError("expected the five candidate programs in a regular directory")
    inputs = output / "input"
    binaries = output / "out" / "bin"
    inputs.mkdir()
    binaries.mkdir(parents=True)
    inventory = inputs / "inventory.json"
    build.rebuild.snapshot(candidate / inventory.name, inventory, 1 << 20)
    raw = inventory.read_bytes()
    record = json.loads(raw.decode("utf-8"))
    if not isinstance(record, dict) or record.get("commit") != commit:
        raise ValueError("inventory belongs to a different source revision")
    tag = record.get("tag")
    if tag is not None and (not isinstance(tag, str) or not build.gate.TAG_RE.fullmatch(tag)):
        raise ValueError("invalid candidate tag")
    for name in names:
        build.rebuild.snapshot(source / name, binaries / name, 1 << 30)
    expected = build.unsigned_inventory(argparse.Namespace(commit=commit, tag=tag), binaries)
    if build.candidate.encode(expected) != raw:
        raise ValueError("candidate files differ from the build inventory")
    for name in names:
        binary = binaries / name
        binary.chmod(0o755)
        os.link(binary, inputs / name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("commit")
    args = parser.parse_args()
    try:
        stage(args.candidate, args.output, args.commit)
    except (OSError, ValueError, RecursionError) as error:
        parser.error(f"could not stage candidate: {error}")
