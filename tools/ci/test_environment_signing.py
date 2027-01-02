#!/usr/bin/env python3
"""Create or verify a test-environment engineering distribution origin statement.

Both the checksum list and the statement must carry a signature from the
pinned workflow on the expected branch and commit. This proves origin only.
Qualification and production release approval are separate decisions.
"""

from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import signed_distribution as signed  # noqa: E402

WORKFLOW = ".github/workflows/test-environment-prerelease-signatures.yml"
PROFILE = "test-environment"
STATEMENT = "test-environment-signing.json"
STATEMENT_BUNDLE = STATEMENT + ".sigstore.json"
LIMITS = {
    signed.SUMS: signed.MAX_SUMS_BYTES,
    signed.BUNDLE: signed.gate.MAX_ENVELOPE_BYTES,
    STATEMENT: 4096,
    STATEMENT_BUNDLE: signed.gate.MAX_ENVELOPE_BYTES,
}


def expected(commit: str, ref: str, run: str) -> signed.Expected:
    """Only the candidate coordinates are supplied by the caller."""
    prefix = f"refs/heads/{PROFILE}/"
    if (len(ref) > 255 or not ref.startswith(prefix) or ".." in ref
            or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", part)
                   or part.lower().endswith((".", ".lock"))
                   for part in ref[len(prefix):].split("/"))):
        raise signed.Refused(f"expected a branch under {prefix}")
    if not re.fullmatch(r"[1-9][0-9]{0,19}", run):
        raise signed.Refused("expected a positive decimal run ID")
    return replace(signed.Expected.pinned(commit), workflow=WORKFLOW, branch=ref.removeprefix("refs/heads/"))


def statement(candidate: signed.Expected, run: str, sums: bytes) -> bytes:
    """Build the only acceptable statement without interpreting any incoming JSON."""
    names = signed.parse(sums, candidate.commit)
    commissioned, build = signed.artifacts(candidate.commit)
    for name in (f"{commissioned}/{signed.PACKED}", f"{commissioned}/{signed.REHEARSAL}",
                 f"{build}/{signed.RECORD}"):
        if name not in names:
            raise signed.Refused(f"{signed.SUMS} is missing {name}")
    return (json.dumps({
        "schema": "tatarus.test-environment-signing.v1",
        "profile": PROFILE,
        "production_release": False,
        "qualified": False,
        "commit": candidate.commit,
        "ref": candidate.ref,
        "run_id": run,
        "repository": candidate.repository,
        "repository_id": candidate.repository_id,
        "repository_owner_id": candidate.owner_id,
        "workflow": candidate.workflow,
        "sha256sums_sha256": hashlib.sha256(sums).hexdigest(),
    }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def check_directory(directory: Path) -> None:
    """O_NOFOLLOW on individual files does not protect their parent directories."""
    if ".." in directory.parts:
        raise signed.Refused(f"{directory} is not a plain directory")
    directory = directory.absolute()
    for part in (*reversed(directory.parents), directory):
        if not stat.S_ISDIR(part.lstat().st_mode):
            raise signed.Refused(f"{part} is not a plain directory")


def check_contents(directory: Path, names: set[str]) -> None:
    check_directory(directory)
    missing = names.copy()
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name not in missing:
                raise signed.Refused(f"unexpected entry {entry.name!r} in {directory}")
            missing.remove(entry.name)
    if missing:
        raise signed.Refused(f"missing {', '.join(sorted(missing))} in {directory}")


def verify(candidate: signed.Expected, run: str, downloads: Path, signatures: Path,
           program: Path, trusted_root: Path | None = None) -> None:
    """Authenticate private copies of both subjects before reading the build."""
    check_contents(signatures, set(LIMITS))
    check_directory(program.parent)
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory).resolve()
        if trusted_root is not None:
            check_directory(trusted_root.parent)
            root = home / "trusted-root.json"
            root.write_bytes(signed.bounded(trusted_root, signed.gate.MAX_ENVELOPE_BYTES))
            trusted_root = root
        with signed.Cosign(program, trusted_root) as cosign:
            for name, limit in LIMITS.items():
                data = signed.bounded(signatures / name, limit)
                if name in (signed.BUNDLE, STATEMENT_BUNDLE):
                    signed.check_bundle(name, data, "messageSignature")
                (home / name).write_bytes(data)
            cosign.signature(candidate, home / signed.SUMS, home / signed.BUNDLE)
            cosign.signature(candidate, home / STATEMENT, home / STATEMENT_BUNDLE)
            sums = (home / signed.SUMS).read_bytes()
            if (home / STATEMENT).read_bytes() != statement(candidate, run, sums):
                raise signed.Refused("signed statement does not match this candidate and checksum list")
    check_directory(downloads)
    if signed.stage(downloads, candidate.commit, candidate.repository, run, require_companions=True) != sums:
        raise signed.Refused(f"the downloaded build differs from the signed {signed.SUMS}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    create = actions.add_parser("statement", allow_abbrev=False)
    check = actions.add_parser("verify", allow_abbrev=False)
    for command in (create, check):
        command.add_argument("--commit", required=True)
        command.add_argument("--ref", required=True)
        command.add_argument("--run", required=True)
    create.add_argument("--sums", type=Path, required=True)
    create.add_argument("--output", type=Path, required=True)
    check.add_argument("--downloads", type=Path, required=True)
    check.add_argument("--signatures", type=Path, required=True)
    check.add_argument("--cosign", type=Path, required=True)
    check.add_argument("--trusted-root", type=Path)
    args = parser.parse_args(argv)
    try:
        candidate = expected(args.commit, args.ref, args.run)
        if args.action == "statement":
            check_directory(args.sums.parent)
            check_directory(args.output.parent)
            data = statement(candidate, args.run, signed.bounded(args.sums, signed.MAX_SUMS_BYTES))
            with args.output.open("xb") as stream:
                stream.write(data)
        else:
            verify(candidate, args.run, args.downloads, args.signatures, args.cosign, args.trusted_root)
            print(f"Verified test-environment build origin for {args.commit} on {args.ref}, run {args.run}. "
                  "This does not approve qualification or production release.")
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        print(signed.refusal(error, "test-environment signing refused: "), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
