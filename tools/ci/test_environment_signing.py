#!/usr/bin/env python3
"""Stage and check a test-environment prerelease signature.

This path signs the engineering distribution checksum list for a named
test-environment candidate. The signed statement names the profile and
sets production_release to false. The production release verifier does
not accept this workflow, and this verifier refuses a production identity.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import signed_distribution as signed  # noqa: E402

WORKFLOW = ".github/workflows/test-environment-prerelease-signatures.yml"
PROFILE = "test-environment"
STATEMENT = "test-environment-signing.json"
PRODUCTION_WORKFLOWS = (
    ".github/workflows/slsa-provenance.yml",
    ".github/workflows/pre-release-1a-signatures.yml",
)


def statement(commit: str) -> bytes:
    if not signed.gate.SHA1_RE.fullmatch(commit):
        raise signed.Refused("expected a full commit SHA")
    return (json.dumps({
        "schema": "tatarus.test-environment-signing.v1",
        "profile": PROFILE,
        "production_release": False,
        "commit": commit,
        "workflow": WORKFLOW,
    }, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")


def check_statement(data: bytes, commit: str) -> None:
    try:
        document = json.loads(data.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as error:
        raise signed.Refused("test-environment signing statement is not JSON") from error
    if document != json.loads(statement(commit)):
        raise signed.Refused("signing statement is not the test-environment prerelease record")
    if document.get("production_release") is not False or document.get("profile") != PROFILE:
        raise signed.Refused("signing statement claims a production release")


def expected(commit: str, branch: str) -> signed.Expected:
    if not branch or branch in ("main", "master") or branch.startswith("-") or ".." in branch:
        raise signed.Refused("test-environment signing requires a non-production branch name")
    pinned = signed.Expected.pinned(commit)
    return signed.Expected(
        pinned.commit, pinned.repository, pinned.repository_id, pinned.owner_id,
        pinned.builder, pinned.build_type, WORKFLOW, branch,
    )


def refuse_production(workflow: str) -> None:
    if workflow in PRODUCTION_WORKFLOWS or workflow != WORKFLOW:
        raise signed.Refused("this signature is not a production release")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=("statement", "check", "refuse-production"))
    parser.add_argument("--commit", required=True)
    parser.add_argument("--branch")
    parser.add_argument("--statement", type=Path)
    parser.add_argument("--workflow", default=WORKFLOW)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "statement":
            data = statement(args.commit)
            if args.output is None:
                raise signed.Refused("statement output is required")
            with args.output.open("xb") as stream:
                stream.write(data)
        elif args.action == "check":
            if args.statement is None or args.branch is None:
                raise signed.Refused("check requires the statement and branch")
            check_statement(args.statement.read_bytes(), args.commit)
            expected(args.commit, args.branch)
            refuse_production(args.workflow)
            print(f"test-environment prerelease statement accepted for {args.commit}")
        else:
            refuse_production(args.workflow)
            # A production release check must not treat this path as production.
            if args.workflow == WORKFLOW:
                raise signed.Refused("test-environment signature cannot be verified as a production release")
    except (OSError, ValueError) as error:
        print(f"test-environment signing refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
