"""Bind retained engineering artifacts to the tested source and CI execution.

This unsigned record is an inventory, not a provenance attestation or release
qualification. It cannot satisfy the signed release distribution verifier.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


SCHEMA = "tatarusgate/engineering-ci-inventory/v1"
SHA = re.compile(r"[0-9a-f]{40}")


def digest(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError("artifact must be a regular file: " + path.name)
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            result.update(block)
    return result.hexdigest()


def record(root: Path, environment: dict[str, str], source: Path) -> dict:
    commit = environment["GITHUB_SHA"]
    if not SHA.fullmatch(commit):
        raise ValueError("expected the full source commit")
    revision, tree = subprocess.check_output(
        ["git", "-C", str(source), "rev-parse", "HEAD", "HEAD^{tree}"],
        text=True, timeout=30,
    ).splitlines()
    if revision != commit or not SHA.fullmatch(tree):
        raise ValueError("checked-out source differs from the workflow commit")
    candidate = root / "candidate-build/candidate"
    build = json.loads((candidate / "build.json").read_text())
    if (build.get("schema") != "tatarusgate/unsigned-candidate-build/v1"
            or build.get("status") != "unsigned-unqualified"
            or build.get("build", {}).get("commit") != commit
            or build.get("build", {}).get("repository") != environment["GITHUB_REPOSITORY"]):
        raise ValueError("candidate does not bind this unsigned engineering build")
    chart = root / "chart"
    packages = list(chart.glob("*.tgz"))
    if len(packages) != 1:
        raise ValueError("expected exactly one packaged chart")
    distribution = root / "distribution"
    metadata = json.loads((distribution / "distribution.json").read_text())
    if (metadata.get("schema") != "tatarusgate/engineering-distribution/v1"
            or metadata.get("status") != "unsigned-unqualified"
            or metadata.get("commit") != commit or metadata.get("build") != build):
        raise ValueError("distribution differs from the candidate build")
    binaries = set(build["build"]["sha256"])
    if len(binaries) != 5 or set(metadata.get("images", {})) != binaries:
        raise ValueError("expected images for all five service binaries")
    paths = [candidate / "build.json", candidate / "inventory.json", packages[0],
             chart / "SHA256SUMS"]
    for directory in (candidate / "binaries", candidate / "attachments", distribution,
                      root / "image-scans", root / "package-smoke"):
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("missing artifact directory: " + directory.name)
        for path in directory.rglob("*"):
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                raise ValueError("artifact tree contains a non-regular entry")
            if path.is_file():
                paths.append(path)
    hashes = {str(path.relative_to(root)): digest(path) for path in sorted(paths)}
    for name in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        if not re.fullmatch(r"[1-9][0-9]*", environment[name]):
            raise ValueError("invalid GitHub execution identifier")
    return {
        "schema": SCHEMA, "status": "unsigned-unqualified",
        "source": {"repository": environment["GITHUB_REPOSITORY"],
                   "commit": commit, "tree": tree},
        "execution": {"run_id": environment["GITHUB_RUN_ID"],
                      "run_attempt": environment["GITHUB_RUN_ATTEMPT"]},
        "sha256": hashes,
    }


def main() -> None:
    root = Path(os.environ["ARTIFACT_ROOT"])
    result = record(root, dict(os.environ), Path.cwd())
    with (root / "engineering-build.json").open("x", encoding="utf-8") as output:
        json.dump(result, output, sort_keys=True, indent=2)
        output.write("\n")
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write("### Pre-Release 1a engineering distribution\n\n")
        summary.write(f"Source `{result['source']['commit']}`, tree `{result['source']['tree']}`.\n\n")
        summary.write("Linux amd64 binaries, Debian package, five OCI images and Helm chart were built and verified.\n\n")
        summary.write("Status: **unsigned-unqualified**. This run does not establish deployment qualification, "
                      "independent release approval or a 30-day revocation observation window.\n")


if __name__ == "__main__":
    main()
