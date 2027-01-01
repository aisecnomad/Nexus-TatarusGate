"""Compare rebuilt Release 1a binaries and verify review of the exact deployment evidence."""

from __future__ import annotations

import argparse
from copy import copy
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
import acceptance  # noqa: E402
import check_main_ruleset  # noqa: E402
import cluster_record  # noqa: E402
import deployment_manifest  # noqa: E402
import qualify_1a  # noqa: E402
import qualification_profile as profile  # noqa: E402
import release_gate  # noqa: E402
import release_rebuild as rebuild  # noqa: E402
from deployment_manifest import encode  # noqa: E402

BUILD = "binary-rebuild-v1@tatarusgate"
REVIEW = "candidate-review-v3@tatarusgate"
BINARIES = (
    "tatarus-connector", "tatarus-extproc-server", "tatarus-tokend", "tatarus-wald", "tatarusctl",
)


def digest(source: Path, limit: int) -> str:
    with TemporaryDirectory() as tmp:
        copy = Path(tmp) / "input"
        rebuild.snapshot(source, copy, limit)
        return release_gate.sha256_file(copy)


def inventory(directory: Path, tag: str, commit: str) -> dict:
    """Both builders derive this statement from their local tag and their own outputs."""
    lock = release_gate.read_lock(rebuild.HERE / "release.lock")
    tag_oid = rebuild.validate_source(lock, tag, commit)
    if directory.is_symlink() or {p.name for p in directory.iterdir()} != set(BINARIES):
        raise ValueError("stage exactly the five Release 1a service binaries")
    return {
        "schema": BUILD,
        "repository": lock["RELEASE_SOURCE_REPOSITORY"],
        "repository_id": lock["RELEASE_SOURCE_REPOSITORY_ID"],
        "owner_id": lock["RELEASE_SOURCE_OWNER_ID"],
        "tag": tag, "tag_oid": tag_oid, "commit": commit,
        "sha256": {name: digest(directory / name, 1 << 30) for name in BINARIES},
    }


def add_custody_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--custody", choices=("rehearsal", "hardware"), default="rehearsal",
        help="Require OpenSSH Ed25519 security keys for both reviewers in hardware mode.",
    )


def verify_role(role: str, trusted: Path, proofs: Path, record: bytes, namespace: str,
                hardware: bool = False) -> bytes:
    """Verify one role's detached signature against its dedicated trusted key.

    With ``hardware`` the independently provisioned key must be the OpenSSH
    Ed25519 security-key type.
    """
    with TemporaryDirectory() as tmp:
        try:
            return rebuild.verify_detached(
                trusted / f"{role}.pub", proofs / f"{role}.sig", Path(tmp), record, namespace,
                hardware=hardware,
            )
        except ValueError as error:
            raise ValueError(f"{role} signature check failed") from error


def main_ruleset_digest(trust: Path) -> str:
    """Validate and hash one copy of the independently provisioned GitHub export."""
    with TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / "main-ruleset.json"
        rebuild.snapshot(trust / snapshot.name, snapshot, 1 << 20)
        data = snapshot.read_bytes()
    check_main_ruleset.check_export(data.decode("utf-8"))
    return hashlib.sha256(data).hexdigest()


def review_record(build: dict, dashboard: dict, deployment: deployment_manifest.Deployment,
                  environment: str, proofs: Path, trust: Path, qualification: str,
                  image_inventory: bytes) -> bytes:
    candidate = {
        "commit": build["commit"],
        "deployment_sha256": deployment.sha256,
        "environment": environment,
    }
    claims = acceptance.release_observations(dashboard, candidate, qualification)
    # Resolve the reviewed commit, even in a clone checked out at a different
    # revision. The optional register pin is never a source of Git identity.
    tree_pin = {}
    if "tree" in dashboard:
        tree = rebuild.run(
            "candidate tree", "git", "rev-parse", "--verify", f"{build['commit']}^{{tree}}"
        ).decode("ascii").rstrip("\n")
        if not release_gate.SHA1_RE.fullmatch(tree) or dashboard["tree"] != tree:
            raise ValueError("candidate tree differs from the selected commit")
        tree_pin["tree"] = tree
    ruleset = main_ruleset_digest(trust)
    # A stable reference can still serve different bytes after review. Sign
    # the exact report or signed evidence index for each claim as well.
    # The maintainers also sign which node and Pod inventory was accepted as
    # the deployment, so a later review reads the same cluster record.
    checked = qualify_1a.collect(proofs, candidate, deployment, claims,
                                 qualification=qualification, image_inventory=image_inventory)
    if checked["programs"] != build["sha256"]:
        raise ValueError("the deployed image holds other programs than the reviewed binaries")
    return encode({
        "schema": REVIEW, "build": build, "candidate": candidate, **tree_pin,
        "claims": claims, "reports_sha256": checked["reports_sha256"],
        "cluster_sha256": checked["cluster"]["record_sha256"], "main_ruleset_sha256": ruleset,
        "profile": qualification,
    })


def check(args: argparse.Namespace) -> bytes:
    build = inventory(args.binaries, args.tag, args.commit)
    if args.action == "inventory":
        return encode(build)
    qualification = profile.require_profile(getattr(args, "profile", None))
    image_inventory = cluster_record.read(args.image_inventory)
    try:
        deployment = deployment_manifest.check(cluster_record.read(args.deployment), image_inventory)
    except (ValueError, RecursionError) as error:
        raise ValueError(f"deployment manifest refused: {error}") from error
    reviewer_input = review_record(build, acceptance.load(), deployment, args.environment,
                                   args.proofs, args.trust, qualification, image_inventory)
    builder = verify_role("builder", args.trust, args.proofs, encode(build), BUILD)
    if args.action == "review":
        return reviewer_input
    keys = {builder}
    for role in ("maintainer-1", "maintainer-2"):
        key = verify_role(role, args.trust, args.proofs, reviewer_input, REVIEW,
                          hardware=args.custody == "hardware")
        if key in keys:
            raise ValueError("builder and maintainer keys must all be distinct")
        keys.add(key)
    return encode({
        "gate": "binary-rebuild-and-review-only", "custody": args.custody,
        "profile": qualification,
        "record_sha256": hashlib.sha256(reviewer_input).hexdigest(),
        "build": build,
    })


def verify_production(args: argparse.Namespace) -> dict:
    """Release signing and distribution only consume production reviews."""
    private = copy(args)
    private.action = "verify"
    private.profile = profile.PRODUCTION
    result = json.loads(check(private))
    if (result.get("gate") != "binary-rebuild-and-review-only"
            or result.get("profile") != profile.PRODUCTION):
        raise ValueError("production candidate review did not pass")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("inventory", "review", "verify"):
        sub = commands.add_parser(name)
        sub.add_argument("--tag", required=True)
        sub.add_argument("--commit", required=True)
        sub.add_argument("--binaries", type=Path, required=True)
        if name != "inventory":
            sub.add_argument("--profile", choices=profile.PROFILES, required=True)
            sub.add_argument("--environment", required=True)
            sub.add_argument("--deployment", type=Path, required=True)
            sub.add_argument("--image-inventory", type=Path, required=True)
            sub.add_argument("--trust", type=Path, required=True)
            sub.add_argument("--proofs", type=Path, required=True)
        if name == "verify":
            add_custody_argument(sub)
    try:
        sys.stdout.buffer.write(check(parser.parse_args()))
    except (ValueError, OSError) as error:
        print("candidate check refused:", error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
