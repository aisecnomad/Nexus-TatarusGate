"""Verify the signed Release 1a service distribution without publishing it."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
for folder in (HERE, HERE.parent / "ci"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
import release_candidate as candidate  # noqa: E402
import acceptance  # noqa: E402
import cyclonedx_validate  # noqa: E402
import release_gate as gate  # noqa: E402
import release_rebuild as rebuild  # noqa: E402

NAMESPACE = "distribution-review-v1@tatarusgate"
# Linux amd64 release asset digest from github.com/sigstore/cosign/releases/tag/v3.1.6.
COSIGN_SHA256 = "318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6"
ISSUER = "https://token.actions.githubusercontent.com"
FILES = {name + suffix for name in candidate.BINARIES for suffix in (
    ".sigstore.json", ".intoto.jsonl", ".cdx.json", ".cdx.json.sigstore.json",
)}


def load_object(path: Path, limit: int = cyclonedx_validate.MAX_SBOM_BYTES) -> dict:
    def invalid(_):
        raise ValueError("invalid JSON number")

    raw, _ = cyclonedx_validate.read_bounded_regular(path, limit)
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=acceptance.unique,
                           parse_constant=invalid)
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise ValueError(f"invalid JSON in {path.name}") from error
    if not isinstance(value, dict):
        raise ValueError(f"expected an object in {path.name}")
    return value


def check_sbom(path: Path, name: str, digest: str, *, cargo_lock: Path | None = None) -> None:
    """Verify the signed CycloneDX service inventory structurally and against its subject digest."""
    bom, _ = cyclonedx_validate.load_sbom(path)
    try:
        cyclonedx_validate.validate_bom(
            bom,
            mode="service",
            expected_name=name,
            expected_sha256=digest,
            cargo_lock=cargo_lock,
        )
    except ValueError as error:
        if "subject SHA-256" in str(error):
            raise ValueError(f"SBOM does not uniquely identify the reviewed bytes of {name}") from error
        raise ValueError(f"SBOM validation failed for {name}: {error}") from error


def prepare_tools(trust: Path, root: Path) -> None:
    cosign = root / "cosign"
    rebuild.snapshot(trust / "cosign-linux-amd64", cosign, 512 << 20)
    if gate.sha256_file(cosign) != COSIGN_SHA256:
        raise ValueError("unrecognised Cosign executable")
    cosign.chmod(0o500)
    rebuild.snapshot(trust / "trusted_root.json", root / "trusted_root.json", 4 << 20)
    rebuild.run("pinned SLSA verifier installation", rebuild.HERE / "fetch_slsa_verifier.sh",
                root / "bin", workspace=root)


def verify_signature(root: Path, blob: Path, bundle: Path, build: dict, lock: dict) -> None:
    data = load_object(bundle, gate.MAX_ENVELOPE_BYTES)
    gate.verify_sigstore_blob_bundle(
        data,
        repository_id=lock["RELEASE_SOURCE_REPOSITORY_ID"],
        owner_id=lock["RELEASE_SOURCE_OWNER_ID"],
    )
    ref = "refs/tags/" + build["tag"]
    identity = f"https://github.com/{build['repository']}/{lock['RELEASE_ENTRY_POINT']}@{ref}"
    rebuild.run(
        f"Sigstore verification for {blob.name}", root / "cosign", "verify-blob",
        "--trusted-root", root / "trusted_root.json", "--bundle", bundle,
        "--certificate-identity", identity, "--certificate-oidc-issuer", ISSUER,
        "--certificate-github-workflow-sha", build["commit"],
        "--certificate-github-workflow-ref", ref,
        "--certificate-github-workflow-repository", build["repository"],
        "--certificate-github-workflow-trigger", "push", blob, workspace=root,
    )


def verify_provenance(root: Path, blob: Path, proof: Path, build: dict, lock: dict) -> None:
    refusals = []
    statement = gate.decode_envelope(proof.read_bytes(), refusals)
    if statement is None or refusals:
        raise ValueError(f"invalid provenance envelope for {blob.name}")
    # Change only the expected subject, selected from the fixed service set.
    errors, _ = gate.check_statement(
        statement, {**lock, "RELEASE_SUBJECT_NAME": blob.name}, build["tag"],
        build["sha256"][blob.name], expected_commit=build["commit"],
    )
    if errors:
        raise ValueError(f"provenance differs from release policy for {blob.name}")
    rebuild.run(
        f"SLSA verification for {blob.name}", root / "bin" / "slsa-verifier",
        "verify-artifact", blob, "--provenance-path", proof,
        "--source-uri", "github.com/" + build["repository"], "--source-tag", build["tag"],
        "--builder-id", lock["RELEASE_BUILDER_ID"], workspace=root,
    )


def evidence(args: argparse.Namespace, build: dict) -> dict:
    if args.attachments.is_symlink() or {p.name for p in args.attachments.iterdir()} != FILES:
        raise ValueError("expected exactly four attachments for each Release 1a service")
    lock = gate.read_lock(rebuild.HERE / "release.lock")
    hashes = {}
    with TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        prepare_tools(args.trust, root)
        for name in candidate.BINARIES:
            # Keep one binary at a time. All readers see the same private copies.
            with TemporaryDirectory(dir=root) as staged:
                blob = Path(staged) / name
                rebuild.snapshot(args.binaries / name, blob, 1 << 30)
                digest = gate.sha256_file(blob)
                if digest != build["sha256"][name]:
                    raise ValueError(f"{name} changed after review")

                def attachment(suffix: str, limit: int = gate.MAX_ENVELOPE_BYTES) -> Path:
                    path = Path(staged) / (name + suffix)
                    rebuild.snapshot(args.attachments / path.name, path, limit)
                    hashes[path.name] = gate.sha256_file(path)
                    return path

                verify_provenance(root, blob, attachment(".intoto.jsonl"), build, lock)
                verify_signature(root, blob, attachment(".sigstore.json"), build, lock)
                sbom = attachment(".cdx.json", 32 << 20)
                verify_signature(root, sbom, attachment(".cdx.json.sigstore.json"), build, lock)
                check_sbom(sbom, name, digest)
    return hashes


def check(args: argparse.Namespace) -> bytes:
    if args.action == "review":
        # Only the release reviewers have access to the private deployed reports.
        verified = candidate.verify_production(args)
        build = verified["build"]
        review_digest = verified["record_sha256"]
    else:
        review_digest = args.review_sha256
        if not gate.SHA256_RE.fullmatch(review_digest):
            raise ValueError("expected the approved candidate review SHA-256")
        # Keep private candidate reports out of the public package. The role
        # checks below require each of the three permitted signatures.
        for directory, allowed in (
            (args.proofs, {"builder.sig", "distribution"}),
            (args.proofs / "distribution", {"maintainer-1.sig", "maintainer-2.sig"}),
        ):
            if directory.is_symlink() or any(p.name not in allowed for p in directory.iterdir()):
                raise ValueError("unexpected contents in public proofs")
        build = candidate.inventory(args.binaries, args.tag, args.commit)
        builder = candidate.verify_role("builder", args.trust, args.proofs,
                                        candidate.encode(build), candidate.BUILD)

    record = candidate.encode({
        "schema": NAMESPACE, "build": build, "review_sha256": review_digest,
        "attachments_sha256": evidence(args, build),
    })
    if args.action == "review":
        return record
    keys = {builder}
    for role in ("maintainer-1", "maintainer-2"):
        key = candidate.verify_role(role, args.trust, args.proofs / "distribution", record,
                                    NAMESPACE, hardware=args.custody == "hardware")
        if key in keys:
            raise ValueError("builder and distribution reviewer keys must all be distinct")
        keys.add(key)
    return candidate.encode({
        "gate": "signed-binary-distribution-only", "record_sha256": hashlib.sha256(record).hexdigest(),
        "custody": args.custody, "distribution": json.loads(record),
    })


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("review", "verify"):
        sub = commands.add_parser(action)
        for field in ("binaries", "attachments", "trust", "proofs"):
            sub.add_argument("--" + field, type=Path, required=True)
        sub.add_argument("--tag", required=True)
        sub.add_argument("--commit", required=True)
        if action == "review":
            sub.add_argument("--deployment", type=Path, required=True)
            sub.add_argument("--image-inventory", type=Path, required=True)
            sub.add_argument("--environment", required=True)
        else:
            sub.add_argument("--review-sha256", required=True)
            # Customer-side verification: `hardware` refuses a reviewer key
            # that is not held by a FIDO2 authenticator, matching the
            # maintainer-side `authorize --custody hardware`. The default
            # `rehearsal` accepts the file-backed keys the offline drills use
            # and says so in the `custody` field of the returned record.
            sub.add_argument("--custody", choices=("rehearsal", "hardware"),
                             default="rehearsal")
    try:
        sys.stdout.buffer.write(check(parser.parse_args()))
    except (OSError, ValueError) as error:
        print("distribution refused:", error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
