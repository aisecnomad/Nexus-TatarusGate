"""Keyless Sigstore container image signing request and verification for Release 1a.

Covers exactly the OCI archive, manifest and container CycloneDX SBOM blob
signatures emitted by the protected workflow. Nothing publishes an image.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
for folder in (HERE, HERE.parent / "ci"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
import package_candidate as package  # noqa: E402
import release_signing as signing  # noqa: E402
import cyclonedx_validate  # noqa: E402
import release_candidate as candidate  # noqa: E402
import release_distribution as dist  # noqa: E402
import release_gate as gate  # noqa: E402
import release_rebuild as rebuild  # noqa: E402

IMAGE_REQUEST_NAMESPACE = "container-signing-request-v1@tatarusgate"
IMAGE_REVIEW_NAMESPACE = "container-distribution-review-v1@tatarusgate"
CONTAINER_WORKFLOW_ENTRY = ".github/workflows/container-signing.yml"
MAX_ARCHIVE_BYTES = 1 << 30
REQUEST = "container-request.json"
INPUTS = {REQUEST: 32 << 10, **{role + ".sig": 4096 for role in signing.REVIEWERS}}
IMAGE_FILES = {name + suffix: limit for name in candidate.BINARIES
               for suffix, limit in ((".oci.tar", MAX_ARCHIVE_BYTES), (".cdx.json", 32 << 20))}
BUNDLES = {name + suffix + ".sigstore.json" for name in candidate.BINARIES
           for suffix in (".oci.tar", ".oci.manifest.json", ".cdx.json")}


def snapshot_images(source: Path, target: Path) -> None:
    signing.exact(source, set(IMAGE_FILES))
    target.mkdir(mode=0o700)
    for name, limit in IMAGE_FILES.items():
        rebuild.snapshot(source / name, target / name, limit)


def _prepare_cosign(trust: Path, root: Path) -> Path:
    cosign = root / "cosign"
    rebuild.snapshot(trust / "cosign-linux-amd64", cosign, 512 << 20)
    if gate.sha256_file(cosign) != dist.COSIGN_SHA256:
        raise ValueError("unrecognised Cosign executable")
    cosign.chmod(0o500)
    rebuild.snapshot(trust / "trusted_root.json", root / "trusted_root.json", 4 << 20)
    return cosign


def _verify_blob_signature(
    cosign: Path,
    root: Path,
    blob: Path,
    bundle: Path,
    *,
    repository: str,
    repository_id: str,
    owner_id: str,
    tag: str,
    commit: str,
) -> None:
    data = dist.load_object(bundle, gate.MAX_ENVELOPE_BYTES)
    gate.verify_sigstore_blob_bundle(
        data,
        repository_id=repository_id,
        owner_id=owner_id,
    )
    ref = "refs/tags/" + tag
    identity = f"https://github.com/{repository}/{CONTAINER_WORKFLOW_ENTRY}@{ref}"
    rebuild.run(
        f"Sigstore blob verification for {blob.name}",
        cosign,
        "verify-blob",
        "--trusted-root",
        root / "trusted_root.json",
        "--bundle",
        bundle,
        "--certificate-identity",
        identity,
        "--certificate-oidc-issuer",
        dist.ISSUER,
        "--certificate-github-workflow-sha",
        commit,
        "--certificate-github-workflow-ref",
        ref,
        "--certificate-github-workflow-repository",
        repository,
        "--certificate-github-workflow-trigger",
        "push",
        blob,
        workspace=root,
    )


def image_request(
    images: Path, *, tag: str, commit: str, review_sha256: str, trust: Path,
    manifests: Path, reviewed: Path | None = None,
) -> dict:
    """Reconstruct the request from private copies. Signing also requires reviewed service bytes."""
    if not isinstance(review_sha256, str) or not gate.SHA256_RE.fullmatch(review_sha256):
        raise ValueError("review_sha256 must be 64 lowercase hex characters")
    lock = gate.read_lock(rebuild.HERE / "release.lock")
    tag_oid = rebuild.validate_source(lock, tag, commit)
    if rebuild.run("tag object", "git", "cat-file", "-t", tag_oid) != b"tag\n":
        raise ValueError("expected an annotated release tag")
    trusted_root_sha256 = candidate.digest(trust / "trusted_root.json", 4 << 20)
    manifests.mkdir(mode=0o700)
    entries = {}
    base = package.runtime_policy()["image"]
    for name in candidate.BINARIES:
        payload = None
        if reviewed is not None:
            binary = (reviewed / "binaries" / name).read_bytes()
            inventory = (reviewed / "inventories" / f"{name}.cdx.json").read_bytes()
            payload = {f"usr/local/bin/{name}": (binary, 0o555),
                       f"usr/share/tatarusgate/{name}.cdx.json": (inventory, 0o444)}
        archive = images / f"{name}.oci.tar"
        info = package.inspect_oci(archive, name, commit, payload)
        (manifests / f"{name}.oci.manifest.json").write_bytes(info["manifest_bytes"])
        bom, sbom_sha256 = cyclonedx_validate.load_sbom(images / f"{name}.cdx.json")
        cyclonedx_validate.validate_bom(
            bom, mode="container", expected_name=name, expected_sha256=info["manifest_digest"][7:],
        )
        if reviewed is not None:
            package.check_image_inventory(bom, package.json_object(inventory), base)
        elif not any(p["name"] == "tatarusgate:base-image" and p["value"] == base
                     for p in bom["metadata"]["component"]["properties"]):
            raise ValueError("container base image differs from the pinned runtime")
        entries[name] = {
            "archive_sha256": gate.sha256_file(archive),
            "manifest_digest": info["manifest_digest"],
            "image_config_digest": info["image_config_digest"],
            "sbom_sha256": sbom_sha256,
        }
    return {
        "schema": IMAGE_REQUEST_NAMESPACE,
        "repository": lock["RELEASE_SOURCE_REPOSITORY"],
        "repository_id": lock["RELEASE_SOURCE_REPOSITORY_ID"],
        "owner_id": lock["RELEASE_SOURCE_OWNER_ID"],
        "tag": tag, "tag_oid": tag_oid, "commit": commit,
        "review_sha256": review_sha256,
        "trusted_root_sha256": trusted_root_sha256,
        "images": entries,
    }


def approved_request(path: Path, digest: str, request: dict) -> bytes:
    record = candidate.encode(request)
    if hashlib.sha256(record).hexdigest() != digest or path.read_bytes() != record:
        raise ValueError("container request differs from the protected approval")
    return record


def prepare_package(args: argparse.Namespace) -> None:
    """Stage an unsigned engineering candidate with the exact independently approved inventories."""
    args.output.mkdir(mode=0o700)
    with TemporaryDirectory(dir=args.output) as directory:
        private = Path(directory)
        staged = private / "candidate"
        record = package.snapshot_candidate(args.candidate, staged)
        if record["build"]["commit"] != args.commit:
            raise ValueError("candidate commit differs from the release")
        services = private / "services"
        signing.authorize_services(argparse.Namespace(
            tag=args.tag, commit=args.commit, input_commit=args.input_commit,
            request_sha256=args.service_request_sha256, binaries=staged / "binaries",
            trust=args.trust, output=services, custody=args.custody,
        ))
        reviewed = services / "reviewed"
        for name in candidate.BINARIES:
            source = reviewed / "inventories" / f"{name}.cdx.json"
            bom, digest = cyclonedx_validate.load_sbom(source)
            cyclonedx_validate.validate_bom(
                bom, mode="service", expected_name=name, expected_sha256=record["build"]["sha256"][name],
            )
            source.replace(staged / "attachments" / source.name)
            record["unsigned_sbom_sha256"][name] = digest
        (staged / "build.json").write_bytes(candidate.encode(record))
        staged.rename(args.output / "candidate")


def _snapshot_trust_keys(source: Path, dest: Path) -> None:
    dest.mkdir(mode=0o700)
    for role in ("builder", *signing.REVIEWERS):
        rebuild.snapshot(source / f"{role}.pub", dest / f"{role}.pub", 4096)


def authorize(args: argparse.Namespace) -> None:
    """Stage only images containing independently rebuilt and production-reviewed services."""
    lock = gate.read_lock(rebuild.HERE / "release.lock")
    signing.check_protected_push(lock, args.tag, args.commit, CONTAINER_WORKFLOW_ENTRY)
    args.output.mkdir(mode=0o700)
    with TemporaryDirectory(dir=args.output) as directory:
        private = Path(directory)
        # Snapshot the three role public keys once so every role check in this
        # authorization observes the exact same immutable trust material.
        trust = private / "trust"
        _snapshot_trust_keys(args.trust, trust)
        # This runs the same service gate, including the annotated tag, builder signature,
        # exact public inventories and two independent maintainer approvals.
        services = private / "services"
        signing.authorize_services(argparse.Namespace(
            tag=args.tag, commit=args.commit, input_commit=args.input_commit,
            request_sha256=args.service_request_sha256, binaries=args.binaries,
            trust=trust, output=services, custody=args.custody,
        ))
        reviewed = services / "reviewed"
        service_request = dist.load_object(reviewed / "request.json")
        approvals = private / "approvals"
        approvals.mkdir()
        signing.read_approved_tree(args.input_commit, args.tag, approvals, "container-release-requests", INPUTS)
        staged = private / "staged"
        staged.mkdir()
        snapshot_images(args.images, staged / "images")
        request = image_request(
            staged / "images", tag=args.tag, commit=args.commit,
            review_sha256=service_request["review_sha256"], trust=reviewed,
            manifests=staged / "manifests", reviewed=reviewed,
        )
        record = approved_request(approvals / REQUEST, args.request_sha256, request)
        reviewer_keys = set()
        for role in signing.REVIEWERS:
            key = candidate.verify_role(role, trust, approvals, record, IMAGE_REQUEST_NAMESPACE,
                                         hardware=args.custody == "hardware")
            if key in reviewer_keys:
                raise ValueError("container signing reviewers must be distinct")
            reviewer_keys.add(key)
        (approvals / REQUEST).rename(staged / REQUEST)
        (reviewed / "trusted_root.json").rename(staged / "trusted_root.json")
        staged.rename(args.output / "reviewed")


def verify_signed_archives(
    images_dir: Path, signatures_dir: Path, trust: Path, *, tag: str, commit: str,
    approved: Path, request_sha256: str, proofs: Path | None = None,
    hardware: bool = False,
) -> dict:
    """Verify the protected request, OCI graph, inventories and all fifteen signatures."""
    signing.exact(signatures_dir, BUNDLES)
    bundle_hashes = {}
    with TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        rebuild.snapshot(approved, root / REQUEST, INPUTS[REQUEST])
        if gate.sha256_file(root / REQUEST) != request_sha256:
            raise ValueError("unexpected container request digest")
        original = dist.load_object(root / REQUEST)
        cosign = _prepare_cosign(trust, root)
        snapshot_images(images_dir, root / "images")
        request = image_request(
            root / "images", tag=tag, commit=commit, review_sha256=original["review_sha256"],
            trust=root, manifests=root / "manifests",
        )
        approved_request(root / REQUEST, request_sha256, request)
        for name in candidate.BINARIES:
            for blob in (root / "images" / f"{name}.oci.tar",
                         root / "manifests" / f"{name}.oci.manifest.json",
                         root / "images" / f"{name}.cdx.json"):
                bundle = root / (blob.name + ".sigstore.json")
                rebuild.snapshot(signatures_dir / bundle.name, bundle, gate.MAX_ENVELOPE_BYTES)
                bundle_hashes[bundle.name] = gate.sha256_file(bundle)
                _verify_blob_signature(
                    cosign, root, blob, bundle,
                    repository=request["repository"],
                    repository_id=request["repository_id"],
                    owner_id=request["owner_id"],
                    tag=tag, commit=commit,
                )

    record_obj = {
        "schema": IMAGE_REVIEW_NAMESPACE,
        "request": request,
        "signatures_sha256": bundle_hashes,
    }
    record = candidate.encode(record_obj)
    if proofs is not None:
        keys: set[bytes] = set()
        for role in ("builder", "maintainer-1", "maintainer-2"):
            key = candidate.verify_role(role, trust, proofs, record, IMAGE_REVIEW_NAMESPACE,
                                        hardware=role != "builder" and hardware)
            if key in keys:
                raise ValueError("builder and maintainer keys must all be distinct")
            keys.add(key)

    return {
        "gate": "signed-container-distribution-only" if proofs is not None else "awaiting-distribution-review",
        "record_sha256": hashlib.sha256(record).hexdigest(),
        "custody": "hardware" if hardware else "rehearsal",
        "multi_party_verified": proofs is not None,
        "distribution": record_obj,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)

    p_req = sub.add_parser("request")
    p_req.add_argument("--images", type=Path, required=True)
    p_req.add_argument("--trust", type=Path, required=True)
    p_req.add_argument("--tag", required=True)
    p_req.add_argument("--commit", required=True)
    p_req.add_argument("--review-sha256", required=True)

    prepare = sub.add_parser("prepare-package")
    for field in ("candidate", "trust", "output"):
        prepare.add_argument("--" + field, type=Path, required=True)
    for field in ("tag", "commit", "input-commit", "service-request-sha256"):
        prepare.add_argument("--" + field, required=True)
    prepare.add_argument("--custody", choices=("rehearsal", "hardware"), default="rehearsal")

    authorize_cmd = sub.add_parser("authorize")
    for field in ("images", "binaries", "trust", "output"):
        authorize_cmd.add_argument("--" + field, type=Path, required=True)
    for field in ("tag", "commit", "input-commit", "service-request-sha256", "request-sha256"):
        authorize_cmd.add_argument("--" + field, required=True)
    # Release authorization: `hardware` refuses a reviewer key that is not
    # held by a FIDO2 authenticator; the default `rehearsal` accepts the
    # file-backed keys the offline drills use.
    authorize_cmd.add_argument("--custody", choices=("rehearsal", "hardware"),
                               default="rehearsal")

    p_arch = sub.add_parser("verify-archive")
    p_arch.add_argument("--images", type=Path, required=True)
    p_arch.add_argument("--signatures", type=Path, required=True)
    p_arch.add_argument("--trust", type=Path, required=True)
    p_arch.add_argument("--tag", required=True)
    p_arch.add_argument("--commit", required=True)
    p_arch.add_argument("--request", type=Path, required=True)
    p_arch.add_argument("--request-sha256", required=True)
    p_arch.add_argument("--proofs", type=Path)
    p_arch.add_argument("--custody", choices=("rehearsal", "hardware"), default="rehearsal")

    args = parser.parse_args(argv)
    try:
        if args.action == "request":
            with TemporaryDirectory() as directory:
                root = Path(directory)
                snapshot_images(args.images, root / "images")
                out = image_request(root / "images", tag=args.tag, commit=args.commit,
                                    review_sha256=args.review_sha256, trust=args.trust,
                                    manifests=root / "manifests")
            sys.stdout.buffer.write(candidate.encode(out))
        elif args.action == "prepare-package":
            prepare_package(args)
        elif args.action == "authorize":
            authorize(args)
        elif args.action == "verify-archive":
            out = verify_signed_archives(
                args.images,
                args.signatures,
                args.trust,
                tag=args.tag,
                commit=args.commit,
                approved=args.request, request_sha256=args.request_sha256,
                proofs=args.proofs, hardware=args.custody == "hardware",
            )
            sys.stdout.buffer.write(candidate.encode(out))
    except (OSError, ValueError, tarfile.TarError, KeyError, TypeError, RecursionError, EOFError) as error:
        print(f"container distribution refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
