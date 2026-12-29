"""Keyless Sigstore container image signing request and verification for Release 1a.

Covers both offline OCI image archives (.oci.tar + manifest + container CycloneDX
SBOM) and digest-pinned registry references (repo@sha256:<digest>) without
publishing images or creating GitHub releases.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
for folder in (HERE, HERE.parent / "ci"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
import cyclonedx_validate  # noqa: E402
import release_candidate as candidate  # noqa: E402
import release_distribution as dist  # noqa: E402
import release_gate as gate  # noqa: E402
import release_rebuild as rebuild  # noqa: E402

IMAGE_REQUEST_NAMESPACE = "container-signing-request-v1@tatarusgate"
IMAGE_REVIEW_NAMESPACE = "container-distribution-review-v1@tatarusgate"
CONTAINER_WORKFLOW_ENTRY = ".github/workflows/container-signing.yml"
DIGEST_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$")
SHA256_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
MAX_ARCHIVE_BYTES = 1 << 30
MAX_MANIFEST_BYTES = 1 << 20


def _read_tar_member(archive: tarfile.TarFile, name: str, limit: int) -> bytes:
    member = archive.getmember(name)
    if not member.isfile() or member.issym() or member.islnk():
        raise ValueError(f"OCI archive member {name!r} is not a regular file")
    if member.size < 0 or member.size > limit:
        raise ValueError(f"OCI archive member {name!r} exceeds {limit} bytes")
    extracted = archive.extractfile(member)
    if extracted is None:
        raise ValueError(f"unable to read OCI archive member {name!r}")
    data = extracted.read(limit + 1)
    if len(data) != member.size or len(data) > limit:
        raise ValueError(f"OCI archive member {name!r} length mismatch")
    return data


def inspect_oci_archive(path: Path) -> dict:
    """Verify full OCI archive layout and return manifest/config/archive digests."""
    with TemporaryDirectory() as tmp:
        staged = Path(tmp) / "image.oci.tar"
        rebuild.snapshot(path, staged, MAX_ARCHIVE_BYTES)
        archive_sha256 = gate.sha256_file(staged)
        with tarfile.open(staged, "r:") as archive:
            names: set[str] = set()
            for member in archive.getmembers():
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise ValueError(f"unsafe path in OCI archive: {member.name!r}")
                if member.issym() or member.islnk():
                    raise ValueError(f"link member refused in OCI archive: {member.name!r}")
                names.add(member.name.lstrip("./"))
            if "oci-layout" not in names or "index.json" not in names:
                raise ValueError("OCI archive missing oci-layout or index.json")

            def member_name(rel: str) -> str:
                return rel if rel in {m.name for m in archive.getmembers()} else "./" + rel

            layout = json.loads(_read_tar_member(archive, member_name("oci-layout"), 4096).decode("utf-8"))
            if not isinstance(layout, dict) or layout.get("imageLayoutVersion") != "1.0.0":
                raise ValueError("unsupported oci-layout version")

            index = json.loads(_read_tar_member(archive, member_name("index.json"), MAX_MANIFEST_BYTES).decode("utf-8"))
            manifests = index.get("manifests") if isinstance(index, dict) else None
            if not isinstance(manifests, list) or len(manifests) != 1:
                raise ValueError("expected exactly one manifest descriptor in index.json")
            desc = manifests[0]
            manifest_digest = desc.get("digest") if isinstance(desc, dict) else None
            if not isinstance(manifest_digest, str) or not SHA256_PREFIX_RE.fullmatch(manifest_digest):
                raise ValueError("invalid OCI manifest digest")
            manifest_hex = manifest_digest[7:]
            manifest_bytes = _read_tar_member(archive, member_name(f"blobs/sha256/{manifest_hex}"), MAX_MANIFEST_BYTES)
            if hashlib.sha256(manifest_bytes).hexdigest() != manifest_hex:
                raise ValueError("OCI manifest blob digest mismatch")
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError("invalid OCI manifest JSON")

            config_desc = manifest.get("config")
            config_digest = config_desc.get("digest") if isinstance(config_desc, dict) else None
            if not isinstance(config_digest, str) or not SHA256_PREFIX_RE.fullmatch(config_digest):
                raise ValueError("invalid OCI config digest")
            config_hex = config_digest[7:]
            config_bytes = _read_tar_member(archive, member_name(f"blobs/sha256/{config_hex}"), MAX_MANIFEST_BYTES)
            if hashlib.sha256(config_bytes).hexdigest() != config_hex:
                raise ValueError("OCI config blob digest mismatch")

            layers = manifest.get("layers")
            if not isinstance(layers, list) or not layers:
                raise ValueError("OCI manifest has no layers")
            for layer in layers:
                ldigest = layer.get("digest") if isinstance(layer, dict) else None
                if not isinstance(ldigest, str) or not SHA256_PREFIX_RE.fullmatch(ldigest):
                    raise ValueError("invalid OCI layer digest")
                lhex = ldigest[7:]
                lbytes = _read_tar_member(archive, member_name(f"blobs/sha256/{lhex}"), MAX_ARCHIVE_BYTES)
                if hashlib.sha256(lbytes).hexdigest() != lhex:
                    raise ValueError(f"OCI layer blob digest mismatch for {ldigest}")

    return {
        "archive_sha256": archive_sha256,
        "manifest_digest": manifest_digest,
        "image_config_digest": config_digest,
        "manifest_bytes": manifest_bytes,
    }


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
    tag: str,
    commit: str,
    workflow_entry: str,
) -> None:
    data = dist.load_object(bundle)
    if (
        data.get("mediaType") != gate.BUNDLE_TYPE
        or "dsseEnvelope" in data
        or not isinstance(data.get("messageSignature"), dict)
    ):
        raise ValueError(f"expected a Sigstore v0.3 blob signature for {blob.name}")
    ref = "refs/tags/" + tag
    identity = f"https://github.com/{repository}/{workflow_entry}@{ref}"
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


def build_image_request(
    images_dir: Path,
    *,
    tag: str,
    commit: str,
    review_sha256: str,
    trust: Path,
    services: tuple[str, ...] = candidate.BINARIES,
) -> dict:
    """Build canonical container-signing-request-v1@tatarusgate after validating every OCI archive and SBOM."""
    if not gate.SHA256_RE.fullmatch(review_sha256):
        raise ValueError("review_sha256 must be 64 lowercase hex characters")
    lock = gate.read_lock(rebuild.HERE / "release.lock")
    tag_oid = rebuild.validate_source(lock, tag, commit)
    trusted_root_sha256 = candidate.digest(trust / "trusted_root.json", 4 << 20)
    if images_dir.is_symlink() or not images_dir.is_dir():
        raise ValueError("images directory must be a real directory")
    expected_files = {
        name + suffix for name in services for suffix in (".oci.tar", ".cdx.json")
    }
    actual_files = {p.name for p in images_dir.iterdir()}
    if not expected_files <= actual_files:
        missing = sorted(expected_files - actual_files)
        raise ValueError(f"missing required OCI archives or container SBOMs: {', '.join(missing)}")

    entries: dict[str, dict[str, str]] = {}
    for name in services:
        info = inspect_oci_archive(images_dir / f"{name}.oci.tar")
        sbom_path = images_dir / f"{name}.cdx.json"
        bom, sbom_sha256 = cyclonedx_validate.load_sbom(sbom_path)
        cyclonedx_validate.validate_bom(
            bom,
            mode="container",
            expected_name=name,
            expected_sha256=info["manifest_digest"][7:],
        )
        entries[name] = {
            "archive_sha256": info["archive_sha256"],
            "manifest_digest": info["manifest_digest"],
            "image_config_digest": info["image_config_digest"],
            "sbom_sha256": sbom_sha256,
        }
    return {
        "schema": IMAGE_REQUEST_NAMESPACE,
        "repository": lock["RELEASE_SOURCE_REPOSITORY"],
        "repository_id": lock["RELEASE_SOURCE_REPOSITORY_ID"],
        "owner_id": lock["RELEASE_SOURCE_OWNER_ID"],
        "tag": tag,
        "tag_oid": tag_oid,
        "commit": commit,
        "review_sha256": review_sha256,
        "trusted_root_sha256": trusted_root_sha256,
        "images": entries,
    }


def verify_signed_archives(
    images_dir: Path,
    signatures_dir: Path,
    trust: Path,
    *,
    tag: str,
    commit: str,
    review_sha256: str,
    proofs: Path | None = None,
    services: tuple[str, ...] = candidate.BINARIES,
    workflow_entry: str = CONTAINER_WORKFLOW_ENTRY,
) -> dict:
    """Verify OCI archives, container CycloneDX SBOMs, keyless Cosign bundles, and optional multi-party endorsements."""
    request = build_image_request(
        images_dir,
        tag=tag,
        commit=commit,
        review_sha256=review_sha256,
        trust=trust,
        services=services,
    )
    if signatures_dir.is_symlink() or not signatures_dir.is_dir():
        raise ValueError("signatures directory must be a real directory")

    bundle_hashes: dict[str, str] = {}
    with TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        cosign = _prepare_cosign(trust, root)
        for name in services:
            with TemporaryDirectory(dir=root) as staged_dir:
                staged = Path(staged_dir)
                oci_blob = staged / f"{name}.oci.tar"
                rebuild.snapshot(images_dir / f"{name}.oci.tar", oci_blob, MAX_ARCHIVE_BYTES)
                info = inspect_oci_archive(oci_blob)
                if info["archive_sha256"] != request["images"][name]["archive_sha256"]:
                    raise ValueError(f"{name}.oci.tar changed during verification")

                manifest_blob = staged / f"{name}.oci.manifest.json"
                manifest_blob.write_bytes(info["manifest_bytes"])

                sbom_blob = staged / f"{name}.cdx.json"
                rebuild.snapshot(images_dir / f"{name}.cdx.json", sbom_blob, 32 << 20)
                if gate.sha256_file(sbom_blob) != request["images"][name]["sbom_sha256"]:
                    raise ValueError(f"{name}.cdx.json changed during verification")

                for blob, bundle_name in (
                    (oci_blob, f"{name}.oci.tar.sigstore.json"),
                    (manifest_blob, f"{name}.oci.manifest.json.sigstore.json"),
                    (sbom_blob, f"{name}.cdx.json.sigstore.json"),
                ):
                    bundle = staged / bundle_name
                    rebuild.snapshot(signatures_dir / bundle_name, bundle, gate.MAX_ENVELOPE_BYTES)
                    bundle_hashes[bundle_name] = gate.sha256_file(bundle)
                    _verify_blob_signature(
                        cosign,
                        root,
                        blob,
                        bundle,
                        repository=request["repository"],
                        tag=tag,
                        commit=commit,
                        workflow_entry=workflow_entry,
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
            key = candidate.verify_role(role, trust, proofs, record, IMAGE_REVIEW_NAMESPACE)
            if key in keys:
                raise ValueError("builder and maintainer keys must all be distinct")
            keys.add(key)

    return {
        "gate": "signed-container-distribution-only",
        "record_sha256": hashlib.sha256(record).hexdigest(),
        "multi_party_verified": proofs is not None,
        "distribution": record_obj,
    }


def verify_registry_image(
    image_ref: str,
    trust: Path,
    *,
    tag: str,
    commit: str,
    workflow_entry: str = CONTAINER_WORKFLOW_ENTRY,
    verify_sbom_attestation: bool = True,
) -> dict:
    """Verify a digest-pinned registry image and optional CycloneDX attestation with Cosign v3."""
    if not DIGEST_REF_RE.fullmatch(image_ref):
        raise ValueError("registry reference must be digest-pinned (repository@sha256:<64-hex>)")
    lock = gate.read_lock(rebuild.HERE / "release.lock")
    tag_oid = rebuild.validate_source(lock, tag, commit)
    repository = lock["RELEASE_SOURCE_REPOSITORY"]
    ref = "refs/tags/" + tag
    identity = f"https://github.com/{repository}/{workflow_entry}@{ref}"
    with TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        cosign = _prepare_cosign(trust, root)
        common_flags = [
            "--trusted-root",
            root / "trusted_root.json",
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
        ]
        rebuild.run(
            f"Cosign image verification for {image_ref}",
            cosign,
            "verify",
            *common_flags,
            image_ref,
            workspace=root,
        )
        if verify_sbom_attestation:
            rebuild.run(
                f"Cosign CycloneDX attestation verification for {image_ref}",
                cosign,
                "verify-attestation",
                "--type",
                "cyclonedx",
                *common_flags,
                image_ref,
                workspace=root,
            )
    return {
        "gate": "signed-registry-image-only",
        "image_ref": image_ref,
        "repository": repository,
        "tag": tag,
        "tag_oid": tag_oid,
        "commit": commit,
        "sbom_attestation_verified": verify_sbom_attestation,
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

    p_arch = sub.add_parser("verify-archive")
    p_arch.add_argument("--images", type=Path, required=True)
    p_arch.add_argument("--signatures", type=Path, required=True)
    p_arch.add_argument("--trust", type=Path, required=True)
    p_arch.add_argument("--tag", required=True)
    p_arch.add_argument("--commit", required=True)
    p_arch.add_argument("--review-sha256", required=True)
    p_arch.add_argument("--proofs", type=Path)

    p_reg = sub.add_parser("verify-registry")
    p_reg.add_argument("--image-ref", required=True)
    p_reg.add_argument("--trust", type=Path, required=True)
    p_reg.add_argument("--tag", required=True)
    p_reg.add_argument("--commit", required=True)
    p_reg.add_argument("--skip-sbom-attestation", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.action == "request":
            out = build_image_request(
                args.images,
                tag=args.tag,
                commit=args.commit,
                review_sha256=args.review_sha256,
                trust=args.trust,
            )
            sys.stdout.buffer.write(candidate.encode(out))
        elif args.action == "verify-archive":
            out = verify_signed_archives(
                args.images,
                args.signatures,
                args.trust,
                tag=args.tag,
                commit=args.commit,
                review_sha256=args.review_sha256,
                proofs=args.proofs,
            )
            sys.stdout.buffer.write(candidate.encode(out))
        else:
            out = verify_registry_image(
                args.image_ref,
                args.trust,
                tag=args.tag,
                commit=args.commit,
                verify_sbom_attestation=not args.skip_sbom_attestation,
            )
            sys.stdout.buffer.write(candidate.encode(out))
    except (OSError, ValueError, tarfile.TarError, KeyError) as error:
        print(f"container distribution refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
