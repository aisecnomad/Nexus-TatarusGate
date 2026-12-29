"""Unit and adversarial tests for tools/traceability/release_image_signing.py."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import release_candidate as candidate  # noqa: E402
import release_distribution as dist  # noqa: E402
import release_gate as gate  # noqa: E402
import release_image_signing as img  # noqa: E402

COMMIT = "a" * 40
TAG = "v0.1.0"
TAG_OID = "b" * 40
REVIEW_SHA = "c" * 64
BASE_IMAGE = "gcr.io/distroless/cc-debian13:nonroot@sha256:" + "d" * 64


def _add_tar_bytes(archive: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = 0o644
    archive.addfile(info, io.BytesIO(data))


def _write_oci_archive(path: Path, payload: bytes) -> tuple[str, str]:
    layer_hex = hashlib.sha256(payload).hexdigest()
    config_bytes = json.dumps({"architecture": "amd64", "os": "linux"}, sort_keys=True).encode("utf-8")
    config_hex = hashlib.sha256(config_bytes).hexdigest()
    manifest_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": f"sha256:{config_hex}",
                "size": len(config_bytes),
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": f"sha256:{layer_hex}",
                    "size": len(payload),
                }
            ],
        },
        sort_keys=True,
    ).encode("utf-8")
    manifest_hex = hashlib.sha256(manifest_bytes).hexdigest()
    index_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": f"sha256:{manifest_hex}",
                    "size": len(manifest_bytes),
                }
            ],
        },
        sort_keys=True,
    ).encode("utf-8")
    layout_bytes = json.dumps({"imageLayoutVersion": "1.0.0"}).encode("utf-8")
    with tarfile.open(path, "w:") as archive:
        _add_tar_bytes(archive, "oci-layout", layout_bytes)
        _add_tar_bytes(archive, "index.json", index_bytes)
        _add_tar_bytes(archive, f"blobs/sha256/{manifest_hex}", manifest_bytes)
        _add_tar_bytes(archive, f"blobs/sha256/{config_hex}", config_bytes)
        _add_tar_bytes(archive, f"blobs/sha256/{layer_hex}", payload)
    return f"sha256:{manifest_hex}", f"sha256:{config_hex}"


def _write_container_sbom(path: Path, name: str, manifest_digest: str) -> None:
    mhex = manifest_digest[7:]
    app_ref = f"app:{name}@0.1.0"
    ctr_ref = f"container:{name}@{mhex[:12]}"
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "bom-ref": ctr_ref,
                "type": "container",
                "name": name,
                "version": "0.1.0",
                "hashes": [{"alg": "SHA-256", "content": mhex}],
                "properties": [{"name": "tatarusgate:base-image", "value": BASE_IMAGE}],
            }
        },
        "components": [
            {
                "bom-ref": app_ref,
                "type": "application",
                "name": name,
                "version": "0.1.0",
                "hashes": [{"alg": "SHA-256", "content": "e" * 64}],
            },
            {
                "bom-ref": "pkg:deb/debian/libc6@2.41-12?arch=amd64",
                "type": "library",
                "name": "libc6",
                "version": "2.41-12",
                "purl": "pkg:deb/debian/libc6@2.41-12?arch=amd64",
            },
            {
                "bom-ref": "pkg:deb/debian/libgcc-s1@14.2.0?arch=amd64",
                "type": "library",
                "name": "libgcc-s1",
                "version": "14.2.0",
                "purl": "pkg:deb/debian/libgcc-s1@14.2.0?arch=amd64",
            },
        ],
        "dependencies": [
            {
                "ref": ctr_ref,
                "dependsOn": [
                    app_ref,
                    "pkg:deb/debian/libc6@2.41-12?arch=amd64",
                    "pkg:deb/debian/libgcc-s1@14.2.0?arch=amd64",
                ],
            }
        ],
    }
    path.write_text(json.dumps(bom, sort_keys=True), encoding="utf-8")


def _write_bundle(path: Path) -> None:
    path.write_text(
        json.dumps({"mediaType": gate.BUNDLE_TYPE, "messageSignature": {"signature": "AAAA"}}),
        encoding="utf-8",
    )


class ReleaseImageSigningTests(unittest.TestCase):
    def _stage_fixture(self, root: Path, services: tuple[str, ...] = ("tatarusctl",)) -> tuple[Path, Path, Path]:
        images = root / "images"
        sigs = root / "sigs"
        trust = root / "trust"
        images.mkdir()
        sigs.mkdir()
        trust.mkdir()
        (trust / "trusted_root.json").write_text('{"mediaType":"root"}\n', encoding="utf-8")
        (trust / "cosign-linux-amd64").write_bytes(b"fake-cosign")
        for svc in services:
            mdigest, _ = _write_oci_archive(images / f"{svc}.oci.tar", f"layer-{svc}".encode())
            _write_container_sbom(images / f"{svc}.cdx.json", svc, mdigest)
            for suffix in (".oci.tar.sigstore.json", ".oci.manifest.json.sigstore.json", ".cdx.json.sigstore.json"):
                _write_bundle(sigs / f"{svc}{suffix}")
        return images, sigs, trust

    def test_inspect_oci_rejects_tampered_layer_or_path_traversal(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "good.oci.tar"
            mdigest, cdigest = _write_oci_archive(good, b"payload-bytes")
            info = img.inspect_oci_archive(good)
            self.assertEqual(info["manifest_digest"], mdigest)
            self.assertEqual(info["image_config_digest"], cdigest)

            # Tampered layer digest fails closed.
            bad = root / "bad.oci.tar"
            with tarfile.open(good, "r:") as src, tarfile.open(bad, "w:") as dst:
                for member in src.getmembers():
                    data = src.extractfile(member).read()
                    if member.name.startswith("blobs/sha256/") and data == b"payload-bytes":
                        data = b"tampered-byte"
                    _add_tar_bytes(dst, member.name, data)
            with self.assertRaisesRegex(ValueError, "layer blob digest mismatch"):
                img.inspect_oci_archive(bad)

            # Path traversal entry fails closed.
            traversal = root / "traversal.oci.tar"
            with tarfile.open(traversal, "w:") as dst:
                _add_tar_bytes(dst, "../escape", b"nope")
            with self.assertRaisesRegex(ValueError, "unsafe path"):
                img.inspect_oci_archive(traversal)

    def test_verify_signed_archives_and_multi_party_signatures(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            images, sigs, trust = self._stage_fixture(root)
            proofs = root / "proofs"
            proofs.mkdir()
            for role in ("builder", "maintainer-1", "maintainer-2"):
                key = root / f"{role}.key"
                subprocess.run(
                    ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                    check=True,
                )
                (trust / f"{role}.pub").write_bytes(Path(f"{key}.pub").read_bytes())

            calls: list[tuple[str, ...]] = []
            real_run = img.rebuild.run

            def fake_run(label, *cmd, **kwargs):
                if cmd and Path(str(cmd[0])).name == "cosign":
                    calls.append(tuple(str(c) for c in cmd))
                    return b""
                return real_run(label, *cmd, **kwargs)

            fake_cosign_sha = hashlib.sha256(b"fake-cosign").hexdigest()
            with (
                mock.patch.object(img.rebuild, "validate_source", return_value=TAG_OID),
                mock.patch.object(dist, "COSIGN_SHA256", fake_cosign_sha),
                mock.patch.object(img.rebuild, "run", side_effect=fake_run),
            ):
                unsigned_result = img.verify_signed_archives(
                    images,
                    sigs,
                    trust,
                    tag=TAG,
                    commit=COMMIT,
                    review_sha256=REVIEW_SHA,
                    services=("tatarusctl",),
                )
                self.assertEqual(unsigned_result["gate"], "signed-container-distribution-only")
                self.assertEqual(len(calls), 3)
                for call in calls:
                    self.assertIn("verify-blob", call)
                    self.assertIn("--certificate-github-workflow-trigger", call)
                    self.assertIn("push", call)

                record_bytes = candidate.encode(unsigned_result["distribution"])
                rec_file = root / "distribution.json"
                rec_file.write_bytes(record_bytes)
                for role in ("builder", "maintainer-1", "maintainer-2"):
                    subprocess.run(
                        [
                            "ssh-keygen",
                            "-q",
                            "-Y",
                            "sign",
                            "-n",
                            img.IMAGE_REVIEW_NAMESPACE,
                            "-f",
                            str(root / f"{role}.key"),
                            str(rec_file),
                        ],
                        check=True,
                    )
                    (proofs / f"{role}.sig").write_bytes(Path(f"{rec_file}.sig").read_bytes())
                    Path(f"{rec_file}.sig").unlink()

                verified = img.verify_signed_archives(
                    images,
                    sigs,
                    trust,
                    tag=TAG,
                    commit=COMMIT,
                    review_sha256=REVIEW_SHA,
                    proofs=proofs,
                    services=("tatarusctl",),
                )
                self.assertTrue(verified["multi_party_verified"])
                self.assertEqual(verified["record_sha256"], unsigned_result["record_sha256"])

                # Reusing one maintainer key as builder must be refused.
                (trust / "maintainer-2.pub").write_bytes((trust / "maintainer-1.pub").read_bytes())
                (proofs / "maintainer-2.sig").write_bytes((proofs / "maintainer-1.sig").read_bytes())
                with self.assertRaisesRegex(ValueError, "distinct"):
                    img.verify_signed_archives(
                        images,
                        sigs,
                        trust,
                        tag=TAG,
                        commit=COMMIT,
                        review_sha256=REVIEW_SHA,
                        proofs=proofs,
                        services=("tatarusctl",),
                    )

    def test_verify_registry_requires_digest_pin_and_checks_attestation(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, _, trust = self._stage_fixture(root)
            fake_cosign_sha = hashlib.sha256(b"fake-cosign").hexdigest()
            calls: list[tuple[str, ...]] = []

            def fake_run(label, *cmd, workspace=None):
                calls.append(tuple(str(c) for c in cmd))
                return b""

            with (
                mock.patch.object(img.rebuild, "validate_source", return_value=TAG_OID),
                mock.patch.object(dist, "COSIGN_SHA256", fake_cosign_sha),
                mock.patch.object(img.rebuild, "run", side_effect=fake_run),
            ):
                with self.assertRaisesRegex(ValueError, "digest-pinned"):
                    img.verify_registry_image(
                        "ghcr.io/aisecnomad/tatarusctl:v0.1.0",
                        trust,
                        tag=TAG,
                        commit=COMMIT,
                    )
                res = img.verify_registry_image(
                    "ghcr.io/aisecnomad/tatarusctl@sha256:" + "f" * 64,
                    trust,
                    tag=TAG,
                    commit=COMMIT,
                )
                self.assertEqual(res["gate"], "signed-registry-image-only")
                self.assertTrue(res["sbom_attestation_verified"])
                self.assertEqual(len(calls), 2)
                self.assertIn("verify", calls[0])
                self.assertIn("verify-attestation", calls[1])
                self.assertIn("cyclonedx", calls[1])


if __name__ == "__main__":
    unittest.main()
