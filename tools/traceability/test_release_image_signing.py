"""Exercise container approval with real Git, real local SSH signatures, and no OIDC."""

import argparse
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml

import release_image_signing as img
import test_release_signing as services
from test_cyclonedx_validate import sample_service_bom
from test_package_candidate import runtime_layer

package, candidate = img.package, img.candidate
JOBS = yaml.safe_load((img.HERE.parents[1] / img.CONTAINER_WORKFLOW_ENTRY).read_text())["jobs"]
SIGNER = JOBS["container-signatures"]["steps"][1]["run"].split("<<'PY'\n")[1].rsplit("\nPY", 1)[0]


def service_bom(name, binary):
    bom = sample_service_bom()
    app = bom["metadata"]["component"]
    app.update({"name": name, "bom-ref": f"app:{name}@0.1.0",
                "hashes": [{"alg": "SHA-256", "content": package.sha(binary)}]})
    bom["dependencies"][0]["ref"] = app["bom-ref"]
    return candidate.encode(bom)


def write_oci(images, name, commit, binary, inventory):
    epoch = 1700000000
    layer = package.tar_bytes({
        f"usr/local/bin/{name}": (binary, 0o555),
        f"usr/share/tatarusgate/{name}.cdx.json": (inventory.read_bytes(), 0o444),
    }, epoch)
    runtime = runtime_layer()
    config = {"architecture": "amd64", "os": "linux",
              "rootfs": {"type": "layers", "diff_ids": ["sha256:" + package.sha(b) for b in (runtime, layer)]},
              "config": {"User": "65532:65532", "Entrypoint": ["/usr/local/bin/" + name],
                         "Labels": {"org.opencontainers.image.revision": commit,
                                    "org.opencontainers.image.base.name": package.runtime_policy()["image"]}}}
    manifest = [{"Config": "config.json", "Layers": ["runtime.tar", "layer.tar"], "RepoTags": ["test:latest"]}]
    saved = images.parent / "docker.tar"
    saved.write_bytes(package.tar_bytes({
        "config.json": (candidate.encode(config), 0o644),
        "manifest.json": (json.dumps(manifest).encode(), 0o644),
        "layer.tar": (layer, 0o644), "runtime.tar": (runtime, 0o644),
    }, epoch))
    archive = images / f"{name}.oci.tar"
    digest = package.docker_to_oci(saved, archive, epoch)
    bom = package.image_sbom(inventory, name, digest, package.runtime_policy()["image"],
                             b"libc6\t2.41-12\tamd64\nlibgcc-s1\t14.2.0\tamd64\n")
    (images / f"{name}.cdx.json").write_bytes(candidate.encode(bom))
    return archive


class ContainerApproval(unittest.TestCase):
    def setUp(self):
        # Use the same independent rebuild, qualification record, and approved Git inputs as service signing.
        case = self.service = services.ServiceSigning()
        self.addCleanup(case.doCleanups)
        # An image holds programs with the header of a Linux amd64 executable.
        header = b"\x7fELF\x02\x01" + bytes(10) + b"\x03\x00\x3e\x00"
        with patch("test_qualify_1a.program", lambda name: header + name.encode()):
            case.setUp()
        args = case.args
        self.root = case.case.root
        self.images = self.root / "archives"
        self.images.mkdir()
        for name in candidate.BINARIES:
            binary = (args.binaries / name).read_bytes()
            inventory = args.inventories / f"{name}.cdx.json"
            inventory.write_bytes(service_bom(name, binary))
            (case.inputs / inventory.name).write_bytes(inventory.read_bytes())
            write_oci(self.images, name, args.commit, binary, inventory)
        case.request = img.signing.prepare(args)
        (case.inputs / "request.json").write_bytes(case.request)
        for role in img.signing.REVIEWERS:
            case.approve(role, role)
        self.approvals = Path("container-release-requests") / args.tag
        self.approvals.mkdir(parents=True)
        self.request = img.image_request(
            self.images, tag=args.tag, commit=args.commit, review_sha256=case.review,
            trust=args.trust, manifests=self.root / "manifests",
        )
        record = candidate.encode(self.request)
        (self.approvals / img.REQUEST).write_bytes(record)
        for role in img.signing.REVIEWERS:
            self.sign(role, self.approvals, record, img.IMAGE_REQUEST_NAMESPACE)
        self.case_args = argparse.Namespace(
            commit=args.commit, tag=args.tag, input_commit=self.commit_inputs(), binaries=args.binaries,
            images=self.images, output=args.output, trust=args.trust, request_sha256=package.sha(record),
            service_request_sha256=package.sha(case.request), custody="rehearsal",
        )
        self.enterContext(patch.dict(os.environ, {
            "GITHUB_WORKFLOW_REF": f"{case.event['GITHUB_REPOSITORY']}/{img.CONTAINER_WORKFLOW_ENTRY}@refs/tags/{args.tag}",
            "REQUEST_SHA256": self.case_args.request_sha256, "APPROVED_SHA256": self.case_args.request_sha256,
            "APPROVED_TAG": args.tag,
        }))

    def commit_inputs(self):
        self.service.case.git("add", "container-release-requests")
        self.service.commit_inputs()
        return self.service.args.input_commit

    @staticmethod
    def sign(role, directory, record, namespace):
        signature = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", role, "-n", namespace],
                                   input=record, check=True, capture_output=True).stdout
        (directory / f"{role}.sig").write_bytes(signature)

    def test_prepare_package_replaces_initial_inventories_after_service_approval(self):
        args = self.case_args
        source = self.root / "candidate"
        (source / "attachments").mkdir(parents=True)
        (source / "binaries").mkdir()
        inventory = {key: self.request[key] for key in ("commit", "repository", "repository_id", "owner_id")}
        inventory.update({"schema": package.builder.ENGINEERING, "sha256": {}})
        hashes = {}
        for name in candidate.BINARIES:
            binary = (args.binaries / name).read_bytes()
            (source / "binaries" / name).write_bytes(binary)
            inventory["sha256"][name] = package.sha(binary)
            initial = json.loads(service_bom(name, binary))
            initial["compositions"] = [{"aggregate": "incomplete"}]
            initial["metadata"]["properties"] = [{"name": "tatarus:scope", "value": "compiler outputs"}]
            data = candidate.encode(initial)
            (source / "attachments" / f"{name}.cdx.json").write_bytes(data)
            hashes[name] = package.sha(data)
        record = {"schema": package.builder.SCHEMA, "status": "unsigned-unqualified",
                  "target": package.builder.TARGET, "source_date_epoch": "1700000000",
                  "build": inventory, "unsigned_sbom_sha256": hashes, "rustc": "rustc 1.100.0", "cargo": "cargo 1.100.0"}
        (source / "build.json").write_bytes(candidate.encode(record))
        (source / "inventory.json").write_bytes(candidate.encode(inventory))
        args.candidate = source
        with patch.object(args, "service_request_sha256", "0" * 64):
            with self.assertRaisesRegex(ValueError, "signing request digest"):
                img.prepare_package(args)
            self.assertFalse((args.output / "candidate").exists())
        args.output = self.root / "prepared"
        img.prepare_package(args)
        result = args.output / "candidate"
        package.snapshot_candidate(result, self.root / "checked")
        for name in candidate.BINARIES:
            original = source / "attachments" / f"{name}.cdx.json"
            approved = self.service.args.inventories / original.name
            self.assertNotEqual(original.read_bytes(), approved.read_bytes())
            self.assertEqual((result / "attachments" / original.name).read_bytes(), approved.read_bytes())

    def test_authorization_signer_and_verification(self):
        args = self.case_args
        img.authorize(args)
        reviewed = args.output / "reviewed"
        self.assertEqual((reviewed / img.REQUEST).read_bytes(), candidate.encode(self.request))
        self.assertEqual((reviewed / "trusted_root.json").read_bytes(), b"independently provisioned root")
        signatures = self.root / "bundles"

        def sign(command, **kwargs):
            self.assertEqual(command[1:5], ["sign-blob", "--yes", "--oidc-provider=github-actions", "--bundle"])
            self.assertTrue(kwargs["check"])
            bundle = services.distribution.make_fulcio_bundle(
                self.request["repository_id"],
                self.request["owner_id"],
                extra={"test_digest": img.gate.sha256_file(Path(command[6]))},
            )
            Path(command[5]).write_bytes(candidate.encode(bundle))

        reviewed.rename(self.root / "stage")
        reviewed = self.root / "stage"
        with patch("subprocess.run", side_effect=sign) as cosign:
            exec(SIGNER, {})
            self.assertEqual(cosign.call_count, 15)
        (args.trust / "cosign-linux-amd64").write_bytes(b"cosign stand-in")
        self.enterContext(patch.object(img.dist, "COSIGN_SHA256", package.sha(b"cosign stand-in")))
        checked = []
        real_run = img.rebuild.run

        def run(label, *command, **kwargs):
            if command[1] != "verify-blob":
                return real_run(label, *command, **kwargs)
            self.assertIn(f"https://github.com/{self.request['repository']}/{img.CONTAINER_WORKFLOW_ENTRY}@refs/tags/{args.tag}", command)
            self.assertIn(args.commit, command)
            self.assertIn("push", command)
            bundle = command[command.index("--bundle") + 1]
            self.assertEqual(img.dist.load_object(bundle)["test_digest"], img.gate.sha256_file(command[-1]))
            checked.append(bundle.name)
            return b""

        self.enterContext(patch.object(img.rebuild, "run", side_effect=run))

        def verify(proofs=None, hardware=False):
            return img.verify_signed_archives(
                reviewed / "images", signatures, args.trust, tag=args.tag, commit=args.commit,
                approved=reviewed / img.REQUEST, request_sha256=args.request_sha256, proofs=proofs,
                hardware=hardware,
            )

        result = verify()
        self.assertEqual(result["gate"], "awaiting-distribution-review")
        self.assertEqual(result["custody"], "rehearsal")
        self.assertFalse(result["multi_party_verified"])
        self.assertNotIn("custody", result["distribution"])
        self.assertCountEqual(checked, img.BUNDLES)
        hw_unendorsed = verify(hardware=True)
        self.assertEqual(hw_unendorsed["custody"], "hardware")
        self.assertFalse(hw_unendorsed["multi_party_verified"])
        proofs = self.root / "endorsements"
        proofs.mkdir()
        for role in ("builder", "maintainer-1", "maintainer-2"):
            self.sign(role, proofs, candidate.encode(result["distribution"]), img.IMAGE_REVIEW_NAMESPACE)
        verified = verify(proofs)
        self.assertTrue(verified["multi_party_verified"])
        self.assertEqual(verified["custody"], "rehearsal")
        # The rehearsal's file-backed reviewer keys are refused under
        # hardware custody, before any signature is accepted.
        with self.assertRaises(ValueError) as refused:
            verify(proofs, hardware=True)
        self.assertRegex(str(refused.exception), "maintainer-1 signature check failed")
        self.assertIsNotNone(refused.exception.__cause__)
        self.assertIn("hardware-held FIDO2", str(refused.exception.__cause__))
        (args.trust / "maintainer-2.pub").write_bytes((args.trust / "builder.pub").read_bytes())
        (proofs / "maintainer-2.sig").write_bytes((proofs / "builder.sig").read_bytes())
        with self.assertRaisesRegex(ValueError, "distinct"):
            verify(proofs)
        checked.clear()
        (args.trust / "trusted_root.json").write_bytes(b"different trust root")
        with self.assertRaisesRegex(ValueError, "protected approval"):
            verify()
        self.assertFalse(checked)

    def test_signed_service_inputs_cannot_replace_container_authorization(self):
        args = self.case_args
        (self.approvals / "maintainer-2.sig").write_bytes((self.service.inputs / "maintainer-2.sig").read_bytes())
        args.input_commit = self.commit_inputs()
        with self.assertRaisesRegex(ValueError, "maintainer-2 signature"):
            img.authorize(args)
        self.assertFalse((args.output / "reviewed").exists())

    def test_hardware_custody_refuses_a_file_backed_reviewer_key(self):
        args = self.case_args
        args.custody = "hardware"
        with self.assertRaises(ValueError) as refused:
            img.authorize(args)
        self.assertRegex(str(refused.exception), "maintainer-1 signature check failed")
        self.assertIsNotNone(refused.exception.__cause__)
        self.assertIn("hardware-held FIDO2", str(refused.exception.__cause__))
        self.assertFalse((args.output / "reviewed").exists())

    def test_wrong_tag_context_service_digest_or_image_stops_before_signing(self):
        args = self.case_args
        with patch.dict(os.environ, {"GITHUB_WORKFLOW_REF": self.service.event["GITHUB_WORKFLOW_REF"]}):
            with self.assertRaisesRegex(ValueError, "protected final tag"):
                img.authorize(args)
        with patch.object(args, "service_request_sha256", "0" * 64):
            with self.assertRaisesRegex(ValueError, "signing request digest"):
                img.authorize(args)
        args.output = self.root / "other"
        name = candidate.BINARIES[-1]
        write_oci(self.images, name, args.commit, b"unreviewed service",
                  self.service.args.inventories / f"{name}.cdx.json")
        with self.assertRaisesRegex(ValueError, "lacks candidate files"):
            img.authorize(args)
        self.assertFalse((args.output / "reviewed").exists())

    def test_all_subjects_checked_before_first_signature(self):
        args = self.case_args
        img.authorize(args)
        (args.output / "reviewed").rename(self.root / "stage")
        (self.root / "stage/manifests/tatarusctl.oci.manifest.json").write_bytes(b"changed")
        with patch("subprocess.run") as cosign, self.assertRaisesRegex(SystemExit, "manifest"):
            exec(SIGNER, {})
        cosign.assert_not_called()


class ImageTests(unittest.TestCase):
    def test_workflow_isolates_authority_and_never_extracts_an_archive_in_the_signer(self):
        for name, job in JOBS.items():
            self.assertEqual(job["permissions"], {"id-token": "write"} if name == "container-signatures"
                             else {"contents": "read"})
        signer = JOBS["container-signatures"]
        self.assertEqual(signer["needs"], "container-authorization")
        self.assertEqual(JOBS["container-package"]["needs"], "container-inventories")
        self.assertNotIn("environment", JOBS["container-package"])
        self.assertIn("prepare-package", str(JOBS["container-inventories"]["steps"]))
        self.assertIn("--custody hardware", json.dumps(JOBS["container-inventories"]["steps"]))
        self.assertIn("--custody hardware", json.dumps(JOBS["container-authorization"]["steps"]))
        self.assertEqual(signer["environment"], "release-1a-signing")
        self.assertNotIn("checkout", str(signer["steps"]))
        self.assertNotIn("tarfile", SIGNER)
        self.assertNotIn("--tag", str(JOBS["container-build"]["steps"]))

    def test_oci_members_and_layers_checked_before_signing(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        inventory = root / "inventory"
        inventory.write_bytes(service_bom("tatarusctl", b"service"))
        path = write_oci(root, "tatarusctl", "a" * 40, b"service", inventory)
        expected = package.inspect_oci(path, "tatarusctl", "a" * 40)
        layer = json.loads(expected["manifest_bytes"])["layers"][0]["digest"][7:]
        original = path.read_bytes()
        with tarfile.open(path) as tar:
            contents = {m.name: (tar.extractfile(m).read(), 0o644) for m in tar}
        for name, reason in (("../escape", "unsafe path"), ("extra", "unexpected OCI members"),
                             ("blobs/sha256/" + layer, "descriptor hash")):
            with tarfile.open(path, "w") as tar:
                for member, (data, _) in {**contents, name: (b"changed", 0o644)}.items():
                    info = tarfile.TarInfo(member)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, reason):
                package.inspect_oci(path, "tatarusctl", "a" * 40)
        path.write_bytes(original)
        with tarfile.open(path, "a") as tar:
            info = tarfile.TarInfo("index.json")
            info.size = 2
            tar.addfile(info, io.BytesIO(b"{}"))
        with self.assertRaisesRegex(ValueError, "duplicate OCI"):
            package.inspect_oci(path, "tatarusctl", "a" * 40)

if __name__ == "__main__":
    unittest.main()
