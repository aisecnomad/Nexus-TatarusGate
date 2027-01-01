"""Real Git tags, file hashes and SSH signatures. External Sigstore processes use test doubles."""

import argparse
import base64
from contextlib import chdir
import hashlib
import json
from pathlib import Path
import os
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import release_distribution as dist


def _der_tlv(tag: int, body: bytes) -> bytes:
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    ln = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + body


def _der_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for arc in parts[2:]:
        chunks = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunks.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunks))
    return _der_tlv(0x06, bytes(out))


def make_fulcio_bundle(
    repository_id: str,
    owner_id: str,
    *,
    runner: str = "github-hosted",
    include_tlog: bool = True,
    extra: dict | None = None,
) -> dict:
    exts = []
    for oid, value in (
        (dist.gate.FULCIO_OID_REPO_ID, repository_id),
        (dist.gate.FULCIO_OID_OWNER_ID, owner_id),
        (dist.gate.FULCIO_OID_RUNNER_ENV, runner),
    ):
        exts.append(_der_tlv(0x30, _der_oid(oid) + _der_tlv(0x04, _der_tlv(0x0C, value.encode("utf-8")))))
    tbs = _der_tlv(
        0x30,
        _der_tlv(0xA0, _der_tlv(0x02, b"\x02"))
        + _der_tlv(0x02, b"\x01")
        + _der_tlv(0x30, b"") * 5
        + _der_tlv(0xA3, _der_tlv(0x30, b"".join(exts))),
    )
    cert_der = _der_tlv(0x30, tbs + _der_tlv(0x30, b"") + _der_tlv(0x03, b"\x00"))
    vm: dict = {"certificate": {"rawBytes": base64.b64encode(cert_der).decode("ascii")}}
    if include_tlog:
        vm["tlogEntries"] = [{
            "inclusionProof": {
                "rootHash": "AAAA",
                "hashes": ["BBBB"],
                "checkpoint": {"envelope": "rekor.sigstore.dev - 1\nAAAA\n"},
            }
        }]
    bundle = {
        "mediaType": dist.gate.BUNDLE_TYPE,
        "verificationMaterial": vm,
        "messageSignature": {"signature": "fixture"},
    }
    if extra:
        bundle.update(extra)
    return bundle


class Distribution(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(chdir(self.root))
        self.args = argparse.Namespace(
            binaries=self.root / "binaries", attachments=self.root / "attachments",
            trust=self.root / "trust", proofs=self.root / "proofs", action="review",
            tag="v1.2.3", deployment=self.root / "deployment", environment="test",
            custody="rehearsal",
        )
        for path in (self.args.binaries, self.args.attachments, self.args.trust,
                     self.args.proofs, self.args.proofs / "distribution"):
            path.mkdir()
        self.git("init", "--quiet", "--initial-branch=main")
        self.git("remote", "add", "origin", "https://github.com/aisecnomad/Nexus-TatarusGate.git")
        self.git("commit", "-q", "--allow-empty", "-m", "test")
        self.args.commit = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", self.args.commit)
        self.git("tag", "-a", self.args.tag, "-m", "candidate")

        self.lock = dist.gate.read_lock(dist.rebuild.HERE / "release.lock")
        for name in dist.candidate.BINARIES:
            (self.args.binaries / name).write_bytes(name.encode())
            self.write_proofs(name)
        self.name = dist.candidate.BINARIES[0]
        self.build = dist.candidate.inventory(self.args.binaries, self.args.tag, self.args.commit)
        self.private_review = self.enterContext(patch.object(
            dist.candidate, "check",
            return_value=dist.candidate.encode({
                "gate": "binary-rebuild-and-review-only", "profile": "production",
                "build": self.build, "record_sha256": "3" * 64,
            }),
        ))
        self.enterContext(patch.object(dist, "COSIGN_SHA256", hashlib.sha256(b"tool").hexdigest()))
        (self.args.trust / "cosign-linux-amd64").write_bytes(b"tool")
        (self.args.trust / "trusted_root.json").write_bytes(b"root")
        self.external = []
        self.fail = None
        real_run = dist.rebuild.run

        def invoke(label, *command, **kwargs):
            if label.startswith(("pinned SLSA", "SLSA verification", "Sigstore verification")):
                if self.fail and label.startswith(self.fail):
                    raise ValueError("external refusal")
                self.external.append(command)
                return b""
            return real_run(label, *command, **kwargs)

        self.enterContext(patch.object(dist.rebuild, "run", side_effect=invoke))

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@invalid", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def write_proofs(self, name):
        digest = dist.gate.sha256_file(self.args.binaries / name)
        lock = self.lock
        ref = "refs/tags/" + self.args.tag
        commit = self.args.commit
        source = {"uri": f"git+https://github.com/{lock['RELEASE_SOURCE_REPOSITORY']}@{ref}",
                  "digest": {"sha1": commit}}
        statement = {
            "_type": dist.gate.STATEMENT_TYPE, "predicateType": dist.gate.PREDICATE_TYPE,
            "subject": [{"name": name, "digest": {"sha256": digest}}],
            "predicate": {
                "builder": {"id": lock["RELEASE_BUILDER_ID"]},
                "buildType": lock["RELEASE_BUILD_TYPE"], "materials": [source],
                "invocation": {
                    "configSource": {**source, "entryPoint": lock["RELEASE_ENTRY_POINT"]},
                    "environment": {
                        "github_ref": ref, "github_ref_type": "tag", "github_event_name": "push",
                        "github_sha1": commit, "github_repository_id": lock["RELEASE_SOURCE_REPOSITORY_ID"],
                        "github_repository_owner_id": lock["RELEASE_SOURCE_OWNER_ID"],
                    },
                },
            },
        }
        dsse = {
            "payloadType": dist.gate.PAYLOAD_TYPE, "signatures": [{"sig": "fixture"}],
            "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
        }
        sbom = {
            "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"component": {
                "bom-ref": f"app:{name}@0.1.0", "type": "application", "name": name, "version": "0.1.0",
                "hashes": [{"alg": "SHA-256", "content": digest}],
            }},
            "components": [{
                "bom-ref": "pkg:cargo/test@0.1.0", "name": "test", "version": "0.1.0", "type": "library",
                "purl": "pkg:cargo/test@0.1.0",
                "hashes": [{"alg": "SHA-256", "content": "b" * 64}],
                "licenses": [{"expression": "MIT"}],
            }],
            "dependencies": [{"ref": f"app:{name}@0.1.0", "dependsOn": ["pkg:cargo/test@0.1.0"]}],
        }
        bundle = make_fulcio_bundle(
            lock["RELEASE_SOURCE_REPOSITORY_ID"],
            lock["RELEASE_SOURCE_OWNER_ID"],
        )
        for suffix, data in ((".intoto.jsonl", dsse), (".cdx.json", sbom),
                             (".sigstore.json", bundle), (".cdx.json.sigstore.json", bundle)):
            (self.args.attachments / (name + suffix)).write_text(json.dumps(data))

    def sign(self, role, message, namespace, *, key=None):
        if not (shutil.which("ssh-keygen") or os.environ.get("CI")):
            self.skipTest("ssh-keygen is not installed (set CI=1 to fail instead of skipping)")
        signer = key or role
        if not key:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", role],
                           check=True, capture_output=True)
        shutil.copyfile(f"{signer}.pub", self.args.trust / f"{role}.pub")
        output = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", signer, "-n", namespace],
                                check=True, input=message, capture_output=True)
        directory = self.args.proofs if role == "builder" else self.args.proofs / "distribution"
        (directory / f"{role}.sig").write_bytes(output.stdout)

    def approve(self):
        record = dist.check(self.args)
        self.assertEqual(self.private_review.call_args.args[0].action, "verify")
        self.assertEqual(self.private_review.call_args.args[0].profile, "production")
        self.assertEqual(len(json.loads(record)["attachments_sha256"]), 20)
        self.sign("builder", dist.candidate.encode(self.build), dist.candidate.BUILD)
        for role in ("maintainer-1", "maintainer-2"):
            self.sign(role, record, dist.NAMESPACE)
        self.args.action = "verify"
        self.args.review_sha256 = "3" * 64
        return record

    def test_distribution_refuses_a_missing_or_test_review_profile(self):
        review = json.loads(self.private_review.return_value)
        del review["profile"]
        for invalid in (review, review | {"profile": "test-environment"}):
            self.private_review.return_value = dist.candidate.encode(invalid)
            with self.assertRaisesRegex(ValueError, "production candidate"):
                dist.check(self.args)
        self.assertFalse(self.external)

    def test_consumer_verifies_all_files_without_private_evidence(self):
        record = self.approve()
        self.external.clear()
        checked = json.loads(dist.check(self.args))
        self.assertEqual(checked["gate"], "signed-binary-distribution-only")
        self.assertEqual(checked["record_sha256"], hashlib.sha256(record).hexdigest())
        self.assertEqual(checked["distribution"], json.loads(record))
        self.assertEqual(self.private_review.call_count, 1)
        self.assertEqual(len(self.external), 16)
        for command in self.external[1:]:
            if command[1] == "verify-artifact":
                self.assertEqual(command[command.index("--source-tag") + 1], self.args.tag)
                self.assertEqual(command[command.index("--builder-id") + 1], self.lock["RELEASE_BUILDER_ID"])
            else:
                self.assertEqual(command[1], "verify-blob")
                issuer = command[command.index("--certificate-oidc-issuer") + 1]
                self.assertEqual(issuer, "https://token.actions.githubusercontent.com")
                identity = command[command.index("--certificate-identity") + 1]
                self.assertEqual(identity, "https://github.com/aisecnomad/Nexus-TatarusGate/"
                                 ".github/workflows/slsa-provenance.yml@refs/tags/v1.2.3")
                self.assertEqual(command[command.index("--certificate-github-workflow-sha") + 1],
                                 self.args.commit)
                self.assertFalse(any(str(arg).startswith("--insecure") for arg in command))

    def test_private_preflight_must_pass_first(self):
        self.private_review.side_effect = ValueError("deployment refused")
        with self.assertRaisesRegex(ValueError, "deployment refused"):
            dist.check(self.args)
        self.assertFalse(self.external)

    def test_public_proofs_exclude_private_review_files(self):
        report = self.args.proofs / "RC-1"
        report.write_bytes(b"private deployment report")
        self.approve()
        self.external.clear()
        with self.assertRaisesRegex(ValueError, "public proofs"):
            dist.check(self.args)
        report.rename(self.args.proofs / "distribution" / "RC-1")
        with self.assertRaisesRegex(ValueError, "public proofs"):
            dist.check(self.args)
        self.assertFalse(self.external)

    def test_candidate_and_every_attachment_are_signed(self):
        self.approve()
        self.args.review_sha256 = "4" * 64
        with self.assertRaisesRegex(ValueError, "maintainer-1 signature"):
            dist.check(self.args)
        self.args.review_sha256 = "3" * 64
        path = self.args.attachments / (self.name + ".cdx.json")
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "maintainer-1 signature"):
            dist.check(self.args)

    def test_two_distinct_reviewers_and_separate_builder(self):
        record = self.approve()
        (self.args.proofs / "distribution" / "maintainer-2.sig").unlink()
        with self.assertRaises(FileNotFoundError):
            dist.check(self.args)
        for role in ("builder", "maintainer-1"):
            self.sign("maintainer-2", record, dist.NAMESPACE, key=role)
            with self.assertRaisesRegex(ValueError, "distinct"):
                dist.check(self.args)

    def test_hardware_custody_refuses_file_backed_reviewer_keys(self):
        # The rehearsal signs with file-backed Ed25519 keys. A customer or
        # maintainer verifying under `--custody hardware` must refuse them.
        self.approve()
        self.args.custody = "hardware"
        with self.assertRaises(ValueError) as refused:
            dist.check(self.args)
        self.assertRegex(str(refused.exception), "maintainer-1 signature check failed")
        self.assertIsNotNone(refused.exception.__cause__)
        self.assertIn("hardware-held FIDO2", str(refused.exception.__cause__))
        self.args.custody = "rehearsal"
        checked = json.loads(dist.check(self.args))
        self.assertEqual(checked["custody"], "rehearsal")
        self.assertEqual(checked["gate"], "signed-binary-distribution-only")

    def test_external_refusals_and_unpinned_verifier_stop_review(self):
        for self.fail in ("pinned SLSA", "SLSA verification", "Sigstore verification for " + self.name + ".cdx",
                          "Sigstore verification"):
            with self.subTest(step=self.fail), self.assertRaisesRegex(ValueError, "external refusal"):
                dist.check(self.args)
        (self.args.trust / "cosign-linux-amd64").write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "Cosign executable"):
            dist.check(self.args)

    def test_attachment_set_provenance_and_binary_binding(self):
        path = self.args.attachments / (self.name + ".intoto.jsonl")
        path.unlink()
        with self.assertRaisesRegex(ValueError, "four attachments"):
            dist.check(self.args)
        shutil.copyfile(self.args.attachments / (dist.candidate.BINARIES[1] + ".intoto.jsonl"), path)
        with self.assertRaisesRegex(ValueError, "provenance differs"):
            dist.check(self.args)
        (self.args.binaries / self.name).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed after review"):
            dist.check(self.args)

    def test_refuse_wrong_sbom_even_with_external_verifier_success(self):
        path = self.args.attachments / (self.name + ".cdx.json")
        bom = json.loads(path.read_bytes())
        component = bom["metadata"]["component"]
        digest = component["hashes"][0]
        for replacement in ({"name": "another"}, {"hashes": []}, {"hashes": [digest, digest]},
                            {"hashes": [{"alg": "SHA-256", "content": "0" * 64}]}):
            changed = {"metadata": {"component": {**component, **replacement}}}
            path.write_text(json.dumps({**bom, **changed}))
            with self.subTest(change=replacement), self.assertRaisesRegex(ValueError, "CycloneDX|SBOM"):
                dist.check(self.args)
        path.write_text('{"bomFormat":"CycloneDX","bomFormat":"other"}')
        with self.assertRaisesRegex(ValueError, "invalid JSON"):
            dist.check(self.args)
        path.unlink()
        path.symlink_to(self.args.binaries / self.name)
        with self.assertRaises(OSError):
            dist.check(self.args)

    def test_fulcio_oids_and_rekor_inclusion_are_enforced(self):
        bundle_path = self.args.attachments / (self.name + ".sigstore.json")
        cases = (
            ("wrong_repo_id", make_fulcio_bundle("999999999", self.lock["RELEASE_SOURCE_OWNER_ID"]), "repository_id"),
            ("wrong_owner_id", make_fulcio_bundle(self.lock["RELEASE_SOURCE_REPOSITORY_ID"], "999999999"), "owner_id"),
            ("self_hosted_runner", make_fulcio_bundle(
                self.lock["RELEASE_SOURCE_REPOSITORY_ID"], self.lock["RELEASE_SOURCE_OWNER_ID"], runner="self-hosted"
            ), "runner_environment"),
            ("missing_tlog", make_fulcio_bundle(
                self.lock["RELEASE_SOURCE_REPOSITORY_ID"], self.lock["RELEASE_SOURCE_OWNER_ID"], include_tlog=False
            ), "Rekor"),
        )
        for label, bad_bundle, expected_msg in cases:
            with self.subTest(case=label):
                bundle_path.write_text(json.dumps(bad_bundle))
                with self.assertRaisesRegex(ValueError, expected_msg):
                    dist.check(self.args)

