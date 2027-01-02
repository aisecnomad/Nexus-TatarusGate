"""Use the real candidate review, Git objects and SSH signatures. No OIDC or publication."""

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest
from unittest.mock import patch

import yaml

import release_signing as signing
import test_release_candidate as private_review
import test_release_distribution as distribution


WORKFLOW = ".github/workflows/slsa-provenance.yml"
JOBS = yaml.safe_load((signing.HERE.parents[1] / WORKFLOW).read_text())["jobs"]
SIGNER = JOBS["service-signatures"]["steps"][1]["run"].split("<<'PY'\n")[1].rsplit("\nPY", 1)[0]


class ServiceSigning(unittest.TestCase):
    def setUp(self):
        # Share the real tag, two candidate approvals and ten synthetic observation files.
        case = self.case = private_review.Review()
        self.addCleanup(case.doCleanups)
        case.setUp()
        record = case.prepare()
        case.sign("maintainer-2", record, signing.candidate.REVIEW)
        self.review = hashlib.sha256(record).hexdigest()
        args = self.args = case.args
        args.inventories = case.root / "inventories"
        args.inventories.mkdir()
        args.output = case.root / "out"
        args.reviewed = args.output / "reviewed"
        args.action = "request"
        args.custody = "rehearsal"
        (args.trust / "trusted_root.json").write_bytes(b"independently provisioned root")
        # Reuse the verifier's service-specific DSSE and inventory fixtures.
        self.proofs = case.root / "attachments"
        self.proofs.mkdir()
        args.attachments = self.proofs
        fixture = distribution.Distribution()
        fixture.args = args
        fixture.lock = signing.gate.read_lock(signing.rebuild.HERE / "release.lock")
        for name in signing.candidate.BINARIES:
            fixture.write_proofs(name)
            shutil.copyfile(self.proofs / (name + ".cdx.json"), args.inventories / (name + ".cdx.json"))

        self.request = signing.prepare(args)
        self.inputs = Path("release-requests") / args.tag
        self.inputs.mkdir(parents=True)
        args.request_sha256 = hashlib.sha256(self.request).hexdigest()
        for file in (*args.inventories.iterdir(), args.trust / "trusted_root.json", Path("builder.sig")):
            shutil.copyfile(file, self.inputs / file.name)
        (self.inputs / "request.json").write_bytes(self.request)
        for role in signing.REVIEWERS:
            self.approve(role, role)
        self.commit_inputs()
        repo = "aisecnomad/Nexus-TatarusGate"
        ref = "refs/tags/" + args.tag
        self.event = {
            "GITHUB_REPOSITORY": repo, "GITHUB_REPOSITORY_ID": "1481738990",
            "GITHUB_REPOSITORY_OWNER_ID": "193167434", "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": args.tag, "GITHUB_REF": ref, "GITHUB_REF_PROTECTED": "true",
            "GITHUB_SHA": args.commit, "GITHUB_WORKFLOW_SHA": args.commit,
            "GITHUB_WORKFLOW_REF": f"{repo}/{WORKFLOW}@{ref}",
            "REQUEST_SHA256": args.request_sha256, "APPROVED_SHA256": args.request_sha256,
        }
        self.enterContext(patch.dict(os.environ, self.event))

    def commit_inputs(self):
        self.case.git("add", "release-requests")
        self.case.git("commit", "-qm", "reviewed public inputs")
        self.args.input_commit = self.case.git("rev-parse", "HEAD")
        self.case.git("update-ref", "refs/remotes/origin/main", self.args.input_commit)

    def approve(self, role, key):
        signature = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", key, "-n", signing.NAMESPACE],
            input=self.request, check=True, capture_output=True,
        ).stdout
        (self.inputs / f"{role}.sig").write_bytes(signature)

    def test_private_review_then_protected_service_signing_and_postflight(self):
        args = self.args
        self.assertEqual(json.loads(self.request)["review_sha256"], self.review)
        self.assertNotIn(b"example.org", self.request)
        matrix = json.loads(signing.authorize(args))["include"]
        self.assertEqual([entry["name"] for entry in matrix], list(signing.candidate.BINARIES))
        for entry in matrix:
            name = entry["name"]
            digest = signing.gate.sha256_file(args.binaries / name)
            self.assertEqual(base64.b64decode(entry["subject"]).decode(), f"{digest}  {name}\n")

        # Run the actual inline signer with no signing identity and a fake Cosign process.
        os.chdir(args.output)
        args.bundles = args.output / "bundles"
        args.provenance = args.output / "provenance"
        args.provenance.mkdir()
        for name in signing.candidate.BINARIES:
            shutil.copy(self.proofs / (name + ".intoto.jsonl"), args.provenance)

        def sign(command, **kwargs):
            self.assertEqual(command[:5], [
                "./cosign", "sign-blob", "--yes", "--oidc-provider=github-actions", "--bundle",
            ])
            self.assertTrue(kwargs["check"])
            self.assertEqual(Path(command[5]).name, Path(command[6]).name + ".sigstore.json")
            shutil.copyfile(self.proofs / Path(command[5]).name, command[5])

        with patch("subprocess.run", side_effect=sign) as cosign:
            exec(SIGNER, {})
            self.assertEqual(cosign.call_count, 10)

        os.chdir(self.case.root)
        args.output = self.case.root / "verified"
        args.cosign = self.case.root / "cosign"
        args.cosign.write_bytes(b"test tool")
        real = signing.rebuild.run

        def verify(label, *cmd, **kwargs):
            if label.startswith(("pinned SLSA", "SLSA verification", "Sigstore verification")):
                return b""
            return real(label, *cmd, **kwargs)

        with patch.object(signing.dist, "COSIGN_SHA256", signing.gate.sha256_file(args.cosign)), \
                patch.object(signing.rebuild, "run", side_effect=verify):
            checked = json.loads(signing.check_output(args))
            self.assertEqual(set(checked["attachments_sha256"]), signing.dist.FILES)
            self.assertEqual(checked["status"], "awaiting-distribution-review")
            self.assertEqual({p.name for p in (args.output / "review").iterdir()},
                             {"request.json", "builder.sig", "attachments", "binaries"})
            args.output = self.case.root / "rejected"
            (args.provenance / "tatarusctl.intoto.jsonl").write_text("{}")
            with self.assertRaisesRegex(ValueError, "provenance"):
                signing.check_output(args)
            self.assertFalse((args.output / "review").exists())

    def test_missing_candidate_approval_stops_private_request(self):
        Path("maintainer-2.sig").unlink()
        with self.assertRaises(FileNotFoundError):
            signing.prepare(self.args)

    def test_signing_request_always_requires_the_production_dashboard(self):
        self.case.observations["profile"] = self.args.profile = "test-environment"
        with self.assertRaisesRegex(ValueError, "dashboard profile"):
            signing.prepare(self.args)

    def test_only_pinned_protected_tag_push(self):
        for key in self.event:
            if key.startswith("GITHUB_"):
                with self.subTest(key=key), patch.dict(os.environ, {key: "other"}):
                    with self.assertRaisesRegex(ValueError, "protected final tag"):
                        signing.authorize(self.args)
        tag = "v1.2.3-rc.1"
        with patch.dict(os.environ, {key: value.replace(self.args.tag, tag) for key, value in self.event.items()}):
            with self.assertRaisesRegex(ValueError, "protected final tag"):
                signing.check_run(tag, self.args.commit)

    def test_public_request_cannot_substitute_private_candidate_approval(self):
        shutil.copyfile("maintainer-1.sig", self.inputs / "maintainer-1.sig")
        self.commit_inputs()
        with self.assertRaisesRegex(ValueError, "maintainer-1 signature"):
            signing.authorize(self.args)
        self.assertFalse(self.args.reviewed.exists())

    def test_lightweight_tag_is_refused_even_for_the_same_commit(self):
        self.case.git("tag", "-f", self.args.tag, self.args.commit)
        with self.assertRaisesRegex(ValueError, "annotated release tag"):
            signing.authorize(self.args)
        self.assertFalse(self.args.reviewed.exists())

    def test_distinct_key_roles(self):
        self.approve("maintainer-2", "builder")
        shutil.copyfile("builder.pub", self.args.trust / "maintainer-2.pub")
        self.commit_inputs()
        with self.assertRaisesRegex(ValueError, "distinct"):
            signing.authorize(self.args)
        self.assertFalse(self.args.reviewed.exists())

    def test_later_input_commit_must_be_on_main(self):
        self.case.git("update-ref", "refs/remotes/origin/main", self.args.commit)
        with self.assertRaisesRegex(ValueError, "request ancestry"):
            signing.authorize(self.args)

    def test_changed_inventory_cannot_be_authorized(self):
        with (self.inputs / "tatarusctl.cdx.json").open("ab") as file:
            file.write(b" ")
        self.commit_inputs()
        with self.assertRaisesRegex(ValueError, "inventories"):
            signing.authorize(self.args)
        self.assertFalse(self.args.reviewed.exists())

    def test_changed_last_inventory_stops_every_signature(self):
        signing.authorize(self.args)
        os.chdir(self.args.output)
        Path("reviewed/inventories/tatarusctl.cdx.json").write_text("{}")
        with patch("subprocess.run") as cosign, self.assertRaisesRegex(SystemExit, "subject changed"):
            exec(SIGNER, {})
        cosign.assert_not_called()

    def test_changed_binary_stops_before_provenance(self):
        (self.args.binaries / "tatarusctl").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "reviewed bytes"):
            signing.authorize(self.args)
        self.assertFalse(self.args.reviewed.exists())

    def test_symlink_in_public_inputs_is_refused(self):
        item = self.inputs / "trusted_root.json"
        item.unlink()
        item.symlink_to("other")
        self.commit_inputs()
        with self.assertRaisesRegex(ValueError, "public signing input"):
            signing.authorize(self.args)

    def test_hardware_custody_refuses_a_file_backed_reviewer_key(self):
        # Both reviewer signatures in this rehearsal come from file-backed
        # Ed25519 keys. Under `--custody hardware` the first reviewer check
        # must refuse one, before any signature is accepted.
        self.args.custody = "hardware"
        with self.assertRaises(ValueError) as refused:
            signing.authorize(self.args)
        self.assertRegex(str(refused.exception), "maintainer-1 signature check failed")
        self.assertIsNotNone(refused.exception.__cause__)
        self.assertIn("hardware-held FIDO2", str(refused.exception.__cause__))
        self.assertFalse(self.args.reviewed.exists())

    def test_rehearsal_custody_still_accepts_the_file_backed_drill_keys(self):
        self.args.custody = "rehearsal"
        matrix = json.loads(signing.authorize(self.args))["include"]
        self.assertEqual([entry["name"] for entry in matrix],
                         list(signing.candidate.BINARIES))


class SigningWorkflow(unittest.TestCase):
    def test_explicit_opt_in_and_separate_roles(self):
        build = JOBS["service-build"]
        self.assertEqual(build["needs"], "gate")
        for condition in ("github.event_name == 'push'", "github.ref_type == 'tag'", "github.ref_protected",
                          "github.ref_name == vars.TATARUS_BINARY_TAG", "1481738990", "193167434"):
            self.assertIn(condition, build["if"])
        for name in ("service-build", "service-authorization", "service-verification"):
            self.assertEqual(JOBS[name]["permissions"], {"contents": "read"})
        for name in ("service-authorization", "service-signatures"):
            self.assertEqual(JOBS[name]["environment"], "release-1a-signing")
        self.assertIn("--custody hardware", json.dumps(JOBS["service-authorization"]["steps"]))
        generator = JOBS["service-provenance"]
        self.assertEqual(generator["needs"], "service-authorization")
        self.assertEqual(generator["uses"], JOBS["provenance"]["uses"])
        self.assertIs(generator["with"]["upload-assets"], False)
        self.assertEqual(generator["with"]["base64-subjects"], "${{ matrix.subject }}")
        signing_job = JOBS["service-signatures"]
        self.assertEqual(signing_job["permissions"], {"id-token": "write"})
        self.assertEqual(signing_job["needs"], ["service-authorization", "service-provenance"])
        self.assertEqual(len(signing_job["steps"]), 3)
        self.assertNotIn("checkout", json.dumps(signing_job["steps"]))
        self.assertIn(signing.dist.COSIGN_SHA256, signing_job["steps"][1]["run"])
        for name, job in JOBS.items():
            if name.startswith("service-"):
                for step in job.get("steps", []):
                    if "run" in step:
                        subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)
