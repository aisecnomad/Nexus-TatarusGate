"""Exercise the local signature boundary with real packages and ephemeral SSH keys."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

import local_signing as signing
import test_package_candidate


class LocalSigning(unittest.TestCase):
    def setUp(self):
        case = self.case = test_package_candidate.Packaging()
        self.addCleanup(case.doCleanups)
        case.setUp()
        distribution = case.build()
        self.make_key(case.root / "signer")
        self.args = argparse.Namespace(
            action="sign", candidate=case.source, distribution=case.output, evidence=case.root / "run.json",
            public_key=case.root / "signer.pub", signer=case.root / "signer", output=case.root / "signed",
            signed=case.root / "signed",
        )
        self.report = {"schema": "tatarus.local-1a.v1", "commit": distribution["commit"],
                       "release_authorized": False, "private": "local-only observations"}
        self.args.evidence.write_bytes(signing.encode(self.report))
        self.validate = Mock(return_value=None)
        self.enterContext(patch.dict(sys.modules, {"local_1a": argparse.Namespace(validate=self.validate)}))

    @staticmethod
    def make_key(path: Path):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True)

    def test_round_trip_covers_all_files_and_no_private_content(self):
        args = self.args
        result = json.loads(signing.check(args))
        self.assertIs(result["release_authorized"], False)
        self.assertIs(result["artifact_bytes_verified"], True)
        self.assertEqual(result["signed_files"], 52)
        fingerprint = subprocess.check_output(["ssh-keygen", "-l", "-E", "sha256", "-f", args.public_key])
        self.assertEqual(result["signer_fingerprint"], fingerprint.decode().split()[1])
        self.assertEqual({p.name for p in args.signed.iterdir()}, {"manifest.json", "manifest.json.sig"})
        record = (args.signed / "manifest.json").read_bytes()
        self.assertNotIn(b"local-only observations", record)
        self.assertNotIn(str(args.evidence).encode(), record)
        self.assertEqual(result["manifest_sha256"], signing.packaging.sha(record))
        contents = json.loads(record)
        self.assertEqual(contents["scope"], "local-engineering-only")
        self.assertIs(contents["release_authorized"], False)
        expected = {str(p.relative_to(self.case.root)): signing.packaging.sha(p.read_bytes())
                    for folder in (args.candidate, args.distribution) for p in folder.rglob("*") if p.is_file()}
        expected["evidence.json"] = signing.packaging.sha(args.evidence.read_bytes())
        self.assertEqual(contents["sha256"], expected)
        with self.assertRaisesRegex(ValueError, "fresh"):
            signing.check(args)
        args.action = "verify"
        self.assertEqual(json.loads(signing.check(args)), result)
        self.assertEqual(self.validate.call_count, 2)
        self.validate.assert_called_with(self.report, json.loads((args.candidate / "build.json").read_bytes()))

    def test_authentication_requires_expected_key_and_namespace(self):
        args = self.args
        self.make_key(self.case.root / "other")
        with patch.object(args, "public_key", self.case.root / "other.pub"), self.assertRaises(ValueError):
            signing.check(args)
        self.assertFalse(args.output.exists())
        signing.check(args)
        args.action = "verify"
        with patch.object(args, "public_key", self.case.root / "other.pub"), self.assertRaises(ValueError):
            signing.check(args)
        with patch.object(signing, "NAMESPACE", signing.packaging.candidate.REVIEW), self.assertRaises(ValueError):
            signing.check(args)
        with (args.signed / "manifest.json").open("ab") as file:
            file.write(b" ")
        with self.assertRaises(ValueError):
            signing.check(args)

    def compact(self):
        self.report.update(profile="single-host", summary={"qualified": 10, "total": 10})
        self.args.evidence.write_bytes(signing.encode(self.report))
        self.result = json.loads(signing.check(self.args))
        root = self.case.root / "compact"
        shutil.copytree(self.args.signed, root / "signed")
        shutil.copyfile(self.args.evidence, root / "evidence.json")
        for name in ("candidate/build.json", "candidate/inventory.json", "distribution/distribution.json"):
            (root / name).parent.mkdir(exist_ok=True)
            shutil.copyfile(self.case.root / name, root / name)
        return root

    def test_report_only_authenticates_metadata_without_artifacts(self):
        root = self.compact()
        summary = signing.verify_report(root, self.args.public_key)
        self.assertEqual(summary, {"profile": "single-host", "commit": self.report["commit"],
                                  "release_authorized": False, "artifact_bytes_verified": False,
                                  "signer_fingerprint": self.result["signer_fingerprint"],
                                  "manifest_sha256": self.result["manifest_sha256"], **self.report["summary"]})
        self.assertEqual(self.validate.call_count, 2)
        self.validate.side_effect = ValueError("failed local gate")
        with self.assertRaisesRegex(ValueError, "failed local gate"):
            signing.verify_report(root, self.args.public_key)

    def test_report_only_requires_exact_files_and_pinned_signer(self):
        root = self.compact()
        self.make_key(self.case.root / "other")
        with self.assertRaises(ValueError):
            signing.verify_report(root, self.case.root / "other.pub")
        for file in ("candidate/build.json", "candidate/inventory.json", "distribution/distribution.json",
                     "evidence.json", "signed/manifest.json", "signed/manifest.json.sig"):
            item = root / file
            original = item.read_bytes()
            item.write_bytes(original + b" ")
            with self.subTest(file=file), self.assertRaises(ValueError):
                signing.verify_report(root, self.args.public_key)
            item.write_bytes(original)

    def test_report_only_rejects_valid_signatures_over_mismatched_subjects_or_scope(self):
        root = self.compact()
        saved = root / "signed/manifest.json"
        original = saved.read_bytes()
        for path in ("candidate/binaries/tatarusctl", "candidate/attachments/tatarusctl.cdx.json",
                     *(name for name in json.loads(original)["sha256"] if name.endswith((".deb", ".tar.gz"))),
                     "scope"):
            changed = json.loads(original)
            if path == "scope":
                changed["release_authorized"] = True
            else:
                changed["sha256"][path] = "0" * 64
            record = signing.encode(changed)
            saved.write_bytes(record)
            (root / "signed/manifest.json.sig").write_bytes(subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-n", signing.NAMESPACE, "-f", self.args.signer],
                check=True, capture_output=True, input=record).stdout)
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "signed local manifest"):
                signing.verify_report(root, self.args.public_key)

    def test_evidence_must_match_local_run_before_signing(self):
        for change in ({"commit": "b" * 40}, {"schema": "other"}, {"release_authorized": 0},
                       {"release_authorized": True}):
            self.args.evidence.write_bytes(signing.encode(self.report | change))
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "local evidence"):
                signing.check(self.args)
        self.args.evidence.write_bytes(signing.encode(self.report))
        self.validate.side_effect = ValueError("invalid local observations")
        with self.assertRaisesRegex(ValueError, "invalid local observations"):
            signing.check(self.args)
        self.assertFalse(self.args.output.exists())

    def test_different_valid_package_cannot_be_attached(self):
        build_file = self.args.candidate / "build.json"
        build = json.loads(build_file.read_bytes())
        build["cargo"] = "cargo 1.101.0"
        build_file.write_bytes(signing.encode(build))
        with self.assertRaisesRegex(ValueError, "distribution differs"):
            signing.check(self.args)
        self.assertFalse(self.args.output.exists())

    def test_signing_material_and_output_remain_separate(self):
        args = self.args
        for folder in (args.candidate, args.distribution):
            with patch.object(args, "output", folder / "signed"), self.assertRaisesRegex(ValueError, "outside"):
                signing.check(args)
        args.signer.chmod(0o640)
        with self.assertRaisesRegex(ValueError, "private local signing key"):
            signing.check(args)
        self.assertFalse(args.output.exists())
        args.signer.chmod(0o600)
        signing.check(args)
        args.action = "verify"
        with (args.signed / "manifest.json.sig").open("ab") as file:
            file.write(b"another message\n")
        with self.assertRaisesRegex(ValueError, "single SSH signature"):
            signing.check(args)

    def test_rechecks_exact_bytes_and_refuses_symlinks(self):
        args = self.args
        signing.check(args)
        args.action = "verify"
        for path in (args.evidence, args.candidate / "binaries" / "tatarusctl",
                     args.candidate / "attachments" / "tatarusctl.cdx.json",
                     next(args.distribution.glob("*.deb")), next(args.distribution.glob("*.tar.gz")),
                     args.distribution / "docker-contexts/tatarusctl/binary"):
            with self.subTest(name=path.name):
                saved = path.rename(self.case.root / "saved")
                path.write_bytes(saved.read_bytes() + b" ")
                with self.assertRaises(ValueError):
                    signing.check(args)
                path.unlink()
                path.symlink_to(saved)
                with self.assertRaises((ValueError, OSError)):
                    signing.check(args)
                path.unlink()
                saved.rename(path)
        shutil.copyfile(args.public_key, args.signed / "signer.pub")
        with self.assertRaisesRegex(ValueError, "exactly"):
            signing.check(args)
