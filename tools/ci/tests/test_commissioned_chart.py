"""Offline contract for the artifacts entering the disposable Helm exercise."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "deploy/rehearsal/commission"))
from kind_read import packaged


class CommissioningInputs(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.revision = "a" * 40
        self.chart = self.root / "tatarusgate-0.1.0-pre.1a.1.tgz"
        self.oci = self.root / "tatarusgate-0.1.0-pre.1a.1-linux-amd64.oci.tar"
        self.manifest = self.root / "distribution.json"
        self.receipt = {
            "version": "0.1.0-pre.1a.1",
            "scope": "engineering",
            "platform": "linux/amd64",
            "release_authorized": False,
            "binary_source_commit": self.revision,
            "packaging_source_commit": self.revision,
            "oci_image": "ghcr.io/aisecnomad/tatarusgate@sha256:" + "b" * 64,
            "files": {},
        }
        for path in (self.chart, self.oci):
            path.write_bytes(path.name.encode())
            self.receipt["files"][path.name] = {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        self.manifest.write_text(json.dumps(self.receipt))

    def test_receipt_identifies_the_exact_manifest(self):
        self.assertEqual(packaged(self.root, self.revision), (
            self.chart, self.oci, self.receipt["oci_image"],
            hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
        ))

    def test_mixed_revisions_and_wrong_artifact_class_stop_before_cluster_creation(self):
        for field, value in (("scope", "release"), ("release_authorized", True),
                             ("platform", "linux/arm64"), ("binary_source_commit", "c" * 40),
                             ("packaging_source_commit", "d" * 40)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "engineering build"):
                self.manifest.write_text(json.dumps({**self.receipt, field: value}))
                packaged(self.root, self.revision)

    def test_missing_changed_or_redirected_payload_is_refused(self):
        for path in (self.chart, self.oci):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    packaged(self.root, self.revision)
                moved = path.rename(path.with_suffix(".moved"))
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    packaged(self.root, self.revision)
                moved.write_bytes(original)
                path.symlink_to(moved)
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    packaged(self.root, self.revision)
                path.unlink()
                moved.rename(path)


if __name__ == "__main__":
    unittest.main()
