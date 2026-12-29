"""Engineering records bind source and every retained byte without claiming release."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.ci import engineering_build_record as inventory


SOURCE = Path(__file__).resolve().parents[3]


class EngineeringBuildRecordTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.commit = subprocess.check_output(
            ["git", "-C", str(SOURCE), "rev-parse", "HEAD"], text=True,
        ).strip()
        self.environment = {
            "GITHUB_SHA": self.commit, "GITHUB_REPOSITORY": "example/source",
            "GITHUB_RUN_ID": "12", "GITHUB_RUN_ATTEMPT": "1",
        }
        self.build = {
            "schema": "tatarusgate/unsigned-candidate-build/v1",
            "status": "unsigned-unqualified",
            "build": {"commit": self.commit, "repository": "example/source",
                      "sha256": {str(i): "a" * 64 for i in range(5)}},
        }
        self.distribution = {
            "schema": "tatarusgate/engineering-distribution/v1",
            "status": "unsigned-unqualified", "commit": self.commit, "build": self.build,
            "images": {str(i): {} for i in range(5)},
        }
        self.write("candidate-build/candidate/build.json", self.build)
        self.write("candidate-build/candidate/inventory.json", self.build["build"])
        self.write("candidate-build/candidate/binaries/service", "program")
        self.write("candidate-build/candidate/attachments/test.cdx.json", "sbom")
        self.write("distribution/distribution.json", self.distribution)
        self.write("distribution/SHA256SUMS", "checksums")
        self.write("distribution/docker-contexts/service/Dockerfile", "FROM pinned")
        self.write("distribution/images/service.oci.tar", "oci bytes")
        self.write("distribution/package.deb", "deb bytes")
        self.write("distribution/package.tar.gz", "binary archive")
        self.write("chart/chart.tgz", "chart archive")
        self.write("chart/SHA256SUMS", "chart checksums")
        self.write("image-scans/summary.json", {"passes": True, "release_authorized": False})
        self.write("package-smoke/result.json", {"unpacked": True, "configured": False})

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value) if isinstance(value, dict) else value)

    def record(self):
        return inventory.record(self.root, self.environment, SOURCE)

    def test_every_artifact_and_build_context_is_bound(self):
        result = self.record()
        files = {str(path.relative_to(self.root)): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in self.root.rglob("*") if path.is_file()}
        self.assertEqual(result["sha256"], files)
        self.assertEqual(result["status"], "unsigned-unqualified")
        self.assertEqual(result["source"]["commit"], self.commit)
        self.assertEqual(result["schema"], "tatarusgate/engineering-ci-inventory/v1")

    def test_wrong_source_and_qualified_status_are_refused(self):
        self.environment["GITHUB_SHA"] = "f" * 40
        with self.assertRaisesRegex(ValueError, "source differs"):
            self.record()
        self.environment["GITHUB_SHA"] = self.commit
        self.build["status"] = "qualified"
        self.write("candidate-build/candidate/build.json", self.build)
        with self.assertRaisesRegex(ValueError, "unsigned engineering"):
            self.record()

    def test_other_distribution_or_missing_image_is_refused(self):
        self.distribution["commit"] = "f" * 40
        self.write("distribution/distribution.json", self.distribution)
        with self.assertRaisesRegex(ValueError, "distribution differs"):
            self.record()
        self.distribution["commit"] = self.commit
        self.distribution["images"].pop("0")
        self.write("distribution/distribution.json", self.distribution)
        with self.assertRaisesRegex(ValueError, "all five"):
            self.record()

    def test_symlinked_artifact_or_duplicate_chart_is_refused(self):
        path = self.root / "distribution/images/redirect"
        path.symlink_to(self.root / "distribution/package.deb")
        with self.assertRaisesRegex(ValueError, "non-regular"):
            self.record()
        path.unlink()
        self.write("chart/other.tgz", "unreviewed chart")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.record()


if __name__ == "__main__":
    unittest.main()
