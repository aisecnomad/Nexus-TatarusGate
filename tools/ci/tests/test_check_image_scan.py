"""A zero-finding scan must still prove coverage, freshness and image identity."""

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from tools.ci import check_image_scan as scan


class ImageScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        self.manifest = {"schema": "tatarusgate/engineering-distribution/v1",
                         "status": "unsigned-unqualified",
                         "images": {name: {"image_config_digest": "sha256:" + "a" * 64}
                                    for name in scan.SERVICES}}
        self.write("distribution.json", self.manifest)
        self.database = {"Version": 2, "UpdatedAt": "2026-12-17T10:00:00Z",
                         "NextUpdate": "2026-12-18T10:00:00Z"}
        self.write("database.json", self.database)
        self.reports = {}
        for name in scan.SERVICES:
            report = {"SchemaVersion": 2, "ArtifactType": "container_image",
                      "Trivy": {"Version": "0.77.0"}, "CreatedAt": "2026-12-17T11:00:00Z",
                      "Metadata": {"ImageID": "sha256:" + "a" * 64},
                      "Results": [{"Class": "os-pkgs", "Type": "debian"},
                                  {"Class": "lang-pkgs", "Type": "cargo",
                                   "Target": f"usr/share/tatarusgate/{name}.cdx.json"}]}
            self.reports[name] = report
            self.write(name + ".json", report)

    def write(self, name, value):
        (self.root / name).write_text(json.dumps(value))

    def check(self):
        return scan.check(self.root, self.root, self.root / "database.json", self.now)

    def test_clean_scan_retains_lower_severity_and_binds_every_subject(self):
        report = self.reports["tatarusctl"]
        report["Results"][0]["Vulnerabilities"] = [{"Severity": "MEDIUM", "VulnerabilityID": "CVE-example"}]
        self.write("tatarusctl.json", report)
        result = self.check()
        self.assertIs(result["passes"], True)
        self.assertIs(result["release_authorized"], False)
        self.assertEqual(set(result["images"]), scan.SERVICES)
        self.assertEqual(result["images"]["tatarusctl"]["findings"]["MEDIUM"], 1)

    def test_high_and_critical_findings_fail_even_without_fix(self):
        report = self.reports["tatarusctl"]
        for severity in ("HIGH", "CRITICAL"):
            report["Results"][0]["Vulnerabilities"] = [
                {"Severity": severity, "VulnerabilityID": "CVE-example", "Status": "affected"}]
            self.write("tatarusctl.json", report)
            self.assertIs(self.check()["passes"], False)

    def test_missing_or_other_image_inventory_is_not_a_clean_scan(self):
        report = self.reports["tatarusctl"]
        for change in ({"Results": []}, {"Results": report["Results"][:1]},
                       {"Metadata": {"ImageID": "sha256:" + "b" * 64}},
                       {"Trivy": {"Version": "0.76.0"}}, {"CreatedAt": "2026-12-15T10:00:00Z"}):
            self.write("tatarusctl.json", {**report, **change})
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check()

    def test_stale_database_and_duplicate_json_are_refused(self):
        self.write("database.json", {**self.database, "UpdatedAt": "2026-12-01T10:00:00Z"})
        with self.assertRaises(ValueError):
            self.check()
        self.write("database.json", self.database)
        path = self.root / "tatarusctl.json"
        path.write_text('{"SchemaVersion":2,' + path.read_text()[1:])
        with self.assertRaises(ValueError):
            self.check()


if __name__ == "__main__":
    unittest.main()
