"""SECURITY.md distinguishes evaluation artifacts from production releases."""

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class SecurityPolicy(unittest.TestCase):
    def test_published_evaluation_artifacts_use_a_disposable_key(self):
        body = (ROOT / "SECURITY.md").read_text()
        evaluation = body.split("\n---\n", 1)[0]
        self.assertNotIn("No release artefact has been published", body)
        for text in (
            "**Pre-Release 1a.**",
            "v0.1.0-pre.1a.1",
            "v0.1.0-pre.1a.2",
            "Linux amd64 binary archive",
            "Debian package",
            "single-host evaluation bundle",
            "disposable evaluation key",
            "they carry no deployment qualification",
            "They are not a production release",
            "no production-signed container image",
        ):
            self.assertIn(text, evaluation)
        self.assertNotIn("Every TatarusGate release is", body)
        self.assertNotIn("tatarusgate.dev", body)
        self.assertIn("security/advisories/new", body)

    def test_production_publication_requires_provenance_and_approval(self):
        body = (ROOT / "SECURITY.md").read_text()
        release = body.partition("\n## What a release has to meet\n")[2].split("\n## ", 1)[0]
        self.assertIn("before the first production release", release)
        self.assertIn("SLSA source-archive provenance", release)
        for requirement, status in (
            ("Independent second builder", "Open"),
            ("Two-maintainer release publication", "Open"),
            ("Keyless Sigstore image & binary signing", "Open"),
            ("Signed CycloneDX SBOM", "Partial"),
        ):
            self.assertIn(f"| **{requirement}** | **{status}** |", release)
        publication = body.partition("\n## What publication still requires\n")[2]
        publication = publication.split("\n---\n", 1)[0]
        self.assertIn("remain open for production publication", publication)
        self.assertIn("independent second builder", publication)
        self.assertIn("Two-maintainer approval", publication)
        self.assertIn(
            "Keyless Sigstore signatures on production binaries and container images", publication
        )
        self.assertIn("signed CycloneDX SBOM", publication)

        publication = body.partition("\n## What publication still requires\n")[2]
        publication = publication.partition("\n## ")[0].partition("\n---\n")[0]
        for phrase in (
            "remain open for production publication",
            "independent second builder",
            "publication only when the digests match",
            "Two-maintainer approval",
            "publishing identity separate from the tag creator",
            "Keyless Sigstore signatures on production binaries and container images",
            "signed CycloneDX SBOM",
        ):
            self.assertIn(phrase, publication)

    def test_scope_covers_the_code_built_from_source(self):
        body = (ROOT / "SECURITY.md").read_text()
        self.assertNotIn("or `tatarusctl` binary", body)
        self.assertIn("cargo run --locked -p tatarusctl", body)
        for path in (
            "crates/",
            "controller/",
            "reference/",
            "conformance/",
            "contracts/",
            "schemas/",
            "fuzz/",
            "examples/",
            "tools/",
            ".github/workflows/",
        ):
            self.assertIn(f"`{path}`", body, path)
        self.assertIn("local build of any code in this repository", body)

    def test_recommended_ruleset_targets_main_and_is_not_applied_here(self):
        text = (ROOT / "docs" / "governance" / "branch-protection.md").read_text()
        self.assertIn("does not perform them", text)
        ruleset = json.loads(
            (ROOT / "docs" / "governance" / "recommended-ruleset.json").read_text()
        )
        include = ruleset["conditions"]["ref_name"]["include"]
        self.assertCountEqual(include, ["~DEFAULT_BRANCH", "refs/heads/main"])
        contexts = [
            check["context"]
            for rule in ruleset["rules"]
            if rule["type"] == "required_status_checks"
            for check in rule["parameters"]["required_status_checks"]
        ]
        self.assertIn("Verified CI", contexts)


if __name__ == "__main__":
    unittest.main()
