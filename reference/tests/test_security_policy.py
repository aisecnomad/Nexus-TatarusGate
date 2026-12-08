"""SECURITY.md must not claim a release that does not exist."""

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class SecurityPolicy(unittest.TestCase):
    def test_no_release_is_claimed_as_signed(self):
        body = (ROOT / "SECURITY.md").read_text()
        self.assertIn("No release has been published", body)
        self.assertNotIn("Every TatarusGate release is", body)
        self.assertNotIn("tatarusgate.dev", body)
        self.assertIn("security/advisories/new", body)

    def test_recommended_ruleset_targets_main_with_verified_ci(self):
        text = (ROOT / "docs" / "governance" / "branch-protection.md").read_text()
        self.assertIn("Ruleset `main`", text)
        self.assertIn("active, no bypass actors", text)
        self.assertIn("does not perform them", text)
        ruleset = json.loads(
            (ROOT / "docs" / "governance" / "recommended-ruleset.json").read_text()
        )
        include = ruleset["conditions"]["ref_name"]["include"]
        self.assertEqual(include, ["refs/heads/main"])
        contexts = [
            check["context"]
            for rule in ruleset["rules"]
            if rule["type"] == "required_status_checks"
            for check in rule["parameters"]["required_status_checks"]
        ]
        self.assertIn("Verified CI", contexts)


if __name__ == "__main__":
    unittest.main()
