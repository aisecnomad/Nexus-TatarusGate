"""The recommended ruleset names main and the item E check, and is not applied."""

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class RulesetRecommendation(unittest.TestCase):
    def test_targets_main_and_the_item_e_check(self):
        text = (ROOT / "docs" / "governance" / "branch-protection.md").read_text()
        self.assertIn("does not perform them", text)
        self.assertIn("the job of that name in `.github/workflows/verified-ci.yml`", text)
        ruleset = json.loads(
            (ROOT / "docs" / "governance" / "recommended-ruleset.json").read_text()
        )
        self.assertEqual(
            ruleset["conditions"]["ref_name"]["include"],
            ["refs/heads/main"],
        )
        contexts = [
            check["context"]
            for rule in ruleset["rules"]
            if rule["type"] == "required_status_checks"
            for check in rule["parameters"]["required_status_checks"]
        ]
        self.assertEqual(contexts, ["verified"])


if __name__ == "__main__":
    unittest.main()
