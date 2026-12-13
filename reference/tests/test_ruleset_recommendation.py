"""The recommended ruleset names main and the item E check, and is not applied."""

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class RulesetRecommendation(unittest.TestCase):
    def test_targets_main_and_the_item_e_check(self):
        text = (ROOT / "docs" / "governance" / "branch-protection.md").read_text()
        self.assertIn("does not perform them", text)
        self.assertIn(
            "`Verified CI` is the aggregate job of `.github/workflows/verified-ci.yml`",
            text,
        )
        ruleset = json.loads(
            (ROOT / "docs" / "governance" / "recommended-ruleset.json").read_text()
        )
        self.assertCountEqual(
            ruleset["conditions"]["ref_name"]["include"],
            ["~DEFAULT_BRANCH", "refs/heads/main"],
        )
        contexts = [
            check["context"]
            for rule in ruleset["rules"]
            if rule["type"] == "required_status_checks"
            for check in rule["parameters"]["required_status_checks"]
        ]
        self.assertEqual(contexts, ["Verified CI"])


if __name__ == "__main__":
    unittest.main()
