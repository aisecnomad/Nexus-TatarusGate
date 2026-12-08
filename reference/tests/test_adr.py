"""The language ADR records the closed ballot, does not decide what it blocked, and links subsequent decisions."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADR = (ROOT / "docs" / "adr" / "0001-language-follows-the-plane.md").read_text(encoding="utf-8")


class LanguageDecision(unittest.TestCase):
    def test_supersedes_both_ledger_texts(self):
        self.assertIn("7395424281", ADR)
        self.assertIn("7395445044", ADR)
        self.assertIn("Supersedes", ADR)

    def test_records_the_approved_rows_and_the_blocked_ones(self):
        rows = {
            line.split("|")[1].strip(): line.split("|")[2].strip()
            for line in ADR.splitlines()
            if line.startswith("| V")
        }
        expected = {
            "V1 `tatarusctl`": "**Rust**",
            "V2a `pkg/registry` in PR #3 now": "**Defer**",
            "V2b verify-only Go receipt-chain verifier": "**Keep**",
            "V2c verify-only Go DSSE": "**Keep**",
            "V3 C, contracts before implementations": "**Accept**",
            "V3 E, one required `verified` check and a protected `main`": "**Accept**",
            "V4 adapters": "**Rust**",
            "V3 B, one workspace and its owners": "**Not approved**",
            "V3 D, landing order": "**Not approved**",
        }
        for item, result in expected.items():
            self.assertEqual(rows.get(item), result, item)

    def test_does_not_land_the_engine_fixes(self):
        self.assertIn("does not land those engine fixes", ADR)
        self.assertIn("d9b5bfa", ADR)
        self.assertIn("still open", ADR)

    def test_subsequent_decisions_addendum_links_settled_adrs_and_ruleset(self):
        addendum = ADR.split("## Subsequent Decisions (Addendum)", 1)[1]
        for marker in ("28669761", "0018-the-decision-path-is-a-library.md",
                       "0019-unsupported-tool-members.md", "0016-licence.md",
                       "check_go_differential.py"):
            self.assertIn(marker, addendum)


if __name__ == "__main__":
    unittest.main()
