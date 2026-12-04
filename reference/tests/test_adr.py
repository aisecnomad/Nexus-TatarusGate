"""The language ADR records the closed ballot and does not decide what it blocked."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADR = (ROOT / "docs" / "adr" / "0001-language-follows-the-plane.md").read_text()


class LanguageDecision(unittest.TestCase):
    def test_supersedes_both_ledger_texts(self):
        self.assertIn("7395424281", ADR)
        self.assertIn("7395445044", ADR)
        self.assertIn("Supersedes", ADR)

    def test_records_the_approved_rows_and_the_blocked_ones(self):
        for phrase in (
            "V1 `tatarusctl`",
            "**Rust**",
            "V2a `pkg/registry` in PR #3 now",
            "**Defer**",
            "V2b verify-only Go receipt-chain verifier",
            "**Keep**",
            "V4 adapters",
            "V3 B, one workspace and its owners",
            "**Not approved**",
            "V3 D, landing order",
        ):
            self.assertIn(phrase, ADR)

    def test_does_not_land_the_engine_fixes(self):
        self.assertIn("does not land those engine fixes", ADR)
        self.assertIn("d9b5bfa", ADR)
        self.assertIn("still open", ADR)


if __name__ == "__main__":
    unittest.main()
