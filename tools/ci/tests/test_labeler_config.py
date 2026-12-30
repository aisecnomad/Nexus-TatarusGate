"""Regression checks for .github/labeler.yml key uniqueness (js-yaml fails on duplicates)."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[3]
TOP_LEVEL_KEY = re.compile(r"^([A-Za-z0-9_.-]+)\s*:")


class LabelerConfigTests(unittest.TestCase):
    def test_labeler_has_no_duplicate_top_level_keys(self):
        labeler = ROOT / ".github" / "labeler.yml"
        seen: list[str] = []
        duplicates: list[str] = []
        for raw_line in labeler.read_text(encoding="utf-8").splitlines():
            match = TOP_LEVEL_KEY.match(raw_line)
            if not match:
                continue
            key = match.group(1)
            if key in seen:
                duplicates.append(key)
            else:
                seen.append(key)
        self.assertEqual(duplicates, [], f"duplicate top-level keys in .github/labeler.yml: {duplicates}")
        for required in ("rust", "python", "go", "docker", "security", "ci", "reference", "phase-0"):
            self.assertIn(required, seen)


if __name__ == "__main__":
    unittest.main()
