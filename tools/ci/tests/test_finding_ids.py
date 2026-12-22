"""docs/kernel/finding-ids.md explains every kind of finding ID that the code cites."""

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PAGE = ROOT / "docs" / "kernel" / "finding-ids.md"

# The forms that finding IDs have, with N for a number. On the page an `n` stands for it.
# `T-n`, `D4-n`, `D5-n` and `G2-n` are left out, because too much else looks like them.
FORMS = (
    r"[A-Z]+-(?:AUD|SWARM)-N",
    r"CCA-N",
    r"Grok-N",
    r"FN-N",
    r"[ML]-N-N",
    r"#N-[ML]N",
    r"(?:R2|CA|CP)-[HML]N",
)


def kinds(text):
    """The finding IDs in `text`, with their numbers left out."""
    pattern = "|".join(FORMS).replace("N", r"(?:\d+|n)")
    found = re.findall(rf"(?<![\w-])(?:{pattern})(?!\w)", text)
    return {re.sub(r"\d+", "n", finding) for finding in found}


class FindingIds(unittest.TestCase):
    def test_the_page_explains_what_the_code_cites_and_nothing_else(self):
        # The IDs that the next test makes up are not citations.
        left_out = ("docs", "*.md", "*.lock", Path(__file__).resolve().relative_to(ROOT).as_posix())
        code = subprocess.run(
            ["git", "grep", "-hIE", r"[A-Za-z0-9]-[A-Z]*[0-9]", "--", ".", *(f":!{path}" for path in left_out)],
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout
        self.assertEqual(kinds(PAGE.read_text(encoding="utf-8")), kinds(code))

    def test_a_new_kind_of_id_would_be_noticed(self):
        self.assertEqual(
            kinds("(`XY-AUD-012`, AG-AUD-007; F118-2 M-60-1 #87-L1 R2-H6 CA-M9.2)"),
            {"XY-AUD-n", "AG-AUD-n", "Fn-n", "M-n-n", "#n-Ln", "Rn-Hn", "CA-Mn"},
        )
        self.assertEqual(kinds("SHA-256 POL-047 INV-01 X86-64 CVE-2021-42574 GPL-3"), set())
