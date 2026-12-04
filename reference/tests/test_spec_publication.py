"""The published specification keeps the MIT licence and leaves owner choices open."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = (ROOT / "docs" / "spec" / "architecture.md").read_text()
OPEN = (ROOT / "docs" / "spec" / "open-questions.md").read_text()


class SpecificationPublication(unittest.TestCase):
    def test_licence_is_mit_and_figures_are_not_broken_links(self):
        self.assertIn("TatarusGate's own code is MIT", SPEC)
        self.assertNotIn("own code is Apache-2.0", SPEC)
        self.assertNotIn("media/image", SPEC)
        self.assertIn("open-questions.md", SPEC)

    def test_owner_choices_stay_open(self):
        for heading in (
            "C-1. Missing tabs.",
            "C-3. JSON-RPC `-32080`.",
            "C-4. Tool-pin allowlist.",
            "C-5. Who approves a taint hold.",
            "C-12. Provider-hosted tools.",
            "C-13. A second region",
            "C-16. Schedule.",
            "C-17. Where the Engine runs.",
        ):
            self.assertIn(heading, OPEN)
        self.assertIn("**open** is not answered here", OPEN)
        self.assertIn("C-2. Licence.", OPEN)
        # The resolved licence is the one fact. The other headings are not marked resolved.
        resolved = OPEN.split("## Open, because", 1)[0]
        self.assertIn("C-2. Licence.", resolved)
        self.assertNotIn("C-5.", resolved)


if __name__ == "__main__":
    unittest.main()
