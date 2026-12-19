"""Unit and repository-wide regression tests for tools/ci/check_doc_links.py."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools" / "ci"))
import check_doc_links  # noqa: E402


class DocLinkCheckerTests(unittest.TestCase):
    def test_repository_docs_have_no_broken_local_links(self) -> None:
        errors = check_doc_links.check_repo(ROOT)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_valid_inline_reference_and_fragment_links_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "docs" / "how-to").mkdir(parents=True)
            (root / "docs" / "how-to" / "guide.md").write_text("# Guide\n", encoding="utf-8")
            (root / "docs" / "img.svg").write_text("<svg/>", encoding="utf-8")
            (root / "README.md").write_text(
                "\n".join(
                    [
                        "[Guide](docs/how-to/guide.md#section)",
                        "![Diagram](docs/img.svg)",
                        "[Ref][g]",
                        "[External](https://example.com/not-checked)",
                        "[Self](#top)",
                        "",
                        "[g]: docs/how-to/guide.md",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(check_doc_links.check_repo(root), [])

    def test_broken_links_are_reported_with_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text(
                "Line 1\n[Missing](docs/does-not-exist.md)\n",
                encoding="utf-8",
            )
            errors = check_doc_links.check_repo(root)
            self.assertEqual(len(errors), 1)
            self.assertIn("README.md:2", errors[0])
            self.assertIn("docs/does-not-exist.md", errors[0])

    def test_fenced_and_inline_code_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text(
                "\n".join(
                    [
                        "Inline `[fake](missing.md)` should be ignored.",
                        "```markdown",
                        "[fenced](also-missing.md)",
                        "```",
                        "~~~md",
                        "[tilde](still-missing.md)",
                        "~~~",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(check_doc_links.check_repo(root), [])

    def test_path_traversal_escaping_repository_root_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "repo"
            root.mkdir()
            (root.parent / "outside.txt").write_text("secret", encoding="utf-8")
            (root / "README.md").write_text(
                "[Escape](../outside.txt)\n",
                encoding="utf-8",
            )
            errors = check_doc_links.check_repo(root)
            self.assertEqual(len(errors), 1)
            self.assertIn("escapes repository root", errors[0])


if __name__ == "__main__":
    unittest.main()
