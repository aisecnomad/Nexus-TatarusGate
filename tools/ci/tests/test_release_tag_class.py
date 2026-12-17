"""Prerelease tags are not final releases, and the push filter says so too.

GitHub's tag filter matches the whole name. `+` means one or more of the
preceding character or class, `*` means any run that does not contain `/`,
and a name with no wildcard matches only itself. The cheat sheet's
`v[12].[0-9]+.[0-9]+` example is the same rule this test applies to the
workflow's final-release pattern.
"""

from __future__ import annotations

import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from release_tag_class import classify  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / ".github" / "workflows" / "slsa-provenance.yml"
FINAL_TAG_FILTER = "v[0-9]+.[0-9]+.[0-9]+"


def github_filter_regex(pattern: str) -> str:
    """Full-match translation of one GitHub Actions tag or branch filter."""
    pieces = ["^"]
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            if pattern.startswith("**", i):
                pieces.append(".*")
                i += 2
            else:
                pieces.append("[^/]*")
                i += 1
            continue
        if ch == "[":
            end = pattern.index("]", i)
            pieces.append(pattern[i : end + 1])
            i = end + 1
            continue
        if ch in "+?":
            pieces[-1] = pieces[-1] + ch
            i += 1
            continue
        pieces.append(re.escape(ch))
        i += 1
    pieces.append("$")
    return "".join(pieces)


def matches(pattern: str, name: str) -> bool:
    return re.fullmatch(github_filter_regex(pattern), name) is not None


class GithubTagFilter(unittest.TestCase):
    def test_the_cheat_sheet_examples(self):
        self.assertTrue(matches("v2*", "v2"))
        self.assertTrue(matches("v2*", "v2.0"))
        self.assertTrue(matches("v2*", "v2.9"))
        self.assertTrue(matches("v2*", "v2.0.0-rc.1"))
        self.assertTrue(matches("v[12].[0-9]+.[0-9]+", "v1.10.1"))
        self.assertTrue(matches("v[12].[0-9]+.[0-9]+", "v2.0.0"))
        self.assertFalse(matches("v[12].[0-9]+.[0-9]+", "v1.10"))
        self.assertFalse(matches("v[12].[0-9]+.[0-9]+", "v1.10.1-rc.1"))
        self.assertFalse(matches("v[12].[0-9]+.[0-9]+", "v3.0.0"))
        self.assertTrue(matches("main", "main"))
        self.assertFalse(matches("main", "main-extra"))

    def test_the_release_workflow_triggers_only_on_a_final_tag(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        filters = re.findall(r"(?m)^    tags: \['([^']+)'\]$", text)
        self.assertEqual(filters, [FINAL_TAG_FILTER])
        accept = ("v0.1.0", "v10.20.30", "v1.2.3")
        reject = (
            "v0.1.0-rc.1",
            "v0.1.0-rc.1+build",
            "v0.1.0+build.1",
            "v1.2",
            "v1.2.3.4",
            "v1",
            "v0.1.0rc1",
            "release",
        )
        for name in accept:
            with self.subTest(name=name):
                self.assertTrue(matches(FINAL_TAG_FILTER, name))
        for name in reject:
            with self.subTest(name=name):
                self.assertFalse(matches(FINAL_TAG_FILTER, name))
        self.assertIn('python3 -I tools/ci/release_tag_class.py "$TAG"', text)


class ReleaseTagClass(unittest.TestCase):
    def test_a_final_tag_is_not_a_prerelease(self):
        for tag in ("v0.1.0", "v10.20.30"):
            self.assertEqual(classify(tag), "final", tag)

    def test_a_prerelease_or_build_tag_is_not_a_final_release(self):
        for tag in ("v0.1.0-rc.1", "v0.1.0-alpha", "v0.1.0+build.1", "v1.2.3-rc.1+build"):
            self.assertEqual(classify(tag), "prerelease", tag)

    def test_anything_else_is_refused(self):
        for tag in ("", "v1.2", "v1.2.3.4", "v0.1.0-", "v0.1.0+", "v0.1.0rc1", "1.2.3", "v0.1.0-rc.1 ",
                    "v0.1.0-.rc", "v0.1.0-rc..1", "v0.1.0+foo.", "v0.1.0-rc+.1"):
            self.assertEqual(classify(tag), "refused", tag)


if __name__ == "__main__":
    unittest.main()
