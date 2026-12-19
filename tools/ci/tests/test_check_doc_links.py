"""Unit tests for check_doc_links.py. Run: python3 -m unittest discover -s tools/ci/tests"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from check_doc_links import (  # noqa: E402
    anchors,
    broken,
    repository_problems,
    resolve,
    slug,
    targets,
)


def check(pages, extra=()):
    """The problems in `pages`, with the pages and `extra` as the tracked tree."""
    return broken(pages, set(pages) | set(extra))


class TheRepository(unittest.TestCase):
    def test_every_link_in_tracked_markdown_resolves(self):
        # The gate itself: Verified CI runs this directory's tests on every
        # change, so a link to a removed file or heading fails the change that
        # removes it.
        self.assertEqual(repository_problems(), [])


class WhatIsALink(unittest.TestCase):
    def test_inline_links_images_and_titles(self):
        page = (
            "See [the guide](docs/guide.md) and ![a figure](img/a.svg \"Figure\").\n"
            "Angle form: [spaced](<docs/a file.md>) and [paren](docs/a_(b).md).\n"
        )
        self.assertEqual(
            targets(page),
            [(1, "docs/guide.md"), (1, "img/a.svg"), (2, "docs/a file.md"), (2, "docs/a_(b).md")],
        )

    def test_reference_definitions(self):
        page = "Text [badge][b].\n\n[b]: ci/badge.svg\n   [other]: <docs/x.md> \"t\"\n"
        self.assertEqual(targets(page), [(3, "ci/badge.svg"), (4, "docs/x.md")])

    def test_html_attributes_and_srcset(self):
        page = (
            '<img src="docs/images/hero.jpg" alt="x"/>\n'
            "<a href='docs/a.md'>a</a>\n"
            '<source srcset="docs/images/one.svg 1x, docs/images/two.svg 2x"/>\n'
        )
        self.assertEqual(
            targets(page),
            [
                (1, "docs/images/hero.jpg"),
                (2, "docs/a.md"),
                (3, "docs/images/one.svg"),
                (3, "docs/images/two.svg"),
            ],
        )

    def test_code_is_not_a_link(self):
        page = (
            "Write `[text](missing.md)` to link.\n"
            "```sh\n"
            "echo '[x](also-missing.md)'\n"
            "```\n"
            "~~~~\n"
            "[y](still-missing.md)\n"
            "~~~\n"
            "[inside the longer fence](missing-too.md)\n"
            "~~~~\n"
            "[real](present.md)\n"
        )
        self.assertEqual(targets(page), [(10, "present.md")])

    def test_a_fence_is_closed_only_by_its_own_character(self):
        page = "```\n~~~\n[x](missing.md)\n```\n[real](present.md)\n"
        self.assertEqual(targets(page), [(5, "present.md")])


class WhereALinkLeads(unittest.TestCase):
    def test_paths_are_relative_to_the_page_or_the_root(self):
        self.assertEqual(resolve("docs/how-to/a.md", "../b.md"), ("docs/b.md", ""))
        self.assertEqual(resolve("docs/how-to/a.md", "./c.md#part"), ("docs/how-to/c.md", "part"))
        self.assertEqual(resolve("docs/a.md", "/README.md"), ("README.md", ""))
        self.assertEqual(resolve("README.md", "docs/a%20b.md?plain=1"), ("docs/a b.md", ""))
        self.assertEqual(resolve("docs/a.md", "#here"), ("docs/a.md", "here"))

    def test_links_that_leave_the_repository_on_purpose_are_not_followed(self):
        for target in (
            "https://example.org/x.md",
            "http://example.org",
            "mailto:security@example.org",
            "//example.org/x",
            "tel:+10000000000",
        ):
            self.assertEqual(resolve("README.md", target), (None, None), target)

    def test_a_path_above_the_root_is_reported(self):
        self.assertEqual(resolve("README.md", "../other-repo/a.md")[0], "..")
        problems = check({"README.md": "[out](../other-repo/a.md)\n"})
        self.assertEqual(len(problems), 1)
        self.assertIn("leaves the repository", problems[0])


class BrokenLinks(unittest.TestCase):
    def test_a_link_to_a_removed_file_is_reported_with_its_line(self):
        # The case that reached main: a chart was folded into another and the
        # README kept linking to its old README.
        pages = {"README.md": "intro\n\n[chart](charts/tatarusgate/README.md)\n"}
        problems = check(pages, extra={"deploy/helm/tatarusgate/README.md"})
        self.assertEqual(
            problems,
            [
                "README.md:3: `charts/tatarusgate/README.md` names no tracked path "
                "(charts/tatarusgate/README.md)"
            ],
        )

    def test_tracked_files_and_directories_resolve(self):
        pages = {
            "README.md": "[f](docs/a.md) [d](docs) [d2](docs/how-to/) [code](crates/x/src/lib.rs)\n",
            "docs/a.md": "[up](../README.md) [root](/README.md)\n",
        }
        extra = {"docs/how-to/b.md", "crates/x/src/lib.rs"}
        self.assertEqual(check(pages, extra), [])

    def test_a_file_that_is_only_in_the_working_copy_does_not_count(self):
        # `tracked` is what `git ls-files` lists; nothing is read from disk here.
        problems = check({"README.md": "[local](notes/untracked.md)\n"})
        self.assertEqual(len(problems), 1)

    def test_a_directory_is_not_matched_by_a_name_prefix(self):
        problems = check({"README.md": "[d](doc)\n"}, extra={"docs/a.md"})
        self.assertEqual(len(problems), 1)

    def test_a_fragment_must_be_a_heading_of_the_page_it_names(self):
        pages = {
            "README.md": "[ok](docs/a.md#the-claims) [gone](docs/a.md#the-promises) [self](#top)\n\n# Top\n",
            "docs/a.md": "# A\n\n## The claims\n",
        }
        self.assertEqual(
            check(pages),
            ["README.md:1: `docs/a.md#the-promises` names no heading of docs/a.md"],
        )

    def test_a_fragment_on_a_file_that_is_not_markdown_is_not_judged(self):
        pages = {"README.md": "[line](crates/x/src/lib.rs#L10)\n"}
        self.assertEqual(check(pages, extra={"crates/x/src/lib.rs"}), [])


class Headings(unittest.TestCase):
    def test_slugs_follow_the_host(self):
        self.assertEqual(slug("The Why"), "the-why")
        self.assertEqual(slug("RC-1. There is no way round"), "rc-1-there-is-no-way-round")
        self.assertEqual(
            slug("3. Deterministic Path Unit Costs & Measurement Methodology (`RMP-067`)"),
            "3-deterministic-path-unit-costs--measurement-methodology-rmp-067",
        )
        self.assertEqual(slug("Why [Cedar](https://example.org) *first*"), "why-cedar-first")
        self.assertEqual(slug("snake_case and UPPER"), "snake_case-and-upper")

    def test_repeated_headings_are_numbered(self):
        page = "# Scope\n\n## Scope\n\n### Scope\n"
        self.assertEqual(anchors(page), {"scope", "scope-1", "scope-2"})

    def test_setext_headings_and_written_ids(self):
        page = 'Overview\n========\n\nDetail\n------\n\n<a id="what-runs-today"></a>\n<a name="Legacy"></a>\n'
        self.assertEqual(anchors(page), {"overview", "detail", "what-runs-today", "Legacy"})

    def test_a_heading_inside_a_fence_is_not_a_heading(self):
        page = "# Real\n\n```md\n# Example\n```\n"
        self.assertEqual(anchors(page), {"real"})

    def test_an_id_written_as_an_example_is_not_an_anchor(self):
        page = '# Real\n\nWrite `<a id="example">` to add one.\n'
        self.assertEqual(anchors(page), {"real"})


if __name__ == "__main__":
    unittest.main()
