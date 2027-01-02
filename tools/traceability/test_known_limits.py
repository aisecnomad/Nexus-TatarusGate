"""Tests for known_limits.py. Run: python3 -m unittest discover tools/traceability"""

import contextlib
import tempfile
import unittest
from pathlib import Path

import known_limits

RUST = """\
mod rotation {
    #[test]
    fn a_chain_that_others_can_write_is_refused() {}

    fn helper_that_is_not_a_test() {}

    /// A doc comment and stacked attributes still leave the function a test.
    #[test]
    #[ignore = "needs a database"]
    fn stacked_attributes_count() {}
}

#[tokio::test(
    flavor = "multi_thread",
    worker_threads = 2,
)]
async fn an_async_test_counts() {}

#[test]
fn prev_test() {}
const NOT_AN_ATTR: (i32, i32) = (
    1,
    2,
);
fn comma_helper_is_not_a_test() {}

proptest! {
    fn a_property_counts(x in 0..10) {}
}
"""

PYTHON = "def test_a_python_test():\n    pass\n\ndef not_a_test():\n    pass\n"
GO = "package p\n\nfunc TestAGoTest(t *testing.T) {}\n\nfunc notATest() {}\n"


@contextlib.contextmanager
def make_repo(doc: str):
    with tempfile.TemporaryDirectory(prefix="known-limits-") as tmp:
        root = Path(tmp)
        (root / "crates" / "tatarus-demo" / "src").mkdir(parents=True)
        (root / "crates" / "tatarus-demo" / "tests").mkdir()
        (root / "crates" / "tatarus-demo" / "Cargo.toml").write_text(
            "[package]\nname='tatarus-demo'\n"
        )
        (root / "crates" / "tatarus-demo" / "src" / "lib.rs").write_text(RUST)
        (root / "crates" / "tatarus-demo" / "tests" / "admission.rs").write_text(
            "#[test]\nfn plain_test() {}\n"
        )
        (root / "reference").mkdir()
        (root / "reference" / "test_x.py").write_text(PYTHON)
        (root / "controller").mkdir()
        (root / "controller" / "x_test.go").write_text(GO)
        (root / "docs" / "kernel").mkdir(parents=True)
        (root / known_limits.DOC).write_text(doc)
        yield root


def problems(doc: str) -> list[str]:
    with make_repo(doc) as root:
        return known_limits.check(root)


class Resolution(unittest.TestCase):
    def test_a_defined_test_passes(self):
        self.assertEqual(problems("| X | Pinned by `plain_test`. |\n"), [])

    def test_qualified_elided_and_glob_forms_pass(self):
        doc = (
            "| a | Pinned by `rotation::a_chain_that_others_can_write_is_refused`, "
            "`..::an_async_test_counts`, `stacked_attributes_count` and `rotation::*`. |\n"
        )
        self.assertEqual(problems(doc), [])

    def test_file_and_crate_citations_pass(self):
        self.assertEqual(problems("| a | (pinned by `tests/admission.rs` and the `tatarus-demo` tests) |\n"), [])

    def test_python_go_and_property_tests_pass(self):
        doc = "| a | Pinned by `test_a_python_test`, `TestAGoTest` and `a_property_counts`. |\n"
        self.assertEqual(problems(doc), [])

    def test_a_missing_test_is_reported_with_its_line(self):
        found = problems("intro\n| a | Pinned by `deleted_long_ago`. |\n")
        self.assertEqual(len(found), 1)
        self.assertIn(":2:", found[0])
        self.assertIn("not defined", found[0])

    def test_a_helper_with_the_cited_name_does_not_count(self):
        found = problems("| a | Pinned by `helper_that_is_not_a_test`. |\n")
        self.assertEqual(len(found), 1)
        self.assertIn("not as a test", found[0])
        self.assertTrue(problems("| a | Pinned by `comma_helper_is_not_a_test`. |\n"))
        self.assertTrue(problems("| a | Pinned by `not_a_test`. |\n"))
        self.assertTrue(problems("| a | Pinned by `notATest`. |\n"))

    def test_a_markdown_stem_is_not_a_module(self):
        with make_repo("| a | Pinned by `README::plain_test`. |\n") as root:
            (root / "README.md").write_text("not a module\n")
            found = known_limits.check(root)
        self.assertEqual(len(found), 1)
        self.assertIn("`README`", found[0])

    def test_a_missing_qualifier_is_reported(self):
        found = problems("| a | Pinned by `vanished::plain_test`. |\n")
        self.assertEqual(len(found), 1)
        self.assertIn("`vanished`", found[0])

    def test_a_missing_file_or_mistyped_crate_is_reported(self):
        self.assertTrue(problems("| a | Pinned by `tests/gone.rs`. |\n"))
        self.assertTrue(problems("| a | Pinned by `tatarus-demoo`. |\n"))

    def test_a_bare_glob_is_reported(self):
        self.assertTrue(problems("| a | Pinned by `*`. |\n"))

    def test_every_bad_citation_in_a_row_is_reported(self):
        found = problems("| a | Pinned by `gone_one` and `gone_two` and `plain_test`. |\n")
        self.assertEqual(len(found), 2)


class Segmentation(unittest.TestCase):
    def tokens(self, text):
        return [token for _, token in known_limits.citations(text)]

    def test_the_citation_ends_at_the_closing_parenthesis(self):
        self.assertEqual(self.tokens("(pinned by `a_test`). It uses `unrelated_code`."), ["a_test"])

    def test_the_citation_ends_at_the_sentence(self):
        self.assertEqual(self.tokens("Pinned by `a_test`. See `other_thing`."), ["a_test"])

    def test_the_citation_ends_at_the_table_cell(self):
        self.assertEqual(self.tokens("Pinned by `a_test` | `next_cell`"), ["a_test"])

    def test_a_full_stop_inside_a_path_does_not_end_it(self):
        self.assertEqual(self.tokens("pinned by `a_test` and `tests/admission.rs`)."), ["a_test", "tests/admission.rs"])

    def test_covered_by_is_a_citation_too(self):
        self.assertEqual(self.tokens("covered by `a_test`."), ["a_test"])

    def test_prose_without_a_citation_phrase_yields_nothing(self):
        self.assertEqual(self.tokens("Uses `some_code` and `other_code`."), [])

    def test_a_table_row_cites_a_test_named_without_pinned_by(self):
        self.assertEqual(
            self.tokens("| S2 | The mTLS test `session_worker::plain_test` covers the endpoint. |"),
            ["session_worker::plain_test"],
        )
        self.assertEqual(
            self.tokens("| EG4 | tested on scripted streams (`a_request_with_trailers_is_refused`). |"),
            ["a_request_with_trailers_is_refused"],
        )

    def test_a_table_row_does_not_cite_a_function_or_a_crate_path(self):
        self.assertEqual(
            self.tokens("| W3 | `WalStore::append` and `tatarus_token::verify` and `state_dir`. |"),
            [],
        )


class ImplicitCitations(unittest.TestCase):
    """A test name in a table row counts even without "pinned by"."""

    def tokens(self, text):
        return [token for _, token in known_limits.implicit_citations(text)]

    def test_a_sentence_like_name_in_a_row_is_an_implicit_citation(self):
        self.assertEqual(
            self.tokens("| a | The test `a_chain_that_others_can_write_is_refused` covers it. |\n"),
            ["a_chain_that_others_can_write_is_refused"],
        )
        self.assertEqual(
            self.tokens("| a | (live: `rotation::a_chain_that_others_can_write_is_refused`) |\n"),
            ["rotation::a_chain_that_others_can_write_is_refused"],
        )

    def test_api_names_and_short_identifiers_are_not(self):
        self.assertEqual(self.tokens("| a | `Store::open`, `max_connection_age`, `not_after`, `WalStore::append` |\n"), [])

    def test_an_explicit_citation_is_not_counted_twice(self):
        self.assertEqual(self.tokens("| a | Pinned by `a_chain_that_others_can_write_is_refused`. |\n"), [])

    def test_prose_outside_a_table_is_left_alone(self):
        self.assertEqual(self.tokens("The test `a_chain_that_others_can_write_is_refused` covers it.\n"), [])

    def test_a_defined_test_passes_and_a_deleted_one_is_reported(self):
        page = "| a | Pinned by `plain_test`. |\n| b | The test `a_chain_that_others_can_write_is_refused` covers it. |\n"
        self.assertEqual(problems(page), [])
        found = problems(page + "| c | (`a_test_that_was_deleted_long_ago_and_is_gone`) |\n")
        self.assertEqual(len(found), 1)
        self.assertIn("reads as a test name", found[0])
        self.assertIn(":3:", found[0])

    def test_a_long_identifier_that_exists_in_the_tree_is_not_a_finding(self):
        # `helper_that_is_not_a_test` is a function in the fixture, not a test; a row may name it.
        self.assertEqual(problems("| a | Pinned by `plain_test`. |\n| b | See `helper_that_is_not_a_test`. |\n"), [])

    def test_a_missing_module_is_still_reported(self):
        found = problems("| a | Pinned by `plain_test`. |\n| b | `nowhere::a_chain_that_others_can_write_is_refused` |\n")
        self.assertEqual(len(found), 1)
        self.assertIn("no module", found[0])


class RowNumbers(unittest.TestCase):
    """A row number names one limit in its section."""

    HEAD = "| # | Severity | Limit |\n| --- | --- | --- |\n"
    PINNED = "| QL-1 | Low | Pinned by `plain_test`. |\n"

    def test_a_number_used_twice_in_a_section_is_reported_with_both_lines(self):
        doc = f"## Release\n\n{self.HEAD}{self.PINNED}| QL-2 | Low | one limit |\n| QL-2 | Low | another |\n"
        found = problems(doc)
        self.assertEqual(len(found), 1, found)
        self.assertIn(":7:", found[0])
        self.assertIn("`QL-2`", found[0])
        self.assertIn("line 6", found[0])

    def test_a_second_table_in_the_same_section_cannot_reuse_a_number(self):
        doc = f"## Release\n\n{self.HEAD}{self.PINNED}\nMore.\n\n{self.HEAD}{self.PINNED}"
        found = problems(doc)
        self.assertEqual(len(found), 1, found)
        self.assertIn("`QL-1`", found[0])

    def test_two_sections_may_use_the_same_number(self):
        # Each section numbers its own rows, and some prefixes (`W2`, `S2`) serve two sections.
        doc = f"## tatarus-wal\n\n{self.HEAD}{self.PINNED}\n## The workspace\n\n{self.HEAD}{self.PINNED}"
        self.assertEqual(problems(doc), [])


class EmptyPage(unittest.TestCase):
    def test_a_page_with_no_citations_is_refused(self):
        # A changed page or a broken pattern must not turn the check into a silent pass.
        found = problems("# Known limits\n\nNothing cited here.\n")
        self.assertEqual(len(found), 1)
        self.assertIn("no citations found", found[0])


class TheCheckedInPage(unittest.TestCase):
    def test_every_cited_test_exists(self):
        self.assertEqual(known_limits.check(), [])

    def test_the_page_cites_a_meaningful_number_of_tests(self):
        text = (known_limits.REPO_ROOT / known_limits.DOC).read_text(encoding="utf-8")
        self.assertGreaterEqual(len(list(known_limits.citations(text))), 20)
        self.assertGreaterEqual(len(list(known_limits.implicit_citations(text))), 15)

    def test_the_fixed_policy_limit_is_gone_and_its_test_is_real(self):
        text = (known_limits.REPO_ROOT / known_limits.DOC).read_text(encoding="utf-8")
        self.assertNotIn("| P2 |", text)
        index = known_limits.build_index()
        self.assertIn("a_permit_limited_by_an_unless_clause_that_reads_has_is_refused_at_load", index.tests)


if __name__ == "__main__":
    unittest.main()
