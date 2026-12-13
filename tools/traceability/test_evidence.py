"""Tests for evidence.py. Run: python3 -m unittest discover tools/traceability"""

import copy
import re
import unittest

import coverage
import evidence

REGISTER = {rid: {} for rid in ("LIFE-001", "LIFE-002", "APR-001", "MED-010")}
evidence.PREFIX_ORDER.update({"LIFE": 0, "APR": 1, "MED": 2})

GOOD = {
    "schema_version": 1,
    "branch": "b",
    "evidence": [
        {
            "requirement": "LIFE-001",
            "covers": "partial",
            "tests": ["tatarus-mcp::lib::jsonrpc::tests::a_test"],
            "shows": "something",
            "not_shown": "something else",
        },
        {
            "requirement": "APR-001",
            "covers": "full",
            "tests": ["tatarus-registry::suite::load::a_test", "tatarus-registry::suite::load::b_test"],
            "shows": "all of it",
        },
    ],
}


def problems(change):
    data = copy.deepcopy(GOOD)
    change(data)
    return evidence.check_static(data, REGISTER)


class Static(unittest.TestCase):
    def test_a_well_formed_file_has_no_problems(self):
        self.assertEqual(evidence.check_static(GOOD, REGISTER), [])

    def test_a_requirement_that_is_not_in_the_register_is_refused(self):
        errors = problems(lambda d: d["evidence"][0].update(requirement="LIFE-999"))
        self.assertTrue(any("no such requirement" in e for e in errors), errors)

    def test_two_entries_for_one_requirement_are_refused(self):
        errors = problems(lambda d: d["evidence"].append(copy.deepcopy(d["evidence"][1])))
        self.assertTrue(any("appears twice" in e for e in errors), errors)

    def test_a_partial_entry_must_say_what_is_not_shown(self):
        errors = problems(lambda d: d["evidence"][0].update(not_shown="  "))
        self.assertTrue(any("must say what is not shown" in e for e in errors), errors)

    def test_a_full_entry_cannot_say_something_is_not_shown(self):
        errors = problems(lambda d: d["evidence"][1].update(not_shown="a gap"))
        self.assertTrue(any("make it partial" in e for e in errors), errors)

    def test_a_cover_level_that_is_not_full_or_partial_is_refused(self):
        errors = problems(lambda d: d["evidence"][0].update(covers="qualified"))
        self.assertTrue(any("covers must be one of" in e for e in errors), errors)

    def test_an_entry_with_no_tests_or_no_shows_is_refused(self):
        errors = problems(lambda d: d["evidence"][0].update(tests=[], shows=""))
        self.assertTrue(any("missing 'tests'" in e for e in errors), errors)
        self.assertTrue(any("missing 'shows'" in e for e in errors), errors)

    def test_a_test_must_be_named_package_target_path(self):
        for bad in ("a_test", "tatarus-mcp::a_test", "mcp::lib::a_test", "tatarus-mcp::lib::a test",
                    "tatarus-mcp::lib::a_test\n"):
            errors = problems(lambda d: d["evidence"][0].update(tests=[bad]))
            self.assertTrue(any("is not <package>::<target>::<path>" in e for e in errors), (bad, errors))

    def test_a_test_named_twice_in_one_entry_is_refused(self):
        errors = problems(lambda d: d["evidence"][1]["tests"].append(d["evidence"][1]["tests"][0]))
        self.assertTrue(any("named twice" in e for e in errors), errors)

    def test_an_unknown_key_is_refused_at_both_levels(self):
        self.assertTrue(any("unknown key" in e for e in problems(lambda d: d["evidence"][0].update(qualified=True))))
        self.assertTrue(any("unknown top-level key" in e for e in problems(lambda d: d.update(extra=1))))

    def test_entries_must_follow_the_order_of_the_register(self):
        errors = problems(lambda d: d["evidence"].reverse())
        self.assertTrue(any("out of order" in e for e in errors), errors)

    def test_a_file_that_is_not_a_mapping_is_refused(self):
        self.assertEqual(evidence.check_static(["x"], REGISTER), ["the evidence file is not a mapping"])


class Existence(unittest.TestCase):
    def groups(self):
        return evidence.group_tests(GOOD["evidence"])

    def test_tests_are_grouped_by_package_and_target(self):
        self.assertEqual(
            self.groups(),
            {
                ("tatarus-mcp", "lib"): ["jsonrpc::tests::a_test"],
                ("tatarus-registry", "suite"): ["load::a_test", "load::b_test"],
            },
        )

    def test_a_test_that_the_compiler_does_not_list_is_reported(self):
        have = {"jsonrpc::tests::a_test", "load::a_test"}
        errors = evidence.check_exist(self.groups(), lambda package, target: have)
        self.assertEqual(errors, ["tatarus-registry::suite::load::b_test: no such test"])

    def test_a_target_that_cannot_be_listed_is_an_error_and_not_a_pass(self):
        def lister(package, target):
            raise RuntimeError(f"cargo could not list {package}::{target}")

        errors = evidence.check_exist(self.groups(), lister)
        self.assertEqual(len(errors), 2)

    def test_every_listed_test_passes_the_check(self):
        have = {"jsonrpc::tests::a_test", "load::a_test", "load::b_test"}
        self.assertEqual(evidence.check_exist(self.groups(), lambda package, target: have), [])

    def test_an_ignored_test_is_reported(self):
        have = {"jsonrpc::tests::a_test", "load::a_test", "load::b_test"}
        ignored = lambda _package, _target: {"load::b_test"}
        errors = evidence.check_exist(self.groups(), lambda package, target: have, ignored_lister=ignored)
        self.assertEqual(errors, ["tatarus-registry::suite::load::b_test: test is #[ignore]"])


class TheCheckedInFile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reqs = coverage.load_requirements()
        cls.comp_map, cls.map_errors = coverage.load_map()
        evidence.PREFIX_ORDER.update({p: i for i, p in enumerate(dict.fromkeys(r["_prefix"] for r in cls.reqs))})
        cls.data = evidence.load_evidence()

    def test_it_is_well_formed_and_names_real_requirements(self):
        self.assertEqual(self.map_errors, [])
        self.assertEqual(evidence.check_static(self.data, {r["id"]: r for r in self.reqs}), [])

    def test_the_report_on_disk_is_current(self):
        self.assertEqual(
            evidence.REPORT.read_text(encoding="utf-8"), evidence.report(self.data, self.reqs, self.comp_map)
        )

    def test_every_named_test_has_a_function_of_that_name_in_its_own_crate(self):
        # A check that needs no compiler: a renamed or deleted test is found by a text search of the
        # crate. `evidence.py --check` is the one that asks cargo; this one runs in every CI.
        root = evidence.REPO_ROOT / "crates"
        for entry in self.data["evidence"]:
            for test in entry["tests"]:
                package, _target, path = evidence.split_test(test)
                function = path.rsplit("::", 1)[-1]
                sources = "\n".join(p.read_text(encoding="utf-8") for p in (root / package).rglob("*.rs"))
                self.assertRegex(sources, rf"\bfn {re.escape(function)}\b", test)

    def test_no_entry_claims_more_than_the_component_level_allows(self):
        # A requirement whose components include one that is not built cannot have a full entry: the
        # tests would be about a part, so the entry must say what is not shown.
        by_id = {r["id"]: r for r in self.reqs}
        for entry in self.data["evidence"]:
            if entry["covers"] != "full":
                continue
            levels = {self.comp_map["components"][c]["level"] for c in by_id[entry["requirement"]]["components"]}
            self.assertEqual(levels & {"none", "primitives"}, set(), entry["requirement"])


class ExactRun(unittest.TestCase):
    GOOD = ("running 2 tests\n"
            "test cases::second ... ok\n"
            "test first ... ok\n\n"
            "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n")
    NAMES = ["first", "cases::second"]

    def test_different_order_is_fine_but_wrong_duplicate_or_missing_names_fail(self):
        self.assertTrue(evidence.passed_exactly(self.GOOD, self.NAMES))
        panic_case = self.GOOD.replace("first ... ok", "first - should panic ... ok")
        self.assertTrue(evidence.passed_exactly(panic_case, self.NAMES))
        for output in (
            self.GOOD.replace("0.01s", "0.01s trailing data"),
            self.GOOD.replace("first", "other"),
            self.GOOD.replace("first", "cases::second"),
            self.GOOD.replace("first ... ok", "first ... ignored"),
            self.GOOD.replace("2 passed", "3 passed"),
            self.GOOD.replace("0 ignored", "1 ignored"),
            self.GOOD * 2,
            self.GOOD + "test first ... ignored, duplicate case\n",
            self.GOOD + ("running 1 test\ntest other ... ignored\n\n"
                         "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"),
            self.GOOD + "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;\n",
        ):
            with self.subTest(output=output):
                self.assertFalse(evidence.passed_exactly(output, self.NAMES))

    def test_no_empty_run_or_success_only_on_stderr(self):
        from subprocess import CompletedProcess
        from unittest.mock import patch

        self.assertTrue(evidence.run_groups({}))
        groups = {("tatarus-engine", "lib"): self.NAMES}
        for code, out, err in ((0, "", self.GOOD), (1, self.GOOD, ""), (0, self.GOOD, "")):
            with patch.object(evidence.subprocess, "run", return_value=CompletedProcess([], code, out, err)):
                self.assertEqual(not evidence.run_groups(groups), code == 0 and bool(out))

    def test_manifest_includes_exact_target_and_is_independent_of_test_order(self):
        digest = evidence.manifest_digest
        first = digest({("tatarus-engine", "lib"): self.NAMES})
        self.assertEqual(first, digest({("tatarus-engine", "lib"): self.NAMES[::-1]}))
        self.assertNotEqual(first, digest({("tatarus-engine", "suite"): self.NAMES}))


if __name__ == "__main__":
    unittest.main()
