"""Tests for coverage.py. Run: python3 -m unittest discover tools/traceability"""

import unittest

import coverage
import validate

MAP = {
    "a_library": {"level": "library", "crates": ["tatarus-core"]},
    "b_primitives": {"level": "primitives", "crates": ["tatarus-core"]},
    "c_elsewhere": {"level": "none", "elsewhere": [{"branch": "x", "crates": ["y"]}]},
    "d_nothing": {"level": "none"},
}


class Classify(unittest.TestCase):
    def test_one_component_with_no_code_anywhere_decides_it(self):
        self.assertEqual(coverage.classify(["a_library", "d_nothing"], MAP), coverage.NEEDS_UNBUILT)

    def test_code_only_on_another_branch_is_not_code_here(self):
        self.assertEqual(coverage.classify(["a_library", "c_elsewhere"], MAP), coverage.NEEDS_OTHER_BRANCH)

    def test_the_weakest_component_on_this_branch_sets_the_class(self):
        self.assertEqual(coverage.classify(["a_library", "b_primitives"], MAP), coverage.PRIMITIVES)
        self.assertEqual(coverage.classify(["a_library"], MAP), coverage.LIBRARY)

    def test_code_elsewhere_does_not_lift_a_class_above_other_branch(self):
        # A library here plus a component built only elsewhere is still not satisfiable by this branch alone.
        self.assertEqual(coverage.classify(["b_primitives", "c_elsewhere"], MAP), coverage.NEEDS_OTHER_BRANCH)


class TheCheckedInMap(unittest.TestCase):
    def test_it_covers_exactly_the_register_vocabulary_and_names_real_crates(self):
        _, errors = coverage.load_map()
        self.assertEqual(errors, [])

    def test_every_requirement_gets_a_class(self):
        data, _ = coverage.load_map()
        reqs = coverage.load_requirements()
        self.assertGreater(len(reqs), 3000)
        for r in reqs:
            self.assertIn(coverage.classify(r["components"], data["components"]), coverage.CLASSES)

    def test_the_report_on_disk_is_current(self):
        data, _ = coverage.load_map()
        self.assertEqual(coverage.REPORT.read_text(encoding="utf-8"), coverage.report(data, coverage.load_requirements()))

    def test_a_map_that_omits_a_component_is_refused(self):
        import tempfile, pathlib, yaml
        data, _ = coverage.load_map()
        del data["components"]["engine"]
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "m.yaml"
            p.write_text(yaml.safe_dump(data))
            _, errors = coverage.load_map(p)
        self.assertTrue(any("'engine'" in e for e in errors))

    def test_a_level_none_component_cannot_claim_a_crate(self):
        import tempfile, pathlib, yaml
        data, _ = coverage.load_map()
        target = next(
            (name for name, entry in data["components"].items() if entry.get("level") == "none"),
            "sdk",
        )
        data["components"][target] = {"level": "none", "crates": ["tatarus-core"]}
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "m.yaml"
            p.write_text(yaml.safe_dump(data))
            _, errors = coverage.load_map(p)
        self.assertTrue(any(target in e and "none" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
