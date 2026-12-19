"""coverage_ratchet.py floors the committed baseline and fails only below it.

Runs in the Verified CI lane "The checker's own tests". The tests pin the
three verdict classes (pass at or above the floor, regression below it,
malformed input), the baseline file the lane ships with, and the workflow's
wiring to the pinned fetch script and both JSON inputs.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools" / "ci"))
from coverage_ratchet import (  # noqa: E402
    SCHEMA,
    InputError,
    current_percent,
    read_baseline,
)

RATCHET = ROOT / "tools" / "ci" / "coverage_ratchet.py"
BASELINE = ROOT / "tools" / "ci" / "coverage-baseline.json"
WORKFLOW = ROOT / ".github" / "workflows" / "coverage.yml"


def export(percent, covered, count):
    return {
        "type": "llvm.coverage.json.export",
        "data": [
            {
                "files": [],
                "totals": {
                    "lines": {"percent": percent, "covered": covered, "count": count}
                },
            }
        ],
    }


def baseline(percent=80.0, tolerance=0.5):
    return {
        "schema": "tatarus.coverage-baseline/v1",
        "lines_percent": percent,
        "tolerance_pp": tolerance,
        "source": {"commit": None, "run": None, "date": None},
    }


class TestCurrentPercent(unittest.TestCase):
    def test_reads_line_totals(self):
        self.assertEqual(current_percent(export(87.51, 12051, 13770))[0], 87.51)

    def test_rejects_missing_totals(self):
        with self.assertRaises(InputError):
            current_percent({"data": [{"totals": {}}]})

    def test_rejects_implausible_totals(self):
        with self.assertRaises(InputError):
            current_percent(export(101.0, 10, 9))
        with self.assertRaises(InputError):
            current_percent(export(50.0, 20, 10))


class TestBaselineFile(unittest.TestCase):
    def test_shipped_baseline_is_valid(self):
        # The floor starts at 0.0, which arms nothing, and the one-file PR that
        # records the first run raises it; this test must pass on both.
        shipped = read_baseline(BASELINE)
        self.assertGreaterEqual(shipped["lines_percent"], 0.0)
        self.assertLessEqual(shipped["lines_percent"], 100.0)
        self.assertGreater(shipped["tolerance_pp"], 0.0)

    def test_rejects_a_boolean_percentage(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as tmp:
            json.dump(
                {"schema": SCHEMA, "lines_percent": True, "tolerance_pp": 1}, tmp
            )
            path = pathlib.Path(tmp.name)
        with self.assertRaises(InputError):
            read_baseline(path)

    def test_rejects_wrong_schema(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        ) as tmp:
            json.dump({"schema": "other", "lines_percent": 1, "tolerance_pp": 1}, tmp)
            path = pathlib.Path(tmp.name)
        with self.assertRaises(InputError):
            read_baseline(path)


class TestVerdicts(unittest.TestCase):
    def run_ratchet(self, pct, covered, count, base_pct=80.0, tol=0.5, env=None):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            current = td / "current.json"
            current.write_text(json.dumps(export(pct, covered, count)), encoding="utf-8")
            base = td / "baseline.json"
            base.write_text(json.dumps(baseline(base_pct, tol)), encoding="utf-8")
            run_env = dict(os.environ)
            if env:
                run_env.update(env)
            return subprocess.run(
                [sys.executable, str(RATCHET), "--current", str(current),
                 "--baseline", str(base)],
                capture_output=True, text=True, env=run_env,
            )

    def test_passes_at_the_floor(self):
        proc = self.run_ratchet(79.6, 1, 2)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("pass", proc.stdout)

    def test_fails_below_the_floor(self):
        proc = self.run_ratchet(79.4, 1, 2)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("REGRESSION", proc.stdout)
        self.assertIn("below the floor", proc.stderr)

    def test_improvement_offers_the_armed_baseline(self):
        proc = self.run_ratchet(
            83.25, 2, 3,
            env={
                "GITHUB_SHA": "a" * 40,
                "GITHUB_SERVER_URL": "https://github.com",
                "GITHUB_REPOSITORY": "aisecnomad/Nexus-TatarusGate",
                "GITHUB_RUN_ID": "50387967986",
            },
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('"lines_percent": 83.25', proc.stdout)
        self.assertIn("actions/runs/50387967986", proc.stdout)

    def test_malformed_current_is_an_input_error_not_a_regression(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            (td / "current.json").write_text("{}", encoding="utf-8")
            (td / "baseline.json").write_text(json.dumps(baseline()), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(RATCHET), "--current", str(td / "current.json"),
                 "--baseline", str(td / "baseline.json")],
                capture_output=True, text=True,
            )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("input error", proc.stderr)


class TestWorkflowWiring(unittest.TestCase):
    """The lane must reference the pinned fetch, the baseline and the ratchet,
    and must stay out of merge-blocking paths."""

    @classmethod
    def setUpClass(cls):
        cls.code = WORKFLOW.read_text(encoding="utf-8")

    def test_references_fetch_baseline_and_ratchet(self):
        for needle in (
            "fetch_cargo_llvm_cov.sh",
            "tools/ci/coverage_ratchet.py",
            "tools/ci/coverage-baseline.json",
            "llvm-cov --workspace --locked --json",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.code)

    def test_reports_without_blocking_merges(self):
        self.assertIn("workflow_dispatch:", self.code)
        self.assertNotIn("pull_request:", self.code)

    def test_workflow_file_stays_named_coverage(self):
        self.assertIn("name: Coverage", self.code)


if __name__ == "__main__":
    unittest.main()
