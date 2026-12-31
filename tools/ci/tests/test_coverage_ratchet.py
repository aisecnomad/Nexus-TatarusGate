"""coverage_ratchet.py floors the committed baseline and fails only below it.

Runs in the Verified CI lane "The checker's own tests". The tests pin the
three verdict classes (pass at or above the floor, regression below it,
malformed input), the baseline file the lane ships with, and the workflow's
wiring to the pinned fetch script and both JSON inputs.
"""

import json
import os
import pathlib
import re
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
        self.assertEqual(current_percent(export(87.51, 8751, 10000))[0], 87.51)

    def test_rejects_missing_totals(self):
        with self.assertRaises(InputError):
            current_percent({"data": [{"totals": {}}]})

    def test_rejects_implausible_totals(self):
        with self.assertRaises(InputError):
            current_percent(export(101.0, 10, 9))
        with self.assertRaises(InputError):
            current_percent(export(50.0, 20, 10))

    def test_disagreed_empty_ambiguous_and_mistyped_totals_fail(self):
        two = export(99, 99, 100)
        two["data"] *= 2
        for bad in (two, export(99, 2, 10), export(0, 0, 0), export(50, True, 2),
                    export("50", 1, 2), export(50, 1, 2.0), export(50, 1, "2")):
            with self.subTest(bad=bad), self.assertRaises(InputError):
                current_percent(bad)

    def test_llvm_fractional_percentage_is_derived_from_counts(self):
        self.assertEqual(current_percent(export(66.666666666667, 2, 3)), (66.67, 2, 3))


class TestBaselineFile(unittest.TestCase):
    def test_shipped_baseline_is_valid(self):
        shipped = read_baseline(BASELINE)
        if shipped["lines_percent"] is None:
            self.assertRegex(shipped["source"]["commit"], r"^[0-9a-f]{40}$")
        else:
            self.assertGreater(shipped["lines_percent"], shipped["tolerance_pp"])
        self.assertLessEqual(shipped["tolerance_pp"], 0.5)

    def test_disabled_baselines_and_unpinned_references_fail(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "baseline.json"
            for bad in (baseline(0), baseline(0.5), baseline(None), baseline(80, 0.51)):
                path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(InputError):
                    read_baseline(path)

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

    def test_rejects_malformed_source_provenance_and_nonstandard_constants(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "baseline.json"
            missing = baseline(80.0)
            del missing["source"]
            bad_commit = baseline(80.0)
            bad_commit["source"]["commit"] = "not-a-sha"
            bad_run = baseline(80.0)
            bad_run["source"]["run"] = "http://insecure.example/run/1"
            bad_date = baseline(80.0)
            bad_date["source"]["date"] = "2026-02-30"
            for bad in (missing, bad_commit, bad_run, bad_date):
                path.write_text(json.dumps(bad), encoding="utf-8")
                with self.subTest(bad=bad), self.assertRaises(InputError):
                    read_baseline(path)
            path.write_text(
                '{"schema":"tatarus.coverage-baseline/v1","lines_percent":80.0,'
                '"tolerance_pp":0.5,"source":{"commit":null,"run":null,"date":null,"x":NaN}}',
                encoding="utf-8",
            )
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
        proc = self.run_ratchet(79.5, 795, 1000)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("pass", proc.stdout)

    def test_fails_below_the_floor(self):
        proc = self.run_ratchet(79.4, 794, 1000)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("REGRESSION", proc.stdout)
        self.assertIn("below the floor", proc.stderr)

    def test_improvement_offers_the_armed_baseline(self):
        proc = self.run_ratchet(
            83.25, 333, 400,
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


class TestBootstrap(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        self.src = root / "baseline.json"
        self.now = root / "current.json"
        self.ref = root / "reference.json"
        self.pin = "4" * 40
        pending = baseline(None)
        pending["source"]["commit"] = self.pin
        self.src.write_text(json.dumps(pending))
        self.now.write_text(json.dumps(export(79.5, 795, 1000)))
        self.ref.write_text(json.dumps(export(80, 800, 1000)))

    def invoke(self, *args):
        return subprocess.run(
            [sys.executable, str(RATCHET), "--baseline", self.src, *args],
            capture_output=True, text=True,
        )

    def compare(self):
        return self.invoke("--current", self.now, "--reference", self.ref,
                           "--reference-commit", self.pin)

    def test_plan_prints_the_pinned_commit_until_a_measurement_is_committed(self):
        self.assertEqual(self.invoke("--plan").stdout, f"reference_commit={self.pin}\n")
        self.src.write_text(json.dumps(baseline()))
        self.assertEqual(self.invoke("--plan").stdout, "reference_commit=\n")
        self.assertEqual(self.compare().returncode, 2)

    def test_no_reference_wrong_checkout_or_duplicate_path_is_not_a_pass(self):
        self.assertEqual(self.invoke("--current", self.now).returncode, 2)
        self.assertEqual(self.invoke("--current", self.now, "--reference", self.ref,
                                    "--reference-commit", "f" * 40).returncode, 2)
        self.ref = self.now
        self.assertEqual(self.compare().returncode, 2)

    def test_regression_is_detected_even_before_a_reviewed_floor_exists(self):
        within = self.compare()
        self.assertEqual(within.returncode, 0, within.stderr)
        self.assertIn('"lines_percent": 80.0', within.stdout)
        self.assertIn(f'"commit": "{self.pin}"', within.stdout)
        self.now.write_text(json.dumps(export(79.49, 7949, 10000)))
        below = self.compare()
        self.assertEqual(below.returncode, 1, below.stderr)
        self.assertIn("REGRESSION", below.stdout)

    def test_bad_reference_fails_closed(self):
        for broken in ('{', '[]', '{"type":1,"type":2}', json.dumps(export(0, 0, 10))):
            self.ref.write_text(broken)
            result = self.compare()
            self.assertEqual(result.returncode, 2, result)
            self.assertNotIn("Traceback", result.stderr)
        self.ref.unlink()
        self.assertEqual(self.compare().returncode, 2)


class TestWorkflowWiring(unittest.TestCase):
    """The coverage workflow compares both exports on the reviewed toolchain."""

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

    def test_measures_workspace_changes_without_interrupting_scheduled_or_manual_runs(self):
        self.assertIn("workflow_dispatch:", self.code)
        self.assertIn("workflow_call:", self.code)
        # The required caller selects source PRs; a standalone PR trigger
        # would run a duplicate instrumented workspace build.
        self.assertNotIn("pull_request:", self.code)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' || github.event_name == 'merge_group' }}", self.code)

    def test_compares_exports_on_a_fresh_runner_using_the_base_policy(self):
        measure, compare = self.code.split("\n  compare:\n")
        self.assertIn(
            "COVERAGE_POLICY_REF: ${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha || github.sha }}",
            measure,
        )
        for job in (measure, compare):
            self.assertIn(
                "ref: ${{ env.COVERAGE_POLICY_REF }}\n"
                "          persist-credentials: false\n"
                "          path: policy",
                job,
            )
        self.assertIn("\npermissions:\n  contents: read\n", measure)
        self.assertNotIn("pull_request_target:", self.code)
        dynamic_refs = re.findall(r"ref:\s*\$\{\{[^}]*\}\}", self.code)
        self.assertTrue(dynamic_refs)
        for expr in dynamic_refs:
            self.assertEqual(expr, "ref: ${{ env.COVERAGE_POLICY_REF }}")
        self.assertIn(
            "working-directory: policy\n        run: bash tools/ci/fetch_cargo_llvm_cov.sh",
            measure,
        )
        self.assertIn("needs: [plan, measure_reference, measure]", compare)
        self.assertNotIn("path: candidate", compare)
        self.assertNotIn("llvm-cov --workspace", compare)
        self.assertIn("working-directory: policy", compare)
        self.assertIn(
            'coverage_ratchet.py --current "$RUNNER_TEMP/coverage/current/coverage-full.json"',
            compare,
        )
        _, ref_and_rest = measure.split("\n  measure_reference:\n")
        measure_ref, _ = ref_and_rest.split("\n  measure:\n")
        self.assertNotIn("path: candidate", measure_ref)
        self.assertIn("path: reference", measure_ref)

    def test_measures_the_pinned_reference_and_keeps_both_exports(self):
        refs = re.findall(r"^          ref: ([a-f0-9]{40})$", self.code, flags=re.M)
        self.assertEqual(len(refs), 1)
        self.assertIn("reference_commit=|reference_commit=" + refs[0] + ")", self.code)
        baseline = read_baseline(BASELINE)
        if baseline["lines_percent"] is None:
            self.assertEqual(refs[0], baseline["source"]["commit"])
        self.assertIn('test "$(git rev-parse HEAD)" = "$EXPECTED"', self.code)
        self.assertIn("--reference-commit", self.code)
        self.assertEqual(self.code.count("llvm-cov --workspace --locked --json"), 2)
        self.assertIn("path: coverage-full.json", self.code)
        self.assertIn("needs.plan.outputs.reference_commit != ''", self.code)
        self.assertIn("path: coverage-reference.json", self.code)

    def test_verified_ci_requires_coverage_and_uses_the_base_selector(self):
        code = (ROOT / ".github/workflows/verified-ci.yml").read_text(encoding="utf-8")
        self.assertIn("uses: $/.github/workflows/coverage.yml", code)
        self.assertIn("python3 -I .ci/base/tools/ci/coverage_changes.py --head . --base .ci/base", code)
        self.assertNotIn("python3 -I tools/ci/coverage_changes.py", code)
        self.assertIn("needs.inventory.outputs.coverage_mode != 'skip'", code)
        self.assertIn("printf 'mode=measure\\n'", code)
        aggregate = code.split("  verified-ci:", 1)[1]
        needs = re.search(r"^    needs: \[([^\]]+)\]$", aggregate, flags=re.M)
        self.assertIsNotNone(needs)
        self.assertIn("coverage", [name.strip() for name in needs.group(1).split(",")])

    def test_refuses_symlinked_inputs_and_summary(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real = root / "real.json"
            real.write_text(json.dumps(export(80.0, 80, 100)), encoding="utf-8")
            link = root / "link.json"
            link.symlink_to(real)
            base = root / "baseline.json"
            base.write_text(json.dumps(baseline(80.0)), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(RATCHET), "--current", str(link), "--baseline", str(base)],
                capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 2)
            target = root / "summary-real.md"
            target.write_text("", encoding="utf-8")
            slink = root / "summary-link.md"
            slink.symlink_to(target)
            proc2 = subprocess.run(
                [sys.executable, str(RATCHET), "--current", str(real),
                 "--baseline", str(base), "--summary", str(slink)],
                capture_output=True, text=True,
            )
            self.assertEqual(proc2.returncode, 2)

    def test_workflow_file_stays_named_coverage(self):
        self.assertIn("name: Coverage", self.code)


if __name__ == "__main__":
    unittest.main()
