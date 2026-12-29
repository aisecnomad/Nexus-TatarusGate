"""Synthetic RC-10 captures. No measurements are recorded in the acceptance matrix."""

from bisect import bisect_left
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import route_latency
from reference_rig import MAX_REPORT_BYTES


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fixture():
    cases = [(0, "1" * 64), (2_000_000, "2" * 64), (6_000_000, "1" * 64)]
    schedule = "".join(f"{i} {t} {case}\n" for i, (t, case) in enumerate(cases, 1))
    candidate = {"commit": "a" * 40, "deployment_sha256": "b" * 64, "environment": "lab"}
    plan = {
        "schema": "tatarus.route-plan.v1", "scope": "fixture", "candidate": candidate,
        "baseline_sha256": "c" * 64, "rig": "fixture", "versions": {"proxy": "test-1"},
        "bundles": {"d" * 64: 4}, "collector_sha256": "e" * 64, "request_mix": "read-write",
        "workload_sha256": digest(schedule.encode()), "caches_warm": True, "concurrency": 3,
        "warmup_ms": 0, "window_ms": 10, "attempts": 3, "dependencies": ["mint", "wal"],
    }

    def samples(times, outcomes=("ok", "ok", "ok")):
        return [{"attempt": i, "offset_ns": offset, "case_sha256": case,
                 "elapsed_ns": times[i - 1] * 1_000_000, "outcome": outcomes[i - 1]}
                for i, (offset, case) in enumerate(cases, 1)]

    runs = {
        name: {
            "baseline": {"deployment_sha256": plan["baseline_sha256"], "samples": samples([2, 6, 1])},
            "gateway": {"deployment_sha256": candidate["deployment_sha256"],
                        "samples": samples([8, 1, 1])},
        }
        for name in ("normal", "mint", "wal")
    }
    runs["mint"]["gateway"]["samples"] = samples([1, 2, 14], ["denied", "error", "timeout"])
    runs["wal"]["gateway"]["samples"] = samples([1, 1, 1])
    return plan, {"schema": "tatarus.route-capture.v1", "scope": "fixture",
                  "plan_sha256": digest(json.dumps(plan).encode()),
                  "candidate": candidate.copy(), "runs": runs}


class RouteLatencyTests(unittest.TestCase):
    def test_paired_percentiles_are_distinct_from_a_difference_of_percentiles(self):
        plan, capture = fixture()
        report = route_latency.compare(plan, capture, capture["plan_sha256"])
        self.assertIs(report["release_authorized"], False)
        run = report["runs"]["normal"]
        self.assertEqual(run["baseline"]["p50_ns"], 2_000_000)
        self.assertEqual(run["gateway"]["p95_ns"], 8_000_000)
        self.assertEqual(run["p99_difference_ns"], 2_000_000)
        self.assertEqual(run["paired_delta"]["p99_ns"], 6_000_000)
        self.assertEqual(run["paired_successes"], 3)
        self.assertEqual(report["runs"]["wal"]["p99_difference_ns"], -5_000_000)
        self.assertEqual(run["gateway"]["successes_per_second"], 300)

    def test_timeout_and_denial_remain_in_percentiles_and_throughput_includes_drain(self):
        plan, capture = fixture()
        run = route_latency.compare(plan, capture, capture["plan_sha256"])["runs"]["mint"]
        arm = run["gateway"]
        self.assertEqual(run["paired_successes"], 0)
        self.assertEqual(arm["p99_ns"], 14_000_000)
        self.assertEqual(arm["duration_ns"], 20_000_000)
        self.assertEqual(arm["attempts_per_second"], 150)
        self.assertEqual(arm["successes_per_second"], 0)
        self.assertEqual((arm["denied"], arm["errors"], arm["timeouts"]), (1, 2, 1))
        self.assertEqual(arm["error_rate"], 2 / 3)

    def test_the_longest_capture_of_an_accepted_plan_fits_one_file(self):
        plan, capture = fixture()
        longest = {"attempt": 99_999, "offset_ns": 2**63 - 1, "case_sha256": "f" * 64,
                   "elapsed_ns": 2**63 - 1, "outcome": "timeout"}

        def refused(attempts):
            try:
                route_latency.validate_plan({**plan, "attempts": attempts})
            except ValueError:
                return True
            return False

        for dependencies in (1, 9, 13):
            plan["dependencies"] = [str(index).ljust(128, "x") for index in range(dependencies)]
            most = bisect_left(range(100_000), True, lo=1, key=refused) - 1
            arm = {"deployment_sha256": "f" * 64, "samples": [longest] * most}
            capture["runs"] = {name: {"baseline": arm, "gateway": arm} for name in ("normal", *plan["dependencies"])}
            size = len(json.dumps(capture, separators=(",", ":"))) + 1
            self.assertLessEqual(size, MAX_REPORT_BYTES)
            self.assertGreater(size, 0.95 * MAX_REPORT_BYTES)

    def test_budgeted_plan_requires_complete_limits_and_a_resolvable_normal_p99(self):
        plan, _ = fixture()
        limits = {"max_gateway_p99_ns": 20, "max_p99_difference_ns": 5,
                  "max_paired_delta_p99_ns": 6, "min_paired_successes": 100,
                  "max_baseline_errors": 0, "max_gateway_errors": 0}
        plan.update(schema="tatarus.route-plan.v2", attempts=100,
                    budgets={key: limits.copy() for key in ("normal", "wal", "mint")})
        plan["budgets"]["wal"].update(min_paired_successes=0, max_gateway_errors=100)
        route_latency.validate_plan(plan)
        for profile in ("production", "test-environment"):
            route_latency.validate_plan({**plan, "profile": profile})
        for profile in ("unknown", None, [], True):
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "profile"):
                route_latency.validate_plan({**plan, "profile": profile})
        for patch in ({"attempts": 99}, {"schema": "tatarus.route-plan.v1"}, {"budgets": None},
                      {"budgets": {"normal": limits}}, {"budgets": {**plan["budgets"], "extra": limits}}):
            with self.subTest(change=patch), self.assertRaises(ValueError):
                route_latency.validate_plan({**plan, **patch})
        for key in limits:
            for invalid in (False, -1, 0.5, 2**63, None, "42"):
                changed = deepcopy(plan)
                changed["budgets"]["mint"][key] = invalid
                with self.subTest(field=key, invalid=invalid), self.assertRaises(ValueError):
                    route_latency.validate_plan(changed)
            changed = deepcopy(plan)
            del changed["budgets"]["wal"][key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                route_latency.validate_plan(changed)
        for patch in ({"min_paired_successes": 99}, {"min_paired_successes": 101},
                      {"max_gateway_errors": 101}, {"max_baseline_errors": 101},
                      {"max_gateway_p99_ns": 0}, {"extra": 1}):
            changed = deepcopy(plan)
            changed["budgets"]["normal"].update(patch)
            with self.subTest(change=patch), self.assertRaises(ValueError):
                route_latency.validate_plan(changed)

    def test_each_limit_is_inclusive_and_reported_independently(self):
        plan, capture = fixture()
        result = route_latency.compare(plan, capture, capture["plan_sha256"])
        run = result["runs"]["mint"]
        # One timeout and one terminal error, plus one denial excluded from errors.
        limits = {"max_gateway_p99_ns": 14_000_000, "max_p99_difference_ns": 8_000_000,
                  "max_paired_delta_p99_ns": 13_000_000, "min_paired_successes": 0,
                  "max_baseline_errors": 0, "max_gateway_errors": 2}
        self.assertEqual(route_latency.budget_failures(run, limits), [])
        for key in limits:
            if key == "max_baseline_errors":
                changed = deepcopy(run)
                changed["baseline"]["errors"] = 1
                self.assertEqual(route_latency.budget_failures(changed, limits), [key])
            else:
                change = limits[key] + (1 if key == "min_paired_successes" else -1)
                with self.subTest(field=key):
                    self.assertEqual(route_latency.budget_failures(run, {**limits, key: change}), [key])

    def test_invalid_plan_or_missing_outage(self):
        plan, capture = fixture()
        for change in ({"attempts": True}, {"bundles": {"f" * 64: False}}, {"versions": {}},
                       {"dependencies": []}, {"dependencies": ["mint", "wal", "WAL"]},
                       {"dependencies": ["mint", "wal", "normal"]}, {"caches_warm": 1},
                       {"baseline_sha256": plan["candidate"]["deployment_sha256"]},
                       {"concurrency": 0}, {"window_ms": 6}, {"warmup_ms": -1}, {"other": 3},
                       {"profile": "production"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                route_latency.compare({**plan, **change}, capture, capture["plan_sha256"])
        for missing in ("normal", "wal", "mint"):
            copy = deepcopy(capture)
            del copy["runs"][missing]
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                route_latency.compare(plan, copy, copy["plan_sha256"])

    def test_reject_changed_schedule_duplicate_pair_missing_samples_and_bad_values(self):
        plan, capture = fixture()
        for change in ({"attempt": 1}, {"case_sha256": "3" * 64}, {"offset_ns": 2_000_001},
                       {"elapsed_ns": False}, {"elapsed_ns": 0}, {"elapsed_ns": 1.5},
                       {"outcome": "unknown"}, {"outcome": []}, {"extra": "field"}):
            copy = deepcopy(capture)
            copy["runs"]["wal"]["baseline"]["samples"][1].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                route_latency.compare(plan, copy, copy["plan_sha256"])
        capture["runs"]["normal"]["gateway"]["samples"].pop()
        with self.assertRaises(ValueError):
            route_latency.compare(plan, capture, capture["plan_sha256"])

    def test_reversed_arms_fail_even_with_matching_workloads(self):
        plan, capture = fixture()
        run = capture["runs"]["mint"]
        run["baseline"], run["gateway"] = run["gateway"], run["baseline"]
        with self.assertRaisesRegex(ValueError, "deployment"):
            route_latency.compare(plan, capture, capture["plan_sha256"])

    def test_cli_pins_and_isolated_invocation(self):
        plan, capture = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp, "plan.json"), Path(tmp, "capture.json")
            first.write_bytes(json.dumps(plan).encode())
            second.write_bytes(json.dumps(capture).encode())
            options = ["--plan-sha256", capture["plan_sha256"], "--capture-sha256",
                       digest(second.read_bytes()), "--commit", "a" * 40,
                       "--deployment-sha256", "b" * 64, "--environment", "lab", "--scope", "fixture"]
            argv = [str(first), str(second), *options]
            result = subprocess.run([sys.executable, "-I", "-B", route_latency.__file__, *argv],
                                    capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(result.stdout)["capture_sha256"], digest(second.read_bytes()))
            for flag in options[::2]:
                args = argv.copy()
                args[args.index(flag) + 1] = "measured" if flag == "--scope" else "0" * 64
                with self.subTest(flag=flag):
                    self.refused(args)
            for change in ({"candidate": {**capture["candidate"], "environment": "other"}},
                           {"scope": "measured"}, {"plan_sha256": "f" * 64}):
                second.write_bytes(json.dumps({**capture, **change}).encode())
                argv[argv.index("--capture-sha256") + 1] = digest(second.read_bytes())
                self.refused(argv)
            second.write_bytes(b'{"scope":"measured",' + json.dumps(capture).encode()[1:])
            argv[argv.index("--capture-sha256") + 1] = digest(second.read_bytes())
            self.refused(argv)

    def refused(self, argv):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(route_latency.main(argv), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("Refused", err.getvalue())

    def test_reject_contradictory_error_and_success_budgets(self):
        plan, _ = fixture()
        limits = {"max_gateway_p99_ns": 20, "max_p99_difference_ns": 5,
                  "max_paired_delta_p99_ns": 6, "min_paired_successes": 100,
                  "max_baseline_errors": 0, "max_gateway_errors": 1}
        plan.update(schema="tatarus.route-plan.v2", attempts=100,
                    budgets={key: limits.copy() for key in ("normal", "wal", "mint")})
        with self.assertRaisesRegex(ValueError, "contradictory error budget"):
            route_latency.validate_plan(plan)


if __name__ == "__main__":
    unittest.main()
