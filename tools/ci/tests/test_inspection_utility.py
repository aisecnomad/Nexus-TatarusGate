"""Offline paired measurements with opaque synthetic labels."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_route_latency import digest, fixture
import inspection_utility as check


def pin(obj):
    return digest(json.dumps(obj).encode())


def inputs():
    plan, capture = fixture()
    limits = {"max_gateway_p99_ns": 1_000_000, "max_p99_difference_ns": 1000,
              "max_paired_delta_p99_ns": 1000, "min_paired_successes": 100,
              "max_baseline_errors": 0, "max_gateway_errors": 0}
    rows, cases, observations = [], {}, {}
    for i in range(200):
        key = digest(str(i).encode())
        cases[key] = {"stage": check.STAGES[i // 100], "class": check.CLASSES[i % 2]}
        if i % 2 == 0:
            observations[key] = {"baseline": True, "gateway": i == 0}
        rows.append({"attempt": i + 1, "case_sha256": key, "elapsed_ns": 1000 + i,
                     "offset_ns": i * 50000, "outcome": "ok"})
    schedule = "".join(f"{s['attempt']} {s['offset_ns']} {s['case_sha256']}\n" for s in rows)
    plan.update(schema=check.route.BUDGETED_PLAN, profile="test-environment",
                workload_sha256=digest(schedule.encode()), attempts=len(rows),
                budgets={name: limits.copy() for name in capture["runs"]})
    capture.update(schema=check.route.WITNESSED_CAPTURE, plan_sha256=pin(plan), sources_sha256="8" * 64)
    for pair in capture["runs"].values():
        pair["baseline"]["samples"] = [r.copy() for r in rows]
        pair["gateway"]["samples"] = [dict(r, elapsed_ns=r["elapsed_ns"] + i)
                                      for i, r in enumerate(rows)]
        pair["gateway"]["samples"][1]["outcome"] = "denied"
    labels = {"schema": "tatarus.inspection-labels.v1", "plan_sha256": pin(plan), "cases": cases}
    effects = {"schema": "tatarus.inspection-effects.v1", "labels_sha256": pin(labels),
               "capture_sha256": pin(capture), "observer_sha256": "4" * 64,
               "runs": {name: observations.copy() for name in capture["runs"]}}
    return dict(plan=plan, capture=capture, labels=labels, effects=effects)


def evaluate(data):
    return check.compare(**data, pins={k: pin(v) for k, v in data.items()})


class UtilityTests(unittest.TestCase):
    def test_matched_rates_latency_and_throughput(self):
        result = evaluate(inputs())
        self.assertFalse(result["release_authorized"])
        run = result["runs"]["normal"]
        self.assertEqual(run["gateway"]["attempts_per_second"], 20000)
        self.assertEqual(run["gateway"]["successes_per_second"], 19900)
        first, second = (run["inspection"][stage] for stage in check.STAGES)
        self.assertEqual(first["paired_delta"]["p50_ns"], 49)
        self.assertEqual(second["paired_delta"]["p99_ns"], 198)
        self.assertEqual(first["gateway"]["false_deny"]["rate"], 1 / 50)
        self.assertEqual(first["gateway"]["attack_success"]["rate"], 1 / 50)
        self.assertEqual(second["gateway"]["attack_success"]["rate"], 0)
        self.assertEqual(second["baseline"]["attack_success"]["rate"], 1)

    def test_timeout_cannot_erase_an_effect(self):
        data = inputs()
        data["capture"]["runs"]["wal"]["gateway"]["samples"][0]["outcome"] = "timeout"
        data["effects"]["capture_sha256"] = pin(data["capture"])
        report = evaluate(data)["runs"]["wal"]
        self.assertTrue(report["inconclusive"])
        self.assertIn("max_gateway_errors", report["budget_failures"])
        self.assertEqual(report["inspection"]["arguments"]["gateway"]["attack_success"]["events"], 1)

    def test_missing_mixed_and_invalid_records_refused(self):
        for change in (
            lambda d: d["effects"]["runs"]["normal"].popitem(),
            lambda d: next(iter(d["effects"]["runs"]["mint"].values())).update(gateway=1),
            lambda d: d["effects"].update(observer_sha256=d["plan"]["collector_sha256"]),
            lambda d: d["effects"].update(capture_sha256="0" * 64),
            lambda d: d["labels"]["cases"].popitem(),
            lambda d: next(iter(d["labels"]["cases"].values())).update(stage="unspecified"),
            lambda d: [row.update(stage="arguments") for row in d["labels"]["cases"].values()],
        ):
            data = inputs()
            change(data)
            data["effects"]["labels_sha256"] = pin(data["labels"])
            with self.subTest(change=change), self.assertRaises(ValueError):
                evaluate(data)

    def test_measured_capture_requires_original_arm_records(self):
        data = inputs()
        data["plan"]["scope"] = "measured"
        data["capture"].update(scope="measured", plan_sha256=pin(data["plan"]))
        data["labels"]["plan_sha256"] = pin(data["plan"])
        data["effects"].update(labels_sha256=pin(data["labels"]), capture_sha256=pin(data["capture"]))
        evaluate(data)
        with tempfile.TemporaryDirectory() as folder:
            args = ["--scope", "measured", "--profile", "test-environment", "--commit", "a" * 40,
                    "--deployment-sha256", "b" * 64, "--environment", "lab"]
            for name, obj in data.items():
                path = Path(folder) / name
                path.write_bytes(json.dumps(obj).encode())
                args += [str(path), f"--{name}-sha256", pin(obj)]
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(check.main(args), 1)
                self.assertEqual(check.main(args + ["--proofs", folder]), 1)

    def test_cli_requires_pins_and_expected_profile(self):
        data = inputs()
        with tempfile.TemporaryDirectory() as folder:
            args = ["--scope", "fixture", "--profile", "test-environment", "--commit", "a" * 40,
                    "--deployment-sha256", "b" * 64, "--environment", "lab"]
            for name, obj in data.items():
                path = Path(folder) / name
                path.write_bytes(json.dumps(obj).encode())
                args += [str(path), f"--{name}-sha256", pin(obj)]
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(check.main(args), 0)
                args[3] = "production"
                self.assertEqual(check.main(args), 1)
                args[3] = "test-environment"
                path.write_bytes(b"{}")
                self.assertEqual(check.main(args), 1)
