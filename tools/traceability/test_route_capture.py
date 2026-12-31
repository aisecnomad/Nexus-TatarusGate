"""An in-process caller and temporary traces exercise the RC-10 collection path."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import route_capture as route
import qualify_1a


def digest(data):
    return hashlib.sha256(data).hexdigest()


class RouteCapture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.plan_path = self.root / "RC-10.plan"
        self.output = self.root / "RC-10.capture"
        self.baseline = self.root / "baseline"
        self.deployment = self.root / "deployment"
        self.baseline.write_bytes(b"baseline")
        self.deployment.write_bytes(b"gateway")
        self.schedule = [(0, b"read"), (10, b"annotation"), (10, b"read")]
        workload = "".join(f"{i} {offset} {digest(case)}\n"
                           for i, (offset, case) in enumerate(self.schedule, 1))
        self.plan = {
            "schema": "tatarus.route-plan.v1", "scope": "fixture",
            "candidate": {"commit": "a" * 40, "deployment_sha256": digest(b"gateway"),
                          "environment": "offline-test"},
            "baseline_sha256": digest(b"baseline"), "collector_sha256": "b" * 64,
            "bundles": {"c" * 64: 4}, "versions": {"client": "test-1"}, "rig": "fixture",
            "request_mix": "read-annotation", "workload_sha256": digest(workload.encode()),
            "attempts": 3, "concurrency": 1, "window_ms": 1, "warmup_ms": 1,
            "caches_warm": True, "dependencies": ["inventory"],
        }
        self.pin = route.save(self.plan_path, self.plan)

    def arm(self, name, arm, condition, invoke, schedule=None):
        return route.record_arm(
            self.plan_path, self.pin, arm=arm, condition=condition, run_id=name,
            deployment_sha256=route.deployment(self.plan, arm),
            collector_sha256=self.plan["collector_sha256"], directory=self.root,
            schedule=self.schedule if schedule is None else schedule, invoke=invoke,
        )

    def windows(self, timeline=((0, 100, "ok"), (100, 3000, "denied"), (3000, 1_030_000, "timeout"))):
        windows = {"schema": "tatarus.route-windows.v1", "scope": self.plan["scope"],
                   "plan_sha256": self.pin, "runs": {}}
        for condition in ("normal", "inventory"):
            for arm in route.ARMS:
                run = f"{condition}-{arm}"
                start = 2_000_000
                samples = [
                    {"attempt": i, "offset_ns": offset, "case_sha256": digest(case),
                     "started_ns": start + begin, "finished_ns": start + end, "outcome": outcome}
                    for i, ((offset, case), (begin, end, outcome)) in enumerate(
                        zip(self.schedule, timeline, strict=True), 1)]
                deployment = route.deployment(self.plan, arm)
                trace = {"schema": "tatarus.route-arm.v1", "plan_sha256": self.pin,
                         "scope": self.plan["scope"], "run_id": run, "arm": arm,
                         "deployment_sha256": deployment, "condition": condition,
                         "collector_sha256": self.plan["collector_sha256"],
                         "start_ns": start, "samples": samples}
                windows["runs"][run] = {
                    "condition": condition, "arm": arm, "deployment_sha256": deployment,
                    "from_ns": 1_000_000, "through_ns": start + 1_030_000,
                    "unavailable": [] if condition == "normal" else [condition],
                    "trace_sha256": route.save(self.root / f"{run}.trace", trace),
                }
        return windows

    def test_timed_caller_includes_queue_and_every_terminal_outcome(self):
        def invoke(index, case):
            if index == 1:
                time.sleep(0.002)
                return "ok"
            if index == 2:
                raise TimeoutError("private request text")
            raise OSError("private client error")

        pin = self.arm("first", "gateway", "normal", invoke)
        path = self.root / "first.trace"
        trace, _ = route.document(path, pin)
        self.assertNotIn(b"private", path.read_bytes())
        self.assertNotIn(b"annotation", path.read_bytes())
        one, two, three = trace["samples"]
        self.assertEqual([s["outcome"] for s in (one, two, three)], ["ok", "timeout", "error"])
        self.assertGreaterEqual(two["started_ns"], one["finished_ns"])
        self.assertGreaterEqual(three["started_ns"], two["finished_ns"])
        self.assertLess(trace["start_ns"] + two["offset_ns"], two["started_ns"])
        with self.assertRaises(ValueError):
            self.arm("first", "gateway", "normal", invoke)
        self.assertEqual(digest(path.read_bytes()), pin)

    def test_reject_bad_schedule_before_invocation_and_unclassified_result_before_save(self):
        called = []
        for schedule in (self.schedule[:-1], [*self.schedule[:-1], (10, b"substitution")],
                         [(True, b"read"), *self.schedule[1:]]):
            with self.assertRaises(ValueError):
                self.arm("bad", "baseline", "normal", lambda *x: called.append(x), schedule)
        self.assertFalse(called)
        with self.assertRaises(ValueError):
            self.arm("bad", "baseline", "normal", lambda *_: "unknown")
        self.assertFalse((self.root / "bad.trace").exists())

    def test_four_timed_arms_assemble_without_reclassifying_failures(self):
        windows = {"schema": "tatarus.route-windows.v1", "scope": "fixture",
                   "plan_sha256": self.pin, "runs": {}}
        for condition in ("normal", "inventory"):
            for arm in route.ARMS:
                run_id = f"{arm}-{condition}"
                first = time.monotonic_ns()
                time.sleep(0.002)
                outcome = "ok" if condition == "normal" else "error"
                pin = self.arm(run_id, arm, condition, lambda *_, result=outcome: result)
                windows["runs"][run_id] = {
                    "arm": arm, "condition": condition, "trace_sha256": pin,
                    "deployment_sha256": route.deployment(self.plan, arm),
                    "from_ns": first, "through_ns": time.monotonic_ns(),
                    "unavailable": [] if condition == "normal" else [condition],
                }
        _, report = route.assemble(self.plan, self.pin, windows, self.root)
        for arm in route.ARMS:
            self.assertEqual(report["runs"]["normal"][arm]["successes"], 3)
            self.assertEqual(report["runs"]["inventory"][arm]["errors"], 3)

    def test_calculation_counts_wait_for_worker_and_window_drain(self):
        capture, report = route.assemble(self.plan, self.pin, self.windows(), self.root)
        samples = capture["runs"]["normal"]["gateway"]["samples"]
        self.assertEqual([row["elapsed_ns"] for row in samples], [100, 2990, 1_029_990])
        arm = report["runs"]["inventory"]["baseline"]
        self.assertEqual(arm["duration_ns"], 1_030_000)
        self.assertEqual((arm["denied"], arm["timeouts"], arm["errors"]), (1, 1, 1))
        self.assertFalse(report["release_authorized"])
        with self.assertRaisesRegex(ValueError, "not for this deployment"):
            qualify_1a.observations("RC-10", capture, self.plan["candidate"], self.root, False,
                                    "production")

    def test_unbudgeted_measurement_is_comparable_but_cannot_qualify(self):
        self.plan["scope"] = "measured"
        self.plan_path.write_bytes(json.dumps(self.plan).encode())
        self.pin = digest(self.plan_path.read_bytes())
        capture, report = route.assemble(self.plan, self.pin, self.windows(), self.root)
        self.assertEqual(report["runs"]["normal"]["paired_successes"], 1)
        with self.assertRaisesRegex(ValueError, "budgeted route plan"):
            qualify_1a.observations("RC-10", capture, self.plan["candidate"], self.root, False,
                                    "production")

    def test_temporary_measured_schema_round_trips_through_qualifier(self):
        # Exercise only the parser handoff. These synthetic bytes never leave the test.
        self.schedule = [(i * 1000, b"read") for i in range(100)]
        workload = "".join(f"{i} {offset} {digest(case)}\n"
                           for i, (offset, case) in enumerate(self.schedule, 1))
        limits = {"max_gateway_p99_ns": 1000, "max_p99_difference_ns": 0,
                  "max_paired_delta_p99_ns": 0, "min_paired_successes": 100,
                  "max_baseline_errors": 0, "max_gateway_errors": 0}
        self.plan.update(scope="measured", schema="tatarus.route-plan.v2", attempts=len(self.schedule),
                         profile="production",
                         workload_sha256=digest(workload.encode()),
                         budgets={"normal": limits, "inventory": limits})
        self.plan_path.write_bytes(json.dumps(self.plan).encode())
        self.pin = digest(self.plan_path.read_bytes())
        timeline = [(t, t + 1000, "ok") for t, _ in self.schedule]
        windows = self.windows(timeline)
        for name, witness in windows["runs"].items():
            witness["evidence_sha256"] = route.save(self.root / f"{name}.monitor",
                                                    {"fixture_state": witness["unavailable"]})
        windows_pin = route.save(self.root / "RC-10.sources", windows)
        capture, report = route.assemble(self.plan, self.pin, windows, self.root, windows_sha256=windows_pin)
        self.assertEqual(qualify_1a.observations("RC-10", capture, self.plan["candidate"],
                                               self.root, False, "production"), report["runs"])

    def test_inventory_missing_mixed_or_incomplete_windows(self):
        windows = self.windows()
        for patch in ({"unavailable": []}, {"unavailable": ["inventory", "other"]},
                      {"through_ns": 3_029_999}, {"from_ns": 1_000_001},
                      {"arm": "baseline"}, {"condition": "normal"},
                      {"trace_sha256": "0" * 64}, {"deployment_sha256": "0" * 64}):
            bad = deepcopy(windows)
            bad["runs"]["inventory-gateway"].update(patch)
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                route.assemble(self.plan, self.pin, bad, self.root)
        del windows["runs"]["normal-gateway"]
        with self.assertRaises(ValueError):
            route.assemble(self.plan, self.pin, windows, self.root)

    def test_malformed_rehashed_traces(self):
        windows = self.windows()
        path = self.root / "inventory-gateway.trace"
        original = json.loads(path.read_bytes())
        for patch in ({"started_ns": 2_000_099}, {"started_ns": 2_000_009},
                      {"finished_ns": 2_000_100}, {"offset_ns": 11}, {"case_sha256": "0" * 64},
                      {"started_ns": True}, {"outcome": "invalid"}, {"attempt": 1},
                      {"extra": 3}):
            bad = deepcopy(original)
            bad["samples"][1].update(patch)
            path.write_bytes(json.dumps(bad).encode())
            windows["runs"]["inventory-gateway"]["trace_sha256"] = digest(path.read_bytes())
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                route.assemble(self.plan, self.pin, windows, self.root)
        for patch in ({"collector_sha256": "0" * 64}, {"run_id": "reused"}, {"scope": "measured"},
                      {"plan_sha256": "0" * 64}, {"samples": original["samples"][1:]}):
            path.write_bytes(json.dumps({**original, **patch}).encode())
            windows["runs"]["inventory-gateway"]["trace_sha256"] = digest(path.read_bytes())
            with self.subTest(field=list(patch)), self.assertRaises(ValueError):
                route.assemble(self.plan, self.pin, windows, self.root)

    def test_plan_that_cannot_fit_never_starts(self):
        self.plan["attempts"] = 100_000
        self.plan_path.write_bytes(json.dumps(self.plan).encode())
        self.pin = digest(self.plan_path.read_bytes())
        with self.assertRaisesRegex(ValueError, "cannot fit"):
            self.arm("too-many", "gateway", "normal", lambda *_: self.fail("unexpected call"))

    def test_cli_pins_preserve_existing_output_and_refuse_symlinks(self):
        path = self.root / "windows.json"
        pin = route.save(path, self.windows())
        args = ["--plan", str(self.plan_path), "--plan-sha256", self.pin,
                "--windows", str(path), "--windows-sha256", pin, "--scope", "fixture",
                "--traces", str(self.root), "--output", str(self.output),
                "--deployment", str(self.deployment), "--baseline", str(self.baseline),
                "--commit", "a" * 40, "--environment", "offline-test"]
        for option, value in (("--plan-sha256", "0" * 64), ("--windows-sha256", "0" * 64),
                              ("--scope", "measured"), ("--environment", "other"),
                              ("--baseline", str(self.deployment)), ("--commit", "0" * 40)):
            bad = args.copy()
            bad[bad.index(option) + 1] = value
            self.refused(bad)
            self.assertFalse(self.output.exists())
        result = subprocess.run([sys.executable, "-I", "-B", route.__file__, *args],
                                check=True, capture_output=True)
        report = json.loads(result.stdout)
        self.assertEqual(report["capture_sha256"], digest(self.output.read_bytes()))
        self.assertEqual(report["windows_sha256"], pin)
        self.assertFalse(report["release_authorized"])
        self.refused(args)
        self.assertEqual(report["capture_sha256"], digest(self.output.read_bytes()))
        self.output.unlink()
        trace = self.root / "normal-baseline.trace"
        target = trace.rename(self.root / "other")
        trace.symlink_to(target)
        self.refused(args)
        self.assertFalse(self.output.exists())

    def refused(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit) as raised:
            route.main(args)
        self.assertEqual(raised.exception.code, 1)
        self.assertFalse(out.getvalue())
        self.assertIn("Refused", err.getvalue())


if __name__ == "__main__":
    unittest.main()
