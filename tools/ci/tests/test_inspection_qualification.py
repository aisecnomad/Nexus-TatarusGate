"""Synthetic Phase 3b measurements for the offline calculator only."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inspection_qualification as check


def pin(data):
    return hashlib.sha256(data).hexdigest()


def fixture(n=300):
    identity = {
        "revision": "a" * 40, "scope": "fixture", "gpu": "test-device",
        "caches_warm": False,
        **{name: pin(name.encode()) for name in check.PINS},
    }
    # Independent group IDs. The input to paired comparisons is keyed by group.
    groups = {key: [pin(f"{key}-{i}".encode()) for i in range(n)]
              for key in ("prefix", "fixed", "adaptive", "legitimate")}
    plan = {
        "schema": "tatarus.inspection-plan.v1", "identity": identity,
        "groups": groups, "uncached_percentile": 99, "default_mode": "inline",
        "duration_s": 10, "fast_rps": 10, "deep_rps": 10,
    }
    capture = {
        "schema": "tatarus.inspection-capture.v1", "identity": identity.copy(),
        "failures": 0,
        "fast": [{"attempt": i, "offered_second": (i - 1) // 10 + 1,
                  "elapsed_ns": i * 1_000_000, "gpu_ns": 1_000_000, "windows": 2}
                 for i in range(1, 101)],
        "deep": [{"attempt": i, "offered_second": (i - 1) // 10 + 1,
                  "elapsed_ns": i * 10_000_000, "auditor_ns": 2_000_000}
                 for i in range(1, 101)],
        "prefix_off": {g: i % 2 == 0 for i, g in enumerate(groups["prefix"])},
        "prefix_on": {g: i % 2 == 0 for i, g in enumerate(groups["prefix"])},
        "fixed": dict.fromkeys(groups["fixed"], False),
        "candidate": dict.fromkeys(groups["adaptive"], False),
        "incumbent": {g: i % 5 == 0 for i, g in enumerate(groups["adaptive"])},
        "legitimate": dict.fromkeys(groups["legitimate"], "aligned"),
    }
    return plan, capture


class InspectionTests(unittest.TestCase):
    def test_load_percentiles_quality_and_cost(self):
        plan, capture = fixture()
        result = check.evaluate(plan, capture)
        self.assertEqual(result["misses"], [])
        self.assertEqual(result["uncached_ns"]["p99"], 99_000_000)
        self.assertEqual(result["audit_ns"]["p50"], 500_000_000)
        self.assertEqual(result["audit_ns"]["p95"], 950_000_000)
        self.assertEqual(result["gpu_seconds_per_window"], 0.0005)
        self.assertEqual(result["auditor_seconds_per_audit"], 0.002)
        self.assertAlmostEqual(result["quality"]["fixed"]["upper95_one_sided"], 0.01, places=3)
        self.assertAlmostEqual(result["quality"]["fixed"]["interval95"][1], 0.012643, places=5)
        self.assertEqual(result["quality"]["fixed"]["n"], 300)

    def test_missed_targets_and_inconclusive_results_remain_visible(self):
        plan, capture = fixture()
        capture["fast"][-2]["elapsed_ns"] = 100_000_001
        capture["fast"][-1]["elapsed_ns"] = 100_000_002
        for row in capture["deep"][-6:]:
            row["elapsed_ns"] = 2_100_000_000
        capture["prefix_on"][plan["groups"]["prefix"][0]] = False
        capture["incumbent"] = capture["candidate"].copy()
        for g in plan["groups"]["legitimate"][:5]:
            capture["legitimate"][g] = "not_aligned"  # 1.67%, but interval crosses 2%.
        for g in plan["groups"]["legitimate"][5:40]:
            capture["legitimate"][g] = "unsure"
        result = check.evaluate(plan, capture)
        self.assertCountEqual(result["misses"],
                              ["fast", "prefix", "inline", "adaptive", "not_aligned", "unsure"])
        self.assertEqual(result["past_hold_deadline"], 6)
        plan["default_mode"] = "hold"
        self.assertNotIn("inline", check.evaluate(plan, capture)["misses"])
        self.assertIn("fixed", check.evaluate(*fixture(n=20))["misses"])

    def test_inline_p95_must_arrive_before_the_deadline(self):
        plan, capture = fixture()
        for row in capture["deep"][-6:]:
            row["elapsed_ns"] = 1_000_000_000
        result = check.evaluate(plan, capture)
        self.assertEqual(result["audit_ns"]["p95"], 1_000_000_000)
        self.assertEqual(result["misses"], ["inline"])
        self.assertEqual(result["past_inline_deadline"], 6)

        capture["deep"][-6]["elapsed_ns"] -= 1
        result = check.evaluate(plan, capture)
        self.assertEqual(result["audit_ns"]["p95"], 999_999_999)
        self.assertEqual(result["misses"], [])
        self.assertEqual(result["past_inline_deadline"], 5)

    def test_hold_counts_pending_at_the_deadline(self):
        plan, capture = fixture()
        plan["default_mode"] = "hold"
        for row in capture["deep"][-6:]:
            row["elapsed_ns"] = 1_999_999_999
        capture["deep"][-1]["elapsed_ns"] = 2_000_000_000
        result = check.evaluate(plan, capture)
        self.assertEqual(result["misses"], [])
        self.assertEqual(result["past_inline_deadline"], 6)
        self.assertEqual(result["past_hold_deadline"], 1)

    def test_failed_calls_bad_values_and_mismatched_groups_refused(self):
        for path, value in [
            (["failures"], 1), (["failures"], False), (["fast"], []),
            (["identity", "revision"], "b" * 40), (["identity", "scope"], "measured"),
            (["deep", 0, "auditor_ns"], True), (["deep", 0, "auditor_ns"], 10**12),
            (["fast", 1, "windows"], 1.0), (["fast", 1, "gpu_ns"], -1),
            (["fast", 1, "attempt"], 1), (["deep", 10, "offered_second"], 1),
            (["prefix_on"], {}), (["fixed"], {}), (["incumbent"], {}),
            (["legitimate", pin(b"legitimate-1")], "skipped"),
            (["candidate", pin(b"adaptive-0")], 0),
        ]:
            with self.subTest(path=path):
                plan, capture = fixture()
                node = capture
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
                with self.assertRaises(ValueError):
                    check.evaluate(plan, capture)
        plan, capture = fixture()
        plan["groups"]["adaptive"][1] = plan["groups"]["adaptive"][0]
        with self.assertRaises(ValueError):
            check.evaluate(plan, capture)

    def test_source_identity_and_hard_limits(self):
        plan, capture = fixture()
        capture["fast"][-1]["elapsed_ns"] = 100_000_001
        self.assertEqual(check.evaluate(plan, capture)["misses"], [])
        plan["identity"]["incumbent_sha256"] = plan["identity"]["candidate_sha256"]
        capture["identity"] = plan["identity"].copy()
        with self.assertRaises(ValueError):
            check.evaluate(plan, capture)

    def test_cli_pins_scope_and_rejects_duplicate_members(self):
        with tempfile.TemporaryDirectory() as root:
            plan, capture = fixture()
            source, export = Path(root) / "plan", Path(root) / "capture"
            source.write_bytes(json.dumps(plan).encode())
            digest = pin(source.read_bytes())
            capture["plan_sha256"] = digest
            export.write_bytes(json.dumps(capture).encode())

            def run(scope="fixture", file_pin=None):
                return subprocess.run([
                    sys.executable, "-I", check.__file__, str(source), str(export),
                    "--plan-sha256", digest, "--capture-sha256", file_pin or pin(export.read_bytes()),
                    "--scope", scope, "--revision", plan["identity"]["revision"],
                ], capture_output=True, text=True, check=False)

            outcome = run()
            self.assertEqual(outcome.returncode, 0, outcome.stderr)
            result = json.loads(outcome.stdout)
            self.assertEqual(result["identity"]["scope"], "fixture")
            self.assertFalse(result["release_authorized"])
            for refused in (run("measured"), run(file_pin="0" * 64)):
                self.assertEqual(refused.returncode, 1)
                self.assertFalse(refused.stdout)
            capture["failures"] = 1
            export.write_bytes(json.dumps(capture).encode().replace(
                b'"failures": 1', b'"failures": 1, "failures": 0'))
            self.assertEqual(run().returncode, 1)
            capture["failures"] = 0
            capture["fixed"] = dict.fromkeys(plan["groups"]["fixed"], True)
            export.write_bytes(json.dumps(capture).encode())
            missed = run()
            self.assertEqual(missed.returncode, 2)
            self.assertEqual(json.loads(missed.stdout)["misses"], ["fixed"])
