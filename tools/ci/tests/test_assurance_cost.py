"""Synthetic inputs test the report builder. They are not qualification results."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import assurance_cost as cost


REVISION = "d" * 40


def measurement(proof):
    return {
        "schema": cost.SCHEMA, "mode": "svid-proof" if proof else "default",
        "cpu_ns": 6_000_000 if proof else 3_000_000,
        "rig": {"id": "unit-test", "vcpus": 8, "cpu_max": "800000 100000",
                "zones": ["first", "second", "third"]},
        "revision": REVISION, "attempts": 3, "failures": 0,
        **{field: "b" * 64 for field in cost.PINS},
        "samples": [
            {"pair": i, "case_sha256": str(i) * 64, "elapsed_ns": duration,
             "tls_rtt_ns": 4, "postgres_ack_ns": 6, "wal_ack_ns": 10,
             "agent_sign_ns": 5 if proof else 0, "token_verify_ns": 7 if proof else 0}
            for i, duration in enumerate([90, 270, 320] if proof else [100, 200, 300], 1)
        ],
    }


class ReportTests(unittest.TestCase):
    def test_pairs_by_id_and_reports_signed_differences(self):
        proof = measurement(True)
        proof["samples"].reverse()
        report = cost.compare(measurement(False), proof, REVISION)
        self.assertEqual(report["paired_elapsed_delta_ns"], {"p50": 20, "p95": 70, "p99": 70})
        self.assertEqual(report["cpu_seconds_delta_per_call"], "0.001000000000")
        self.assertEqual(report["default"]["elapsed_ns"]["p50"], 200)
        self.assertEqual(report["svid-proof"]["agent_sign_ns"]["p99"], 5)
        self.assertEqual(report["svid-proof"]["token_verify_ns"]["p95"], 7)
        self.assertEqual(cost.percentiles(range(-100, 0)), {"p50": -51, "p95": -6, "p99": -2})

    def test_missing_failed_unmatched_and_wrong_rig_inputs(self):
        for path, wrong in [
            (["failures"], 1), (["failures"], False), (["mode"], "default"),
            (["revision"], "a" * 40), (["schema"], "other"), (["cpu_ns"], 0),
            (["attempts"], 4), (["rig", "vcpus"], 8.0),
            (["rig", "zones"], ["one", "ONE", "two"]), (["rig", "id"], "wrong"),
            (["rig", "cpu_max"], "799999 100000"),
            (["samples", 1, "pair"], 1), (["samples", 0, "pair"], 4),
            (["samples", 0, "case_sha256"], "e" * 64),
            (["samples", 0, "elapsed_ns"], 3), (["samples", 0, "agent_sign_ns"], True),
            *[([key], "c" * 64) for key in cost.PINS],
            *[(["samples", 2, span], 0) for span in cost.TIMES],
        ]:
            with self.subTest(path=path, wrong=wrong):
                bad = measurement(True)
                item = bad
                for field in path[:-1]:
                    item = item[field]
                item[path[-1]] = wrong
                with self.assertRaises(ValueError):
                    cost.compare(measurement(False), bad, REVISION)
        base = measurement(False)
        base["samples"][0]["agent_sign_ns"] = 9
        with self.assertRaises(ValueError):
            cost.compare(base, measurement(True), REVISION)

    def test_no_metrics_if_input_changed_or_has_duplicate_fields(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder, "base.json")
            proof = Path(folder, "proof.json")
            base.write_text(json.dumps(measurement(False)), encoding="utf-8")
            proof.write_text(json.dumps(measurement(True)), encoding="utf-8")
            def digest(path):
                return hashlib.sha256(path.read_bytes()).hexdigest()

            args = [sys.executable, "-I", cost.__file__, str(base), str(proof),
                    "--revision", REVISION, "--default-sha256", digest(base),
                    "--proof-sha256", digest(proof)]
            result = subprocess.run(args, capture_output=True, check=True)
            self.assertEqual(json.loads(result.stdout)["proof_sha256"], digest(proof))
            text = proof.read_text(encoding="utf-8")
            proof.write_text(text.replace('"failures": 0', '"failures": 9, "failures": 0'),
                             encoding="utf-8")
            for pin in [args[-1], digest(proof)]:
                refused = subprocess.run([*args[:-1], pin], capture_output=True, check=False)
                self.assertNotEqual(refused.returncode, 0)
                self.assertEqual(refused.stdout, b"")
