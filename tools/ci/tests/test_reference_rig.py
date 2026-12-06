from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import reference_rig


BASE = "a" * 40
FORK = "b" * 40


def report(revision, latency):
    return {
        "schema": reference_rig.SCHEMA,
        "revision": revision,
        "binary_sha256": "a" * 64,
        "configuration_sha256": "b" * 64,
        "rig": {"id": "fixture", "cpu_model": "fixture", "kernel": "fixture",
                "cpu_ids": list(range(8)), "cpu_max": "800000 100000"},
        "workload": {"boundary": "in-process-gates-1-3", "body_bytes": 2048,
                     "offered_rps": 10_000, "warm_caches": True,
                     "request_mix": "first-party reads", "collector_sha256": "c" * 64},
        "duration_ms": 1000,
        "attempts": 10_000,
        "failures": 0,
        "latencies_ns": [latency] * 10_000,
    }


class ReferenceRigTests(unittest.TestCase):
    def test_exact_relative_limit_and_first_exceedance(self):
        upstream = report(BASE, 100_000)
        self.assertTrue(reference_rig.compare(upstream, report(FORK, 115_000), BASE, FORK)["passes"])
        self.assertFalse(reference_rig.compare(upstream, report(FORK, 115_001), BASE, FORK)["passes"])

    def test_absolute_limit_still_applies(self):
        result = reference_rig.compare(report(BASE, 950_000), report(FORK, 1_000_000), BASE, FORK)
        self.assertTrue(result["p99_within_15_percent"])
        self.assertFalse(result["passes"])

    def test_lower_effective_cpu_quota_cannot_qualify(self):
        candidate = report(FORK, 100_000)
        candidate["rig"]["cpu_max"] = "400000 100000"
        with self.assertRaisesRegex(ValueError, "effective CPU quota"):
            reference_rig.compare(report(BASE, 100_000), candidate, BASE, FORK)

    def test_noncomparable_or_incomplete_measurements_are_invalid(self):
        baseline = report(BASE, 100_000)
        original = report(FORK, 100_000)
        for change, message in (
            ({"revision": BASE}, "expected source"),
            ({"latencies_ns": original["latencies_ns"][:-1]}, "omitted or failed"),
            ({"duration_ms": 2000}, "offered load"),
            ({"workload": {**original["workload"], "request_mix": "different"}}, "same rig, workload"),
            ({"rig": {**original["rig"], "cpu_ids": [0] * 8}}, "bound to eight"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                candidate = deepcopy(original)
                candidate.update(change)
                reference_rig.compare(baseline, candidate, BASE, FORK)

    def test_duplicate_members_fail_before_comparing(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            path.write_text('{"schema":"first","schema":"second"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate member"):
                reference_rig.load_report(path)
