from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
from io import StringIO
import json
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

    def test_same_source_cannot_stand_in_for_the_fork(self):
        baseline = report(BASE, 100_000)
        with self.assertRaisesRegex(ValueError, "different source"):
            reference_rig.compare(baseline, baseline, BASE, BASE)

    def test_cli_rejects_an_unreviewed_source_even_when_reports_and_flags_agree(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ("base", "fork")]
            for path, revision in zip(paths, (BASE, FORK)):
                path.write_text(json.dumps(report(revision, 100_000)))
            output, error = StringIO(), StringIO()
            with redirect_stdout(output), redirect_stderr(error):
                status = reference_rig.main([*map(str, paths), "--upstream-revision", BASE,
                                             "--fork-revision", FORK])
            self.assertEqual(status, 2)
            self.assertFalse(output.getvalue())
            self.assertIn("agentgateway.lock", error.getvalue())

    def test_reviewed_pair_binds_the_exact_bytes_read(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ("base", "fork")]
            upstream, fork = reference_rig.reviewed_revisions()
            for path, revision in zip(paths, (upstream, fork)):
                path.write_text(json.dumps(report(revision, 100_000)))
            args = [*map(str, paths), "--upstream-revision", upstream, "--fork-revision", fork]
            first, second = [hashlib.sha256(path.read_bytes()).hexdigest() for path in paths]
            pins = ["--upstream-sha256", first, "--fork-sha256", second]
            for flags, status in (([], 0), (pins, 0), (pins[:2], 2), (pins[:3] + [first], 2)):
                output = StringIO()
                with redirect_stdout(output), redirect_stderr(StringIO()):
                    self.assertEqual(reference_rig.main(args + flags), status)
                if status == 0:
                    result = json.loads(output.getvalue())
                    self.assertTrue(result["passes"])
                    self.assertEqual(result["report_digests_checked"], bool(flags))
                    self.assertEqual(result["fork"]["report_sha256"], second)
                else:
                    self.assertFalse(output.getvalue())
            paths[1].write_bytes(paths[1].read_bytes() + b" ")
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(reference_rig.main(args + pins), 2)

    def test_reviewed_lock_rejects_missing_duplicate_and_invalid_pins(self):
        with tempfile.TemporaryDirectory() as directory:
            lock = Path(directory) / "agentgateway.lock"
            base = f"AGENTGATEWAY_UPSTREAM_COMMIT={BASE}\n"
            fork = f"AGENTGATEWAY_FORK_COMMIT={FORK}\n"
            for text in (base, base + fork + base, base + fork + "PATH=foo", base + fork + "\0"):
                lock.write_text(text)
                with self.assertRaises(ValueError):
                    reference_rig.reviewed_revisions(lock)

    def test_report_cannot_change_configuration_between_measurements(self):
        upstream = report(BASE, 100_000)
        fork = report(FORK, 100_000)
        fork["configuration_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "configuration"):
            reference_rig.compare(upstream, fork, BASE, FORK)
