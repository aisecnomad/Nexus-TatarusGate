"""Offline checks of the short RC-6 report format. No deployment evidence is produced."""

from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import local_revocation as local

PIN, COMMIT = "a" * 64, "b" * 40


def sample(index):
    commit = (index + 1) * 2 * local.drill.NS
    watchers = []
    for number in (1, 2):
        elapsed = 2 * index + number
        watchers.append({"gateway": f"watcher-{number}", "outcome": "denied",
                         "latency_ns": elapsed, "denied_monotonic_ns": commit + elapsed})
    return {"schema": local.drill.SCHEMA, "run": f"{index:032x}", "unix_ms": 1000 + index * 2000,
            "committed_monotonic_ns": commit, "head": {"sequence": 1, "hash": f"{index:064x}"},
            "gateways": watchers, "slowest": watchers[-1].copy(), "binaries": {"tatarusctl": PIN}}


def report():
    return {"schema": local.SCHEMA, "scope": "local", "release_authorized": False,
            "commit": COMMIT, "binary_sha256": PIN, "started_ms": 1, "finished_ms": 102000,
            "start_ns": 1, "end_ns": 102 * local.drill.NS,
            "recovery": {"journal_sha256": "1" * 64, "receipts_sha256": "2" * 64,
                         "checkpoint_sha256": "3" * 64},
            "samples": [sample(index) for index in range(50)]}


class LocalRevocation(unittest.TestCase):
    def test_nearest_rank_over_all_watchers(self):
        self.assertEqual(local.validate(report(), PIN, COMMIT),
                         {"rounds": 50, "watchers": 2, "denials": 100, "first_denial_p99_ns": 99,
                          "max_first_denial_ns": 100, "restart_recovery": True})

    def test_pinned_local_run_with_recovery_only(self):
        for change in ({"scope": "measured"}, {"release_authorized": True}, {"commit": "0" * 40},
                       {"binary_sha256": "0" * 64}, {"recovery": {}}, {"samples": []},
                       {"started_ms": 1001}, {"end_ns": 100 * local.drill.NS}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                local.validate(report() | change, PIN, COMMIT)

    def test_each_round_needs_two_matching_denials_and_a_unique_head(self):
        for change in (lambda r: r["gateways"].pop(),
                       lambda r: r["gateways"][0].update(outcome="unavailable"),
                       lambda r: r["gateways"][0].update(gateway="watcher-2"),
                       lambda r: r["gateways"][0].update(latency_ns=False),
                       lambda r: r["slowest"].update(latency_ns=0),
                       lambda r: r.update(binaries={"tatarusctl": "0" * 64}),
                       lambda r: r.update(head=sample(0)["head"]),
                       lambda r: r.update(run=sample(0)["run"])):
            data = report()
            change(data["samples"][1])
            with self.subTest(change=change), self.assertRaises(ValueError):
                local.validate(data, PIN, COMMIT)

    def test_nonoverlapping_commits_and_strict_one_second_target(self):
        data = report()
        second = data["samples"][1]
        second["committed_monotonic_ns"] -= 2 * local.drill.NS
        for watcher in [*second["gateways"], second["slowest"]]:
            watcher["denied_monotonic_ns"] -= 2 * local.drill.NS
        with self.assertRaisesRegex(ValueError, "overlapping"):
            local.validate(data, PIN, COMMIT)
        data = report()
        first = data["samples"][0]
        for index, watcher in enumerate(first["gateways"]):
            elapsed = local.drill.NS + index
            watcher.update(latency_ns=elapsed, denied_monotonic_ns=first["committed_monotonic_ns"] + elapsed)
        first["slowest"] = first["gateways"][-1].copy()
        with self.assertRaisesRegex(ValueError, "one second"):
            local.validate(data, PIN, COMMIT)

    @patch.object(local.local_drill, "run_drill")
    def test_wrong_digest_prevents_execution(self, exercise):
        with self.assertRaisesRegex(ValueError, "digest"):
            local.capture(Path(sys.executable).resolve(), PIN, COMMIT)
        exercise.assert_not_called()

    @patch.object(local, "capture", side_effect=AssertionError)
    def test_failed_recovery_and_existing_output_are_refused(self, capture):
        with TemporaryDirectory() as tmp, redirect_stderr(StringIO()):
            path = Path(tmp) / "report"
            args = [str(path), "--binary", "cli", "--binary-sha256", PIN, "--revision", COMMIT]
            self.assertEqual(local.main(args), 1)
            self.assertFalse(path.exists())
            path.write_bytes(b"original")
            self.assertEqual(local.main(args), 1)
            self.assertEqual(path.read_bytes(), b"original")
            self.assertEqual(capture.call_count, 1)


if __name__ == "__main__":
    unittest.main()
