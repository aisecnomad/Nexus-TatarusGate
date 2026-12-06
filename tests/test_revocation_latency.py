import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))
import revocation_latency as drill


COMMIT = 10 * drill.NS
HEAD = {"sequence": 1, "hash": "a" * 64}


def observation(status, stamp, head=HEAD):
    return stamp + 100, {"status": status, "head": head, "monotonic_ns": stamp}


class RevocationLatencyTests(unittest.TestCase):
    def test_latency_uses_deny_timestamp_instead_of_log_arrival(self):
        events = [observation("clear", COMMIT - 1), observation("revoked", COMMIT + 4)]
        result = drill.classify(events, COMMIT, HEAD)
        self.assertEqual(result, {"outcome": "denied", "latency_ns": 4,
                                  "denied_monotonic_ns": COMMIT + 4})

    def test_missing_stale_and_late_watchers_are_counted(self):
        old = observation("clear", COMMIT - drill.FRESHNESS_NS)
        clear = observation("clear", COMMIT - 1)
        late = observation("revoked", COMMIT + drill.OBSERVATION_NS + 1)
        unavailable = observation("unavailable", COMMIT - 1)
        for events, outcome in [
            ([], "disconnected"),
            ([clear, (COMMIT, None)], "disconnected"),
            ([old], "unavailable"),
            ([unavailable], "unavailable"),
            ([clear], "missed"),
            ([clear, late], "missed"),
        ]:
            with self.subTest(outcome=outcome, events=events):
                self.assertEqual(drill.classify(events, COMMIT, HEAD), {"outcome": outcome})

    def test_wrong_head_and_precommit_denial_invalidate_evidence(self):
        clear = observation("clear", COMMIT - 2)
        for denial in (observation("revoked", COMMIT - 1),
                       observation("revoked", COMMIT + 10, {"sequence": 2, "hash": "b" * 64})):
            self.assertEqual(drill.classify([clear, denial], COMMIT, HEAD), {"outcome": "invalid"})

    def test_rolling_p99_keeps_missing_watchers_and_excludes_outside_window(self):
        now = drill.WINDOW_MS + 100

        def row(timestamp, outcomes):
            return {"unix_ms": timestamp, "gateways": outcomes}

        def denied(latency):
            return {"outcome": "denied", "latency_ns": latency}

        recent = [row(now, [denied(latency) for latency in range(1, 101)])]
        self.assertTrue(drill.rolling_summary(recent, now)["meets_local_target"])
        recent.extend([
            row(now - drill.WINDOW_MS, [{"outcome": "missed"}]),
            row(now - drill.WINDOW_MS - 1, [denied(9 * drill.NS)]),
            row(now + 1, [denied(9 * drill.NS)]),
        ])
        report = drill.rolling_summary(recent, now)
        self.assertEqual(report["p99_ns"], 99)
        self.assertEqual(report["rounds"], 2)
        self.assertEqual(report["outcomes"]["denied"], 100)
        self.assertEqual(report["outcomes"]["missed"], 1)
        self.assertFalse(report["meets_local_target"])

    def test_history_validates_both_timestamps_and_rejects_duplicate_rounds(self):
        row = {
            "schema": drill.SCHEMA,
            "run": "a" * 32,
            "unix_ms": 1,
            "committed_monotonic_ns": COMMIT,
            "gateways": [{"gateway": "watcher-1", "outcome": "denied", "latency_ns": 4,
                          "denied_monotonic_ns": COMMIT + 4}],
        }
        line = json.dumps(row) + "\n"
        self.assertEqual(drill.load_evidence(io.StringIO(line), 1), [row])
        with self.assertRaisesRegex(ValueError, "unknown evidence revision"):
            drill.load_evidence(io.StringIO(line), 1, drill.MTLS_SCHEMA)
        with self.assertRaisesRegex(ValueError, "repeats a drill round"):
            drill.load_evidence(io.StringIO(line * 2), 1)
        row["gateways"][0]["latency_ns"] = 5
        with self.assertRaisesRegex(ValueError, "invalid denial timing"):
            drill.load_evidence(io.StringIO(json.dumps(row) + "\n"), 1)
