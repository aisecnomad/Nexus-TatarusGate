from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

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
            "head": HEAD,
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


class SustainedDrillTests(unittest.TestCase):
    MINUTE = 60_000

    def sample(self, minute, latency=1):
        gateway = {"gateway": "watcher-1", "outcome": "denied", "latency_ns": latency,
                   "denied_monotonic_ns": COMMIT + latency}
        return {
            "schema": drill.SCHEMA, "run": f"{minute:032x}", "unix_ms": minute * self.MINUTE,
            "committed_monotonic_ns": COMMIT, "head": {"sequence": 1, "hash": f"{minute:064x}"},
            "gateways": [gateway], "slowest": gateway,
        }

    def test_smoke_measurement_does_not_cover_a_month(self):
        sample = self.sample(1)
        self.assertTrue(drill.rolling_summary([sample], 2 * self.MINUTE)["meets_local_target"])
        result = drill.sustained_summary([sample], 2 * self.MINUTE)
        self.assertEqual(result["missing_minutes"], 43_199)
        self.assertFalse(result["meets_sustained_local_target"])

    def test_window_requires_every_minute_and_no_padding(self):
        with patch.object(drill, "WINDOW_MS", 3 * self.MINUTE):
            samples = [self.sample(i) for i in (1, 2, 3, 4, 5)]
            now = 5 * self.MINUTE + 35_000
            # Closed minutes 2–4. Keep both boundary minutes in rolling storage.
            summary = drill.sustained_summary(samples, now)
            self.assertTrue(summary["meets_sustained_local_target"])
            self.assertEqual(summary["rounds"], 3)
            samples[2]["unix_ms"] += self.MINUTE - 1
            self.assertTrue(drill.sustained_summary(samples, now)["meets_sustained_local_target"])
            samples[2]["unix_ms"] += 1
            result = drill.sustained_summary(samples, now)
            self.assertFalse(result["meets_sustained_local_target"])
            self.assertEqual(result["missing_minutes"], 1)
            self.assertEqual(result["extra_rounds"], 1)

    def test_window_check_reads_without_modifying_or_starting_a_drill(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(drill, "WINDOW_MS", 3 * self.MINUTE):
            path = Path(folder) / "history"
            rows = [self.sample(i) for i in (1, 2, 3)]
            now = 4 * self.MINUTE + 59_999

            def verify(expected):
                source = "".join(json.dumps(row) + "\n" for row in rows)
                path.write_text(source)
                path.chmod(0o600)
                output = io.StringIO()
                with patch.object(sys, "argv", ["drill", "--check-window", "--evidence", str(path),
                                               "--gateways", "1"]), redirect_stdout(output), \
                        patch.object(drill.time, "time_ns", return_value=now * 1_000_000):
                    self.assertEqual(drill.main(), 0 if expected else 1)
                self.assertEqual(json.loads(output.getvalue())["meets_sustained_local_target"], expected)
                self.assertEqual(path.read_text(), source)

            verify(True)
            rows[1] = self.sample(2, latency=drill.NS)
            verify(False)
            rows[1] = self.sample(2)
            rows[1]["gateways"] = [{"gateway": "watcher-1", "outcome": "unavailable"}]
            rows[1]["slowest"] = None
            verify(False)
            rows.pop(1)
            verify(False)

    def test_restart_refuses_ambiguous_history_before_append(self):
        valid = json.dumps(self.sample(1)) + "\n"
        repeated_commit = {**self.sample(2), "head": self.sample(1)["head"]}
        for history in (
            valid.replace('"watcher-1"', '"watcher-2"'),
            valid.replace('"outcome":', '"outcome": "missed", "outcome":'),
            valid.replace('"sequence": 1', '"sequence": true'),
            valid + json.dumps(repeated_commit) + "\n",
            valid.rstrip(),
            json.dumps(self.sample(4)) + "\n",
            json.dumps(self.sample(2)) + "\n" + valid,
        ):
            with self.subTest(history=history), self.assertRaises(ValueError):
                drill.load_evidence(io.StringIO(history), 3 * self.MINUTE, drill.SCHEMA, 1)

    def test_failed_round_survives_restart_and_next_measurement_waits_for_its_slot(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "evidence"
            argv = ["drill", str(path.parent / "missing-executable"), "--evidence", str(path),
                    "--gateways", "1", "--rounds", "1"]
            now = self.MINUTE * 1_000_000
            with patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()), \
                    patch.object(drill.time, "time_ns", return_value=now):
                self.assertEqual(drill.main(), 1)
            output = io.StringIO()
            with patch.object(sys, "argv", argv), redirect_stdout(output), \
                    patch.object(drill.time, "time_ns", side_effect=[now, now, 2 * now, 2 * now]), \
                    patch.object(drill.time, "sleep") as sleep:
                self.assertEqual(drill.main(), 1)
            sleep.assert_called_once_with(60)
            summary = json.loads(output.getvalue())
            self.assertEqual(summary["rolling"]["outcomes"]["no_commit_evidence"], 2)
            self.assertEqual(summary["sustained"]["outcomes"]["no_commit_evidence"], 1)
            self.assertFalse(summary["sustained"]["meets_sustained_local_target"])

    def test_check_never_creates_history_or_reads_an_active_or_writable_log(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "evidence"
            with self.assertRaises(FileNotFoundError), drill.evidence_file(path, readonly=True):
                pass
            with drill.evidence_file(path):
                with self.assertRaises(BlockingIOError), drill.evidence_file(path, readonly=True):
                    pass
            path.chmod(0o660)
            with self.assertRaises(ValueError), drill.evidence_file(path, readonly=True):
                pass

    def test_check_rejects_mixed_binary_history_and_inconsistent_slowest(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(drill, "WINDOW_MS", 2 * self.MINUTE):
            path = Path(folder) / "history"
            argv = ["drill", "--check-window", "--gateways", "1", "--evidence", str(path)]
            rows = [dict(self.sample(i), binaries={"tatarusctl": "a" * 64}) for i in (1, 2)]

            def verify():
                raw = "".join(json.dumps(row) + "\n" for row in rows)
                path.write_text(raw)
                with patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()), \
                        redirect_stderr(io.StringIO()), patch.object(drill.time, "time_ns", return_value=3 * self.MINUTE * 1_000_000):
                    status = drill.main()
                self.assertEqual(path.read_text(), raw)
                return status

            self.assertEqual(verify(), 0)
            rows[1]["binaries"]["tatarusctl"] = "b" * 64
            self.assertEqual(verify(), 1)
            rows[1].pop("binaries")
            self.assertEqual(verify(), 1)
            rows[1]["binaries"] = rows[0]["binaries"]
            rows[1]["slowest"] = dict(rows[1]["slowest"], latency_ns=0)
            self.assertEqual(verify(), 1)

    def test_only_integer_sequences_match_the_signed_head(self):
        for sequence in (True, 1.0):
            malformed = dict(HEAD, sequence=sequence)
            for signed, observed in ((HEAD, malformed), (malformed, HEAD)):
                with self.subTest(signed=signed, observed=observed):
                    events = [observation("clear", COMMIT - 1),
                              observation("revoked", COMMIT + 1, observed)]
                    self.assertEqual(drill.classify(events, COMMIT, signed), {"outcome": "invalid"})

    def test_snapshot_cannot_grant_execute_permission(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            program = directory / "input"
            program.write_bytes(b"not an executable")
            program.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "executable"):
                drill.stage_programs(directory, program, None)
            self.assertFalse((directory / "tatarusctl").exists())

    def test_wrong_program_never_runs_or_appends_and_snapshot_survives_rebuild(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            cli, tls = base / "cli", base / "tls"
            cli.write_bytes(b"cli")
            tls.write_bytes(b"tls")
            cli.chmod(0o700)
            tls.chmod(0o700)
            staged = base / "private"
            staged.mkdir()
            pins = drill.stage_programs(staged, cli, tls)
            cli.write_bytes(b"rebuild")
            self.assertEqual((staged / "tatarusctl").read_bytes(), b"cli")
            self.assertEqual(pins, {"tatarusctl": hashlib.sha256(b"cli").hexdigest(),
                                    "revocation_fixture": hashlib.sha256(b"tls").hexdigest()})
            history = base / "history"
            history.touch(mode=0o600)
            args = ["drill", str(cli), "--tls-fixture", str(tls), "--evidence", str(history),
                    "--rounds", "1", "--binary-sha256", pins["tatarusctl"],
                    "--fixture-sha256", pins["revocation_fixture"]]
            err = io.StringIO()
            with patch.object(sys, "argv", args), redirect_stderr(err):
                self.assertEqual(drill.main(), 1)
            self.assertIn("unexpected drill binary", err.getvalue())
            self.assertEqual(history.read_bytes(), b"")

    def test_replay_requires_the_exact_expected_build_without_executing_it(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(drill, "WINDOW_MS", self.MINUTE):
            path = Path(folder) / "history"
            row = dict(self.sample(1), binaries={"tatarusctl": "a" * 64})
            args = ["drill", "absent", "--check-window", "--gateways", "1", "--evidence", str(path),
                    "--binary-sha256", "a" * 64]
            for pins, expected in ((row["binaries"], 0), ({"tatarusctl": "b" * 64}, 1),
                                   ({"tatarusctl": 42}, 1), (None, 1)):
                if pins is None:
                    row.pop("binaries")
                else:
                    row["binaries"] = pins
                path.write_text(json.dumps(row) + "\n")
                with patch.object(sys, "argv", args), redirect_stdout(io.StringIO()), \
                        redirect_stderr(io.StringIO()), patch.object(drill.time, "time_ns",
                                                                    return_value=2 * self.MINUTE * 1_000_000):
                    self.assertEqual(drill.main(), expected)
