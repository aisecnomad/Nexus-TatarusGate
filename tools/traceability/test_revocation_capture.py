"""Offline tests only. All fixture observations and exports live in temporary directories."""

import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import revocation_capture as capture
from test_qualify_1a import boundary, day, deploy, write


class RevocationCapture(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = self.root / "state"
        self.source = self.root / "source"
        self.output = self.root / "proofs"
        self.end = 1_800_000_000_000
        self.start = self.end - capture.WINDOW
        self.enterContext(patch("time.time_ns", return_value=self.end * 1_000_000))
        self.deployment = deploy(self.root)
        self.candidate = self.start_series()["candidate"]
        self.roster = {"schema": "tatarus.drill-roster.v1", "scope": "measured",
                       "candidate": self.candidate, "effective_ms": self.start,
                       "roster": "fleet", "gateways": ["east", "west"]}
        self.row = day(self.candidate, self.start, 1)["drills"][0]
        self.receipt = {"schema": "tatarus.drill-minute.v1", "scope": "measured",
                        "candidate": self.candidate, "deadline_ns": 200, "drill": self.row}
        self.boundaries = {"schema": "tatarus.drill-boundary.v1", "scope": "measured",
                           "candidate": self.candidate, "observed_ms": self.start, "boundary": boundary()}
        self.submit("roster", self.roster)

    def cli(self, *args, refusal=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = capture.main([str(self.store), *map(str, args)])
        if refusal:
            self.assertEqual(result, 1, stdout.getvalue())
            self.assertIn(refusal, stderr.getvalue())
            self.assertEqual(stdout.getvalue(), "")
            return None
        self.assertEqual(result, 0, stderr.getvalue())
        data = json.loads(stdout.getvalue())
        self.assertIs(data["release_authorized"], False)
        return data

    def start_series(self, deployment="deployment", commit="b"*40, refusal=None):
        return self.cli("init", "--commit", commit, "--environment", "fixture",
                        "--deployment", self.root / deployment, "--image-inventory", self.root / "images",
                        "--deadline-ns", "200", refusal=refusal)

    def submit(self, action, obj, refusal=None):
        pin = write(self.source, obj)
        result = self.cli(action, self.source, refusal=refusal)
        if result:
            self.assertEqual(result["source_sha256"], pin)
        return result

    def export(self, refusal=None):
        write(self.source, self.boundaries)
        return self.cli("export", "--output", self.output, "--boundary", self.source, refusal=refusal)

    def test_a_series_starts_only_for_the_manifest_of_the_named_build(self):
        self.assertEqual(self.candidate, {"commit": "b"*40, "environment": "fixture",
                                          "deployment_sha256": self.deployment.sha256})
        self.store = self.root / "other"
        (self.root / "chart").write_text("apiVersion: v1\nkind: Service\n")
        for deployment, commit, refusal in (
                ("chart", "b"*40, "deployment manifest refused"),
                ("images", "b"*40, "deployment manifest refused"),
                ("deployment", "a"*40, "the deployment manifest is of another commit")):
            with self.subTest(deployment=deployment, commit=commit):
                self.start_series(deployment, commit, refusal)
                self.assertFalse(self.store.exists())
        self.start_series()

    def test_closed_minutes_gaps_duplicates_and_rollover(self):
        self.assertEqual(self.cli("status")["missing_minutes"], 43_200)
        self.row["commit_ms"] = self.start + 10
        self.submit("record", self.receipt)
        self.row["commit_ms"] += 1
        self.submit("record", self.receipt, "Duplicate")
        self.row["commit_ms"] = self.end
        self.submit("record", self.receipt, "not closed")
        self.row["commit_ms"] -= 1
        self.submit("record", self.receipt)
        info = self.cli("status")
        self.assertEqual(info["gaps_ms"], [[self.start + 60_000, self.end - 60_000]])
        self.assertEqual(info["missing_minutes"], 43_198)
        self.assertFalse(info["complete_population"])
        self.export("missing or failed")
        self.assertFalse(self.output.exists())
        with patch("time.time_ns", return_value=(self.end + 60_000) * 1_000_000):
            self.assertEqual(self.cli("status")["records"], 1)

    def test_immutable_inventory_and_change_of_population(self):
        self.submit("record", self.receipt)
        second = dict(self.roster, roster="south", gateways=["west"])
        self.submit("roster", second, "retroactive")
        second["effective_ms"] += 60_000
        self.submit("roster", dict(second, roster="fleet"), "Duplicate")
        self.submit("roster", second)
        self.row["commit_ms"] = second["effective_ms"]
        self.row["roster"] = "south"
        del self.row["gateways"]["east"]
        self.submit("record", self.receipt)
        self.row["commit_ms"] += 60_000
        self.row["roster"] = "fleet"
        self.submit("record", self.receipt, "unknown roster")
        self.assertEqual(self.cli("status")["failed_slots_ms"], [self.row["commit_ms"]])

    def test_failure_is_retained_and_cannot_be_replaced_by_success(self):
        failed = []
        for reason in ("mint", "gateway", "arrival", "dispatch", "stale", "first denial"):
            row = day(self.candidate, self.start + len(failed)*60_000, 1)["drills"][0]
            east = row["gateways"]["east"]
            if reason == "mint":
                row["last_mint_ns"] = 1
            elif reason == "gateway":
                del row["gateways"]["west"]
            elif reason == "arrival":
                east["last_arrival_ns"] = 282
            elif reason == "dispatch":
                east["last_dispatch_ns"] = 124
            elif reason == "stale":
                east.clear()
                east.update(boundary()["stale"], writes=1)
            else:
                east["first_deny_ns"] = capture.WINDOW * 1_000_000 + 1
            self.submit("record", dict(self.receipt, drill=row), "failed minute retained")
            self.row["commit_ms"] = row["commit_ms"]
            self.submit("record", self.receipt, "Duplicate")
            failed.append(row["commit_ms"])
        self.assertEqual(self.cli("status")["failed_slots_ms"], failed)
        self.export("missing or failed")

    def test_wrong_inputs_and_non_regular_paths(self):
        self.submit("record", dict(self.receipt, scope="fixture"), "expected measurements")
        self.submit("record", dict(self.receipt, candidate=None), "expected measurements")
        self.submit("record", dict(self.receipt, deadline_ns=201), "deadline differs")
        self.submit("record", dict(self.receipt, drill={"commit_ms": False}), "durable commit")
        self.source.write_text('{"claim":"RC-6","claim":"RC-6"}')
        self.cli("record", self.source, refusal="duplicate key")
        self.source.write_text('{"bad":NaN}')
        self.cli("record", self.source, refusal="invalid JSON number")
        link = self.root / "link"
        link.symlink_to(self.source)
        self.cli("record", link, refusal="refused")
        self.assertEqual(self.cli("status")["records"], 0)
        self.store.chmod(0o755)
        self.cli("status", refusal="private")
        self.store.chmod(0o700)
        real = self.store / "history.db"
        real.chmod(0o644)
        self.cli("status", refusal="private")
        real.chmod(0o600)
        real.rename(self.root / "saved.db")
        real.symlink_to(self.root / "saved.db")
        self.cli("status", refusal="private")

    def archive(self, data, *, pin=None, refusal=None):
        self.source.write_bytes(data)
        return self.cli("import-day", self.source, "--archive-sha256", pin or capture.digest(data),
                        refusal=refusal)

    def minute(self, offset, **changes):
        row = dict(self.row, commit_ms=self.start + offset * capture.MINUTE, **changes)
        return capture.encode(dict(self.receipt, drill=row))

    def test_archive_checks_exact_pin_file_bounds_and_terminated_lines_before_writing(self):
        raw = self.minute(0)
        self.archive(raw, pin="0"*64, refusal="digest")
        self.archive(raw[:-1], refusal="LF")
        self.archive(raw*1441, refusal="exceeds one day")
        link = self.root / "link"
        link.symlink_to(self.source)
        self.cli("import-day", link, "--archive-sha256", capture.digest(self.source.read_bytes()),
                 refusal="refused")
        self.assertEqual(self.cli("status")["records"], 0)

    def test_archive_refuses_wrong_deployment_deadline_and_unclosed_slots(self):
        for change in ({"scope": "fixture"}, {"deadline_ns": 201}, {"candidate": {}}):
            self.archive(capture.encode({**self.receipt, **change}), refusal="line 1")
        self.archive(self.minute(43_200), refusal="line 1")
        self.archive(b'{"private":"1","private":"2"}\n', refusal="line 1")
        self.assertEqual(self.cli("status")["records"], 0)

    def test_archive_stops_at_gap_or_conflict_and_resumes_only_matching_bytes(self):
        zero, one, two = map(self.minute, range(3))
        self.archive(zero + two, refusal="line 2")
        self.assertEqual(self.cli("status")["records"], 1)
        self.archive(zero + zero, refusal="line 2")
        self.archive(b" " + zero + one, refusal="line 1")
        self.assertEqual(self.cli("status")["records"], 1)
        report = self.archive(zero + one + two)
        self.assertEqual(report["archive_sha256"], capture.digest(zero + one + two))
        self.assertEqual((report["imported"], report["matched"]), (2, 1))
        self.assertEqual(self.archive(one + two)["imported"], 0)
        self.assertEqual(self.cli("status")["records"], 3)
        # The single-record CLI continues to reject even byte-identical duplicates.
        self.source.write_bytes(zero)
        self.cli("record", self.source, refusal="Duplicate")

    def test_archived_failure_survives_later_invalid_input_replay_and_replacement(self):
        failed = self.minute(1, last_mint_ns=1)
        prefix = self.minute(0) + failed
        self.archive(prefix + b"invalid\n", refusal="line 3")
        self.assertEqual(self.cli("status")["failed_slots_ms"], [self.start + capture.MINUTE])
        self.archive(prefix + self.minute(2), refusal="1 failed")
        self.assertEqual(self.cli("status")["records"], 3)
        self.archive(self.minute(1), refusal="line 1")
        self.assertEqual(self.cli("status")["failed_slots_ms"], [self.start + capture.MINUTE])

    def test_import_over_a_roster_change_uses_the_inventory_at_each_commit(self):
        self.submit("roster", dict(self.roster, effective_ms=self.start + capture.MINUTE,
                                   roster="west-only", gateways=["west"]))
        later = self.minute(1, roster="west-only", gateways={"west": self.row["gateways"]["west"]})
        self.assertEqual(self.archive(self.minute(0) + later)["imported"], 2)
        self.archive(self.minute(2), refusal="1 failed")
        self.assertEqual(self.cli("status")["failed_slots_ms"], [self.start + 2*capture.MINUTE])

    def populate(self, minutes):
        """Insert a deliberately shortened series for export refusal tests."""
        def rows():
            for i in range(minutes):
                self.row["commit_ms"] = slot = self.start + i * 60_000
                raw = capture.encode(self.receipt)
                yield slot, raw, capture.digest(raw)
        with contextlib.closing(capture.open_store(self.store)) as db, db:
            db.executemany("INSERT INTO minutes VALUES (?, ?, ?, 0)", rows())

    def test_whole_rolling_window_exports_without_creating_approval(self):
        for day_index in range(30):
            first = 1440 * day_index
            report = self.archive(b"".join(self.minute(i) for i in range(first, first + 1440)))
            self.assertEqual((report["imported"], report["matched"]), (1440, 0))
            self.assertEqual(report["start_ms"], self.start + first*capture.MINUTE)
            self.assertEqual(report["end_exclusive_ms"], self.start + (first + 1440)*capture.MINUTE)
        self.assertTrue(self.cli("status")["complete_population"])
        self.boundaries["observed_ms"] = self.end
        self.export("outside selected window")
        self.boundaries["observed_ms"] = self.start
        report = self.export()
        self.assertEqual(report["measurements"]["connected_pairs"], 86_400)
        self.assertEqual(report["measurements"]["last_dispatch"]["p99_ns"], 81)
        self.assertFalse((self.output / "RC-6").exists())
        self.assertEqual((self.output / "RC-6.capture").stat().st_mode & 0o777, 0o600)
        data, _ = capture.review.document(self.output / "RC-6.capture", report["capture_sha256"])
        self.assertEqual(len(data["observations"]["days"]), 30)
        final, _ = capture.review.document(self.output / "RC-6.29", data["observations"]["days"][-1])
        self.assertEqual(final["drills"][-1]["commit_ms"], self.end - 60_000)

    def test_received_failures_and_review_failure_never_publish(self):
        # Fast negative tests shorten the in-memory fixture only.
        self.start = self.end - 2 * 60_000
        self.boundaries["observed_ms"] = self.start
        self.row["gateways"]["east"].update(first_deny_ns=1_000_000_001, last_dispatch_ns=1_000_000_000)
        self.populate(2)
        with (patch.object(capture, "WINDOW", 120_000), patch.object(capture.drills, "DAYS", 1),
              patch.object(capture.drills, "MINUTES", 2)):
            self.boundaries["boundary"]["stale"]["age_ms"] = 5001
            self.export("five-second boundary")
            self.boundaries["boundary"] = boundary()
            self.export("p99 misses")
            with contextlib.closing(capture.open_store(self.store)) as db, db:
                db.execute("UPDATE minutes SET source_sha256='changed'")
            self.export("changed minute receipt")
        self.assertFalse(self.output.exists())
