"""Offline tests only. All fixture observations and exports live in temporary directories."""

import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import revocation_capture as capture
from test_qualify_1a import boundary, day, write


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
        self.source.write_bytes(b"fixture")
        info = self.cli("init", "--commit", "c"*40, "--environment", "fixture",
                        "--deployment", self.source, "--deadline-ns", "200")
        self.candidate = info["candidate"]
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

    def submit(self, action, obj, refusal=None):
        pin = write(self.source, obj)
        result = self.cli(action, self.source, refusal=refusal)
        if result:
            self.assertEqual(result["source_sha256"], pin)
        return result

    def export(self, refusal=None):
        write(self.source, self.boundaries)
        return self.cli("export", "--output", self.output, "--boundary", self.source, refusal=refusal)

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

    def populate(self, minutes):
        """Bulk insert temporary fixture receipts so CI can exercise a real 30-day export."""
        def rows():
            for i in range(minutes):
                self.row["commit_ms"] = slot = self.start + i * 60_000
                raw = capture.encode(self.receipt)
                yield slot, raw, capture.digest(raw)
        with contextlib.closing(capture.open_store(self.store)) as db, db:
            db.executemany("INSERT INTO minutes VALUES (?, ?, ?, 0)", rows())

    def test_whole_rolling_window_exports_without_creating_approval(self):
        self.populate(43_200)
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
