"""Arithmetic fixtures for the operating evidence reader. No deployment is exercised."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import operations as ops

NOW = 1_700_000_000_000
PIN = "a" * 64
CANDIDATE = {"commit": "b" * 40, "deployment_sha256": "c" * 64, "environment": "lab"}


def regional():
    return {
        "schema": "tatarus.operations.v1", "scope": "fixture", "candidate": dict(CANDIDATE),
        "requirement": "RMP-112", "data": {
            "declared_ms": NOW - 1_800_000, "traffic_moved_ms": NOW - 900_000,
            "report_sha256": PIN,
            "stores": {name: {"restored_ms": NOW, "loss_ms": loss} for name, loss in (
                ("postgres_1", 300_000), ("postgres_2", 300_000), ("vault", 300_000),
                ("policy_registry_configuration", 0),
            )},
        },
    }


class OperationalEvidence(unittest.TestCase):
    def test_every_runbook_has_a_dated_receipt_for_the_reviewed_revision(self):
        pages = ops.runbooks()
        self.assertEqual(len(pages), 16)
        self.assertIn("restore-from-backup.md", pages)
        records = {page: {"completed_ms": NOW, "receipt_sha256": PIN, "runbook_sha256": digest,
                          "outcome": "pass"} for page, digest in pages.items()}
        self.assertEqual(ops.drills(records, NOW)["runbooks_recorded"], 16)
        page = "database-failover.md"
        records[page]["outcome"] = "inconclusive"
        self.assertEqual(ops.drills(records, NOW)["review_required"], [page])
        records[page]["runbook_sha256"] = PIN
        with self.assertRaises(ValueError):
            ops.drills(records, NOW)
        records.pop(page)
        with self.assertRaises(ValueError):
            ops.drills(records, NOW)

    def test_shortened_runbook_table_cannot_reduce_required_coverage(self):
        source = ops.ROOT / "docs/how-to"
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for page in ops.runbooks():
                (root / page).write_bytes((source / page).read_bytes())
            rows = (source / "runbooks.md").read_text(encoding="utf-8").splitlines()
            rows = [line for line in rows if "(database-failover.md)" not in line]
            (root / "runbooks.md").write_text("\n".join(rows), encoding="utf-8")
            with self.assertRaises(ValueError):
                ops.runbooks(root)

    def test_regional_limits_are_inclusive_and_do_not_average_databases(self):
        data = regional()["data"]
        result = ops.recovery(data, NOW)
        self.assertEqual(result["review_required"], [])
        self.assertEqual(result["traffic_move_ms"], 900_000)
        data["traffic_moved_ms"] += 1
        data["stores"]["postgres_2"]["loss_ms"] += 1
        data["stores"]["policy_registry_configuration"]["loss_ms"] = 1
        data["stores"]["vault"]["restored_ms"] += 1
        self.assertCountEqual(ops.recovery(data, NOW + 1)["review_required"], [
            "traffic", "postgres_2.loss", "policy_registry_configuration.loss", "vault.restore",
        ])

    def test_missing_and_invalid_timings_cannot_count_as_zero(self):
        for value in (None, True, -1, 0.5, "0"):
            data = regional()["data"]
            data["stores"]["vault"]["loss_ms"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                ops.recovery(data, NOW)
        for when in (NOW + 1, NOW - 1_800_001):
            data["traffic_moved_ms"] = when
            with self.subTest(when=when), self.assertRaises(ValueError):
                ops.recovery(data, NOW)
        data = regional()["data"]
        data["stores"].pop("postgres_1")
        with self.assertRaises(ValueError):
            ops.recovery(data, NOW)

    def test_soak_requires_continuous_elapsed_time_and_outside_evidence(self):
        half = 14 * 24 * 60 * 60 * 1000
        data = {
            "intervals": [
                {"start_ms": NOW - 2 * half, "end_ms": NOW - half, "report_sha256": PIN},
                {"start_ms": NOW - half, "end_ms": NOW, "report_sha256": PIN},
            ],
            "game_days": [{"completed_ms": NOW, "receipt_sha256": "d" * 64}],
            "external_report_sha256": "e" * 64,
        }
        self.assertEqual(ops.soak(data, NOW)["review_required"], [])
        data["intervals"][0]["start_ms"] += 1
        self.assertEqual(ops.soak(data, NOW)["review_required"], ["soak_duration"])
        for updates in ({"external_report_sha256": ""}, {"game_days": []},
                        {"game_days": data["game_days"] * 2}):
            with self.assertRaises(ValueError):
                ops.soak(data | updates, NOW)
        for difference in (-1, 1):
            data["intervals"][1]["start_ms"] = NOW - half + difference
            with self.assertRaises(ValueError):
                ops.soak(data, NOW)

    def test_mixed_evidence_is_refused(self):
        for updates in ({"scope": "measured"}, {"candidate": CANDIDATE | {"environment": "other"}},
                        {"requirement": "RMP-120"}, {"release_authorized": True}):
            with self.assertRaises(ValueError):
                ops.check(regional() | updates, CANDIDATE, "RMP-112", "fixture", NOW)

    def test_cli_reports_misses_and_refuses_changed_bytes(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "capture"
            data = regional()

            def invoke(raw, pin=None):
                path.write_bytes(raw)
                return subprocess.run([
                    sys.executable, "-I", ops.__file__, str(path), "--requirement", "RMP-112",
                    "--sha256", pin or sha256(raw).hexdigest(), "--scope", "fixture",
                    "--commit", CANDIDATE["commit"], "--deployment-sha256", CANDIDATE["deployment_sha256"],
                    "--environment", "lab",
                ], capture_output=True, check=False)

            raw = json.dumps(data).encode()
            ok = invoke(raw)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIs(json.loads(ok.stdout)["release_authorized"], False)
            self.assertEqual(invoke(raw, PIN).returncode, 2)
            self.assertEqual(invoke(b'{"scope":"fixture",' + raw[1:]).returncode, 2)
            data["data"]["stores"]["vault"]["loss_ms"] += 1
            missed = invoke(json.dumps(data).encode())
            self.assertEqual(missed.returncode, 1)
            self.assertEqual(json.loads(missed.stdout)["review_required"], ["vault.loss"])
