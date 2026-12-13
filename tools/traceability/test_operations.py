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


class SourceEvidence(unittest.TestCase):
    """The source files below are disposable calculator inputs, never release evidence."""

    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.record = regional()
        self.regional_report = {
            "lost_region": "west", "recovery_region": "east", "declared_ms": NOW - 1_800_000,
            "traffic_moved_ms": NOW - 900_000, "fenced_ms": NOW - 1_700_000,
            "revocations_replayed_ms": NOW - 950_000, "limits_rebuilt_ms": NOW - 10,
            "first_delegation_ms": NOW - 9, "first_high_impact_ms": NOW, "first_completed_ms": NOW,
            "pinned_tenants_moved": 0,
            "stores": {name: {"restored_ms": NOW, "last_ack_ms": NOW - 1_800_000,
                              "recovered_through_ms": NOW - 2_100_000}
                       for name in ("postgres_1", "postgres_2", "vault")},
            "reconciliation": {key: [PIN] for key in ("intents", "mints", "backend", "receipts", "outcomes")},
        }
        self.regional_report["reconciliation"]["unresolved"] = []
        self.regional_report["stores"]["policy_registry_configuration"] = {
            "restored_ms": NOW, "expected_sha256": PIN, "applied_sha256": PIN,
        }

    def save(self, raw):
        pin = sha256(raw).hexdigest()
        (self.root / pin).write_bytes(raw)
        return pin

    def observation(self, kind, data, **overrides):
        row = {key: self.record[key] for key in ("candidate", "requirement", "scope")}
        row.update(schema="tatarus.operations-source.v1", kind=kind, data=data)
        if kind != "plan":
            self.raw_pin = self.save(b"fixture " + kind.encode() + json.dumps(data).encode())
            row["source_sha256"] = self.raw_pin
        return self.save(json.dumps(row | overrides).encode())

    def check(self, plan=None):
        return ops.check(self.record, CANDIDATE, self.record["requirement"],
                         self.record["scope"], NOW, evidence_dir=self.root, plan_pin=plan)

    def attach_regional(self, **overrides):
        self.record["data"]["report_sha256"] = self.observation("regional", self.regional_report, **overrides)

    def test_sources_follow_the_open_directory_and_exclude_the_record_itself(self):
        self.attach_regional()
        pin = self.record["data"]["report_sha256"]
        with ops.Sources(self.root, self.record, record_pin=self.raw_pin) as sources:
            with self.assertRaisesRegex(ValueError, "reused source digest"):
                sources.observation(pin, "regional")
        with ops.Sources(self.root, self.record) as sources, TemporaryDirectory() as other:
            replacement = Path(other) / "saved"
            self.root.rename(replacement)
            self.root.mkdir()
            self.assertEqual(sources.observation(pin, "regional"), self.regional_report)

    def test_nonfinite_observation_is_not_json(self):
        pin = self.observation("regional", {"time": float("nan")})
        with ops.Sources(self.root, self.record) as sources:
            with self.assertRaisesRegex(ValueError, "invalid JSON number"):
                sources.observation(pin, "regional")

    def test_measured_cli_refuses_summary_alone_and_requires_matching_sources(self):
        self.record["scope"] = "measured"
        self.attach_regional()
        digest = self.save(json.dumps(self.record).encode())
        cmd = [sys.executable, "-I", ops.__file__, str(self.root / digest), "--requirement", "RMP-112",
               "--sha256", digest, "--scope", "measured", "--commit", CANDIDATE["commit"],
               "--deployment-sha256", CANDIDATE["deployment_sha256"], "--environment", "lab"]
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 2)
        cmd += ["--evidence-dir", str(self.root)]
        result = subprocess.run(cmd, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["verified_files"], 2)
        self.assertFalse(report["release_authorized"])
        (self.root / self.raw_pin).write_bytes(b"different bytes")
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 2)

    def test_mixed_source_and_bad_paths_are_rejected(self):
        for fields in ({"candidate": CANDIDATE | {"environment": "unrelated"}},
                       {"scope": "measured"}, {"requirement": "RMP-120"},
                       {"source_sha256": "../other"}, {"source_sha256": self.save(b"")}):
            self.attach_regional(**fields)
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.check()
        self.attach_regional()
        path = self.root / self.raw_pin
        target = path.rename(self.root / "real")
        path.symlink_to(target)
        with self.assertRaises(ValueError):
            self.check()

    def test_regional_loss_is_recomputed_for_each_store(self):
        self.attach_regional()
        self.assertEqual(self.check()["review_required"], [])
        self.regional_report["stores"]["postgres_2"]["recovered_through_ms"] -= 1
        self.attach_regional()
        with self.assertRaisesRegex(ValueError, "data loss"):
            self.check()
        self.record["data"]["stores"]["postgres_2"]["loss_ms"] += 1
        self.assertEqual(self.check()["review_required"], ["postgres_2.loss"])
        self.regional_report["stores"]["postgres_1"]["restored_ms"] -= 1
        self.attach_regional()
        with self.assertRaisesRegex(ValueError, "restore timestamp"):
            self.check()

    def test_recovery_misses_and_disjoint_operation_sets_are_reported(self):
        data = self.regional_report
        data["stores"]["policy_registry_configuration"]["applied_sha256"] = "f" * 64
        data.update(revocations_replayed_ms=NOW, first_high_impact_ms=NOW - 1, pinned_tenants_moved=1)
        data["reconciliation"].update(backend=[PIN, PIN], receipts=["b" * 64], unresolved=["d" * 64])
        self.attach_regional()
        self.assertCountEqual(self.check()["review_required"], [
            "configuration_mismatch", "routing", "early_high_impact", "delegation_before_replay",
            "mismatch.receipts", "duplicate.backend", "unresolved_operations",
        ])
        data["reconciliation"]["intents"] = []
        self.attach_regional()
        with self.assertRaises(ValueError):
            self.check()

    def test_drill_receipts_are_bound_to_each_page_and_review(self):
        self.record.update(requirement="RMP-080", data={})
        for page, digest in ops.runbooks().items():
            row = {"runbook_sha256": digest, "completed_ms": NOW, "outcome": "pass"}
            observation = row | {"page": page, "reviewer": "observer", "started_ms": NOW - 2,
                                 "targets_met": page != "restore-from-backup.md"}
            self.record["data"][page] = row | {"receipt_sha256": self.observation("runbook", observation)}
        report = self.check()
        self.assertEqual(report["verified_files"], 32)
        self.assertEqual(report["review_required"], ["restore-from-backup.md"])
        self.record["data"]["restore-from-backup.md"]["completed_ms"] -= 1
        with self.assertRaises(ValueError):
            self.check()

    def phase_five(self, *, samples=None, game_outcome="pass", unresolved=0):
        start = NOW - ops.FOUR_WEEKS
        self.record.update(requirement="RMP-120")
        plan = {"approved_ms": start - 1, "operator_org": "platform", "assessor_org": "outside",
                "games": [{"id": "exercise", "start_ms": start, "end_ms": NOW}],
                "sample_ms": ops.MINUTE * 60 * 24, "min_attempts": 10}
        bounds = {"start_ms": start, "end_ms": NOW}
        period = bounds | {"attempts_per_sample": [10] * 28 if samples is None else samples}
        receipt = {"id": "exercise", "completed_ms": NOW - 1, "outcome": game_outcome}
        outside = {"completed_ms": NOW, "assessor_org": "outside", "findings": 3, "unresolved": unresolved}
        self.record["data"] = {
            "intervals": [bounds | {"report_sha256": self.observation("soak", period)}],
            "game_days": [{"completed_ms": NOW - 1, "receipt_sha256": self.observation("game", receipt)}],
            "external_report_sha256": self.observation("outside", outside),
        }
        return plan

    def test_soak_requires_plan_and_complete_telemetry(self):
        plan = self.observation("plan", self.phase_five())
        with self.assertRaises(ValueError):
            self.check()
        report = self.check(plan)
        self.assertEqual(report["verified_files"], 7)
        self.assertEqual(report["attempts"], 280)
        self.assertEqual(report["review_required"], [])
        for samples in ([10] * 27, [True] * 28):
            self.phase_five(samples=samples)
            with self.assertRaises(ValueError):
                self.check(plan)
        self.phase_five(samples=[9] * 28, game_outcome="inconclusive", unresolved=1)
        self.assertCountEqual(self.check(plan)["review_required"], ["workload", "outside_findings", "game.exercise"])

    def test_every_planned_game_and_the_selected_outside_report_are_required(self):
        plan = self.phase_five()
        game = plan["games"][0]
        for change in ({"assessor_org": "platform"}, {"assessor_org": "unknown"},
                       {"games": [game, game | {"id": "another"}]},
                       {"games": [game | {"end_ms": NOW - 1}]}, {"approved_ms": NOW}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(self.observation("plan", plan | change))
        (self.root / self.raw_pin).unlink()
        with self.assertRaises(ValueError):
            self.check(self.observation("plan", plan))

    def test_source_keys_and_reused_originals_are_rejected(self):
        self.attach_regional()
        data = self.record["data"]
        raw = (self.root / data["report_sha256"]).read_bytes()
        data["report_sha256"] = self.save(b'{"scope":"fixture",' + raw[1:])
        with self.assertRaisesRegex(ValueError, "duplicate member"):
            self.check()
        plan = self.phase_five()
        original = self.raw_pin
        game = self.record["data"]["game_days"][0]
        game["receipt_sha256"] = self.observation(
            "game", {"completed_ms": NOW - 1, "id": "exercise", "outcome": "pass"},
            source_sha256=original,
        )
        with self.assertRaisesRegex(ValueError, "reused source"):
            self.check(self.observation("plan", plan))

    def test_ordinary_recovery_probe_can_run_without_high_impact_call(self):
        self.regional_report["first_high_impact_ms"] = None
        self.attach_regional()
        self.assertEqual(self.check()["review_required"], [])
        for change in ({"lost_region": "east"}, {"first_delegation_ms": NOW + 1},
                       {"first_completed_ms": NOW - 10}, {"pinned_tenants_moved": True}):
            current = self.regional_report | change
            self.record["data"]["report_sha256"] = self.observation("regional", current)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check()

    def test_high_impact_waits_for_the_last_of_all_four_stores(self):
        self.record["scope"] = "measured"
        for slow in ops.STORE_TARGETS:
            with self.subTest(slow=slow):
                for name in ops.STORE_TARGETS:
                    when = NOW if name == slow else NOW - 2
                    self.regional_report["stores"][name]["restored_ms"] = when
                    self.record["data"]["stores"][name]["restored_ms"] = when
                self.regional_report["first_high_impact_ms"] = NOW - 1
                self.attach_regional()
                self.assertEqual(self.check()["review_required"], ["early_high_impact"])
                self.regional_report["first_high_impact_ms"] = NOW
                self.attach_regional()
                self.assertEqual(self.check()["review_required"], [])

    def test_ordinary_probe_cannot_complete_while_both_databases_are_down(self):
        self.record["scope"] = "measured"
        self.regional_report.update(first_high_impact_ms=None, first_completed_ms=NOW - 1)
        self.attach_regional()
        self.assertEqual(self.check()["review_required"], ["governed_before_primary"])
        for source in (self.regional_report, self.record["data"]):
            source["stores"]["postgres_1"]["restored_ms"] = NOW - 1
        self.attach_regional()
        self.assertEqual(self.check()["review_required"], ["primary_restore_unverified"])
        for source in (self.regional_report, self.record["data"]):
            source["stores"]["postgres_2"]["restored_ms"] = NOW - 1
        self.attach_regional()
        self.assertEqual(self.check()["review_required"], [])
