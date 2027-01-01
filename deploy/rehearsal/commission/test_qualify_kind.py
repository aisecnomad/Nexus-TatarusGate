"""Offline regression tests for the disposable kind diagnostics."""

from contextlib import nullcontext
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import claim_installation
import qualify_kind as diagnostic
from qualify_kind import commission


class KindDiagnostics(unittest.TestCase):
    def mock(self, module, name, **kwargs):
        replacement = patch.object(module, name, **kwargs)
        self.addCleanup(replacement.stop)
        return replacement.start()

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.out = self.root / "public"
        self.uids = {commission.CHECKER: "private-uid"}
        self.read = {
            "root_status": 200, "gateway_status": 200,
            "record_id_matched": True, "record_content_matched": True,
            "reason": "private-text", "body": "private-body",
        }
        self.receipt = {
            "success": True,
            "read": self.read,
            "installed_policy": {"floor_sha256": "1" * 64},
            "write_authority": {"grant_refused": True, "unknown_ticket_refused": True},
            "pods": self.uids,
            "audit_export": {
                "refusal": None, "exit_code": 0, "replicas": 3,
                "records": dict(commission.READ_RECORDS), "unverified": 0,
                "read_operation_found": True, "records_sha256": "d" * 64,
            },
            "network_isolation": {
                "caller_to_gateway_8443_allowed": True,
                "caller_to_connector_8443_denied": True,
                "gateway_to_connector_8443_allowed": True,
                "connector_to_every_other_service_denied": True,
                "auditor_to_all_wal_8443_allowed": True,
                "auditor_to_every_other_service_denied": True,
                "probes": "private-data",
            },
        }
        self.mock(commission, "output", side_effect=[b"a" * 40, b""])
        chart = self.root / "chart"
        chart.write_bytes(b"chart")
        self.mock(commission, "packaged", return_value=(chart, "archive", "service", "b" * 64))
        self.mock(commission, "public_image", return_value="image")
        self.generate = self.mock(commission, "fixtures", side_effect=self.populate)
        self.cluster = self.mock(commission, "new_cluster", return_value=nullcontext(("cluster", "config", {})))
        self.mock(commission, "import_images")
        self.checked = self.mock(commission, "checked")
        self.commission = self.mock(commission, "commission", return_value=self.receipt)
        self.observed = self.mock(commission, "observed_identities", return_value=(self.uids, "gateway"))
        pods = {commission.stateful_pod_name("connector"): {"status": {"podIP": "192.0.2.1"}}}
        self.mock(commission, "snapshot", return_value=pods)
        self.verify = self.mock(commission, "verified_pods")
        self.mock(commission, "service_ports")
        self.inventory = self.mock(diagnostic, "save_inventory", return_value={"accepted": True, "raw": "private"})
        self.installed = {"deployment_sha256": "a" * 64, "nodes": 3}
        self.assessed = {**self.installed, "evidence_checks": dict.fromkeys(diagnostic.OPEN_CLAIMS, "missing-index")}
        self.installation = self.mock(claim_installation, "run", side_effect=[self.installed, self.assessed])
        self.start = self.mock(diagnostic, "start_probe")
        self.delete = self.mock(diagnostic, "delete_probe")
        self.tcp = self.mock(commission, "tcp_probe", side_effect=["open", "timeout", "open"])
        sample = {"ok": True, "elapsed_ns": 123, "observation": self.read.copy()}
        self.smoke = self.mock(diagnostic, "smoke", return_value=sample)

    def populate(self, mode, fixture, service, image):
        (fixture / "records.json").write_text(json.dumps([{"body": "private-body"}]))
        (fixture / "pod-uids.json").write_text(json.dumps(self.uids))
        for name in ("trust-root-sha256.txt", "wal-access-sha256.txt"):
            (fixture / name).write_text("c" * 64)

    def run_cli(self, *args):
        argv = ["qualify_kind.py", str(self.root), "--output", str(self.out), *args]
        with patch.object(sys, "argv", argv), patch.dict(os.environ), patch.object(os, "umask"):
            diagnostic.main()
        return json.loads((self.out / "run-report.json").read_text())

    def test_owner_review_uses_one_combined_installation_and_preserves_the_open_register(self):
        import claim_policy
        with patch.object(claim_policy, "InstalledReview") as factory, patch.dict(os.environ), patch.object(os, "umask"):
            policy = factory.return_value
            policy.conformance_pin = "8" * 64
            measured = {"checks": [{"claim": "RC-2"}, {"claim": "RC-3"}]}
            policy.public_report.return_value = json.dumps(measured).encode()
            for check in measured["checks"]:
                self.assessed["evidence_checks"][check["claim"]] = "missing-index"
            def populate(mode, fixture, service, client, *, conformance):
                self.assertEqual((mode, conformance), ("generate-authority-review", policy.conformance_pin))
                self.populate(mode, fixture, service, client)
            self.generate.side_effect = populate
            diagnostic.run(self.root, self.out, extra_checks=lambda *_: {}, drill_timing=True, review_policy=True)
        self.assertIs(self.commission.call_args.kwargs["review"], policy)
        self.assertIs(self.installation.call_args.kwargs["policy"], policy)
        report = json.loads((self.out / "run-report.json").read_bytes())
        self.assertEqual(report["policy_review"], measured)
        self.assertEqual(report["accepted_claims"], 0)
        self.assertFalse(report["release_authorized"])
        self.assertTrue(all(check["status"] == "open" for check in report["claims"].values()))

    def test_claim_mode_keeps_private_files_out_of_the_artifact(self):
        def extra(kube, fixture, uids):
            self.assertEqual(uids, self.uids)
            scratch = fixture.parent / "proofs"
            scratch.mkdir()
            (scratch / "inventory").write_text("private")
            return {"annotation_refused": True}

        with patch.dict(os.environ), patch.object(os, "umask"):
            diagnostic.run(self.root, self.out, extra_checks=extra, drill_timing=True)
        self.assertEqual({p.name for p in self.out.iterdir()}, {"run-report.json", "commissioned-read.json"})
        report = json.loads((self.out / "run-report.json").read_bytes())
        self.assertEqual(report["claim_diagnostics"], {"annotation_refused": True})
        self.assertEqual(report["installation"], self.installed)
        self.assertEqual(self.generate.call_args.args[0], "generate-authority")
        self.assertTrue(self.commission.call_args.kwargs["authority"])
        fresh = json.loads((self.out / "commissioned-read.json").read_bytes())
        self.assertEqual(fresh["write_authority"], self.receipt["write_authority"])
        self.assertEqual(report["candidate"]["deployment_sha256"], self.installed["deployment_sha256"])
        self.assertEqual(self.installation.call_args.kwargs["candidate"], report["candidate"])
        self.assertEqual(len(report["claims"]), 10)
        self.assertTrue(all(c["evidence_check"] == "missing-index" for c in report["claims"].values()))
        self.assertFalse(report["release_authorized"])
        self.assertEqual(report["accepted_claims"], 0)
        self.assertNotIn("private", json.dumps(report))

    def test_changed_deployment_during_drill_never_yields_a_report(self):
        self.assessed["deployment_sha256"] = "c" * 64
        with patch.dict(os.environ), patch.object(os, "umask"), self.assertRaisesRegex(RuntimeError, "changed"):
            diagnostic.run(self.root, self.out, extra_checks=lambda *_: {})
        self.assertFalse((self.out / "run-report.json").exists())

    def test_only_sanitized_diagnostics_and_all_claims_open(self):
        report = self.run_cli()
        self.assertEqual({p.name for p in self.out.iterdir()}, {"run-report.json", "commissioned-read.json"})
        for path in self.out.iterdir():
            self.assertNotIn("private", path.read_text())
            record = json.loads(path.read_text())
            self.assertEqual(record["scope"], "diagnostic")
            self.assertEqual(record["profile"], "test-environment")
            self.assertIs(record["release_authorized"], False)
        self.assertEqual(report["accepted_claims"], 0)
        self.assertEqual(set(report["claims"]), {f"RC-{n}" for n in range(1, 11)})
        for claim in report["claims"].values():
            self.assertEqual(claim["status"], "open")
            self.assertTrue(claim["reason"])
        self.assertEqual(len(report["read_samples"]), 1)
        self.assertEqual(self.smoke.call_args.args[2], self.uids)
        self.assertEqual(self.verify.call_count, 2)
        self.assertEqual(self.generate.call_args.args[0], "generate")
        self.assertFalse(self.commission.call_args.kwargs["authority"])
        receipt = json.loads((self.out / "commissioned-read.json").read_text())
        self.assertIs(receipt["audit_export_confirmed"], True)
        self.assertNotIn("audit_export", receipt)
        self.assertEqual(self.start.call_args.args[1:], (commission.GATEWAY_PROBE, "gateway", "image"))
        self.assertFalse(self.start.call_args.kwargs)
        self.delete.assert_called_once()
        self.assertNotIn("d" * 64, json.dumps(receipt))
        self.assertEqual(self.checked.call_count, 7)  # two namespaces, two policies, two observers, chart
        created = [json.loads(call.kwargs["input"]) for call in self.checked.call_args_list[2:6]]
        self.assertEqual(created[0], commission.checker_policy(authority=False))
        self.assertEqual(created[2], commission.auditor_policy())
        self.assertEqual([created[1]["metadata"]["name"], created[3]["metadata"]["name"]],
                         [commission.CHECKER, commission.AUDITOR])
        self.assertFalse(self.cluster.call_args.kwargs)
        self.assertFalse(self.inventory.call_args.args[1].exists())

    def test_failed_additional_check_never_publishes_a_success_report(self):
        with patch.dict(os.environ), patch.object(os, "umask"), self.assertRaisesRegex(RuntimeError, "refused"):
            def refuse(kube, fixture, uids):
                self.assertEqual(uids, self.uids)
                self.assertTrue(fixture.is_dir())
                raise RuntimeError("refused")

            diagnostic.run(self.root, self.out, extra_checks=refuse)
        self.assertFalse((self.out / "run-report.json").exists())
        self.assertFalse(self.inventory.call_args.args[1].exists())

    def test_changed_checker_fails_before_any_read(self):
        self.observed.return_value = ({commission.CHECKER: "replacement"}, "gateway")
        with self.assertRaisesRegex(RuntimeError, "identities changed"):
            self.run_cli()
        self.smoke.assert_not_called()
        self.assertFalse((self.out / "run-report.json").exists())

    def test_inventory_failure_blocks_probe(self):
        self.inventory.return_value = {"accepted": False}
        with self.assertRaisesRegex(RuntimeError, "inventory"):
            self.run_cli()
        self.start.assert_not_called()

    def test_refusal_cannot_prove_isolation_and_probe_is_removed(self):
        self.tcp.side_effect = ["open", "refused", "open"]
        with self.assertRaisesRegex(RuntimeError, "isolation"):
            self.run_cli()
        self.delete.assert_called_once()
        self.smoke.assert_not_called()

    def test_failed_initial_read_blocks_exercise(self):
        self.read["record_id_matched"] = False
        with self.assertRaisesRegex(SystemExit, "read diagnostic failed"):
            self.run_cli()
        self.inventory.assert_not_called()

    def test_unconfirmed_audit_export_blocks_exercise(self):
        refused = {**self.receipt["audit_export"], "refusal": "a replica reports damage"}
        for export in (None, refused, {**self.receipt["audit_export"], "unverified": 1}):
            with self.subTest(export=export):
                self.receipt["audit_export"] = export
                self.mock(commission, "output", side_effect=[b"a" * 40, b""])
                self.out = self.root / ("public-" + str(len(list(self.root.iterdir()))))
                with self.assertRaisesRegex(SystemExit, "read diagnostic failed"):
                    self.run_cli()
                receipt = json.loads((self.out / "commissioned-read.json").read_text())
                self.assertIs(receipt["success"], False)
                self.assertIs(receipt["audit_export_confirmed"], False)
                self.assertFalse((self.out / "run-report.json").exists())
        self.inventory.assert_not_called()

    def test_an_unconfirmed_auditor_path_blocks_exercise(self):
        del self.receipt["network_isolation"]["auditor_to_every_other_service_denied"]
        with self.assertRaisesRegex(SystemExit, "read diagnostic failed"):
            self.run_cli()
        self.inventory.assert_not_called()

    def test_bad_sample_blocks_success_report(self):
        self.smoke.return_value["observation"]["record_content_matched"] = False
        with self.assertRaisesRegex(RuntimeError, "read diagnostic failed"):
            self.run_cli()
        self.assertFalse((self.out / "run-report.json").exists())

    def test_scheduled_reads_include_start_and_end(self):
        clock = self.mock(diagnostic.time, "monotonic_ns", return_value=0)

        def advance(seconds):
            clock.return_value += int(seconds * 1_000_000_000)

        self.mock(diagnostic.time, "sleep", side_effect=advance)
        report = self.run_cli("--sample-minutes", "2")
        self.assertEqual([s["offset_ns"] for s in report["read_samples"]], [0, 60_000_000_000, 120_000_000_000])

    def test_invalid_duration_stops_before_cluster_creation(self):
        for minutes in ("-1", "61"):
            with self.subTest(minutes=minutes), self.assertRaises(SystemExit), patch.object(sys, "stderr"):
                self.run_cli("--sample-minutes", minutes)
        self.cluster.assert_not_called()


if __name__ == "__main__":
    unittest.main()
