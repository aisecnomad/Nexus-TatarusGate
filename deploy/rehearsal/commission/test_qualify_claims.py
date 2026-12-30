"""Boundary checks between the private commissioned client and the public report."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import qualify_claims as claims

TXN = "del-99481a0c-3e12-4b77-88c1-0029a8f71c44"


class CommissionedClaims(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.fixture = Path(temp.name)
        (self.fixture / "records.json").write_text(json.dumps([{"body": "seed"}]))
        self.authority = {"grant_refused": True, "unknown_ticket_refused": True}
        self.refusal = {"annotation_refused": True, "gateway_status": 403, "reason": "private"}
        self.read = {"root_status": 200, "gateway_status": 200, "record_id_matched": True,
                     "record_content_matched": True, "txn": TXN, "error": "private"}

    def exercise(self, minutes=1, *, measure_latency=False):
        return claims.exercise_claims(["kubectl"], self.fixture, {"probe": "private"}, minutes=minutes,
                                     measure_latency=measure_latency)

    @patch("claim_failover.run")
    @patch("claim_session.LiveReads")
    @patch.object(claims.claim_revocation, "run_window")
    @patch.object(claims.diagnostic, "commissioned_client")
    def test_only_a_successful_transaction_is_used_and_the_identifier_stays_private(self, client, window, live, wal):
        client.side_effect = [(self.refusal, 1), (self.authority, 2)]
        session = live.return_value.__enter__.return_value
        session.read.return_value = TXN
        session.summary.return_value = {"probes": 1, "unauthorized": 1, "allowed": 0, "other": 0}
        wal.return_value = {"reads_during_pause": 2, "reads_after_resume": 3}

        def sample(kube, read, minutes, *, timing, after_ack):
            self.assertIs(timing, True)
            self.assertEqual(read(), TXN)
            self.assertEqual(minutes, 1)
            after_ack(TXN)
            return {"minutes": 1, "acknowledgements": 1, "sequences": [1]}

        window.side_effect = sample
        report = self.exercise(measure_latency=True)
        wal.assert_called_once_with(["kubectl"], self.fixture, {"probe": "private"}, measure_latency=True)
        session.probe.assert_called_once_with(TXN)
        self.assertEqual(report["gateway_after_ack"], session.summary.return_value)
        self.assertEqual(report["wal_failover"], wal.return_value)
        self.assertTrue(report["annotation_refused"])
        self.assertEqual(report["revocation"]["acknowledgements"], 1)
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn(TXN, json.dumps(report))
        self.assertIn("--expect-annotation-refusal", client.call_args_list[0].args)
        self.assertIn("--authority-check", client.call_args_list[1].args)
        self.assertEqual(report["write_authority"], self.authority)

    @patch.object(claims.claim_revocation, "run_window")
    @patch.object(claims.diagnostic, "commissioned_client")
    def test_missing_or_ambiguous_refusals_do_not_start_a_drill(self, client, window):
        for bad in (None, {}, dict(self.refusal, annotation_refused=1),
                    dict(self.refusal, gateway_status=200), dict(self.refusal, gateway_status=403.0)):
            with self.subTest(bad=bad), self.assertRaisesRegex(RuntimeError, "refusal"):
                client.return_value = (bad, 1)
                self.exercise()
        window.assert_not_called()

    @patch.object(claims.claim_revocation, "kill_transaction")
    @patch.object(claims.diagnostic, "commissioned_client")
    def test_zero_minutes_does_not_submit_an_operator_request(self, client, kill):
        client.side_effect = [(self.refusal, 1), (self.authority, 2)]
        self.assertEqual(self.exercise(0), {"annotation_refused": True, "write_authority": self.authority})
        kill.assert_not_called()

    @patch("claim_failover.run")
    @patch("claim_session.LiveReads")
    @patch.object(claims.claim_revocation, "run_window")
    @patch.object(claims.diagnostic, "commissioned_client")
    def test_interrupted_window_closes_the_client_before_exit(self, client, window, live, wal):
        client.side_effect = [(self.refusal, 1), (self.authority, 2)]
        window.side_effect = RuntimeError("missing read")
        with self.assertRaisesRegex(RuntimeError, "missing read"):
            self.exercise()
        live.return_value.__exit__.assert_called_once()
        wal.assert_not_called()

    @patch.object(claims.diagnostic, "run")
    def test_invalid_window_fails_before_commissioning(self, run):
        for minutes in ("-1", "61"):
            argv = ["qualify_claims.py", "dist", "--output", "public", "--drill-minutes", minutes]
            with patch.object(sys, "argv", argv), patch.object(sys, "stderr"), self.assertRaises(SystemExit):
                claims.main()
        run.assert_not_called()

    @patch.object(claims.diagnostic, "run")
    def test_only_revocation_windows_request_authority_timing(self, run):
        for minutes in (0, 1, 60):
            argv = ["qualify_claims.py", "dist", "--output", "public", "--drill-minutes", str(minutes)]
            with self.subTest(minutes=minutes), patch.object(sys, "argv", argv), patch("builtins.print"):
                claims.main()
                self.assertIs(run.call_args.kwargs["drill_timing"], minutes > 0)
                config = claims.diagnostic.commission.values("service", "envoy", "roots", "wal")
                self.assertIs(config["revocationDrillTiming"], False)

    def test_cluster_is_deleted_when_calico_fails_before_yield(self):
        commissioning = claims.diagnostic.commission
        with patch.object(commissioning, "output", return_value=b""), \
                patch.object(commissioning, "checked") as checked, \
                patch.object(commissioning, "install_calico", side_effect=RuntimeError("Calico failed")), \
                self.assertRaisesRegex(RuntimeError, "Calico failed"):
            with commissioning.new_cluster(self.fixture):
                self.fail("unexpected cluster")
        create, delete = checked.call_args_list
        self.assertEqual(delete.args[:3], ("kind", "delete", "cluster"))
        self.assertEqual(create.args[4], delete.args[4])
        self.assertEqual(delete.args[6], self.fixture / "kubeconfig")

    @patch.object(claims.diagnostic, "commissioned_client")
    def test_missing_or_ambiguous_authority_result_aborts(self, client):
        for bad in (None, {}, {"grant_refused": True}, dict(self.authority, detail="private"),
                    dict(self.authority, grant_refused=1), dict(self.authority, unknown_ticket_refused=False)):
            client.side_effect = [(self.refusal, 1), (bad, 1)]
            with self.subTest(bad=bad), self.assertRaisesRegex(RuntimeError, "authority refusals"):
                self.exercise(0)
