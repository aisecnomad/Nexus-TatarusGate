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
        self.refusal = {"annotation_refused": True, "gateway_status": 403, "reason": "private"}
        self.read = {"root_status": 200, "gateway_status": 200, "record_id_matched": True,
                     "record_content_matched": True, "txn": TXN, "error": "private"}

    def exercise(self, minutes=1):
        return claims.exercise_claims(["kubectl"], self.fixture, {"probe": "private"}, minutes=minutes)

    @patch.object(claims.claim_revocation, "run_window")
    @patch.object(claims.diagnostic, "commissioned_client")
    def test_only_a_successful_transaction_is_used_and_the_identifier_stays_private(self, client, window):
        client.side_effect = [(self.refusal, 1), (self.read, 2)]

        def sample(kube, read, minutes, *, timing):
            self.assertIs(timing, True)
            self.assertEqual(read(), TXN)
            self.assertEqual(minutes, 1)
            return {"minutes": 1, "acknowledgements": 1, "sequences": [1]}

        window.side_effect = sample
        report = self.exercise()
        self.assertTrue(report["annotation_refused"])
        self.assertEqual(report["revocation"]["acknowledgements"], 1)
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn(TXN, json.dumps(report))
        self.assertIn("--expect-annotation-refusal", client.call_args_list[0].args)
        self.assertIn("--report-transaction", client.call_args_list[1].args)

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
        client.return_value = (self.refusal, 1)
        self.assertEqual(self.exercise(0), {"annotation_refused": True})
        kill.assert_not_called()

    @patch.object(claims.claim_revocation, "run_window")
    @patch.object(claims.diagnostic, "commissioned_client")
    def test_partial_read_cannot_supply_an_operator_selector(self, client, window):
        window.side_effect = lambda kube, read, minutes, **kwargs: read()
        for key in self.read.keys() - {"error"}:
            with self.subTest(field=key), self.assertRaisesRegex(RuntimeError, "authenticated read"):
                bad = self.read.copy()
                del bad[key]
                client.side_effect = [(self.refusal, 1), (bad, 2)]
                self.exercise()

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
