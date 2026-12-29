"""Offline checks of the commissioned clients used by the diagnostic driver."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import qualify_kind as driver
import read_smoke


class QualificationClients(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.fixture = Path(directory.name)
        self.uids = {driver.commission.CHECKER: "original-uid"}
        (self.fixture / "pod-uids.json").write_text(json.dumps(self.uids), encoding="utf-8")
        self.report = {
            "root_status": 200, "gateway_status": 200,
            "record_id_matched": True, "record_content_matched": True,
        }

    def smoke(self, report, code=0):
        with patch.object(driver.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], code, json.dumps(report).encode())
            sample = driver.smoke(["kubectl"], self.fixture, self.uids, "a" * 64)
        return sample, run.call_args

    def test_uses_commissioned_mcp_client_and_sanitizes_the_result(self):
        report = dict(self.report, reason="private", stage="private", data="private")
        sample, call = self.smoke(report)
        self.assertTrue(sample["ok"])
        self.assertNotIn("private", json.dumps(sample))
        self.assertEqual(call.kwargs["input"], (driver.HERE / "read_smoke.py").read_bytes())
        command = call.args[0]
        self.assertIn(driver.commission.CHECKER, command)
        self.assertEqual(command[command.index("--pod-uid") + 1], "original-uid")
        self.assertEqual(command[command.index("--record-body-sha256") + 1], "a" * 64)

    def test_success_requires_both_http_statuses_and_matching_seed(self):
        for field in self.report:
            with self.subTest(field=field):
                invalid = dict(self.report)
                invalid[field] = 1 if field.endswith("matched") else 403
                self.assertFalse(self.smoke(invalid)[0]["ok"])
        self.assertFalse(self.smoke(self.report, code=1)[0]["ok"])
        self.assertFalse(self.smoke(["private"])[0]["ok"])

    def test_replaced_pod_cannot_reuse_commissioned_credentials(self):
        self.uids[driver.commission.CHECKER] = "new-uid"
        with patch.object(driver.subprocess, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "changed since identity issuance"):
                driver.smoke(["kubectl"], self.fixture, self.uids, "a" * 64)
            run.assert_not_called()

    def test_wrong_or_ambiguous_spiffe_identity_gets_no_http_request(self):
        with patch.object(read_smoke.ssl, "SSLContext"), patch.object(
            read_smoke.http.client, "HTTPSConnection"
        ) as connect:
            connection = connect.return_value
            for names in ([], [read_smoke.TOKEN_SERVICE], [read_smoke.GATEWAY, read_smoke.TOKEN_SERVICE]):
                with self.subTest(names=names):
                    connection.sock.getpeercert.return_value = {
                        "subjectAltName": [("URI", name) for name in names]
                    }
                    with self.assertRaisesRegex(ValueError, "unexpected workload identity"):
                        read_smoke.exchange("gateway", 8443, self.fixture, read_smoke.GATEWAY, "/mcp")
            connection.request.assert_not_called()

    def test_gateway_tcp_probe_has_no_caller_credentials(self):
        with patch.object(driver.commission, "checked") as checked:
            driver.start_probe(["kubectl"], "probe", "gateway", "client")
        pod = json.loads(checked.call_args_list[0].kwargs["input"])
        self.assertEqual(pod, driver.commission.component_probe_pod("probe", "gateway", "client"))
        self.assertFalse(pod["spec"]["automountServiceAccountToken"])
        self.assertNotIn("volumes", pod["spec"])
        self.assertNotIn("volumeMounts", pod["spec"]["containers"][0])


if __name__ == "__main__":
    unittest.main()
