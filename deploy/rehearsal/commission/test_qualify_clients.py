"""Offline checks of the commissioned clients used by the diagnostic driver."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import ssl
import subprocess
import tempfile
from threading import Thread
import time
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

    def test_sampled_tls_read_accepts_a_verified_peer_that_closes_after_the_body(self):
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=self.fixture, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
        openssl("req", "-x509", *key, "-keyout", "ca.key", "-out", "ca.crt", "-subj", "/CN=Test CA",
                "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        caller = "spiffe://drill.example/ns/finance/sa/scheduler"
        for name, purpose, uri in (("tls", "clientAuth", caller), ("server", "serverAuth", read_smoke.GATEWAY)):
            openssl("req", "-new", *key, "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=" + name)
            (self.fixture / "leaf.ext").write_text(
                f"extendedKeyUsage={purpose}\nsubjectAltName=URI:{uri}\n", encoding="utf-8",
            )
            openssl("x509", "-req", "-in", name + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                    "-CAcreateserial", "-days", "1", "-extfile", "leaf.ext", "-out", name + ".crt")

        peers = []
        body = b"m" * 70_000  # larger than one read1 call under a sampling deadline

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                peers.append(self.connection.getpeercert()["subjectAltName"])
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(self.fixture / "ca.crt")
            context.load_cert_chain(self.fixture / "server.crt", self.fixture / "server.key")
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.timeout = 5
            thread = Thread(target=server.handle_request, daemon=True)
            thread.start()
            deadline = read_smoke.READ_DEADLINE.set(time.monotonic_ns() + 5_000_000_000)
            try:
                status, actual, _ = read_smoke.exchange(
                    "127.0.0.1", server.server_port, self.fixture, read_smoke.GATEWAY, "/mcp",
                )
            finally:
                read_smoke.READ_DEADLINE.reset(deadline)
                thread.join(5)
        self.assertEqual((status, actual), (200, body))
        self.assertEqual(peers, [(("URI", caller),)])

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
