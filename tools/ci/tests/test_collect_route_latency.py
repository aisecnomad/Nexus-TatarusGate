"""Pinned HTTPS collection, including refusal, queueing and retention boundaries."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_route_latency as collector
from test_route_latency import fixture


def write_json(path, value):
    data = json.dumps(value).encode()
    path.write_bytes(data)
    return collector.sha(data)


class InputsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.plan, self.capture = fixture()
        self.plan["collector_sha256"] = collector.sha(Path(collector.__file__).read_bytes())

    def test_collector_pin_and_load_limits(self):
        path = self.root / "plan.json"
        pin = write_json(path, self.plan)
        self.assertEqual(collector.load_plan(path, pin)[0], self.plan)
        for change in ({"collector_sha256": "1" * 64}, {"concurrency": 33},
                       {"attempts": 10001}, {"window_ms": 60001}, {"warmup_ms": 10001}):
            with self.subTest(change=change):
                pin = write_json(path, {**self.plan, **change})
                with self.assertRaises(ValueError):
                    collector.load_plan(path, pin)

    def test_schedule_binds_exact_bytes_and_order(self):
        body = b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_record"}}'
        case = collector.sha(body)
        (self.root / (case + ".json")).write_bytes(body)
        rows = [{"attempt": i, "offset_ns": n, "case_sha256": case}
                for i, n in enumerate((0, 2_000_000, 6_000_000), 1)]
        self.plan["workload_sha256"] = collector.sha("".join(
            f'{r["attempt"]} {r["offset_ns"]} {r["case_sha256"]}\n' for r in rows).encode())
        schedule = self.root / "schedule.json"
        pin = write_json(schedule, {"schema": "tatarus.route-schedule.v1", "samples": rows})
        actual, cases = collector.load_schedule(schedule, pin, self.plan, self.root)
        self.assertEqual(actual, rows)
        self.assertEqual(cases, {case: body})
        (self.root / (case + ".json")).write_bytes(body + b" ")
        with self.assertRaisesRegex(ValueError, "digest"):
            collector.load_schedule(schedule, pin, self.plan, self.root)
        (self.root / (case + ".json")).write_bytes(body)
        rows.reverse()
        pin = write_json(schedule, {"schema": "tatarus.route-schedule.v1", "samples": rows})
        with self.assertRaises(ValueError):
            collector.load_schedule(schedule, pin, self.plan, self.root)

    def test_private_file_symlink_fifo_permissions_and_size(self):
        path = self.root / "private"
        path.write_bytes(b"secret")
        path.chmod(0o600)
        self.assertEqual(collector.bounded_file(path, 6, private=True), b"secret")
        with self.assertRaises(ValueError):
            collector.bounded_file(path, 5)
        path.chmod(0o640)
        with self.assertRaises(ValueError):
            collector.bounded_file(path, 6, private=True)
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            collector.bounded_file(link, 6)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            collector.bounded_file(fifo, 6)

    def test_endpoint_cannot_send_credentials_or_follow_another_protocol(self):
        self.assertEqual(collector.endpoint("https://localhost:9443/mcp"), ("localhost", 9443, "/mcp"))
        for url in ("http://localhost/mcp", "https://user:secret@localhost/mcp",
                    "https://localhost/mcp?token=secret", "https://localhost/mcp#x",
                    "https://localhost", "https://localhost/mcp\nInjected: yes"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                collector.endpoint(url)

    def test_output_never_overwrites_observations(self):
        path = self.root / "capture.json"
        pin = collector.write_new(path, {"result": 1})
        self.assertEqual(pin, collector.sha(path.read_bytes()))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            collector.write_new(path, {"result": 2})
        # The size limit of a plan counts on this compact form.
        self.assertEqual(path.read_bytes(), b'{"result":1}\n')

    def arms(self):
        pin = "a" * 64
        entries = []
        for condition, pair in self.capture["runs"].items():
            for side, observation in pair.items():
                arm = {"schema": collector.ARM_SCHEMA, "plan_sha256": pin,
                       "condition": condition, "arm": side, "observation": observation,
                       "collection": {"started_at": "2026-12-17T00:00:00+00:00",
                                      "finished_at": "2026-12-17T00:00:01+00:00",
                                      "warmup_attempts": 0, "endpoint_sha256": "e" * 64,
                                      "server_leaf_sha256": "d" * 64,
                                      "fault_evidence_sha256": None if condition == "normal" else "f" * 64,
                                      "protocol": "https-mtls-http1.1-fresh-connection",
                                      "python_version": "3.12.0", "release_authorized": False}}
                name = f"{condition}-{side}.json"
                entries.append({"file": name, "sha256": write_json(self.root / name, arm)})
        manifest = self.root / "arms.json"
        manifest_pin = write_json(manifest, {"schema": "tatarus.route-arms.v1", "arms": entries})
        return pin, entries, manifest, manifest_pin

    def test_assembly_requires_complete_distinct_pinned_arms(self):
        pin, entries, manifest, manifest_pin = self.arms()
        result = collector.assemble(self.plan, pin, manifest, manifest_pin)
        self.assertEqual(result["runs"], self.capture["runs"])
        for changed in (entries[:-1], entries + [entries[0]],
                        [{**entries[0], "file": "../arm.json"}, *entries[1:]],
                        [{**entries[0], "sha256": "0" * 64}, *entries[1:]]):
            manifest_pin = write_json(manifest, {"schema": "tatarus.route-arms.v1", "arms": changed})
            with self.subTest(changed=changed), self.assertRaises((ValueError, OSError)):
                collector.assemble(self.plan, pin, manifest, manifest_pin)

    def test_queueing_and_all_failures_are_measured(self):
        plan = {**self.plan, "concurrency": 1, "warmup_ms": 0}
        rows = [{"attempt": i, "offset_ns": 0, "case_sha256": "b" * 64} for i in range(1, 4)]
        outcomes = iter(("denied", "timeout", "error"))

        def call(_):
            time.sleep(0.01)
            return next(outcomes)

        samples, warmups = collector.collect(plan, rows, {"b" * 64: b"body"}, call)
        self.assertEqual(warmups, 0)
        self.assertEqual([r["outcome"] for r in samples], ["denied", "timeout", "error"])
        self.assertGreaterEqual(samples[-1]["elapsed_ns"], 30_000_000)


class HttpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=cls.root, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Collector Test CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-days", "1")
        for role in ("server", "client"):
            openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-keyout", role + ".key", "-out", role + ".csr", "-subj", "/CN=" + role)
            (cls.root / (role + ".ext")).write_text("extendedKeyUsage=" + role + "Auth\n")
            openssl("x509", "-req", "-in", role + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-CAcreateserial", "-out", role + ".pem", "-days", "1", "-extfile", role + ".ext")
            (cls.root / (role + ".key")).chmod(0o600)
        cls.peer_pin = collector.sha(ssl.PEM_cert_to_DER_cert((cls.root / "server.pem").read_text()))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def server(self, status=200, answer=None, delay=0, chunk_delay=0, *, tls12_only=False):
        response_body = json.dumps(answer if answer is not None else
                                   {"jsonrpc": "2.0", "id": 7, "result": {"content": []}}).encode()
        self.arrivals = []
        arrivals = self.arrivals
        self.negotiated_versions = []
        negotiated_versions = self.negotiated_versions

        class Handler(BaseHTTPRequestHandler):
            def handle(self):
                try:
                    super().handle()
                except (BrokenPipeError, ConnectionResetError):
                    # A rejected certificate pin closes before an HTTP request.
                    pass

            def do_POST(self):
                negotiated_versions.append(self.connection.version())
                arrivals.append(self.rfile.read(int(self.headers["Content-Length"])))
                time.sleep(delay)
                try:
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(response_body)))
                    self.end_headers()
                    if chunk_delay:
                        for byte in response_body:
                            self.wfile.write(bytes([byte]))
                            self.wfile.flush()
                            time.sleep(chunk_delay)
                    else:
                        self.wfile.write(response_body)
                except OSError:
                    pass

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if tls12_only:
            # A correctly authenticated peer with an older TLS version must
            # still receive no application request from the collector. The
            # floor stays at TLS 1.2 so this fixture never offers TLS 1.0 or 1.1.
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.maximum_version = ssl.TLSVersion.TLSv1_2
        else:
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(self.root / "server.pem", self.root / "server.key")
        context.load_verify_locations(self.root / "ca.pem")
        context.verify_mode = ssl.CERT_REQUIRED
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        return f"https://127.0.0.1:{server.server_port}/mcp"

    def caller(self, url, pin=None, timeout=1000):
        return collector.HttpsCaller(url, self.root / "ca.pem", self.root / "client.pem",
                                     self.root / "client.key", pin or self.peer_pin, timeout)

    def test_real_mutual_tls_and_exact_request_bytes(self):
        body = b'{"jsonrpc":"2.0","id":7,"method":"tools/call"}'
        caller = self.caller(self.server())
        self.assertEqual(caller.context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(caller.context.maximum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(caller.context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(caller(body), "ok")
        self.assertEqual(self.arrivals, [body])
        self.assertEqual(self.negotiated_versions, ["TLSv1.3"])

    def test_tls12_only_peer_receives_no_request(self):
        self.assertEqual(self.caller(self.server(tls12_only=True))(b'{"id":7}'), "error")
        self.assertEqual(self.arrivals, [])
        self.assertEqual(self.negotiated_versions, [])

    def test_wrong_leaf_pin_sends_no_request(self):
        self.assertEqual(self.caller(self.server(), pin="0" * 64)(b'{"id":7}'), "error")
        self.assertEqual(self.arrivals, [])

    def test_leaf_pin_does_not_replace_chain_validation(self):
        caller = collector.HttpsCaller(self.server(), self.root / "client.pem",
                                       self.root / "client.pem", self.root / "client.key",
                                       self.peer_pin, 1000)
        self.assertEqual(caller(b'{"id":7}'), "error")
        self.assertEqual(self.arrivals, [])

    def test_response_trickle_cannot_extend_the_total_deadline(self):
        self.assertEqual(self.caller(self.server(chunk_delay=0.005), timeout=30)(b'{"id":7}'),
                         "timeout")

    def test_oversized_response_is_not_a_success(self):
        answer = {"jsonrpc": "2.0", "id": 7,
                  "result": {"content": [{"type": "text", "text": "x" * collector.MAX_RESPONSE}]}}
        self.assertEqual(self.caller(self.server(answer=answer))(b'{"id":7}'), "error")

    def test_denials_redirects_transport_errors_and_timeouts_are_retained(self):
        for status, expected in ((403, "denied"), (401, "denied"), (302, "error"), (503, "error")):
            with self.subTest(status=status):
                self.assertEqual(self.caller(self.server(status))(b'{"id":7}'), expected)
        self.assertEqual(self.caller(self.server(delay=0.1), timeout=30)(b'{"id":7}'), "timeout")

    def test_http_success_does_not_hide_protocol_failure(self):
        for answer in ({"jsonrpc": "2.0", "id": 8, "result": {"content": []}},
                       {"jsonrpc": "2.0", "id": 7, "error": {"code": -32600}},
                       {"jsonrpc": "2.0", "id": 7, "result": {"content": [], "isError": True}},
                       {"jsonrpc": "2.0", "id": 7, "result": {}}):
            with self.subTest(answer=answer):
                self.assertEqual(self.caller(self.server(answer=answer))(b'{"id":7}'), "error")


if __name__ == "__main__":
    unittest.main()
