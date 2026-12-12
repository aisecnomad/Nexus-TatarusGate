"""Use two local HTTP proxy fixtures to exercise the release rehearsal."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_reference_rig import BASE, FORK, report
import reference_canary


PROXY = '''
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys

settings = json.loads(sys.argv[2])
port = settings["gateways"]["fixture"]["port"]
backend = settings["routes"][0]["backends"][0]["host"]
with open(log, "a") as file:
    print(stage, file=file)
if stage == "break-rollback":
    Path("stable").unlink()
    Path("stable").write_bytes(Path(sys.argv[0]).read_bytes())
    Path("stable").chmod(0o500)

class Proxy(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("x-fixture-route") != "allow" and stage != "forward-denied":
            self.send_error(403)
            return
        conn = http.client.HTTPConnection(backend, timeout=2)
        conn.request("GET", self.path)
        response = conn.getresponse()
        status = response.status
        if stage == "mask-fault":
            status = 200
        if stage == "forward-denied" and "x-fixture-route" not in self.headers:
            status = 403
        self.send_response(status)
        self.end_headers()
        self.wfile.write(response.read())

HTTPServer(("127.0.0.1", port), Proxy).serve_forever()
'''


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ReferenceCanaryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.log = root / "started"
        self.lock = root / "agentgateway.lock"
        self.stable, self.new = root / "stable", root / "new"
        self.base_report, self.new_report = root / "base.json", root / "new.json"
        self.proxy(self.stable, "stable")
        self.proxy(self.new, "new")
        self.lock.write_text(f"AGENTGATEWAY_UPSTREAM_COMMIT={BASE}\n"
                             f"AGENTGATEWAY_FORK_COMMIT={FORK}\n"
                             f"AGENTGATEWAY_SHA256={digest(self.stable)}\n")
        self.measure(self.base_report, BASE, self.stable)
        self.measure(self.new_report, FORK, self.new)

    def proxy(self, path, stage):
        path.write_text(f"#!{sys.executable} -I\nlog = {str(self.log)!r}\nstage = {stage!r}\n" + PROXY)

    def measure(self, path, revision, binary, latency=100_000):
        data = report(revision, latency)
        data["binary_sha256"] = digest(binary)
        data["rig"]["kernel"] = os.uname().release
        path.write_text(json.dumps(data))

    def run_gate(self, *, fork_digest=None, report_digest=None, cpus=range(8)):
        out, err = io.StringIO(), io.StringIO()
        # CI machines need not have eight CPUs. Only simulate the host inventory.
        with patch.object(reference_canary, "LOCK", self.lock), \
                patch.object(os, "sched_getaffinity", return_value=set(cpus)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = reference_canary.main([
                str(self.base_report), str(self.new_report),
                "--upstream-binary", str(self.stable), "--fork-binary", str(self.new),
                "--fork-sha256", fork_digest or digest(self.new), "--rig-id", "fixture",
                "--upstream-report-sha256", digest(self.base_report),
                "--fork-report-sha256", report_digest or digest(self.new_report),
            ])
        return status, out.getvalue(), err.getvalue()

    def test_failure_is_observed_and_the_original_build_serves_again(self):
        status, output, error = self.run_gate()
        self.assertEqual(status, 0, error)
        self.assertEqual(self.log.read_text().splitlines(), ["stable", "new", "stable"])
        evidence = json.loads(output)
        self.assertTrue(evidence["passes"])
        self.assertEqual([s["backend_requests"] for s in evidence["stages"]], [1, 3, 4])
        self.assertEqual(evidence["stages"][1]["injected_status"], 503)
        self.assertEqual(evidence["stages"][2]["binary_sha256"], digest(self.stable))

    def test_bad_canary_still_restores_then_fails(self):
        for stage in ("mask-fault", "forward-denied"):
            with self.subTest(stage=stage):
                self.proxy(self.new, stage)
                self.measure(self.new_report, FORK, self.new)
                status, _, error = self.run_gate()
                self.assertEqual(status, 1, error)
                self.assertEqual(self.log.read_text().splitlines(), ["stable", stage, "stable"])
                self.log.unlink()

    def test_rollback_build_substitution_is_refused_before_relaunch(self):
        self.proxy(self.new, "break-rollback")
        self.measure(self.new_report, FORK, self.new)
        status, _, error = self.run_gate()
        self.assertEqual(status, 2, error)
        self.assertIn("executable mismatch", error)
        self.assertEqual(self.log.read_text().splitlines(), ["stable", "break-rollback"])

    def test_bad_or_repeated_pin_is_refused_before_launch(self):
        for suffix in ("AGENTGATEWAY_SHA256=" + digest(self.stable), "UNRELATED=1", "# bad\0"):
            with self.subTest(suffix=suffix):
                original = self.lock.read_bytes()
                self.lock.write_bytes(original + suffix.encode())
                self.assertEqual(self.run_gate()[0], 2)
                self.lock.write_bytes(original)
        self.assertFalse(self.log.exists())

    def test_mismatched_inputs_are_refused_before_launch(self):
        for kwargs in ({"fork_digest": "f" * 64}, {"report_digest": "0" * 64}, {"cpus": range(4)}):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(self.run_gate(**kwargs)[0], 2)
        self.measure(self.new_report, BASE, self.new)
        self.assertEqual(self.run_gate()[0], 2)
        self.measure(self.new_report, FORK, self.stable)
        self.assertEqual(self.run_gate()[0], 2)
        self.new.write_bytes(self.stable.read_bytes())
        self.assertEqual(self.run_gate()[0], 2)
        self.assertFalse(self.log.exists())

    def test_disk_substitution_cannot_be_authorized_by_the_report(self):
        original = digest(self.new)
        self.proxy(self.new, "substituted")
        self.assertEqual(self.run_gate(fork_digest=original)[0], 2)
        self.assertFalse(self.log.exists())

    def test_latency_regression_stops_before_launch(self):
        self.measure(self.new_report, FORK, self.new, latency=115_001)
        self.assertEqual(self.run_gate()[0], 1)
        self.assertFalse(self.log.exists())
