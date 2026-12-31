"""Check a pinned, unmodified agentgateway against a loopback HTTP fixture."""

import argparse
from contextlib import ExitStack
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import pathlib
import socket
import statistics
import subprocess
import tempfile
import threading
import time

SHA256 = "69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191"
REVISION = "b22a72a024a29699b559ea8df2deb32c7bcb4ccf"


class Fixture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = b"local upstream fixture"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def probe(connection, allowed):
    headers = {"x-fixture-route": "allow"} if allowed else {}
    connection.request("GET", "/fixture", headers=headers)
    response = connection.getresponse()
    return response.status, response.read()


def baseline(binary):
    with binary.open("rb") as executable:
        if hashlib.file_digest(executable, "sha256").hexdigest() != SHA256:
            raise ValueError("agentgateway linux-amd64 executable does not match the pinned release")
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="tatarus-baseline-"))
        fixture = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Fixture))
        thread = threading.Thread(target=fixture.serve_forever, daemon=True)
        thread.start()
        stack.callback(fixture.shutdown)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            gateway_port = reservation.getsockname()[1]
        settings = {
            "config": {"adminAddr": "127.0.0.1:0", "statsAddr": "127.0.0.1:0",
                       "readinessAddr": "127.0.0.1:0"},
            "gateways": {"fixture": {"port": gateway_port, "bindAddress": "127.0.0.1"}},
            "routes": [{
                "name": "fixture", "gateways": "fixture",
                "policies": {"authorization": {"rules": [
                    {"require": 'request.headers["x-fixture-route"] == "allow"'}
                ]}},
                "backends": [{"host": f"127.0.0.1:{fixture.server_port}"}],
            }],
        }
        output = stack.enter_context(tempfile.TemporaryFile(mode="w+"))
        gateway = subprocess.Popen(
            [str(binary), "--config", json.dumps(settings)], cwd=directory, env={"HOME": directory},
            stdout=output, stderr=subprocess.STDOUT,
        )
        stack.callback(stop, gateway)
        connection = http.client.HTTPConnection("127.0.0.1", gateway_port, timeout=2)
        stack.callback(connection.close)
        deadline = time.monotonic() + 10
        while True:
            try:
                status, body = probe(connection, True)
                break
            except (ConnectionRefusedError, http.client.RemoteDisconnected) as error:
                connection.close()
                if gateway.poll() is not None or time.monotonic() >= deadline:
                    output.seek(0)
                    raise RuntimeError(f"agentgateway did not start\n{output.read()}") from error
                time.sleep(0.04)
        assert (status, body) == (200, b"local upstream fixture")
        assert probe(connection, False)[0] == 403
        samples = []
        for _ in range(40):
            started = time.perf_counter_ns()
            assert probe(connection, True) == (200, b"local upstream fixture")
            samples.append((time.perf_counter_ns() - started) / 1_000_000)
        print(json.dumps({"revision": REVISION, "samples": len(samples),
                          "median_round_trip_ms": round(statistics.median(samples), 3),
                          "require_rule_missing_header": 403}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agentgateway", type=pathlib.Path)
    baseline(parser.parse_args().agentgateway.resolve())
