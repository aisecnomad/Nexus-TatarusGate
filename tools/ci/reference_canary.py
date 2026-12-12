#!/usr/bin/env python3
"""Check paired Phase 0 measurements and rehearse rollback on an isolated Linux rig."""

import argparse
from contextlib import closing
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reference_rig import compare, hex_value, load_report, require


LOCK = Path(__file__).with_name("agentgateway.lock")
LOCAL = "127.0.0.1"


def pins():
    values = {}
    text = LOCK.read_bytes().decode()
    require("\0" not in text, "invalid gateway lock")
    for line in text.split("\n"):
        line = line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        pair = re.fullmatch(r"AGENTGATEWAY_([A-Z][A-Z0-9_]*)=([A-Za-z0-9._/:@+=-]+)", line)
        require(pair and pair[1] not in values, "invalid or repeated gateway pin")
        values[pair[1]] = pair[2]
    require(hex_value(values.get("SHA256"), 64)
            and all(hex_value(values.get(k), 40) for k in ("UPSTREAM_COMMIT", "FORK_COMMIT"))
            and values["UPSTREAM_COMMIT"] != values["FORK_COMMIT"], "missing or invalid gateway pins")
    return values


def verify(binary, expected):
    require(binary.is_file() and not binary.is_symlink(), "expected a regular gateway executable")
    with binary.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == expected, "gateway executable mismatch")


def stage(source, destination, expected):
    # Only execute a private copy. Never use a path or an execution pin from a report.
    require(source.is_file(), "expected a regular gateway executable")
    shutil.copyfile(source, destination)
    verify(destination, expected)
    destination.chmod(0o500)


class Fixture(BaseHTTPRequestHandler):
    timeout = 2

    def do_GET(self):
        self.server.requests += 1
        self.send_response(503 if self.server.inject else 200)
        self.send_header("Content-Length", str(len(self.server.challenge)))
        self.end_headers()
        self.wfile.write(self.server.challenge)

    def log_message(self, *args):
        pass


def probe(port, allowed):
    with closing(http.client.HTTPConnection(LOCAL, port, timeout=2)) as connection:
        connection.request("GET", "/fixture", headers={"x-fixture-route": "allow"} if allowed else {})
        response = connection.getresponse()
        return response.status, response.read(65)


def exercise(name, binary, digest, backend, port, config):
    backend.inject = False
    backend.challenge = secrets.token_hex(32).encode()
    before = backend.requests
    # Check again at launch, particularly after stopping the canary.
    verify(binary, digest)
    process = subprocess.Popen([str(binary), "--config", config], cwd=binary.parent,
                               env={"HOME": str(binary.parent)}, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while True:
            try:
                read = probe(port, True)
                break
            except ConnectionRefusedError:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"{name} gateway did not start") from None
                time.sleep(0.05)
        if read != (200, backend.challenge) or backend.requests != before + 1:
            raise RuntimeError(f"{name} fixture read failed")
        if probe(port, False)[0] != 403 or backend.requests != before + 1:
            raise RuntimeError(f"{name} denial or backend isolation failed")
        result = {"stage": name, "binary_sha256": digest, "allowed_status": 200, "denied_status": 403}
        if name == "canary":
            backend.inject = True
            if probe(port, True) != (503, backend.challenge) or backend.requests != before + 2:
                raise RuntimeError("canary did not propagate the injected failure exactly once")
            result["injected_status"] = 503
        if process.poll() is not None:
            raise RuntimeError(f"{name} gateway exited")
        return {**result, "backend_requests": backend.requests}
    except (OSError, http.client.HTTPException) as error:
        raise RuntimeError(f"{name} probe failed ({type(error).__name__})") from error
    finally:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def rehearse(stable, canary, evidence):
    with HTTPServer((LOCAL, 0), Fixture) as backend:
        backend.requests = 0
        with socket.socket() as reservation:
            reservation.bind((LOCAL, 0))
            port = reservation.getsockname()[1]
        config = json.dumps({
            "config": {"adminAddr": "127.0.0.1:0", "statsAddr": "127.0.0.1:0",
                       "readinessAddr": "127.0.0.1:0"},
            "gateways": {"fixture": {"port": port, "bindAddress": LOCAL}},
            "routes": [{
                "name": "fixture", "gateways": "fixture",
                "policies": {"authorization": {"rules": [
                    {"require": 'request.headers["x-fixture-route"] == "allow"'}
                ]}},
                "backends": [{"host": f"{LOCAL}:{backend.server_port}"}],
            }],
        })
        evidence["fixture_sha256"] = hashlib.sha256(config.encode()).hexdigest()
        stages = evidence["stages"]
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        try:
            stages.append(exercise("stable", *stable, backend, port, config))
            try:
                stages.append(exercise("canary", *canary, backend, port, config))
            finally:
                stages.append(exercise("restored", *stable, backend, port, config))
        finally:
            backend.shutdown()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("fork", type=Path)
    parser.add_argument("--upstream-binary", type=Path, required=True)
    parser.add_argument("--fork-binary", type=Path, required=True)
    parser.add_argument("--fork-sha256", required=True)
    parser.add_argument("--upstream-report-sha256", required=True)
    parser.add_argument("--fork-report-sha256", required=True)
    parser.add_argument("--rig-id", required=True)
    args = parser.parse_args(argv)
    evidence = {"passes": False, "stages": []}
    try:
        lock = pins()
        comparison = compare(load_report(args.upstream, args.upstream_report_sha256),
                             load_report(args.fork, args.fork_report_sha256),
                             lock["UPSTREAM_COMMIT"], lock["FORK_COMMIT"])
        require(comparison["upstream"]["binary_sha256"] == lock["SHA256"]
                and comparison["fork"]["binary_sha256"] == args.fork_sha256
                and args.fork_sha256 != lock["SHA256"], "expected distinct, pinned build digests")
        rig = comparison["rig"]
        require(args.rig_id == rig["id"] and os.uname().release == rig["kernel"]
                and set(rig["cpu_ids"]) == os.sched_getaffinity(0),
                "rig identity, kernel or CPU affinity differs from measurements")
        evidence.update(comparison=comparison, upstream_report_sha256=args.upstream_report_sha256,
                        fork_report_sha256=args.fork_report_sha256)
        if comparison["passes"]:
            with tempfile.TemporaryDirectory() as directory:
                stable = Path(directory) / "stable", lock["SHA256"]
                canary = Path(directory) / "canary", args.fork_sha256
                stage(args.upstream_binary, *stable)
                stage(args.fork_binary, *canary)
                rehearse(stable, canary, evidence)
            evidence["passes"] = True
    except (OSError, ValueError, RecursionError) as error:
        print(f"reference canary: {error}", file=sys.stderr)
        return 2
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"reference canary: {error}", file=sys.stderr)
    print(json.dumps(evidence, sort_keys=True))
    return 0 if evidence["passes"] else 1


if __name__ == "__main__":
    sys.exit(main())
