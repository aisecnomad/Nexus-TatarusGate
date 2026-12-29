#!/usr/bin/env python3
"""Collect bounded, pinned HTTPS route observations for the RC-10 comparator.

This collector never induces a dependency outage or authorizes a release. Run it
only against a deployment you operate, with synthetic, reviewed request cases.
Each attempt opens a new mutually authenticated HTTP/1.1 connection. Queueing,
TLS, complete response consumption and failures are included in its latency.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import sys
import threading
import time
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reference_rig import hex_value, object_members, read_measurement, require
from route_latency import compare, fields, summarize, validate_plan

MAX_ATTEMPTS = 10_000
MAX_CONCURRENCY = 32
MAX_BODY = 1024 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
ARM_SCHEMA = "tatarus.route-arm.v1"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bounded_file(path, limit, private=False):
    """Open a regular input without following a final symlink; never log bytes."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode), "input must be a regular file")
        if private:
            require(info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                    "private input must belong to this user and have mode 0600 or stricter")
        data = stream.read(limit + 1)
    require(len(data) <= limit, "input exceeds size limit")
    return data


def load_plan(path, pin):
    plan, actual = read_measurement(path, pin)
    validate_plan(plan)
    require(plan["collector_sha256"] == sha(Path(__file__).read_bytes()),
            "plan does not pin this collector")
    require(plan["attempts"] <= MAX_ATTEMPTS and plan["concurrency"] <= MAX_CONCURRENCY
            and plan["window_ms"] <= 60_000 and plan["warmup_ms"] <= 10_000,
            "collection exceeds bounded load limits")
    return plan, actual


def load_schedule(path, pin, plan, case_dir):
    schedule, _ = read_measurement(path, pin)
    fields(schedule, {"schema", "samples"})
    require(schedule["schema"] == "tatarus.route-schedule.v1", "unknown schedule")
    rows = schedule["samples"]
    require(isinstance(rows, list) and len(rows) == plan["attempts"], "incomplete schedule")
    # Reuse the comparator's strict attempt/order/window/workload validation.
    samples = []
    cases = {}
    for row in rows:
        fields(row, {"attempt", "offset_ns", "case_sha256"})
        pin = row["case_sha256"]
        require(hex_value(pin, 64), "invalid case pin")
        samples.append({**row, "elapsed_ns": 1, "outcome": "ok"})
        if pin not in cases:
            body = bounded_file(case_dir / (pin + ".json"), MAX_BODY)
            require(sha(body) == pin, "request case digest mismatch")
            # The case is a complete synthetic MCP tools/call request. The exact
            # bytes, including its RPC ID, are sent unchanged.
            request = json.loads(body, object_pairs_hook=object_members)
            require(isinstance(request, dict) and request.get("jsonrpc") == "2.0"
                    and request.get("method") == "tools/call"
                    and type(request.get("id")) in (str, int),
                    "case must be a reviewed MCP tools/call request")
            cases[pin] = body
    summarize(plan, {"deployment_sha256": plan["baseline_sha256"], "samples": samples},
              plan["baseline_sha256"])
    return rows, cases


def endpoint(value):
    parsed = urlsplit(value)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username
            and not parsed.password and not parsed.query and not parsed.fragment,
            "endpoint must be an HTTPS URL without credentials, query or fragment")
    require(parsed.path.startswith("/") and not any(ord(c) < 33 for c in value),
            "endpoint must have an explicit path and no whitespace")
    return parsed.hostname, parsed.port or 443, parsed.path


class HttpsCaller:
    def __init__(self, url, ca, certificate, key, peer_pin, timeout_ms, authorization=None):
        self.host, self.port, self.path = endpoint(url)
        require(hex_value(peer_pin, 64), "server leaf certificate pin is required")
        require(type(timeout_ms) is int and 1 <= timeout_ms <= 10_000, "invalid deadline")
        bounded_file(key, MAX_BODY, private=True)
        self._tls_params = (str(ca), str(certificate), str(key))
        self._tls_local = threading.local()
        # Validate TLS materials eagerly on the main thread before sampling begins.
        self._thread_context()
        self.peer_pin = peer_pin
        self.timeout = timeout_ms / 1000
        self.headers = {"Content-Type": "application/json", "Accept": "application/json",
                        "MCP-Protocol-Version": "2026-07-28", "Connection": "close"}
        # Resolve once before sampling. DNS discovery is not part of this
        # collector's route timing, and cannot stall a sampled worker.
        resolved = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM)
        require(bool(resolved), "endpoint did not resolve")
        self.address = resolved[0]
        if authorization is not None:
            token = bounded_file(authorization, 16_384, private=True).decode("ascii").strip()
            require(token and all(33 <= ord(c) <= 126 for c in token),
                    "invalid bearer token file")
            self.headers["Authorization"] = "Bearer " + token

    def _thread_context(self):
        context = getattr(self._tls_local, "context", None)
        if context is None:
            ca, certificate, key = self._tls_params
            # Keep the platform's certificate-verification defaults as well as
            # explicit TLS 1.3 bounds on a per-thread SSLContext (never mutated
            # concurrently across worker threads).
            context = ssl.create_default_context(cafile=ca)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.maximum_version = ssl.TLSVersion.TLSv1_3
            # SPIFFE SVIDs need not have DNS SANs. Chain validation PLUS an exact
            # independently obtained DER leaf pin authenticates this reviewed peer.
            context.check_hostname = False
            context.load_cert_chain(certificate, key)
            self._tls_local.context = context
        return context

    @property
    def context(self):
        return self._thread_context()

    def __call__(self, body):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        deadline = time.monotonic() + self.timeout
        raw = None
        try:
            family, kind, protocol, _, address = self.address
            raw = socket.socket(family, kind, protocol)
            raw.settimeout(self.timeout)
            raw.connect(address)
            raw.settimeout(max(0.000001, deadline - time.monotonic()))
            context = self._thread_context()
            connection.sock = context.wrap_socket(raw, server_hostname=self.host)
            raw = None  # TLS socket owns the descriptor from here.
            tls = connection.sock
            require(tls.version() == "TLSv1.3", "server did not negotiate TLS 1.3")
            require(sha(tls.getpeercert(binary_form=True)) == self.peer_pin,
                    "server leaf certificate mismatch")
            tls.settimeout(max(0.000001, deadline - time.monotonic()))
            connection.request("POST", self.path, body=body, headers=self.headers)
            tls.settimeout(max(0.000001, deadline - time.monotonic()))
            response = connection.getresponse()
            remaining = MAX_RESPONSE + 1
            chunks = []
            while remaining:
                require(time.monotonic() < deadline, "response deadline exceeded")
                tls.settimeout(max(0.000001, deadline - time.monotonic()))
                chunk = response.read1(min(remaining, 65_536))
                if not chunk:
                    break
                remaining -= len(chunk)
                chunks.append(chunk)
                if response.isclosed():
                    break
            if remaining == 0:
                return "error"
            if response.length not in (None, 0):
                return "error"
            if time.monotonic() >= deadline:
                return "timeout"
            if 200 <= response.status < 300:
                answer = json.loads(b"".join(chunks), object_pairs_hook=object_members)
                request = json.loads(body, object_pairs_hook=object_members)
                if (isinstance(answer, dict) and answer.get("jsonrpc") == "2.0"
                        and type(answer.get("id")) is type(request["id"])
                        and answer.get("id") == request["id"] and "error" not in answer
                        and isinstance(answer.get("result"), dict)
                        and answer["result"].get("isError", False) is False
                        and isinstance(answer["result"].get("content"), list)):
                    return "ok"
                return "error"
            if response.status in (401, 403):
                return "denied"
            return "error"  # Redirects are never followed and never count as success.
        except (TimeoutError, socket.timeout):
            return "timeout"
        except (OSError, ValueError, RecursionError, http.client.HTTPException):
            return "timeout" if time.monotonic() >= deadline else "error"
        finally:
            connection.close()
            if raw is not None:
                raw.close()


def collect(plan, rows, cases, call):
    # Warmup is explicitly excluded and uses the same cases, sequentially. It
    # cannot accidentally raise concurrency above the reviewed limit.
    warm_end = time.monotonic_ns() + plan["warmup_ms"] * 1_000_000
    warm_count = 0
    while time.monotonic_ns() < warm_end:
        call(cases[rows[warm_count % len(rows)]["case_sha256"]])
        warm_count += 1

    start = time.monotonic_ns()

    def attempt(row):
        offered = start + row["offset_ns"]
        delay = offered - time.monotonic_ns()
        if delay > 0:
            time.sleep(delay / 1_000_000_000)
        outcome = call(cases[row["case_sha256"]])
        require(outcome in ("ok", "denied", "error", "timeout"), "invalid caller result")
        # Measuring from scheduled offer includes executor queueing, avoiding
        # coordinated omission when the dependency or caller is saturated.
        return {**row, "elapsed_ns": max(1, time.monotonic_ns() - offered), "outcome": outcome}

    with ThreadPoolExecutor(max_workers=plan["concurrency"]) as pool:
        samples = list(pool.map(attempt, rows))
    return samples, warm_count


def write_new(path, value):
    payload = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    require(len(payload) <= 32 * 1024 * 1024, "output exceeds report limit")
    # Never replace prior observations or follow a pre-existing symlink.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return sha(payload)


def assemble(plan, plan_pin, manifest_path, manifest_pin):
    manifest, _ = read_measurement(manifest_path, manifest_pin)
    fields(manifest, {"schema", "arms"})
    require(manifest["schema"] == "tatarus.route-arms.v1"
            and isinstance(manifest["arms"], list), "invalid arm manifest")
    runs = {condition: {} for condition in ("normal", *plan["dependencies"])}
    endpoints = {}
    for entry in manifest["arms"]:
        fields(entry, {"file", "sha256"})
        name = entry["file"]
        require(isinstance(name, str) and Path(name).name == name and name not in ("", ".", ".."),
                "arm must be a sibling file")
        arm, _ = read_measurement(manifest_path.parent / name, entry["sha256"])
        fields(arm, {"schema", "plan_sha256", "condition", "arm", "observation", "collection"})
        require(arm["schema"] == ARM_SCHEMA and arm["plan_sha256"] == plan_pin,
                "arm differs from plan")
        condition, side = arm["condition"], arm["arm"]
        require(isinstance(condition, str) and condition in runs and side in ("baseline", "gateway")
                and side not in runs[condition], "duplicate or unknown arm")
        fields(arm["collection"], {"started_at", "finished_at", "warmup_attempts",
                                  "endpoint_sha256", "fault_evidence_sha256", "protocol",
                                  "python_version", "server_leaf_sha256", "release_authorized"})
        info = arm["collection"]
        require(info["release_authorized"] is False
                and info["protocol"] == "https-mtls-http1.1-fresh-connection"
                and hex_value(info["endpoint_sha256"], 64)
                and hex_value(info["server_leaf_sha256"], 64), "invalid collection metadata")
        require(type(info["warmup_attempts"]) is int and 0 <= info["warmup_attempts"] < 2**63
                and isinstance(info["python_version"], str)
                and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", info["python_version"]),
                "invalid collector runtime or warmup count")
        stamps = []
        for key in ("started_at", "finished_at"):
            require(isinstance(info[key], str) and len(info[key]) <= 64, "invalid collection time")
            stamp = datetime.fromisoformat(info[key])
            require(stamp.utcoffset() is not None and stamp.utcoffset().total_seconds() == 0,
                    "collection time must be UTC")
            stamps.append(stamp)
        require(stamps[1] >= stamps[0], "collection time runs backwards")
        peer = (info["endpoint_sha256"], info["server_leaf_sha256"])
        require(side not in endpoints or endpoints[side] == peer,
                "endpoint or authenticated peer changed between conditions")
        endpoints[side] = peer
        require((condition == "normal" and info["fault_evidence_sha256"] is None)
                or (condition != "normal" and hex_value(info["fault_evidence_sha256"], 64)),
                "missing failure-condition evidence pin")
        runs[condition][side] = arm["observation"]
    capture = {"schema": "tatarus.route-capture.v1", "scope": plan["scope"],
               "candidate": plan["candidate"], "plan_sha256": plan_pin, "runs": runs}
    compare(plan, capture, plan_pin)
    return capture


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("collect")
    run.add_argument("--schedule", type=Path, required=True)
    run.add_argument("--schedule-sha256", required=True)
    run.add_argument("--case-dir", type=Path, required=True)
    run.add_argument("--arm", choices=("baseline", "gateway"), required=True)
    run.add_argument("--condition", required=True)
    run.add_argument("--deployment-manifest", type=Path, required=True)
    run.add_argument("--endpoint", required=True)
    run.add_argument("--ca", type=Path, required=True)
    run.add_argument("--certificate", type=Path, required=True)
    run.add_argument("--key", type=Path, required=True)
    run.add_argument("--server-leaf-sha256", required=True)
    run.add_argument("--authorization-file", type=Path)
    run.add_argument("--timeout-ms", type=int, required=True)
    run.add_argument("--fault-evidence", type=Path)
    run.add_argument("--fault-evidence-sha256")
    merge = commands.add_parser("assemble")
    merge.add_argument("--arms", type=Path, required=True)
    merge.add_argument("--arms-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        require(not args.output.exists() and not args.output.is_symlink(), "output already exists")
        plan, plan_pin = load_plan(args.plan, args.plan_sha256)
        if args.command == "assemble":
            result = assemble(plan, plan_pin, args.arms, args.arms_sha256)
        else:
            require(args.condition in ("normal", *plan["dependencies"]), "unknown condition")
            deployment = (plan["baseline_sha256"] if args.arm == "baseline"
                          else plan["candidate"]["deployment_sha256"])
            require(sha(bounded_file(args.deployment_manifest, 32 * 1024 * 1024)) == deployment,
                    "deployment manifest digest mismatch")
            fault_pin = None
            if args.condition == "normal":
                require(args.fault_evidence is None and args.fault_evidence_sha256 is None,
                        "normal run cannot declare fault evidence")
            else:
                require(args.fault_evidence is not None
                        and hex_value(args.fault_evidence_sha256, 64), "fault evidence required")
                fault_pin = sha(bounded_file(args.fault_evidence, 32 * 1024 * 1024))
                require(fault_pin == args.fault_evidence_sha256, "fault evidence digest mismatch")
            rows, cases = load_schedule(args.schedule, args.schedule_sha256, plan, args.case_dir)
            caller = HttpsCaller(args.endpoint, args.ca, args.certificate, args.key,
                                 args.server_leaf_sha256, args.timeout_ms, args.authorization_file)
            started = datetime.now(timezone.utc).isoformat()
            samples, warmups = collect(plan, rows, cases, caller)
            result = {"schema": ARM_SCHEMA, "plan_sha256": plan_pin,
                      "condition": args.condition, "arm": args.arm,
                      "observation": {"deployment_sha256": deployment, "samples": samples},
                      "collection": {"started_at": started,
                                     "finished_at": datetime.now(timezone.utc).isoformat(),
                                     "warmup_attempts": warmups, "endpoint_sha256": sha(args.endpoint.encode()),
                                     "server_leaf_sha256": args.server_leaf_sha256,
                                     "fault_evidence_sha256": fault_pin,
                                     "protocol": "https-mtls-http1.1-fresh-connection",
                                     "python_version": sys.version.split()[0], "release_authorized": False}}
            summarize(plan, result["observation"], deployment)
        pin = write_new(args.output, result)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print("Refused collection. Check pinned inputs, private key permissions, schedule and TLS configuration.",
              file=sys.stderr)
        return 1
    print(json.dumps({"output_sha256": pin, "release_authorized": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
