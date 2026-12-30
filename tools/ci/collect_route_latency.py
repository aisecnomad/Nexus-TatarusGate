#!/usr/bin/env python3
"""Collect bounded, pinned HTTPS route observations for the RC-10 comparator.

This collector never induces a dependency outage or authorizes a release. Run it
only against a deployment you operate, with synthetic, reviewed request cases.
Each attempt opens a new mutually authenticated HTTP/1.1 connection. Queueing,
TLS, complete response consumption and failures are included in its latency.

Every case is one `tools/call` request of the MCP revision named below. That
revision makes a client repeat the method and the tool name in headers, and a
gateway refuses a request whose headers and body disagree, so the collector
derives both headers from the reviewed case and never from an argument.
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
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
from route_latency import WITNESSED_CAPTURE, compare, fields, profiled_plan, summarize, validate_plan

MAX_ATTEMPTS = 10_000
MAX_CONCURRENCY = 32
MAX_BODY = 1024 * 1024
MAX_CASE_BYTES = 64 * MAX_BODY
MAX_RESPONSE = 2 * 1024 * 1024
ARM_SCHEMA = "tatarus.route-arm.v1"
# The one MCP revision this collector speaks. A case declares the same revision
# in `params._meta`, and the header and the body are sent together or not at all.
REVISION = "2026-07-28"
META_REVISION = "io.modelcontextprotocol/protocolVersion"
META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
MAX_HEADER_VALUE = 8 * 1024
BASE64_OPEN, BASE64_CLOSE = "=?base64?", "?="
# The names a Registry can pin (`ToolName` of tatarus-core). The gateway answers
# any other name with a 403, which would be recorded as a denial by policy.
TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
# A DNS name or an IPv4 address with an optional port. Nothing a header line
# could be split on is accepted.
LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
AUTHORITY = re.compile(rf"(?=[^:]{{1,253}}(?::|$)){LABEL}(?:\.{LABEL})*(?::([1-9][0-9]{{0,4}}))?")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bounded_file(path, limit, private=False):
    """Open a regular input without following a final symlink; never log bytes."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode), "input must be a regular file")
        if private:
            require(info.st_uid == os.geteuid() and info.st_nlink == 1 and not info.st_mode & 0o077,
                    "private input must belong to this user and have mode 0600 or stricter")
        data = stream.read(limit + 1)
    require(len(data) <= limit, "input exceeds size limit")
    return data


def mirrored(text):
    """Spell a body value for a mirrored MCP header.

    Visible ASCII goes as it is. Anything else, and any text a reader could
    mistake for the encoded form or lose to trimmed spaces, goes as standard
    base64 between the markers. The result never holds a control character.
    """
    plain = (all(0x20 <= ord(c) <= 0x7E for c in text)
             and not text.startswith(" ") and not text.endswith(" ")
             and not (text.startswith(BASE64_OPEN) and text.endswith(BASE64_CLOSE)))
    value = text if plain else (BASE64_OPEN + base64.b64encode(text.encode("utf-8")).decode("ascii")
                                + BASE64_CLOSE)
    require(len(value) <= MAX_HEADER_VALUE, "mirrored header value exceeds the header limit")
    return value


def invalid_number(_):
    raise ValueError("non-finite JSON number")


def wire_json(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=object_members, parse_constant=invalid_number)


def wire_headers(request):
    """Return the headers a `tools/call` body is mirrored in, or refuse the case.

    A case that omits the revision or the client capabilities is refused by a
    gateway before any policy is evaluated. Refusing it here keeps a whole
    collection from recording that one avoidable answer.
    """
    require(isinstance(request, dict) and request.get("method") == "tools/call",
            "case must be a reviewed MCP tools/call request")
    params = request.get("params")
    require(isinstance(params, dict) and isinstance(params.get("name"), str)
            and TOOL_NAME.fullmatch(params["name"]),
            "case must name the tool it calls, by a name the gateway accepts")
    meta = params.get("_meta")
    require(isinstance(meta, dict) and isinstance(meta.get(META_REVISION), str)
            and meta[META_REVISION] == REVISION and isinstance(meta.get(META_CAPABILITIES), dict),
            "case must declare this collector's MCP revision and its client capabilities")
    return {"Mcp-Method": request["method"], "Mcp-Name": mirrored(params["name"])}


def endpoint_pin(url, authority=None):
    """Digest of what was called: the URL, and the authority when one replaces its host."""
    # Neither value can hold a line break, so the separator is unambiguous. A
    # collection without an authority keeps the digest of the URL alone.
    return sha(url.encode() if authority is None else (url + "\n" + authority).encode())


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
    remaining = MAX_CASE_BYTES
    for row in rows:
        fields(row, {"attempt", "offset_ns", "case_sha256"})
        pin = row["case_sha256"]
        require(hex_value(pin, 64), "invalid case pin")
        samples.append({**row, "elapsed_ns": 1, "outcome": "ok"})
        if pin not in cases:
            body = bounded_file(case_dir / (pin + ".json"), MAX_BODY)
            remaining -= len(body)
            require(remaining >= 0, "combined request cases exceed the collector budget")
            require(sha(body) == pin, "request case digest mismatch")
            # The case is a complete synthetic MCP tools/call request. The exact
            # bytes, including its RPC ID, are sent unchanged.
            request = wire_json(body)
            require(isinstance(request, dict) and request.get("jsonrpc") == "2.0"
                    and request.get("method") == "tools/call"
                    and type(request.get("id")) in (str, int),
                    "case must be a reviewed MCP tools/call request")
            wire_headers(request)
            cases[pin] = body
    summarize(plan, {"deployment_sha256": plan["baseline_sha256"], "samples": samples},
              plan["baseline_sha256"])
    return rows, cases


def authorization_series(path, pin, plan, plan_pin, arm, condition, endpoint_digest, leaf):
    """Read a privately provisioned series. Never put these bytes in an observation."""
    require(plan["warmup_ms"] == 0, "per-attempt collection requires a separate warmup")
    raw = bounded_file(path, 32 * MAX_BODY, private=True)
    require(hex_value(pin, 64) and sha(raw) == pin, "authorization series digest mismatch")
    series = wire_json(raw)
    identity = {"schema": "tatarus.route-authorization.v1", "plan_sha256": plan_pin,
                "arm": arm, "condition": condition, "endpoint_sha256": endpoint_digest,
                "server_leaf_sha256": leaf}
    fields(series, {*identity, "bearers"})
    tokens = series.pop("bearers")
    require(series == identity, "authorization series belongs to another run")
    require(isinstance(tokens, list) and len(tokens) == plan["attempts"]
            and all(isinstance(token, str) and 1 <= len(token) <= 16_384
                    and re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", token) for token in tokens)
            and len(set(tokens)) == len(tokens), "expected distinct per-attempt bearers")
    return tuple(tokens)


def endpoint(value):
    parsed = urlsplit(value)
    require(parsed.scheme == "https" and parsed.hostname and parsed.username is None
            and parsed.password is None and parsed.port != 0 and not parsed.netloc.endswith(":")
            and not parsed.query and not parsed.fragment,
            "endpoint must be an HTTPS URL without credentials, query or fragment")
    require(parsed.path.startswith("/") and not any(ord(c) < 33 for c in value),
            "endpoint must have an explicit path and no whitespace")
    return parsed.hostname, parsed.port or 443, parsed.path


class HttpsCaller:
    def __init__(self, url, ca, certificate, key, peer_pin, timeout_ms, authorization=None,
                 authority=None):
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
                        "MCP-Protocol-Version": REVISION, "Connection": "close"}
        if authority is not None:
            # The resource a route serves can be named by an authority other
            # than the address the listener is reached at.
            match = AUTHORITY.fullmatch(authority) if isinstance(authority, str) else None
            require(match is not None and int(match.group(1) or 1) <= 65_535,
                    "authority must be a host name with an optional port")
            self.headers["Host"] = authority
        self._mirrors = {}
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

    def prepare(self, body):
        """Derive and keep the complete header set of one case, outside any timed call."""
        headers = {**self.headers,
                   **wire_headers(wire_json(body))}
        self._mirrors[body] = headers
        return headers

    def __call__(self, body, *, bearer=None):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        # The Host header carries a port only when it is not the default of the scheme.
        connection.default_port = http.client.HTTPS_PORT
        deadline = time.monotonic() + self.timeout
        raw = None
        try:
            # A body with no valid mirror is refused before any connection is opened.
            headers = self._mirrors.get(body) or self.prepare(body)
            if bearer is not None:
                # Never mutate the header template shared by equal cases on other workers.
                require("Authorization" not in headers, "conflicting authorization sources")
                headers = {**headers, "Authorization": "Bearer " + bearer}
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
            connection.request("POST", self.path, body=body, headers=headers)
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
                answer = wire_json(b"".join(chunks))
                request = wire_json(body)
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


def collect(plan, rows, cases, call, *, bearers=None):
    if bearers is not None:
        require(not plan["warmup_ms"] and len(bearers) == len(rows), "wrong authorization population")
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
        body = cases[row["case_sha256"]]
        # Bind the credential to the reviewed attempt number, never to thread start order.
        outcome = call(body) if bearers is None else call(body, bearer=bearers[row["attempt"] - 1])
        require(outcome in ("ok", "denied", "error", "timeout"), "invalid caller result")
        # Measuring from scheduled offer includes executor queueing, avoiding
        # coordinated omission when the dependency or caller is saturated.
        return {**row, "elapsed_ns": max(1, time.monotonic_ns() - offered), "outcome": outcome}

    with ThreadPoolExecutor(max_workers=plan["concurrency"]) as pool:
        samples = list(pool.map(attempt, rows))
    # The last scheduled offer can precede the end of the planned interval.
    # Keep the deployment under observation through both the window and drain.
    remaining = start + plan["window_ms"] * 1_000_000 - time.monotonic_ns()
    if remaining > 0:
        time.sleep(remaining / 1_000_000_000)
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


def utc_stamp(value):
    require(isinstance(value, str) and len(value) <= 64, "invalid observation time")
    stamp = datetime.fromisoformat(value)
    require(stamp.utcoffset() == timedelta(0), "observation time must be UTC")
    return stamp


def sibling(directory, name):
    require(isinstance(name, str) and Path(name).name == name and name not in ("", ".", ".."),
            "expected a sibling file")
    return directory / name


def check_window(window, directory, arm, started, finished):
    fields(window, {"arm", "condition", "unavailable", "from_utc", "through_utc",
                    "evidence_file", "evidence_sha256"})
    condition = arm["condition"]
    require(window["arm"] == arm["arm"] and window["condition"] == condition
            and window["unavailable"] == ([] if condition == "normal" else [condition]),
            "observed arm or dependency state differs from collection")
    first = utc_stamp(window["from_utc"])
    require(first <= started <= finished <= utc_stamp(window["through_utc"]),
            "monitoring does not cover warmup, offered window and drain")
    if condition in ("revocation", "openfga"):
        require(started - first > timedelta(seconds=5), "unobserved cache expiry before warmup")
    require(hex_value(window["evidence_sha256"], 64), "missing monitor evidence pin")
    raw = bounded_file(sibling(directory, window["evidence_file"]), 32 * 1024 * 1024)
    require(raw and sha(raw) == window["evidence_sha256"], "monitor evidence missing or changed")


def assemble(plan, plan_pin, manifest_path, manifest_pin):
    manifest, _ = read_measurement(manifest_path, manifest_pin)
    fields(manifest, {"schema", "arms"})
    witnessed = manifest["schema"] == "tatarus.route-arms.v2"
    require((witnessed or manifest["schema"] == "tatarus.route-arms.v1")
            and isinstance(manifest["arms"], list)
            and len(manifest["arms"]) == 2 * (1 + len(plan["dependencies"])), "invalid arm manifest")
    require(witnessed or plan["scope"] != "measured" or not profiled_plan(plan),
            "measured qualification requires observed windows")
    runs = {condition: {} for condition in ("normal", *plan["dependencies"])}
    endpoints = {}
    arm_durations = {}
    for entry in manifest["arms"]:
        fields(entry, {"file", "sha256", "window"} if witnessed else {"file", "sha256"})
        require(hex_value(entry["sha256"], 64), "missing arm digest")
        arm, _ = read_measurement(sibling(manifest_path.parent, entry["file"]), entry["sha256"])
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
        started, finished = utc_stamp(info["started_at"]), utc_stamp(info["finished_at"])
        require(finished >= started, "collection time runs backwards")
        if witnessed:
            check_window(entry["window"], manifest_path.parent, arm, started, finished)
            arm_durations[condition, side] = finished - started
        peer = (info["endpoint_sha256"], info["server_leaf_sha256"])
        require(side not in endpoints or endpoints[side] == peer,
                "endpoint or authenticated peer changed between conditions")
        endpoints[side] = peer
        require(((condition == "normal" or witnessed) and info["fault_evidence_sha256"] is None)
                or (condition != "normal" and hex_value(info["fault_evidence_sha256"], 64)),
                "missing failure-condition evidence pin")
        runs[condition][side] = arm["observation"]
    capture = {"schema": "tatarus.route-capture.v1", "scope": plan["scope"],
               "candidate": plan["candidate"], "plan_sha256": plan_pin, "runs": runs}
    if witnessed:
        capture.update(schema=WITNESSED_CAPTURE, sources_sha256=manifest_pin)
    report = compare(plan, capture, plan_pin)
    for (condition, side), wall_time in arm_durations.items():
        # UTC stamps are truncated to microseconds. The sampled duration uses
        # the monotonic clock, and includes pending calls after the offer window.
        measured_ns = report["runs"][condition][side]["duration_ns"]
        require(wall_time >= timedelta(milliseconds=plan["warmup_ms"],
                                       microseconds=measured_ns // 1_000),
                "collection times cannot contain the planned warmup and measured duration")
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
    run.add_argument("--authority",
                     help="authority of the measured resource, unless its URI names the "
                          "endpoint's host and port")
    run.add_argument("--ca", type=Path, required=True)
    run.add_argument("--certificate", type=Path, required=True)
    run.add_argument("--key", type=Path, required=True)
    run.add_argument("--server-leaf-sha256", required=True)
    source = run.add_mutually_exclusive_group()
    source.add_argument("--authorization-file", type=Path)
    source.add_argument("--authorization-series", type=Path)
    run.add_argument("--authorization-series-sha256")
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
            elif (not profiled_plan(plan) or args.fault_evidence is not None
                  or args.fault_evidence_sha256 is not None):
                require(args.fault_evidence is not None
                        and hex_value(args.fault_evidence_sha256, 64), "fault evidence required")
                fault_pin = sha(bounded_file(args.fault_evidence, 32 * 1024 * 1024))
                require(fault_pin == args.fault_evidence_sha256, "fault evidence digest mismatch")
            rows, cases = load_schedule(args.schedule, args.schedule_sha256, plan, args.case_dir)
            require((args.authorization_series is None) == (args.authorization_series_sha256 is None),
                    "authorization series and pin required together")
            bearers = None
            if args.authorization_series is not None:
                bearers = authorization_series(
                    args.authorization_series, args.authorization_series_sha256, plan, plan_pin,
                    args.arm, args.condition, endpoint_pin(args.endpoint, args.authority), args.server_leaf_sha256)
            caller = HttpsCaller(args.endpoint, args.ca, args.certificate, args.key,
                                 args.server_leaf_sha256, args.timeout_ms, args.authorization_file,
                                 args.authority)
            for body in cases.values():
                caller.prepare(body)
            started = datetime.now(timezone.utc).isoformat()
            samples, warmups = collect(plan, rows, cases, caller, bearers=bearers)
            result = {"schema": ARM_SCHEMA, "plan_sha256": plan_pin,
                      "condition": args.condition, "arm": args.arm,
                      "observation": {"deployment_sha256": deployment, "samples": samples},
                      "collection": {"started_at": started,
                                     "finished_at": datetime.now(timezone.utc).isoformat(),
                                     "warmup_attempts": warmups,
                                     "endpoint_sha256": endpoint_pin(args.endpoint, args.authority),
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
