"""Check the engineering Token Service and its read-only MCP fixture over mutually authenticated TLS."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
import hashlib
import http.client
import json
from pathlib import Path
import re
import signal
import ssl
import sys
import time
import uuid


TOKEN_SERVICE = "spiffe://drill.example/ns/tatarus-system/sa/token-service"
GATEWAY = "spiffe://drill.example/ns/gateway/sa/envoy"
PROCESSOR = "spiffe://drill.example/ns/gateway/sa/engine"
AUTHORITY_HOST = "r1a-processor.commissioned-read.svc.cluster.local"
MAX_RESPONSE_BYTES = 262_144
PROTOCOL = "2025-11-25"
TXN = re.compile(r"del-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


# Each sampling worker shares one deadline across the root, initialization and
# tool HTTP calls. Ordinary one-shot CLI requests use the original socket timeout.
READ_DEADLINE = ContextVar("read_deadline", default=None)


def socket_timeout():
    deadline = READ_DEADLINE.get()
    if deadline is None:
        return 10
    remaining = (deadline - time.monotonic_ns()) / 1_000_000_000
    if remaining <= 0:
        raise TimeoutError("read deadline expired")
    return min(10, remaining)


def exchange(host, port, identity, peer, path, body=None, headers=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(str(identity / "ca.crt"))
    context.load_cert_chain(str(identity / "tls.crt"), str(identity / "tls.key"))
    # The workload SVID names the server by URI. Verify its CA chain during
    # TLS, then check its exact URI before sending any HTTP data.
    context.check_hostname = False
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=socket_timeout())
    try:
        connection.connect()
        names = connection.sock.getpeercert().get("subjectAltName", ())
        if [value for kind, value in names if kind == "URI"] != [peer]:
            raise ValueError("unexpected workload identity")
        content = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        method = "GET" if body is None else "POST"
        connection.sock.settimeout(socket_timeout())
        connection.request(method, path, content, {"content-type": "application/json", **(headers or {})})
        connection.sock.settimeout(socket_timeout())
        sock = connection.sock
        response = connection.getresponse()
        if READ_DEADLINE.get() is None:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        else:
            raw = bytearray()
            while not response.isclosed() and len(raw) <= MAX_RESPONSE_BYTES:
                sock.settimeout(socket_timeout())
                block = response.read1(min(65_536, MAX_RESPONSE_BYTES + 1 - len(raw)))
                if not block:
                    break
                raw.extend(block)
            socket_timeout()
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError("response size limit")
        return response.status, bytes(raw), response.headers
    finally:
        connection.close()


def unique_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate response member")
        result[key] = value
    return result


def request(host, port, identity, peer, path, body=None, headers=None):
    status, raw, _ = exchange(host, port, identity, peer, path, body, headers)
    return status, json.loads(raw, object_pairs_hook=unique_members)


def authority_refusals(agent):
    """Only test the two closed refusals on the disposable processor. Never open a ticket."""
    try:
        # The service returns the same 404 for invalid syntax and for an absent
        # ticket. Use the canonical TicketId format from tatarus-core.
        ticket = f"apr-{uuid.uuid4()}"
        for path, code, reason in (
            ("/v1/task-grants", 403, "caller_not_allowed"),
            (f"/v1/write-ceremonies/{ticket}/commit", 404, "unknown_ticket"),
        ):
            status, raw, headers = exchange(AUTHORITY_HOST, 9444, agent, PROCESSOR, path, {})
            types = [v for k, v in headers.items() if k.lower() == "content-type"]
            if type(status) is not int or status != code or types != ["application/json"]:
                return False
            if json.loads(raw.decode("utf-8"), object_pairs_hook=unique_members) != {"error": reason}:
                return False
        return True
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        # Keep TLS, transport and response details private.
        return False


def checked_root_ttl(response, root):
    """Check the Token Service's root grant before sending the bearer to the gateway."""
    ttl = response.get("expires_in")
    hops = response.get("hops_left")
    if (
        response.get("issued_token_type") != "urn:ietf:params:oauth:token-type:access_token"
        or response.get("token_type") != "Bearer"
        or response.get("audience") != "https://refund-agent.internal/a2a"
        or response.get("scope") != " ".join(root["scope"])
        or response.get("cnf") != root["agent_cnf"]
        or type(hops) is not int or not 0 <= hops <= root["requested_hops"]
        or type(ttl) is not int or not 0 < ttl <= 60
    ):
        raise SystemExit("invalid root grant")
    return ttl


def rpc_response(response, request_id, member):
    return (
        isinstance(response, dict) and set(response) == {"jsonrpc", "id", member}
        and response["jsonrpc"] == "2.0"
        and type(response["id"]) is int and response["id"] == request_id
        and isinstance(response[member], dict)
    )


def explicit_refusal(status, response, request_id, allowed):
    # tatarus_mcp::refusal_reply uses JSONRPC_REFUSAL and numbered gates.
    # A transport error, expired session or authorization outage is not evidence.
    if status != 403 or not rpc_response(response, request_id, "error"):
        return False
    error = response["error"]
    data = error.get("data")
    return (
        type(error.get("code")) is int and error["code"] == -32080
        and isinstance(error.get("message"), str) and isinstance(data, dict)
        and (data.get("reason"), data.get("stage")) in allowed
    )


def expected_annotation_refusal(status, response):
    return explicit_refusal(status, response, 1, (("tool_unavailable", "gate4"), ("policy_denied", "gate5")))


def check_evaluation_error(args, agent, headers):
    """Share a session and root with the positive control. Only the positive read may add a dispatch."""
    message = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "get_record", "arguments": {"record_id": "policy-error"}}}
    status, response = request(args.gateway_host, args.gateway_port, agent, GATEWAY, "/mcp", message, headers)
    if not explicit_refusal(status, response, 2, (("policy_error", "gate5"),)):
        raise SystemExit("missing expected policy evaluation error")


def record_listing(args, agent, headers):
    """RC-8 replays these two installed policy inputs only after RC-2 and RC-3."""
    message = {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}
    status, response = request(args.gateway_host, args.gateway_port, agent, GATEWAY, "/mcp", message, headers)
    if status != 200 or not rpc_response(response, 4, "result"):
        raise SystemExit("missing commissioned tool listing")
    result = response["result"]
    tools = result.get("tools")
    if (not isinstance(tools, list) or len(tools) != 1 or not isinstance(tools[0], dict)
            or tools[0].get("name") != "get_record" or "nextCursor" in result):
        raise SystemExit("unexpected commissioned tool listing")


def check_classified_annotation(args, agent, headers):
    """Require the exact Cedar refusal on the same root as the later positive read."""
    message = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
               "params": {"name": "annotate_record",
                          "arguments": {"record_id": args.record, "note": "qualify",
                                        "idempotency_key": "qualify-1"}}}
    status, response = request(args.gateway_host, args.gateway_port, agent, GATEWAY, "/mcp", message, headers)
    if not explicit_refusal(status, response, 3, (("policy_denied", "gate5"),)):
        raise SystemExit("missing classified annotation policy denial")


def verified_parent(token, transaction, pod, sender):
    """Extract times only after the gateway verified this exact mTLS-issued bearer.

    The caller also joins the parent ID with the independently verified WAL.
    Decoding alone never verifies a signature or proves a successful exchange.
    """
    try:
        _, body, _ = token.split(".")
        payload = base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True)
        claims = json.loads(payload, object_pairs_hook=unique_members)
        issued, expires = claims["iat"], claims["exp"]
        thumbprint = claims["cnf"]["x5t#S256"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", thumbprint):
            raise ValueError
        bound = base64.b64decode(thumbprint + "=", altchars=b"-_", validate=True)
        if (claims["iss"] != "https://tokens.dev.example"
                or claims["aud"] != "https://refund-agent.internal/a2a"
                or claims["txn"] != transaction or claims["pod_uid"] != pod
                or claims["scope"] != "a2a:invoke" or set(claims["cnf"]) != {"x5t#S256"}
                or bound.hex() != sender or base64.urlsafe_b64encode(bound)[:-1].decode("ascii") != thumbprint
                or claims["hops_left"] != 2 or {"act", "approval", "operation"}.intersection(claims)
                or type(issued) is not int or type(expires) is not int or not 0 < issued < expires <= issued + 60
                or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", claims["jti"])):
            raise ValueError
        return {"issued_ms": issued * 1000, "expires_ms": expires * 1000,
                "jti_sha256": hashlib.sha256(claims["jti"].encode("ascii")).hexdigest(),
                "caller_key_sha256": sender, "bound_key_sha256": bound.hex()}
    except (KeyError, TypeError, ValueError, RecursionError):
        raise SystemExit("inconsistent commissioned parent") from None


def open_session(args, agent, headers):
    """Perform the MCP handshake, as a client does, and return the session headers."""
    target = (args.gateway_host, args.gateway_port, agent, GATEWAY, "/mcp")
    initialize = {
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL,
            "capabilities": {},
            "clientInfo": {"name": "read-smoke", "version": "1"},
        },
    }
    status, raw, reply = exchange(*target, initialize, headers)
    session = reply.get("mcp-session-id")
    if status == 200 and session:
        handshake = json.loads(raw, object_pairs_hook=unique_members)
        if not rpc_response(handshake, 0, "result") or handshake["result"].get("protocolVersion") != PROTOCOL:
            raise SystemExit("invalid MCP initialization response")
        session_headers = {**headers, "mcp-protocol-version": PROTOCOL, "mcp-session-id": session}
        status, raw, _ = exchange(*target, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session_headers)
        if status == 202:
            return session_headers
    if args.report_transaction or args.expect_annotation_refusal:
        raise SystemExit("MCP handshake failed")
    try:
        refusal = json.loads(raw)
    except ValueError:
        refusal = {}
    print(json.dumps({"root_status": 200, "handshake_status": status,
                      "reason": refusal.get("reason"), "stage": refusal.get("stage")}))
    raise SystemExit(1)


def matches_seed(result, record_id, digest):
    record = result.get("structuredContent") if isinstance(result, dict) else None
    return (isinstance(record, dict) and record.get("id") == record_id
            and result.get("isError", False) is False and record.get("notes") == []
            and isinstance(record.get("body"), str)
            and hashlib.sha256(record["body"].encode("utf-8")).hexdigest() == digest.lower())


def after_ack(args, agent, headers, call, txn, deadline):
    """Keep the bearer and MCP session here. The driver releases one read after the signed ack."""
    print(json.dumps({"txn": txn}), flush=True)
    challenge = sys.stdin.buffer.readline(34)
    if not re.fullmatch(rb"[0-9a-f]{32}\n", challenge) or time.monotonic() >= deadline:
        raise SystemExit("missing or late read challenge")
    status, raw, _ = exchange(args.gateway_host, args.gateway_port, agent, GATEWAY, "/mcp",
                              dict(call, id=2), headers)
    if time.monotonic() >= deadline:
        raise SystemExit("late gateway response")
    allowed = False
    if status == 200:
        try:
            response = json.loads(raw, object_pairs_hook=unique_members)
            allowed = (rpc_response(response, 2, "result")
                       and matches_seed(response["result"], args.record, args.record_body_sha256))
        except (ValueError, RecursionError):
            pass
    print(json.dumps({"challenge": challenge[:-1].decode("ascii"), "status": status, "allowed": allowed}))


# Fixed before collection. Each arrival gets its own root, MCP session and seeded read.
# Latency starts at the scheduled offer, so a saturated worker pool cannot hide queueing.
# Each fresh MCP handshake sends 2 discovery calls (`initialize` + `notifications/initialized`).
# Spacing arrivals at 1150 ms (~52.2 sessions/min = ~104.3 discovery calls/min) stays strictly
# under the gateway's DiscoveryLimiter (120/min) with headroom for failover pause/resume probes.
LATENCY_ATTEMPTS = 100
PAUSED_BATCH_SIZE = 20
LATENCY_CONCURRENCY = 4
LATENCY_SPACING_NS = 1_150_000_000


def sample_read(args, due):
    deadline = READ_DEADLINE.set(due + 10_000_000_000)
    try:
        socket_timeout()
        report = run(args)
        socket_timeout()
        if report is None or report.get("record_content_matched") is not True:
            raise ValueError("unverified record")
        outcome = "ok"
    except TimeoutError:
        outcome = "timeout"
    except (SystemExit, OSError, http.client.HTTPException, ValueError, KeyError, TypeError, RecursionError):
        outcome = "failed"
    finally:
        READ_DEADLINE.reset(deadline)
    return [time.monotonic_ns() - due, outcome]


def sample_reads(args, *, paused=False):
    with ThreadPoolExecutor(max_workers=LATENCY_CONCURRENCY) as pool:
        start = time.monotonic_ns()
        futures = []
        for attempt in range(PAUSED_BATCH_SIZE if paused else LATENCY_ATTEMPTS):
            due = start + attempt * LATENCY_SPACING_NS
            while (remaining := due - time.monotonic_ns()) > 0:
                time.sleep(remaining / 1_000_000_000)
            futures.append(pool.submit(sample_read, args, due))
        return [future.result() for future in futures]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secrets", type=Path, required=True, help="Directory with edge/ and agent/ SVIDs")
    parser.add_argument("--token-host", required=True)
    parser.add_argument("--gateway-host", help="Gateway listener for a read")
    parser.add_argument("--token-port", type=int, default=8443)
    parser.add_argument("--gateway-port", type=int, default=8443)
    parser.add_argument("--pod-uid", help="Pod UID in the agent SVID")
    parser.add_argument("--record", default="sample-1")
    parser.add_argument("--record-body-sha256", help="Require this SHA-256 of the seeded UTF-8 body and zero notes")
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument("--sample-read-latency", action="store_true",
                           help="measure 100 independently authorized reads in the commissioned fixture")
    parser.add_argument("--paused-batch", action="store_true",
                        help="measure one 20-read batch of the paused-WAL diagnostic")
    operation.add_argument("--keys", action="store_true", help="Return only the public working certificates")
    operation.add_argument("--health", action="store_true", help="Verify the engineering Token Service's health")
    operation.add_argument("--authority-check", action="store_true",
                           help="Check the processor's grant and unknown-ticket refusals with agent mTLS only")
    operation.add_argument("--report-transaction", action="store_true",
                           help="Include the authenticated transaction ID for a successful diagnostic read")
    operation.add_argument("--expect-annotation-refusal", action="store_true",
                           help="Require the read-only fixture to refuse an annotation")
    probe = parser.add_mutually_exclusive_group()
    probe.add_argument("--expect-evaluation-error", action="store_true",
                       help="Require the signed team's error probe before the audited seeded read")
    probe.add_argument("--expect-floor-denial", action="store_true",
                       help="Require the classified read to be denied at authorization")
    probe.add_argument("--after-ack", action="store_true",
                       help="Wait for the operator driver's challenge and repeat the successful read once")
    parser.add_argument("--policy-review", action="store_true",
                        help="require a gate 5 classified refusal and collect the verified parent window")
    args = parser.parse_args()
    if args.policy_review and not args.expect_evaluation_error:
        parser.error("the policy review requires the evaluation and positive controls")
    if args.after_ack and not (args.report_transaction and args.record_body_sha256):
        parser.error("the interactive read requires a transaction and known record digest")
    if args.expect_evaluation_error and not (args.report_transaction and args.record_body_sha256):
        parser.error("the evaluation probe requires a transaction and known record digest")
    if args.expect_floor_denial and (not args.report_transaction or args.record_body_sha256):
        parser.error("the denial probe requires a transaction without a record digest")
    if args.record_body_sha256 is not None:
        if args.keys or args.health or args.expect_annotation_refusal or args.authority_check:
            parser.error("--record-body-sha256 applies only to a record read")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", args.record_body_sha256):
            parser.error("--record-body-sha256 requires exactly 64 hexadecimal characters")
    if not (args.keys or args.health or args.authority_check or (args.pod_uid and args.gateway_host)):
        parser.error("an MCP call requires --pod-uid and --gateway-host")
    if args.paused_batch and not args.sample_read_latency:
        parser.error("--paused-batch requires --sample-read-latency")
    if args.sample_read_latency:
        if not args.record_body_sha256 or args.expect_evaluation_error or args.expect_floor_denial or args.after_ack:
            parser.error("latency sampling requires only the commissioned read, Pod UID and seed digest")
        # Use the existing verification path. It refuses malformed grants, handshakes and records
        # before reporting success and keeps every credential inside the checker.
        args.report_transaction = True
        print(json.dumps({"samples": sample_reads(args, paused=args.paused_batch)}, separators=(",", ":")))
        return
    result = run(args)
    if result is not None:
        print(json.dumps(result))


def run(args):
    edge, agent = args.secrets / "edge", args.secrets / "agent"
    if args.authority_check:
        if not authority_refusals(agent):
            raise SystemExit("write-authority refusal check failed")
        print('{"grant_refused":true,"unknown_ticket_refused":true}')
        return
    if args.health:
        status, response = request(args.token_host, args.token_port, edge, TOKEN_SERVICE, "/v1/token/health")
        if status != 200 or not isinstance(response, dict):
            raise ValueError(f"Token Service health check failed (HTTP {status})")
        version = response.get("catalog_version")
        seconds = response.get("working_key_valid_secs")
        if (type(version) is not int or version != 1 or response.get("revocation_current") is not True
                or type(seconds) is not int or seconds < 3600):
            raise ValueError("Token Service health does not meet the engineering fixture requirements")
        print(json.dumps({"catalog_version": version, "revocation_current": True, "working_key_valid_secs": seconds}))
        return
    if args.keys:
        status, response = request(args.token_host, args.token_port, edge, TOKEN_SERVICE, "/v1/token/keys")
        if status != 200 or not response.get("certificates"):
            raise ValueError("working certificate retrieval failed")
        print(json.dumps(response["certificates"], sort_keys=True, separators=(",", ":")))
        return
    thumbprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert((agent / "tls.crt").read_text())).hexdigest()
    root = {
        "client_id": "edge-web",
        "sub": "spiffe://drill.example/ns/finance/sa/scheduler",
        "session_ends_at": time.time_ns() // 1_000_000 + 900_000,
        "entry_agent": "refund-agent",
        "audience": "refund-agent",
        "agent_pod_uid": args.pod_uid,
        "agent_cnf": {"x5t_s256": thumbprint},
        "scope": ["a2a:invoke"],
        "requested_hops": 2,
    }
    if args.after_ack:
        # Also bound the checker if the operator or kubectl disappears.
        signal.alarm(45)
        started = time.monotonic()
    status, response = request(args.token_host, args.token_port, edge, TOKEN_SERVICE, "/v1/token/root", root)
    if not isinstance(response, dict):
        raise SystemExit("invalid root token response")
    if status != 200:
        if args.report_transaction or args.expect_annotation_refusal:
            raise SystemExit("root token request failed")
        print(json.dumps({"root_status": status, "reason": response.get("reason"), "stage": response.get("stage")}))
        raise SystemExit(1)
    token = response.get("access_token")
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", token):
        raise SystemExit("invalid root token response")
    txn = response.get("txn")
    if args.report_transaction and not (isinstance(txn, str) and TXN.fullmatch(txn)):
        raise SystemExit("invalid root transaction ID")
    ttl = checked_root_ttl(response, root)
    if args.after_ack:
        if ttl <= 2:
            raise SystemExit("invalid root credential lifetime")
        # expires_in is in whole seconds. Leave margin for truncation and clock skew.
        deadline = started + min(45, ttl - 2)
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "get_record", "arguments": {"record_id": args.record}},
    }
    if args.expect_annotation_refusal:
        call["params"] = {
            "name": "annotate_record",
            "arguments": {"record_id": args.record, "note": "qualify", "idempotency_key": "qualify-1"},
        }
    headers = {
        "authorization": "Bearer " + token,
        "accept": "application/json, text/event-stream",
        "host": "records.internal",
    }
    headers = open_session(args, agent, headers)
    if args.policy_review:
        record_listing(args, agent, headers)
        check_classified_annotation(args, agent, headers)
    if args.expect_evaluation_error:
        check_evaluation_error(args, agent, headers)
    status, response = request(args.gateway_host, args.gateway_port, agent, GATEWAY, "/mcp", call, headers)
    if not isinstance(response, dict):
        raise ValueError("invalid tool response")
    if args.expect_floor_denial:
        if not explicit_refusal(status, response, 1, (("policy_denied", "gate5"),)):
            raise SystemExit("missing expected policy denial")
        print(json.dumps({"root_status": 200, "gateway_status": status, "txn": txn,
                          "reason": "policy_denied", "stage": "gate5"}))
        return
    if args.expect_annotation_refusal:
        if not expected_annotation_refusal(status, response):
            raise SystemExit("expected an explicit refusal of the annotation")
        print(json.dumps({"annotation_refused": True, "gateway_status": status}))
        return
    result = response.get("result", {})
    record = result.get("structuredContent") if isinstance(result, dict) else None
    matched = isinstance(record, dict) and record.get("id") == args.record
    report = {"root_status": 200, "gateway_status": status, "record_id_matched": matched,
              "reason": response.get("reason"), "stage": response.get("stage")}
    if args.record_body_sha256:
        matched = matches_seed(result, args.record, args.record_body_sha256)
        report["record_content_matched"] = matched
    if args.report_transaction:
        if (status != 200 or not matched or not rpc_response(response, 1, "result")
                or result.get("isError", False) is not False):
            raise SystemExit("transaction read failed")
        if args.after_ack:
            if time.monotonic() >= deadline:
                raise SystemExit("late initial read")
            return after_ack(args, agent, headers, call, txn, deadline)
        report["txn"] = txn
        if args.expect_evaluation_error:
            report["evaluation_error_refused"] = True
        if args.policy_review:
            report["classified_annotation_refused"] = True
            report["parent"] = verified_parent(token, txn, args.pod_uid, thumbprint)
    if status != 200 or not matched:
        print(json.dumps(report))
        raise SystemExit(1)
    return report


if __name__ == "__main__":
    main()
