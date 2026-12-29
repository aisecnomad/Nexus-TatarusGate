"""Check the engineering Token Service or read one seeded record over mutually authenticated TLS."""

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import re
import ssl
import time


TOKEN_SERVICE = "spiffe://drill.example/ns/tatarus-system/sa/token-service"
GATEWAY = "spiffe://drill.example/ns/gateway/sa/envoy"
MAX_RESPONSE_BYTES = 262_144
PROTOCOL = "2025-11-25"


def exchange(host, port, identity, peer, path, body=None, headers=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(str(identity / "ca.crt"))
    context.load_cert_chain(str(identity / "tls.crt"), str(identity / "tls.key"))
    # The workload SVID names the server by URI. Verify its CA chain during
    # TLS, then check its exact URI before sending any HTTP data.
    context.check_hostname = False
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=10)
    try:
        connection.connect()
        names = connection.sock.getpeercert().get("subjectAltName", ())
        if [value for kind, value in names if kind == "URI"] != [peer]:
            raise ValueError("unexpected workload identity")
        content = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        method = "GET" if body is None else "POST"
        connection.request(method, path, content, {"content-type": "application/json", **(headers or {})})
        response = connection.getresponse()
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError("response size limit")
        return response.status, raw, response.headers
    finally:
        connection.close()


def request(host, port, identity, peer, path, body=None, headers=None):
    status, raw, _ = exchange(host, port, identity, peer, path, body, headers)
    return status, json.loads(raw)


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
        session_headers = {**headers, "mcp-protocol-version": PROTOCOL, "mcp-session-id": session}
        status, raw, _ = exchange(*target, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session_headers)
        if status == 202:
            return session_headers
    try:
        refusal = json.loads(raw)
    except ValueError:
        refusal = {}
    print(json.dumps({"root_status": 200, "handshake_status": status,
                      "reason": refusal.get("reason"), "stage": refusal.get("stage")}))
    raise SystemExit(1)


def mint_headers(args, agent, edge):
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
    status, response = request(args.token_host, args.token_port, edge, TOKEN_SERVICE, "/v1/token/root", root)
    if status != 200:
        print(json.dumps({"root_status": status, "reason": response.get("reason"), "stage": response.get("stage")}))
        raise SystemExit(1)
    return {
        "authorization": "Bearer " + response["access_token"],
        "accept": "application/json, text/event-stream",
        "host": "records.internal",
    }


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
    operation.add_argument("--keys", action="store_true", help="Return only the public working certificates")
    operation.add_argument("--health", action="store_true", help="Verify the engineering Token Service's health")
    args = parser.parse_args()
    if args.record_body_sha256 is not None:
        if args.keys or args.health:
            parser.error("--record-body-sha256 applies only to a record read")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", args.record_body_sha256):
            parser.error("--record-body-sha256 requires exactly 64 hexadecimal characters")
    edge, agent = args.secrets / "edge", args.secrets / "agent"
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
    if not args.pod_uid or not args.gateway_host:
        parser.error("a read requires --pod-uid and --gateway-host")
    headers = mint_headers(args, agent, edge)
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "get_record", "arguments": {"record_id": args.record}},
    }
    headers = open_session(args, agent, headers)
    status, response = request(args.gateway_host, args.gateway_port, agent, GATEWAY, "/mcp", call, headers)
    result = response.get("result", {})
    record = result.get("structuredContent") if isinstance(result, dict) else None
    matched = isinstance(record, dict) and record.get("id") == args.record
    report = {"root_status": 200, "gateway_status": status, "record_id_matched": matched,
              "reason": response.get("reason"), "stage": response.get("stage")}
    if args.record_body_sha256:
        matched = (matched and result.get("isError", False) is False and record.get("notes") == []
                   and isinstance(record.get("body"), str)
                   and hashlib.sha256(record["body"].encode("utf-8")).hexdigest() == args.record_body_sha256.lower())
        report["record_content_matched"] = matched
    print(json.dumps(report))
    if status != 200 or not matched:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
