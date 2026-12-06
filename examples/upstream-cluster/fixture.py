"""Serve a synthetic first-party route and check its gateway boundary."""

import argparse
import http.client
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import re
import secrets
import socket
import time


TRACE_HEADER_MARKER = "synthetic-header-must-stay-out-of-spans"


class FirstPartyFixture(BaseHTTPRequestHandler):
    served = 0

    def do_GET(self):
        if self.path != "/fixture":
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        FirstPartyFixture.served += 1
        response = {"fixture": "first-party", "served": self.served}
        if traceparent := self.headers.get("traceparent"):
            response["traceparent"] = traceparent
        body = json.dumps(response).encode()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def request(gateway, headers):
    connection = http.client.HTTPConnection(gateway, 8080, timeout=4)
    try:
        connection.request("GET", "/fixture", headers=headers)
        response = connection.getresponse()
        return response.status, response.read(4097)
    finally:
        connection.close()


def verify_read(gateway, count, trace_headers=None):
    headers = {"x-fixture-route": "allow"}
    if trace_headers is not None:
        headers.update(trace_headers)
    status, body = request(gateway, headers)
    if status != HTTPStatus.OK:
        raise RuntimeError(f"gateway returned {status} for first-party read {count}")
    response = json.loads(body)
    if not isinstance(response, dict):
        raise RuntimeError(f"fixture returned an invalid response for read {count}")
    forwarded = response.pop("traceparent", None)
    if response != {"fixture": "first-party", "served": count}:
        raise RuntimeError(f"gateway did not forward expected first-party read {count}")
    return forwarded


def verify_direct_egress_is_denied(backend):
    try:
        connection = socket.create_connection((backend, 8081), timeout=2)
    except (TimeoutError, ConnectionRefusedError):
        return
    connection.close()
    raise RuntimeError("client connected directly to the fixture backend")


def probe(gateway, backend, verify_trace):
    trace_headers = None
    if verify_trace:
        trace_id = secrets.token_hex(16)
        incoming_parent = secrets.token_hex(8)
        trace_headers = {
            "traceparent": f"00-{trace_id}-{incoming_parent}-01",
            "x-fixture-capture-guard": TRACE_HEADER_MARKER,
        }
    forwarded = verify_read(gateway, 1, trace_headers)
    status, _ = request(gateway, {})
    if status != HTTPStatus.FORBIDDEN:
        raise RuntimeError(f"missing route header returned {status}, expected 403")
    verify_direct_egress_is_denied(backend)
    verify_read(gateway, 2)
    evidence = {
        "gateway_status": 200,
        "missing_header_status": int(status),
        "backend_served": 2,
        "direct_backend_egress_denied": True,
    }
    if verify_trace:
        child = re.fullmatch(rf"00-{trace_id}-([0-9a-f]{{16}})-01", forwarded or "")
        if child is None or child[1] in ("0" * 16, incoming_parent):
            raise RuntimeError("backend did not receive the expected child trace context")
        evidence["trace"] = {
            "trace_id": trace_id,
            "ingress_parent_id": incoming_parent,
            "outbound_span_id": child[1],
        }
    print(json.dumps(evidence))


def rollout_probe(gateway, stage):
    started = time.monotonic_ns()
    if stage == "canary":
        status, _ = request(gateway, {"x-fixture-route": "allow"})
        if status != HTTPStatus.FORBIDDEN:
            raise RuntimeError(f"canary returned {status} for the injected denial, expected 403")
    else:
        verify_read(gateway, 3 if stage == "stable" else 4)
        status = HTTPStatus.OK
    print(json.dumps({"stage": stage, "status": int(status),
                      "synthetic_request_ns": time.monotonic_ns() - started}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("serve")
    probe_args = actions.add_parser("probe")
    probe_args.add_argument("gateway", type=ipaddress.IPv4Address)
    probe_args.add_argument("backend", type=ipaddress.IPv4Address)
    probe_args.add_argument("--trace", action="store_true")
    rollout_args = actions.add_parser("rollout")
    rollout_args.add_argument("gateway", type=ipaddress.IPv4Address)
    rollout_args.add_argument("stage", choices=("stable", "canary", "restored"))
    args = parser.parse_args()
    if args.action == "serve":
        with HTTPServer(("0.0.0.0", 8081), FirstPartyFixture) as server:
            server.serve_forever()
    elif args.action == "probe":
        probe(str(args.gateway), str(args.backend), args.trace)
    else:
        rollout_probe(str(args.gateway), args.stage)
