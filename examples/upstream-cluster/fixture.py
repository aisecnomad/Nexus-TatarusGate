"""Serve a synthetic first-party route and check its gateway boundary."""

import argparse
import http.client
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import socket


class FirstPartyFixture(BaseHTTPRequestHandler):
    served = 0

    def do_GET(self):
        if self.path != "/fixture":
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        FirstPartyFixture.served += 1
        body = json.dumps({"fixture": "first-party", "served": self.served}).encode()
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


def verify_read(gateway, count):
    status, body = request(gateway, {"x-fixture-route": "allow"})
    if status != HTTPStatus.OK or json.loads(body) != {"fixture": "first-party", "served": count}:
        raise RuntimeError(f"gateway did not forward expected first-party read {count}")


def verify_direct_egress_is_denied(backend):
    try:
        connection = socket.create_connection((backend, 8081), timeout=2)
    except (TimeoutError, ConnectionRefusedError):
        return
    connection.close()
    raise RuntimeError("client connected directly to the fixture backend")


def probe(gateway, backend):
    verify_read(gateway, 1)
    status, _ = request(gateway, {})
    if status != HTTPStatus.FORBIDDEN:
        raise RuntimeError(f"missing route header returned {status}, expected 403")
    verify_direct_egress_is_denied(backend)
    verify_read(gateway, 2)
    print(json.dumps({
        "gateway_status": 200,
        "missing_header_status": int(status),
        "backend_served": 2,
        "direct_backend_egress_denied": True,
    }))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("serve")
    probe_args = actions.add_parser("probe")
    probe_args.add_argument("gateway", type=ipaddress.IPv4Address)
    probe_args.add_argument("backend", type=ipaddress.IPv4Address)
    args = parser.parse_args()
    if args.action == "serve":
        with HTTPServer(("0.0.0.0", 8081), FirstPartyFixture) as server:
            server.serve_forever()
    else:
        probe(str(args.gateway), str(args.backend))
