#!/usr/bin/env python3
"""Development session and notice peers for the labelled test ceremony.

These replies are test custody. They are not a human approval and not evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


ROLE = os.environ["PEER_ROLE"]
ORIGIN = os.environ.get("APPROVAL_ORIGIN", "https://approve.example.org")
TENANT = os.environ.get("APPROVAL_TENANT", "finance")
PERSON = os.environ.get("APPROVAL_PERSON", "person:owner-1")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        request = json.loads(body)
        now = int(time.time() * 1000)
        if ROLE == "session" and self.path == "/v1/approval/session/introspect":
            reply = {
                "schema": "tatarus.approval.session.v1",
                "nonce": request["nonce"],
                "active": True,
                "origin": ORIGIN,
                "tenant": TENANT,
                "person": PERSON,
                "session_sha256": hashlib.sha256(request["session"].encode()).hexdigest(),
                "expires_at": now + 60_000,
            }
        elif ROLE == "notifier" and self.path == "/v1/approval/notices/deliver":
            reply = {
                "schema": "tatarus.approval.delivery.v1",
                "status": "delivered",
                "delivery": request["delivery"],
                "delivered_at": now,
            }
        else:
            self.send_error(404)
            return
        payload = canonical(reply)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(os.environ["PROXY_CERT"], os.environ["PROXY_KEY"])
    context.load_verify_locations(os.environ["PROXY_CA"])
    context.verify_mode = ssl.CERT_REQUIRED
    server = ThreadingHTTPServer(("0.0.0.0", int(os.environ["PROXY_PORT"])), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
