"""Loopback TLS 1.3 gateway for one immutable, local MCP read-only route."""

import hashlib
import hmac
import json
import os
import sqlite3
import time

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from . import evidence
from .identity import AUDIENCE, ISSUER, authenticate
from .oauth import ProtectedResourceHandler
from .backend import Egress
from .transport import TLSServer
from .config import Snapshot
from .protocol import MAX_BODY, TOOL, VERSION, Refusal, descriptor_pin, rpc


class Node:
    def __init__(self, state, backend_port=9444):
        self.db = state / "evidence.db"
        self.signer = serialization.load_pem_private_key((state / "audit.key").read_bytes(), None)
        self.issuer = serialization.load_pem_public_key((state / "issuer.pub").read_bytes())
        if not isinstance(self.signer, ed25519.Ed25519PrivateKey):
            raise ValueError("audit key must be Ed25519")
        if not isinstance(self.issuer, ec.EllipticCurvePublicKey) or not isinstance(self.issuer.curve, ec.SECP256R1):
            raise ValueError("issuer key must be P-256")
        self.mac_key = (state / "arguments.key").read_bytes()
        if len(self.mac_key) != 32:
            raise ValueError("invalid arguments key")
        evidence.verify(self.db, self.signer.public_key())
        self.snapshot = Snapshot(state)
        self.pin = self.snapshot.pin
        self.policy = self.snapshot.policy
        self.bundle = self.snapshot.id
        self.egress = Egress(state, backend_port, self.snapshot.backend)

    def decide(self, read_request, headers, peer, path):
        event = {"policy": self.bundle, "route_generation": self.snapshot.generation,
                 "route_reviewers": self.snapshot.reviewers, "pin": self.pin,
                 "mode": "reference", "trace": os.urandom(16).hex()}
        claims = None
        try:
            if path != "/mcp/catalog":
                raise Refusal(404, "unknown_route")
            for name in ("Authorization", "Content-Length", "Content-Type", "Mcp-Method",
                         "Mcp-Name", "MCP-Protocol-Version"):
                if len(headers.get_all(name, [])) > 1:
                    raise Refusal(400, "ambiguous_header")
            claims = authenticate(headers.get("Authorization", ""), peer, self.issuer)
            event.update(actor=claims["act"]["sub"], sub=claims["sub"], txn=claims["txn"])
            with evidence.transaction(self.db) as conn:
                if conn.execute("SELECT 1 FROM revoked WHERE txn=?", (claims["txn"],)).fetchone():
                    raise Refusal(401, "revoked_or_expired")
                self.snapshot.current(conn)
            if "Origin" in headers:
                raise Refusal(403, "origin_refused")
            if headers.get("MCP-Protocol-Version") != VERSION:
                raise Refusal(400, "protocol_version")
            if headers.get_content_type() != "application/json" or "Transfer-Encoding" in headers:
                raise Refusal(400, "invalid_framing")
            length = headers.get("Content-Length", "")
            if not length.isascii() or not length.isdecimal() or len(length) > 10:
                raise Refusal(400, "invalid_length")
            if int(length) > MAX_BODY:
                raise Refusal(413, "size_limit")
            try:
                raw = read_request(int(length))
            except OSError as err:
                raise Refusal(400, "invalid_length") from err
            if len(raw) != int(length):
                raise Refusal(400, "invalid_length")
            request = rpc(raw, headers)
            method = request["method"]
            event["method"] = method
            if method == "tools/call":
                args = request["params"]["arguments"]
                day_key = hmac.digest(self.mac_key, str(int(time.time()) // 86400).encode(), "sha256")
                event["arguments_mac"] = hmac.new(day_key, rfc8785.dumps(args), hashlib.sha256).hexdigest()
            if descriptor_pin(TOOL) != self.pin:
                raise Refusal(403, "tool_pin_mismatch")
            self.policy.check(claims)

            def mint(backend_method):
                with evidence.transaction(self.db, write=True) as conn:
                    self.snapshot.current(conn)
                    if conn.execute("SELECT 1 FROM revoked WHERE txn=?", (claims["txn"],)).fetchone():
                        raise Refusal(401, "revoked_or_expired")
                    token = self.egress.exchange(claims)
                    mint_event = dict(event, method=backend_method, status=200, reason="token_mint")
                    if backend_method == "tools/list":
                        mint_event.pop("arguments_mac", None)
                    evidence.append(conn, self.signer, mint_event)
                return token

            result = self.egress.forward(request, self.pin, mint)
            status, reason = 200, "allow"
            response = {"jsonrpc": "2.0", "id": request["id"], "result": result}
        except Refusal as denied:
            status, reason = denied.status, denied.reason
        with evidence.transaction(self.db, write=True) as conn:
            if status == 200:
                try:
                    self.snapshot.current(conn)
                except Refusal as stale:
                    status, reason = stale.status, stale.reason
            if claims and (claims["exp"] <= time.time() or
                           conn.execute("SELECT 1 FROM revoked WHERE txn=?", (claims["txn"],)).fetchone()):
                status, reason = 401, "revoked_or_expired"
            receipt = evidence.append(conn, self.signer, dict(event, status=status, reason=reason))
        if status != 200:
            response = {"error": reason}
        return status, response, receipt


class Handler(ProtectedResourceHandler):
    resource = AUDIENCE
    authorization_server = ISSUER

    def log_message(self, *args):
        pass  # Evidence records contain the allowlisted fields.

    def do_POST(self):
        try:
            status, response, receipt = self.server.node.decide(
                self.rfile.read, self.headers, self.connection.getpeercert(binary_form=True), self.path)
        except (sqlite3.Error, OSError):
            status, response, receipt = 503, {"error": "dependency_unavailable"}, None
        data = json.dumps(response, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        if receipt:
            self.send_header("Tatarus-Receipt", receipt)
        if status == 503:
            self.send_header("Retry-After", "1")
        self.send_bearer_challenge(status, response.get("error"))
        self.end_headers()
        self.wfile.write(data)


class Server(TLSServer):
    def __init__(self, state, port, backend_port=9444):
        self.node = Node(state, backend_port)
        super().__init__(state, port, Handler)
        # The listener and credentials must be ready before existing nodes are fenced.
        try:
            self.node.snapshot.activate(self.node.db)
        except BaseException:
            self.server_close()
            raise
