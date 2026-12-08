"""Loopback TLS 1.3 gateway for one immutable, local MCP read-only route."""

import hashlib
import hmac
import json
import sqlite3
import time

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from opentelemetry.trace import format_trace_id, get_current_span

from . import evidence
from .identity import AUDIENCE, ISSUER
from .oauth import ProtectedResourceHandler
from .backend import Egress
from .transport import TLSServer, traced_request
from .tracing import Tracing, http_status, remote_trace_id
from .config import Snapshot
from .protocol import TOOL, Refusal, admission_pin, read_rpc


class Node:
    def __init__(self, state, backend_port=9444, *, tracing=None, record_policy_inputs=False):
        self.db = state / "evidence.db"
        self.anchor = state / evidence.ANCHOR_FILENAME
        self.signer = serialization.load_pem_private_key((state / "audit.key").read_bytes(), None)
        self.issuer = serialization.load_pem_public_key((state / "issuer.pub").read_bytes())
        if not isinstance(self.signer, ed25519.Ed25519PrivateKey):
            raise ValueError("audit key must be Ed25519")
        if not isinstance(self.issuer, ec.EllipticCurvePublicKey) or not isinstance(self.issuer.curve, ec.SECP256R1):
            raise ValueError("issuer key must be P-256")
        self.mac_key = (state / "arguments.key").read_bytes()
        if len(self.mac_key) != 32:
            raise ValueError("invalid arguments key")
        evidence.verify(self.db, self.signer.public_key(), anchor_path=self.anchor)
        self.snapshot = Snapshot(state)
        self.pin = self.snapshot.pin
        self.policy = self.snapshot.policy
        self.record_policy_inputs = record_policy_inputs
        self.bundle = self.snapshot.id
        self.tracing = tracing or Tracing("tatarusgate.gateway")
        self.egress = Egress(state, backend_port, self.snapshot.backend, tracing=self.tracing)

    def decide(self, read_request, headers, peer, path):
        with traced_request(self.tracing, path, headers, peer, self.issuer) as (span, identity):
            span.set_attribute("tatarus.enforcement_mode", "reference")
            span.set_attribute("tatarus.policy_bundle_version", self.bundle)
            try:
                status, response, receipt = self._decide(read_request, headers, identity, span)
            except (sqlite3.Error, OSError):
                http_status(span, 503)
                raise
            http_status(span, status)
            span.set_attribute("tatarus.receipt_hash", receipt)
            return status, response, receipt

    def _decide(self, read_request, headers, identity, span):
        caller_trace = None if isinstance(identity, Refusal) else remote_trace_id(headers)
        if caller_trace is None:
            decision_id = format_trace_id(span.get_span_context().trace_id)
        else:
            decision_id = format_trace_id(self.tracing.ids.generate_trace_id())
        event = {"policy": self.bundle, "route_generation": self.snapshot.generation,
                 "route_reviewers": self.snapshot.reviewers, "pin": self.pin,
                 "mode": "reference", "decision_id": decision_id, "trace": decision_id}
        if caller_trace is not None:
            event["caller_trace"] = {"id": caller_trace, "trusted": False}
        claims = None
        policy_sample = None
        try:
            if isinstance(identity, Refusal):
                raise identity
            claims = identity
            event.update(actor=claims["act"]["sub"], sub=claims["sub"], txn=claims["txn"])
            with evidence.transaction(self.db) as conn:
                if conn.execute("SELECT 1 FROM revoked WHERE txn=?", (claims["txn"],)).fetchone():
                    raise Refusal(401, "revoked_or_expired")
                self.snapshot.current(conn)
            request = read_rpc(read_request, headers)
            method = request["method"]
            event["method"] = method
            span.set_attribute("mcp.method.name", method)
            if method == "tools/call":
                args = request["params"]["arguments"]
                day_key = hmac.digest(self.mac_key, str(int(time.time()) // 86400).encode(), "sha256")
                event["arguments_mac"] = hmac.new(day_key, rfc8785.dumps(args), hashlib.sha256).hexdigest()
            if admission_pin(TOOL) != self.pin:
                raise Refusal(403, "tool_pin_mismatch")
            decision = self.policy.decision(claims)
            if self.record_policy_inputs:
                # Actor and subject are already authenticated fields of this local receipt.
                policy_sample = {"scopes": claims["scope"].split(), "decision": decision}
            if decision != "allow":
                raise Refusal(403, decision)

            def mint(backend_method):
                with evidence.transaction(self.db, write=True) as conn:
                    self.snapshot.current(conn)
                    if conn.execute("SELECT 1 FROM revoked WHERE txn=?", (claims["txn"],)).fetchone():
                        raise Refusal(401, "revoked_or_expired")
                    token = self.egress.exchange(claims)
                    mint_event = dict(event, method=backend_method, status=200, reason="token_mint")
                    if backend_method == "tools/list":
                        mint_event.pop("arguments_mac", None)
                    mint_receipt = evidence.append(conn, self.signer, mint_event)
                evidence.sync_anchor(self.db, self.signer, anchor_path=self.anchor)
                get_current_span().set_attribute("tatarus.receipt_hash", mint_receipt)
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
            if policy_sample is not None:
                event["policy_sample"] = policy_sample
            receipt = evidence.append(conn, self.signer, dict(event, status=status, reason=reason))
        evidence.sync_anchor(self.db, self.signer, anchor_path=self.anchor)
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
    def __init__(self, state, port, backend_port=9444, *, tracing=None, record_policy_inputs=False):
        self.node = Node(state, backend_port, tracing=tracing, record_policy_inputs=record_policy_inputs)
        super().__init__(state, port, Handler)
        # The listener and credentials must be ready before existing nodes are fenced.
        try:
            self.node.snapshot.activate(self.node.db)
            evidence.sync_anchor(self.node.db, self.node.signer, anchor_path=self.node.anchor)
        except BaseException:
            self.server_close()
            raise
