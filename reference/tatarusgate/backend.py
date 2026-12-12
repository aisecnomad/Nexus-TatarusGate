"""Pinned transport and the independently authenticated catalog backend."""

import http.client
import ssl
import time
import uuid

import jwt
import rfc8785
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from opentelemetry.trace import SpanKind

from .identity import EGRESS, LEAF_AUDIENCE, LEAF_ISSUER, low_s, thumbprint
from .protocol import (CATALOG, MAX_BODY, TOOL, VERSION, Refusal, admission_pin,
                       parse, read_rpc)
from .transport import TLSServer, traced_request
from .tracing import Tracing, http_status, traceparent
from .oauth import CATALOG_SCOPE, ProtectedResourceHandler


class Egress:
    def __init__(self, state, port, expected, *, tracing=None):
        self.tracing = tracing or Tracing("tatarusgate.gateway")
        self.port = port
        self.tls = ssl.create_default_context(cafile=str(state / "ca.pem"))
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self.tls.load_cert_chain(str(state / "egress.pem"), str(state / "egress.key"))
        cert = x509.load_pem_x509_certificate((state / "egress.pem").read_bytes())
        self.binding = thumbprint(cert.public_bytes(serialization.Encoding.DER))
        self.expected = expected
        self.signer = serialization.load_pem_private_key((state / "exchange.key").read_bytes(), None)
        if not isinstance(self.signer, ec.EllipticCurvePrivateKey) or not isinstance(self.signer.curve, ec.SECP256R1):
            raise ValueError("exchange key must be P-256")

    def exchange(self, parent):
        now = int(time.time())
        if parent["exp"] <= now:
            raise Refusal(401, "expired")
        if CATALOG_SCOPE not in parent["scope"].split():
            raise Refusal(403, "insufficient_scope")
        claims = {"iss": LEAF_ISSUER, "aud": LEAF_AUDIENCE, "sub": parent["sub"], "txn": parent["txn"],
                  "scope": CATALOG_SCOPE, "iat": now, "exp": min(now + 60, parent["exp"]),
                  "jti": str(uuid.uuid4()), "pod_uid": "reference-gateway-1", "client_id": "gateway",
                  "hops_left": 0, "act": {"sub": EGRESS, "act": parent["act"]},
                  "cnf": {"x5t#S256": self.binding}}
        return low_s(jwt.encode(claims, self.signer, algorithm="ES256",
                                headers={"typ": "at+jwt", "kid": "reference-exchange"}))

    def send(self, request, mint, conn=None):
        with self.tracing.http_span(SpanKind.CLIENT) as span:
            span.set_attribute("mcp.method.name", request["method"])
            return self._send(request, mint, span, conn)

    def _send(self, request, mint, span, conn=None):
        own = conn is None
        if own:
            conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.tls, timeout=1)
        try:
            if own:
                conn.connect()
                if thumbprint(conn.sock.getpeercert(binary_form=True)) != self.expected:
                    raise Refusal(403, "backend_pin_mismatch")
            headers = {"Content-Type": "application/json", "MCP-Protocol-Version": VERSION,
                       "Mcp-Method": request["method"], "Authorization": "Bearer " + mint(request["method"])}
            if request["method"] == "tools/call":
                headers["Mcp-Name"] = TOOL["name"]
            headers["traceparent"] = traceparent()
            conn.request("POST", "/mcp/catalog", body=rfc8785.dumps(request), headers=headers)
            reply = conn.getresponse()
            http_status(span, reply.status)
            if reply.status in (401, 403):
                raise Refusal(403, "backend_credential_rejected")
            if reply.status != 200:
                raise Refusal(503, "backend_unavailable")
            raw = reply.read(MAX_BODY + 1)
            try:
                body = parse(raw)
            except Refusal as err:
                raise Refusal(503, "invalid_backend_response") from err
            if (not isinstance(body, dict) or body.keys() != {"jsonrpc", "id", "result"}
                    or body["jsonrpc"] != "2.0" or type(body["id"]) is not type(request["id"])
                    or body["id"] != request["id"] or not isinstance(body["result"], dict)):
                raise Refusal(503, "invalid_backend_response")
            return body["result"]
        except (OSError, http.client.HTTPException) as err:
            raise Refusal(503, "backend_unavailable") from err
        finally:
            if own:
                conn.close()

    def forward(self, request, pin, mint):
        # tools/list and tools/call share one TLS connection, so a backend
        # cannot present a different certificate or catalog between them
        # (`TG-AUD-085`). The pin is checked on that connection before either
        # request.
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.tls, timeout=1)
        try:
            conn.connect()
            if thumbprint(conn.sock.getpeercert(binary_form=True)) != self.expected:
                raise Refusal(403, "backend_pin_mismatch")
            listing = self.send(
                {"jsonrpc": "2.0", "id": request["id"], "method": "tools/list"}, mint, conn)
            tools = listing.get("tools")
            if not isinstance(tools, list) or len(tools) != 1 or admission_pin(tools[0]) != pin:
                raise Refusal(403, "tool_pin_mismatch")
            if request["method"] == "tools/list":
                return {"tools": [TOOL]}
            result = self.send(request, mint, conn)
            # This reference catalog has two public values. Validate the response
            # against that closed vocabulary before releasing any backend bytes.
            expected = {"content": [{"type": "text", "text": CATALOG[request["params"]["arguments"]["protocol"]]}]}
            if result != expected:
                raise Refusal(403, "output_refused")
            return result
        except (OSError, http.client.HTTPException) as err:
            raise Refusal(503, "backend_unavailable") from err
        finally:
            conn.close()


class CatalogHandler(ProtectedResourceHandler):
    protocol_version = "HTTP/1.1"
    resource = LEAF_AUDIENCE
    authorization_server = LEAF_ISSUER

    def log_message(self, *args):
        pass

    def do_POST(self):
        peer = self.connection.getpeercert(binary_form=True)
        with traced_request(self.server.tracing, self.path, self.headers, peer,
                            self.server.issuer, leaf=True) as (span, identity):
            self._respond(span, identity)

    def _respond(self, span, identity):
        try:
            if isinstance(identity, Refusal):
                raise identity
            if CATALOG_SCOPE not in identity["scope"].split():
                raise Refusal(403, "insufficient_scope")
            if identity["scope"] != CATALOG_SCOPE:
                raise Refusal(403, "leaf_scope_mismatch")
            request = read_rpc(self.rfile.read, self.headers)
            span.set_attribute("mcp.method.name", request["method"])
            if request["method"] == "tools/list":
                result = {"tools": [TOOL]}
            else:
                text = CATALOG[request["params"]["arguments"]["protocol"]]
                result = {"content": [{"type": "text", "text": text}]}
            status, response = 200, {"jsonrpc": "2.0", "id": request["id"], "result": result}
        except Refusal as denied:
            status, response = denied.status, {"error": denied.reason}
        http_status(span, status)
        data = rfc8785.dumps(response)
        self.send_response(status)
        self.send_bearer_challenge(status, response.get("error"))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class CatalogServer(TLSServer):
    def __init__(self, state, port, *, tracing=None):
        self.tracing = tracing or Tracing("tatarusgate.catalog")
        self.issuer = serialization.load_pem_public_key((state / "exchange.pub").read_bytes())
        super().__init__(state, port, CatalogHandler)
