"""Wire-level OAuth discovery and scoped challenges on the two reference MCP resources."""

import http.client
import json
import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit
from urllib.request import parse_http_list, parse_keqv_list

import jwt

from tatarusgate import evidence, lab
from tatarusgate.backend import CatalogServer
from tatarusgate.gateway import Server
from tatarusgate.identity import AUDIENCE, ISSUER, LEAF_AUDIENCE, LEAF_ISSUER, authenticate, low_s
from tatarusgate.policy import Policy
from tatarusgate.protocol import MAX_BODY, VERSION


def tls_request(uri, port, ca, certificate=None, method="GET", *, headers=None, body=None):
    target = urlsplit(uri)
    tls = ssl.create_default_context(cafile=str(ca))
    if certificate:
        tls.load_cert_chain(certificate.with_suffix(".pem"), certificate.with_suffix(".key"))
    conn = http.client.HTTPSConnection(target.hostname, target.port, context=tls, timeout=3)
    try:
        # Route the advertised DNS name to the test listener. TLS still verifies that name.
        with patch.object(conn, "_create_connection",
                          side_effect=lambda *_: socket.create_connection(("127.0.0.1", port), timeout=3)):
            if isinstance(headers, list):
                # A list of pairs is sent as it stands, so that a name can be sent twice.
                conn.putrequest(method, target.path)
                for name, value in headers:
                    conn.putheader(name, value)
                conn.endheaders(body)
            else:
                conn.request(method, target.path, body=body, headers=headers or {})
            reply = conn.getresponse()
            return reply.status, reply.headers, reply.read()
    finally:
        conn.close()


def bearer_params(headers):
    scheme, params = headers["WWW-Authenticate"].split(" ", 1)
    if scheme != "Bearer":
        raise ValueError(f"unexpected authentication scheme {scheme}")
    return parse_keqv_list(parse_http_list(params))


LIST = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'


class Discovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        root = Path(directory.name) / "rig"
        lab.init(root)
        cls.client, cls.node = root / "client", root / "node"
        cls.backend = CatalogServer(root / "backend", 0)
        cls.addClassCleanup(cls.backend.server_close)
        cls.server = Server(cls.node, 0, cls.backend.server_port)
        cls.addClassCleanup(cls.server.server_close)
        for listener in (cls.backend, cls.server):
            thread = threading.Thread(target=listener.serve_forever)
            thread.start()
            cls.addClassCleanup(thread.join)
            cls.addClassCleanup(listener.shutdown)

    def oauth_request(self, uri, port, cert, method="GET", **kwargs):
        return tls_request(uri, port, self.client / "ca.pem", cert, method, **kwargs)

    def parent_and_leaf(self):
        parent = lab.issue(self.client, lab.new_txn())
        cert = ssl.PEM_cert_to_DER_cert((self.client / "client.pem").read_text())
        claims = authenticate("Bearer " + parent, cert, self.server.node.issuer)
        return parent, self.server.node.egress.exchange(claims)

    def test_authenticated_listeners_enforce_the_same_request_framing(self):
        parent, leaf = self.parent_and_leaf()
        for resource, port, cert, token in (
            (AUDIENCE, self.server.server_port, self.client / "client", parent),
            (LEAF_AUDIENCE, self.backend.server_port, self.node / "egress", leaf),
        ):
            headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
                       "MCP-Protocol-Version": VERSION}
            for change, status, reason in (
                ({"Origin": "null"}, 403, "origin_refused"),
                ({"MCP-Protocol-Version": "unknown"}, 400, "protocol_version"),
                ({"Content-Type": "text/plain"}, 400, "invalid_framing"),
            ):
                with self.subTest(resource=resource, change=change):
                    code, _, body = self.oauth_request(resource, port, cert, "POST",
                                                       headers={**headers, **change}, body=LIST)
                    self.assertEqual((code, json.loads(body)), (status, {"error": reason}))

    def test_authenticated_listeners_refuse_a_repeated_header_and_an_oversized_body(self):
        parent, leaf = self.parent_and_leaf()
        for resource, port, cert, token in (
            (AUDIENCE, self.server.server_port, self.client / "client", parent),
            (LEAF_AUDIENCE, self.backend.server_port, self.node / "egress", leaf),
        ):
            headers = [("Authorization", "Bearer " + token), ("Content-Type", "application/json"),
                       ("MCP-Protocol-Version", VERSION)]
            sized = headers + [("Content-Length", str(len(LIST)))]
            # The request as it stands is served, so each refusal below is for the one change.
            code, _, _ = self.oauth_request(resource, port, cert, "POST", headers=sized, body=LIST)
            self.assertEqual(code, 200)
            # Each of these names decides who is calling or how the body is read. Two values
            # for one of them are two requests in one, and a reader that takes the first and
            # one that takes the last would disagree about which.
            for name, second in (("Authorization", "Bearer " + token),
                                 ("Content-Type", "application/json"),
                                 ("MCP-Protocol-Version", VERSION),
                                 ("Content-Length", str(len(LIST)))):
                with self.subTest(resource=resource, repeated=name):
                    code, _, body = self.oauth_request(resource, port, cert, "POST",
                                                       headers=sized + [(name, second)], body=LIST)
                    self.assertEqual((code, json.loads(body)), (400, {"error": "ambiguous_header"}))
            # A body one byte over the limit is refused on its declared length, before a byte
            # of it is read: only the short body is ever sent here.
            with self.subTest(resource=resource, body="one byte over the limit"):
                over = headers + [("Content-Length", str(MAX_BODY + 1))]
                code, _, body = self.oauth_request(resource, port, cert, "POST", headers=over, body=LIST)
                self.assertEqual((code, json.loads(body)), (413, {"error": "size_limit"}))
            # A body of exactly the limit is read: the same request, padded with spaces.
            with self.subTest(resource=resource, body="at the limit"):
                padded = LIST + b" " * (MAX_BODY - len(LIST))
                at = headers + [("Content-Length", str(MAX_BODY))]
                code, _, _ = self.oauth_request(resource, port, cert, "POST", headers=at, body=padded)
                self.assertEqual(code, 200)

    def test_follow_resource_challenge_on_both_listeners(self):
        parent, leaf = self.parent_and_leaf()
        for resource, issuer, port, cert, token in (
            (AUDIENCE, ISSUER, self.server.server_port, self.client / "client", parent),
            (LEAF_AUDIENCE, LEAF_ISSUER, self.backend.server_port, self.node / "egress", leaf),
        ):
            with self.subTest(resource=resource):
                forwarded = {"Host": "alternate.test", "Forwarded": "host=alternate.test;proto=http",
                             "X-Forwarded-Host": "alternate.test"}
                status, headers, _ = self.oauth_request(resource, port, cert, "POST", headers=forwarded)
                self.assertEqual(status, 401)
                params = bearer_params(headers)
                self.assertNotIn("error", params)
                uri = params["resource_metadata"]
                expected = f"https://{urlsplit(resource).netloc}/.well-known/oauth-protected-resource/mcp/catalog"
                self.assertEqual(uri, expected)
                status, headers, body = self.oauth_request(uri, port, cert, headers=forwarded)
                self.assertEqual((status, headers["Content-Type"]), (200, "application/json"))
                doc = json.loads(body)
                self.assertEqual(doc, {"resource": resource, "authorization_servers": [issuer],
                                       "scopes_supported": ["catalog:read"], "bearer_methods_supported": ["header"]})
                status, headers, empty = self.oauth_request(uri, port, cert, "HEAD")
                self.assertEqual((status, int(headers["Content-Length"]), empty), (200, len(body), b""))
                status, _, body = self.oauth_request(doc["resource"], port, cert, "POST", headers={
                    "Authorization": "Bearer " + token, "Content-Type": "application/json",
                    "MCP-Protocol-Version": VERSION}, body=LIST)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)["result"]["tools"][0]["name"], "catalog_lookup")
                with self.assertRaises((ssl.SSLError, OSError, http.client.RemoteDisconnected)):
                    self.oauth_request(uri, port, None)
                self.assertEqual(self.oauth_request(uri + "/unknown", port, cert)[0], 404)
                status, headers, _ = self.oauth_request(resource, port, cert)
                self.assertEqual((status, headers["Allow"]), (405, "POST"))

    def test_scope_and_revocation_challenges(self):
        def post(token):
            return self.oauth_request(AUDIENCE, self.server.server_port, self.client / "client", "POST", headers={
                "Authorization": "Bearer " + token, "Content-Type": "application/json",
                "MCP-Protocol-Version": VERSION}, body=LIST)

        status, headers, _ = post(lab.issue(self.client, lab.new_txn(), scope="different"))
        self.assertEqual(status, 403)
        params = bearer_params(headers)
        self.assertEqual((params["error"], params["scope"]), ("insufficient_scope", "catalog:read"))
        self.assertTrue(params["resource_metadata"].startswith("https://gateway.tatarusgate.test/"))

        with patch.object(self.server.node, "policy", Policy("forbid(principal,action,resource);")):
            status, headers, _ = post(lab.issue(self.client, lab.new_txn()))
            self.assertEqual(status, 403)
            self.assertNotIn("WWW-Authenticate", headers)

        revoked_txn = lab.new_txn()
        with evidence.anchored_transaction(
            self.server.node.db,
            self.server.node.signer,
            anchor_path=self.server.node.anchor,
            allow_revoked_change=True,
        ) as conn:
            conn.execute("INSERT INTO revoked VALUES (?)", (revoked_txn,))
            evidence.append(conn, self.server.node.signer, {"reason": "local_revocation", "txn": revoked_txn})
        status, headers, _ = post(lab.issue(self.client, revoked_txn))
        self.assertEqual(status, 401)
        params = bearer_params(headers)
        self.assertEqual(params["error"], "invalid_token")
        status, _, _ = self.oauth_request(params["resource_metadata"], self.server.server_port, self.client / "client")
        self.assertEqual(status, 200)

    def test_leaf_scope_challenge_requests_only_a_missing_permission(self):
        _, leaf = self.parent_and_leaf()
        claims = jwt.decode(leaf, self.backend.issuer, algorithms=["ES256"], audience=LEAF_AUDIENCE)
        for scope, error in (("different", "insufficient_scope"), ("catalog:read extra", "leaf_scope_mismatch")):
            with self.subTest(scope=scope):
                token = low_s(jwt.encode(dict(claims, scope=scope), self.server.node.egress.signer,
                                         algorithm="ES256", headers=jwt.get_unverified_header(leaf)))
                status, headers, body = self.oauth_request(LEAF_AUDIENCE, self.backend.server_port,
                    self.node / "egress", "POST", headers={"Authorization": "Bearer " + token})
                self.assertEqual((status, json.loads(body)["error"]), (403, error))
                if error == "insufficient_scope":
                    params = bearer_params(headers)
                    self.assertEqual((params["error"], params["scope"]), (error, "catalog:read"))
                    self.assertEqual(urlsplit(params["resource_metadata"]).netloc, urlsplit(LEAF_AUDIENCE).netloc)
                else:
                    self.assertNotIn("WWW-Authenticate", headers)

    def test_metadata_uri_normalizes_root_slash(self):
        from tatarusgate.oauth import ProtectedResourceHandler

        class Probe(ProtectedResourceHandler):
            pass

        for resource, expected in (
            ("https://gateway.tatarusgate.test", "https://gateway.tatarusgate.test/.well-known/oauth-protected-resource"),
            ("https://gateway.tatarusgate.test/", "https://gateway.tatarusgate.test/.well-known/oauth-protected-resource"),
            (AUDIENCE, f"https://{urlsplit(AUDIENCE).netloc}/.well-known/oauth-protected-resource/mcp/catalog"),
        ):
            Probe.resource = resource
            handler = Probe.__new__(Probe)
            self.assertEqual(handler.metadata_uri.geturl(), expected)
