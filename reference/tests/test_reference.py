import concurrent.futures
import http.client
import json
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import jwt
from cryptography.exceptions import InvalidSignature

from tatarusgate import evidence, lab
from tatarusgate.gateway import Node, Server
from tatarusgate.backend import CatalogServer
from tatarusgate.identity import AUDIENCE
from tatarusgate.policy import Policy
from tatarusgate.protocol import MAX_BODY, TOOL, Refusal, descriptor_pin, parse

CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": TOOL["name"], "arguments": {"protocol": "MCP"}}}


class Contracts(unittest.TestCase):
    def test_upstream_pins(self):
        for vector in json.loads(Path("fixtures/symbiote-pins.json").read_text())["vectors"]:
            self.assertEqual(descriptor_pin(vector["descriptor"]), vector["pin"])

    def test_descriptor_extensions(self):
        for change in ({"undocumented": "new"}, {"title": 1}, {"_meta": []}, {"annotations": False}):
            with self.subTest(change=change), self.assertRaises(Refusal):
                descriptor_pin({**TOOL, **change})

    def test_json_budgets(self):
        for payload, status in ((b"[" * 33, 413), (b"x" * (MAX_BODY + 1), 413),
                                (b'{"a":{"b":0,"b":1}}', 400), (b'{"bad":1e500}', 400),
                                (b'"\xff"', 400), (b'9007199254740992', 400)):
            with self.subTest(status=status), self.assertRaises(Refusal) as exc:
                parse(payload)
            self.assertEqual(exc.exception.status, status)
        self.assertEqual(parse(b'{"text":"[[["}'), {"text": "[[["})


class Gateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name) / "state"
        lab.init(cls.root)
        cls.client = cls.root / "client"
        cls.node = cls.root / "node"
        cls.backend = CatalogServer(cls.root / "backend", 0)
        backend_thread = threading.Thread(target=cls.backend.serve_forever)
        backend_thread.start()
        cls.addClassCleanup(cls.backend.server_close)
        cls.addClassCleanup(backend_thread.join)
        cls.addClassCleanup(cls.backend.shutdown)
        cls.server = Server(cls.node, 0, cls.backend.server_port)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever)
        cls.thread.start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.thread.join)
        cls.addClassCleanup(cls.server.shutdown)

    def post(self, *, token=None, body=None, headers=None):
        return lab.post(self.client, self.port, token if token is not None else lab.issue(self.client, "tree"),
                        body if body is not None else json.dumps(CALL).encode(), headers=headers)

    def test_mtls(self):
        tls = ssl.create_default_context(cafile=str(self.client / "ca.pem"))
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=tls, timeout=2)
        with self.assertRaises((ssl.SSLError, OSError, http.client.RemoteDisconnected)):
            conn.request("POST", "/mcp/catalog")
            conn.getresponse()
        conn.close()

    def test_success_and_list(self):
        status, result, receipt = self.post()
        self.assertEqual((status, result["result"]["content"][0]["text"]), (200, "Model Context Protocol"))
        self.assertEqual(len(receipt), 64)
        self.assertEqual(self.post(body=b'{"jsonrpc":"2.0","method":"tools/list","id":2}')[1]
                         ["result"]["tools"], [TOOL])

    def test_signed_token_profile(self):
        original = lab.issue(self.client, "tree")
        claims = jwt.decode(original, options={"verify_signature": False})
        for change in ({"aud": [AUDIENCE]}, {"aud": "https://other.test"}, {"iss": "https://other.test"},
                       {"cnf": {}}, {"cnf": {"x5t#S256": "other"}}, {"sub": "alice@example.org"},
                       {"exp": claims["iat"] + 61}, {"iat": int(time.time()) - 100, "exp": int(time.time()) - 40},
                       {"client_id": None}, {"act": {"sub": "unregistered"}}, {"pod_uid": "other"},
                       {"hops_left": True}, {"exp": str(claims["exp"])}):
            with self.subTest(change=change):
                token = jwt.encode({**claims, **change}, (self.client / "issuer.key").read_bytes(),
                                   algorithm="ES256", headers=jwt.get_unverified_header(original))
                self.assertEqual(self.post(token=token)[0], 401)
        for token in ("", "a.b.c", jwt.encode(claims, (self.client / "issuer.key").read_bytes(),
                                             algorithm="ES256")):
            self.assertEqual(self.post(token=token)[0], 401)

    def test_cedar_layers(self):
        self.assertEqual(self.post(token=lab.issue(self.client, "tree", scope="other"))[1],
                         {"error": "insufficient_scope"})
        old = self.server.node.policy
        self.addCleanup(setattr, self.server.node, "policy", old)
        self.server.node.policy = Policy("forbid(principal,action,resource);")
        self.assertEqual(self.post()[1], {"error": "team_deny"})
        self.server.node.policy = Policy("permit(principal,action,resource); "
                                         "forbid(principal,action,resource) when { context.missing };")
        self.assertEqual(self.post()[1], {"error": "policy_error"})

    def test_request_validation(self):
        for headers, status in (({"Mcp-Method": "tools/list"}, 400), ({"Mcp-Name": "other"}, 400),
                                ({"MCP-Protocol-Version": "unknown"}, 400), ({"Origin": "null"}, 403)):
            self.assertEqual(self.post(headers=headers)[0], status)
        for params, status in (({"name": "new", "arguments": {}}, 403),
                               ({"name": TOOL["name"], "arguments": {"file": "private"}}, 400)):
            self.assertEqual(self.post(body=json.dumps({**CALL, "params": params}).encode())[0], status)

    def test_pin_drift(self):
        old = self.server.node.pin
        self.addCleanup(setattr, self.server.node, "pin", old)
        self.server.node.pin = "unknown"
        self.assertEqual(self.post()[1], {"error": "tool_pin_mismatch"})

    def test_revoke_is_durable_and_scoped(self):
        cmd = [sys.executable, "-m", "tatarusgate", "--state", str(self.root), "revoke", "killed"]
        subprocess.run(cmd, capture_output=True, check=True)
        from unittest.mock import patch
        with patch.object(self.server.node.egress, "forward", side_effect=AssertionError("unexpected egress")):
            self.assertEqual(self.post(token=lab.issue(self.client, "killed"))[0], 401)
        self.assertEqual(self.post()[0], 200)
        restored = Node(self.node)
        with evidence.transaction(restored.db) as conn:
            self.assertIsNotNone(conn.execute("SELECT 1 FROM revoked WHERE txn='killed'").fetchone())

    def test_concurrent_receipts(self):
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            replies = list(pool.map(lambda _: self.post(), range(8)))
        self.assertTrue(all(status == 200 for status, _, _ in replies))
        self.assertEqual(len({r[2] for r in replies}), 8)
        count, _ = evidence.verify(self.server.node.db, self.server.node.signer.public_key())
        self.assertGreaterEqual(count, 8)

    def test_leaf_is_bound_and_narrower(self):
        token = lab.issue(self.client, "parent", scope="catalog:read unused:scope")
        parent = jwt.decode(token, options={"verify_signature": False})
        egress = self.server.node.egress
        leaf = jwt.decode(egress.exchange(parent), self.backend.issuer, algorithms=["ES256"],
                          audience="https://catalog.tatarusgate.test/mcp/catalog")
        self.assertEqual((leaf["scope"], leaf["txn"], leaf["sub"]),
                         ("catalog:read", parent["txn"], parent["sub"]))
        self.assertLessEqual(leaf["exp"], parent["exp"])
        self.assertEqual(leaf["act"]["act"], parent["act"])
        self.assertNotEqual(leaf["cnf"], parent["cnf"])
        self.assertNotEqual(leaf["aud"], parent["aud"])
        self.assertEqual(lab.post(self.client, self.backend.server_port, token,
                                  json.dumps(CALL).encode())[0], 401)

    def test_live_backend_pin(self):
        egress = self.server.node.egress
        self.addCleanup(setattr, egress, "expected", egress.expected)
        egress.expected = "unrecognized"
        self.assertEqual(self.post()[1], {"error": "backend_pin_mismatch"})

    def test_upstream_refusal_and_outage(self):
        from unittest.mock import patch
        with patch("tatarusgate.backend.TOOL", {**TOOL, "title": "New descriptor"}):
            self.assertEqual(self.post()[1], {"error": "tool_pin_mismatch"})
        with patch.object(self.server.node.egress.tls, "wrap_socket", side_effect=OSError()):
            self.assertEqual(self.post()[0:2], (503, {"error": "backend_unavailable"}))

    def test_evidence_failure(self):
        original = self.server.node.db
        self.addCleanup(setattr, self.server.node, "db", original)
        self.server.node.db = self.root / "missing.db"
        self.assertEqual(self.post(), (503, {"error": "dependency_unavailable"}, None))

    def test_modified_receipt(self):
        db = Path(self.temp.name) / "modified.db"
        evidence.initialize(db)
        with evidence.transaction(db, write=True) as conn:
            evidence.append(conn, self.server.node.signer, {"reason": "local_revocation", "txn": "test"})
            conn.execute("UPDATE receipt SET body=?", (b"{}",))
        with self.assertRaises(InvalidSignature):
            evidence.verify(db, self.server.node.signer.public_key())


if __name__ == "__main__":
    unittest.main()
