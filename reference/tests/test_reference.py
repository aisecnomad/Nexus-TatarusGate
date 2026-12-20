import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import jwt
import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tatarusgate import evidence, lab
from tatarusgate.gateway import Node, Server
from tatarusgate.backend import CatalogServer
from tatarusgate.identity import AUDIENCE, SERVICE_SUBJECT, low_s
from tatarusgate.policy import Policy
from tatarusgate.protocol import MAX_BODY, TOOL, Refusal, admission_pin, descriptor_pin, digest, parse

CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": TOOL["name"], "arguments": {"protocol": "MCP"}}}


class Contracts(unittest.TestCase):
    def test_upstream_pins(self):
        fixture = Path(__file__).resolve().parents[1] / "fixtures/symbiote-pins.json"
        sample = json.loads(fixture.read_bytes())
        path = fixture.parent / sample["shared_fixture"]
        contents = path.read_bytes()
        self.assertEqual((path.parent / "SHA256SUMS").read_text(),
                         hashlib.sha256(contents).hexdigest() + "  vectors.json\n")
        contract = json.loads(contents)
        for field in ("repository", "commit", "profile"):
            self.assertEqual(sample[field], contract[field])
        accepted = []
        for vector in contract["vectors"]:
            with self.subTest(case=vector["id"]):
                if "pin" in vector:
                    self.assertEqual(descriptor_pin(vector["descriptor"]), vector["pin"])
                    accepted.append({"descriptor": vector["descriptor"], "pin": vector["pin"]})
                else:
                    self.assertIn("upstream_error", vector)
                    with self.assertRaises(Refusal) as exc:
                        descriptor_pin(vector["descriptor"])
                    self.assertEqual((exc.exception.status, exc.exception.reason), (403, "invalid_descriptor"))
                if "pin" in vector and vector["descriptor"].get("description", "") is not None:
                    self.assertEqual(admission_pin(vector["descriptor"]), vector["pin"])
                else:
                    with self.assertRaises(Refusal) as exc:
                        admission_pin(vector["descriptor"])
                    self.assertEqual((exc.exception.status, exc.exception.reason), (403, "invalid_descriptor"))
        for vector in sample["vectors"]:
            self.assertIn(vector, accepted)

    def test_registration_rejects_invalid_descriptors_before_writing_trust_material(self):
        with tempfile.TemporaryDirectory() as directory:
            for index, change in enumerate(({"description": None}, {"uncovered": True})):
                root = Path(directory) / f"rig-{index}"
                with self.subTest(change=change), patch("tatarusgate.lab.TOOL", {**TOOL, **change}):
                    with self.assertRaises(Refusal) as refusal:
                        lab.init(root)
                    self.assertEqual((refusal.exception.status, refusal.exception.reason),
                                     (403, "invalid_descriptor"))
                    self.assertFalse(root.exists())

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

    def test_cli_refuses_noncanonical_transaction_arguments(self):
        for args in (("call", "--txn", "demo"), ("revoke", "demo")):
            with self.subTest(command=args[0]):
                completed = subprocess.run([sys.executable, "-m", "tatarusgate", *args],
                                           capture_output=True, text=True)
                self.assertEqual(completed.returncode, 2)
                self.assertIn("expected del- followed by a canonical lowercase UUID", completed.stderr)


class Gateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name) / "state"
        lab.init(cls.root)
        cls.client = cls.root / "client"
        cls.node = cls.root / "node"
        cls.txn = lab.new_txn()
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
        return lab.post(self.client, self.port, token if token is not None else lab.issue(self.client, self.txn),
                        body if body is not None else json.dumps(CALL).encode(), headers=headers)

    def last_receipt(self, receipt):
        with evidence.transaction(self.server.node.db) as conn:
            body, signature, wire = conn.execute(
                "SELECT body,signature,wire FROM receipt ORDER BY seq DESC LIMIT 1").fetchone()
        self.server.node.signer.public_key().verify(signature, body)
        event = parse(body)
        self.assertEqual(receipt, digest(event))
        self.assertEqual(event["wire_digest"], digest(parse(wire)))
        return event, parse(wire)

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

    def test_service_owner_survives_exchange_and_issuer_cannot_extend_upstream_expiry(self):
        expiry = int(time.time()) + 30
        token = lab.issue(self.client, self.txn, subject=SERVICE_SUBJECT, expires_at=expiry)
        parent = jwt.decode(token, (self.node / "issuer.pub").read_bytes(), algorithms=["ES256"], audience=AUDIENCE)
        self.assertEqual(parent["exp"], expiry)
        status, _, receipt = self.post(token=token)
        self.assertEqual(status, 200)
        event, _ = self.last_receipt(receipt)
        self.assertEqual((event["sub"], event["actor"]), (SERVICE_SUBJECT, lab.ACTOR))
        for invalid in (int(time.time()), True, str(expiry)):
            with self.subTest(expiry=invalid), self.assertRaises(ValueError):
                lab.issue(self.client, self.txn, expires_at=invalid)

    def test_signed_token_profile(self):
        original = lab.issue(self.client, self.txn)
        claims = jwt.decode(original, options={"verify_signature": False})
        for change in ({"aud": [AUDIENCE]}, {"aud": "https://other.test"}, {"iss": "https://other.test"},
                       {"cnf": {}}, {"cnf": {"x5t#S256": "other"}}, {"sub": "alice@example.org"},
                       {"jti": "legacy-token-id"}, {"txn": "99481a0c-3e12-4b77-88c1-0029a8f71c44"},
                       {"sub": "usr_" + "a" * 17}, {"sub": "spiffe://tatarusgate.test/ns/other/sa/owner"},
                       {"exp": claims["iat"] + 61}, {"iat": int(time.time()) - 100, "exp": int(time.time()) - 40},
                       {"client_id": None}, {"act": {"sub": "unregistered"}}, {"pod_uid": "other"},
                       {"hops_left": True}, {"exp": str(claims["exp"])}):
            with self.subTest(change=change):
                # Signed as the issuer signs, so that each change is refused
                # for itself and not for the spelling of its signature.
                token = low_s(jwt.encode({**claims, **change}, (self.client / "issuer.key").read_bytes(),
                                         algorithm="ES256", headers=jwt.get_unverified_header(original)))
                self.assertEqual(self.post(token=token)[0], 401)
        for token in ("", "a.b.c", low_s(jwt.encode(claims, (self.client / "issuer.key").read_bytes(),
                                                    algorithm="ES256"))):
            self.assertEqual(self.post(token=token)[0], 401)
        # The other spelling of the accepted token's signature: valid under the
        # issuer's key, but not the text the issuer wrote.
        signing_input, signature = original.rsplit(".", 1)
        raw = bytearray(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)))
        order = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
        raw[32:] = (order - int.from_bytes(raw[32:], "big")).to_bytes(32, "big")
        twin = signing_input + "." + base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")
        self.assertNotEqual(twin, original)
        self.assertEqual(self.post(token=original)[0], 200)
        self.assertEqual(self.post(token=twin)[0], 401)

    def test_cedar_layers(self):
        self.assertEqual(self.post(token=lab.issue(self.client, self.txn, scope="other"))[1],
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
                                ({"MCP-Protocol-Version": "unknown"}, 400), ({"Origin": "null"}, 403),
                                ({"X-Untrusted": "bad\x80header"}, 400),
                                ({"Mcp-Name": "catalog\x7flookup"}, 400)):
            self.assertEqual(self.post(headers=headers)[0], status)
        for params, status in (({"name": "new", "arguments": {}}, 403),
                               ({"name": TOOL["name"], "arguments": {"file": "private"}}, 400)):
            self.assertEqual(self.post(body=json.dumps({**CALL, "params": params}).encode())[0], status)

    def test_slow_drip_handshake_and_headers_cannot_hold_listener_slots(self):
        import socket

        old_hs = self.server.handshake_timeout
        old_req = self.server.request_timeout
        self.addCleanup(setattr, self.server, "handshake_timeout", old_hs)
        self.addCleanup(setattr, self.server, "request_timeout", old_req)
        self.server.handshake_timeout = 0.20
        self.server.request_timeout = 0.30

        # 1. Slow-drip raw TCP bytes during TLS handshake (each drip < handshake_timeout,
        #    cumulative time > handshake_timeout) must terminate at the monotonic deadline.
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as raw:
            # Partial TLS record header dripped byte-by-byte every 0.08s
            for byte in (b"\x16", b"\x03", b"\x01", b"\x00", b"\x40", b"\x01"):
                try:
                    raw.sendall(byte)
                except OSError:
                    break
                time.sleep(0.08)
            raw.settimeout(0.5)
            try:
                tail = raw.recv(64)
            except OSError:
                tail = b""
        self.assertEqual(tail, b"")
        self.assertLess(time.monotonic() - started, 1.2)

        # 2. Complete mTLS handshake, then drip HTTP headers byte-by-byte past request_timeout:
        #    must receive HTTP 408 request_timeout and release the connection slot.
        tls = ssl.create_default_context(cafile=str(self.client / "ca.pem"))
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain(str(self.client / "client.pem"), str(self.client / "client.key"))
        started = time.monotonic()
        raw_reply = b""
        with socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as tcp:
            with tls.wrap_socket(tcp, server_hostname="127.0.0.1") as conn:
                for chunk in (b"POST /mcp/catalog HTTP/1.1\r\n", b"Host: 127.0.0.1\r\n", b"X-Slow: ", b"a", b"b", b"c"):
                    try:
                        conn.sendall(chunk)
                    except OSError:
                        break
                    time.sleep(0.09)
                conn.settimeout(0.5)
                while True:
                    try:
                        piece = conn.recv(256)
                    except OSError:
                        break
                    if not piece:
                        break
                    raw_reply += piece
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertIn(b"408 Request Timeout", raw_reply)
        self.assertIn(b'{"error":"request_timeout"}', raw_reply)
        # Healthy request immediately succeeds afterwards (no leaked slot).
        self.assertEqual(self.post()[0], 200)

    def test_every_loopback_client_up_to_the_slot_count_is_held_and_the_next_is_refused(self):
        import select
        import socket

        # Every peer of the loopback listener is 127.0.0.1. The bound is the
        # slot count: all of them are served at once, whatever address they
        # share, and the connection past the last slot is closed at accept.
        old_hs = self.server.handshake_timeout
        self.addCleanup(setattr, self.server, "handshake_timeout", old_hs)
        self.server.handshake_timeout = 3.0
        slots = self.server.MAX_CONNECTIONS
        raws = []
        try:
            for _ in range(slots + 1):
                raws.append(socket.create_connection(("127.0.0.1", self.port), timeout=2.0))
            # A held connection waits in silence for the client's TLS hello; a
            # refused one is closed at once, so it alone turns readable (EOF).
            readable, _, _ = select.select(raws, [], [], 1.0)
            self.assertEqual(readable, [raws[-1]])
            self.assertEqual(raws[-1].recv(16), b"")
        finally:
            for raw in raws:
                raw.close()
        # Closing them returns every slot: a healthy request is served again.
        deadline = time.monotonic() + 5.0
        while True:
            try:
                status = self.post()[0]
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        self.assertEqual(status, 200)

    def test_pin_drift(self):
        old = self.server.node.pin
        self.addCleanup(setattr, self.server.node, "pin", old)
        self.server.node.pin = "unknown"
        status, response, receipt = self.post()
        self.assertEqual((status, response), (403, {"error": "tool_pin_mismatch"}))
        event, wire = self.last_receipt(receipt)
        self.assertEqual((wire["action"], wire["tool_name"], wire["admitted"]),
                         ("tools/call", TOOL["name"], False))
        self.assertIn("arguments_mac", event)

    def test_evaluator_exception_records_denial_without_arguments(self):
        with patch("tatarusgate.policy.is_authorized", side_effect=KeyError("private diagnostic")), \
                patch.object(self.server.node.egress, "forward", side_effect=AssertionError("unexpected egress")):
            status, reply, receipt = self.post()
        self.assertEqual((status, reply), (403, {"error": "policy_error"}))
        event, wire = self.last_receipt(receipt)
        epoch = int(event["time_ns"]) // (86400 * 10**9)
        key = (self.node / "arguments.key").read_bytes()
        # A request may straddle the UTC day boundary before its decision commits.
        macs = {hmac.digest(hmac.digest(key, str(day).encode(), "sha256"),
                            rfc8785.dumps(CALL["params"]["arguments"]), "sha256").hex()
                for day in (epoch, epoch - 1)}
        self.assertIn(event["arguments_mac"], macs)
        self.assertEqual(wire["action"], "tools/call")
        self.assertIsNone(wire["request_digest"])
        for record in (event, wire):
            self.assertNotIn(b'"protocol"', rfc8785.dumps(record))
            self.assertNotIn(b"private diagnostic", rfc8785.dumps(record))

    def test_body_timeout_records_authenticated_refusal(self):
        status, reply, receipt = self.post(body=b"{}", headers={"Content-Length": "3"})
        self.assertEqual((status, reply), (400, {"error": "invalid_length"}))
        event, wire = self.last_receipt(receipt)
        self.assertEqual((event["txn"], wire["admitted"]), (self.txn, False))
        self.assertNotIn("arguments_mac", event)

    def test_mint_and_decision_bind_verified_route(self):
        status, _, receipt = self.post(token=lab.issue(self.client, lab.new_txn()))
        self.assertEqual(status, 200)
        self.last_receipt(receipt)
        payload = parse((self.node / "route.json").read_bytes())["payload"]
        reviewers = []
        for cert in self.node.glob("reviewer-*.pub"):
            key = serialization.load_pem_public_key(cert.read_bytes())
            der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            reviewers.append(hashlib.sha256(der).hexdigest())
        with evidence.transaction(self.server.node.db) as conn:
            rows = [parse(row[0]) for row in conn.execute(
                "SELECT wire FROM receipt ORDER BY seq DESC LIMIT 3")]
        self.assertEqual([(r["action"], r["tool_name"], r["admitted"]) for r in reversed(rows)],
                         [("token_mint", "", True), ("token_mint", TOOL["name"], True),
                          ("tools/call", TOOL["name"], True)])
        for row in rows:
            self.assertEqual((row["snapshot_serial"], row["snapshot_digest"], row["snapshot_signers"]),
                             (payload["generation"], "sha256:" + digest(payload), sorted(reviewers)))

    def test_revoke_is_durable_and_scoped(self):
        txn = lab.new_txn()
        cmd = [sys.executable, "-m", "tatarusgate", "--state", str(self.root), "revoke", txn]
        subprocess.run(cmd, capture_output=True, check=True)
        with patch.object(self.server.node.egress, "forward", side_effect=AssertionError("unexpected egress")):
            self.assertEqual(self.post(token=lab.issue(self.client, txn))[0], 401)
        self.assertEqual(self.post()[0], 200)
        restored = Node(self.node)
        with evidence.transaction(restored.db) as conn:
            self.assertIsNotNone(conn.execute("SELECT 1 FROM revoked WHERE txn=?", (txn,)).fetchone())

    def test_revocation_during_backend_exchange(self):
        egress = self.server.node.egress
        forward = egress.forward
        for phase in ("before_mint", "before_release"):
            txn = lab.new_txn()

            def revoke():
                subprocess.run([sys.executable, "-m", "tatarusgate", "--state", str(self.root),
                                "revoke", txn], capture_output=True, check=True)

            def interleaved(request, pin, mint):
                if phase == "before_mint":
                    revoke()
                result = forward(request, pin, mint)
                if phase == "before_release":
                    revoke()
                return result

            with self.subTest(phase=phase), patch.object(egress, "forward", side_effect=interleaved), \
                    patch.object(egress, "exchange", wraps=egress.exchange) as exchange:
                status, reply, receipt = self.post(token=lab.issue(self.client, txn))
                self.assertEqual((status, reply), (401, {"error": "revoked_or_expired"}))
                self.assertEqual(exchange.call_count, 0 if phase == "before_mint" else 2)
                event, wire = self.last_receipt(receipt)
                self.assertEqual((event["txn"], wire["admitted"]), (txn, False))

    def test_concurrent_receipts(self):
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            replies = list(pool.map(lambda _: self.post(), range(8)))
        # Name the refusal instead of asserting a bare boolean, so a CI
        # occurrence shows the status and body: "dependency_unavailable"
        # names the SQLite busy timeout, "request_timeout" the transport
        # deadline. Recorded as the follow-up in ledger comment 7830813745;
        # the assertion is not relaxed.
        refused = [(status, reply) for status, reply, _ in replies if status != 200]
        self.assertEqual(refused, [])
        self.assertEqual(len({r[2] for r in replies}), 8)
        count, _ = evidence.verify(self.server.node.db, self.server.node.signer.public_key())
        self.assertGreaterEqual(count, 8)

    def test_leaf_is_bound_and_narrower(self):
        token = lab.issue(self.client, lab.new_txn(), scope="catalog:read unused:scope")
        parent = jwt.decode(token, options={"verify_signature": False})
        parent["exp"] = int(time.time()) + 8
        egress = self.server.node.egress
        leaf = jwt.decode(egress.exchange(parent), self.backend.issuer, algorithms=["ES256"],
                          audience="https://catalog.tatarusgate.test/mcp/catalog")
        self.assertEqual((leaf["scope"], leaf["txn"], leaf["sub"]),
                         ("catalog:read", parent["txn"], parent["sub"]))
        self.assertEqual(str(uuid.UUID(parent["jti"])), parent["jti"])
        self.assertEqual(str(uuid.UUID(leaf["jti"])), leaf["jti"])
        self.assertNotEqual(leaf["jti"], parent["jti"])
        self.assertEqual(leaf["exp"], parent["exp"])
        self.assertLessEqual(leaf["exp"] - leaf["iat"], 60)
        self.assertEqual(leaf["cnf"], {"x5t#S256": egress.binding})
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

    def test_inventory_fingerprint_alone_cannot_authorize_a_live_call(self):
        observed = {**TOOL, "description": None}
        node = self.server.node
        with (
            patch("tatarusgate.gateway.TOOL", observed),
            patch.object(node, "pin", descriptor_pin(observed)),
            patch.object(node.egress, "forward") as forward,
        ):
            status, reply, receipt = self.post()
            self.assertEqual((status, reply), (403, {"error": "invalid_descriptor"}))
            self.assertFalse(self.last_receipt(receipt)[1]["admitted"])
            forward.assert_not_called()

    def test_live_descriptor_refusal_is_signed_before_tool_dispatch(self):
        listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        egress = self.server.node.egress
        for change in ({"description": None}, {"uncovered": True}):
            for request in (listing, CALL):
                with (
                    self.subTest(change=change, method=request["method"]),
                    patch("tatarusgate.backend.TOOL", {**TOOL, **change}),
                    patch.object(egress, "send", wraps=egress.send) as sends,
                ):
                    status, reply, receipt = self.post(body=json.dumps(request).encode())
                    self.assertEqual((status, reply), (403, {"error": "invalid_descriptor"}))
                    event, wire = self.last_receipt(receipt)
                    self.assertEqual((event["method"], wire["admitted"]), (request["method"], False))
                    self.assertEqual([call.args[0]["method"] for call in sends.call_args_list], ["tools/list"])

    def test_catalog_pin_and_call_share_one_backend_connection(self):
        """TG-AUD-085: tools/list and tools/call are one TLS connection."""
        backend_connects = []
        real_connect = http.client.HTTPSConnection.connect

        def connect(sock, *args, **kwargs):
            if sock.port == self.backend.server_port:
                backend_connects.append(sock.port)
            return real_connect(sock, *args, **kwargs)

        with patch.object(http.client.HTTPSConnection, "connect", connect):
            status, reply, _receipt = self.post()
        self.assertEqual((status, reply.get("error")), (200, None), reply)
        self.assertEqual(backend_connects, [self.backend.server_port])

    def test_upstream_refusal_and_outage(self):
        wrong_issuer = ec.generate_private_key(ec.SECP256R1()).public_key()
        with patch.object(self.backend, "issuer", wrong_issuer):
            status, reply, receipt = self.post()
            self.assertEqual((status, reply), (403, {"error": "backend_credential_rejected"}))
            self.assertEqual(self.last_receipt(receipt)[1]["admitted"], False)
        with patch("tatarusgate.backend.TOOL", {**TOOL, "title": "New descriptor"}):
            self.assertEqual(self.post()[1], {"error": "tool_pin_mismatch"})
        with patch.object(self.server.node.egress.tls, "wrap_socket", side_effect=OSError()):
            self.assertEqual(self.post()[0:2], (503, {"error": "backend_unavailable"}))

    def test_unexpected_backend_content_is_withheld(self):
        egress = self.server.node.egress
        send = egress.send

        def changed_output(request, mint, conn=None):
            result = send(request, mint, conn)
            if request["method"] == "tools/call":
                result["content"][0]["text"] = "unexpected upstream content"
            return result

        with patch.object(egress, "send", side_effect=changed_output):
            status, reply, receipt = self.post()
        self.assertEqual((status, reply), (403, {"error": "output_refused"}))
        event, wire = self.last_receipt(receipt)
        self.assertNotIn("unexpected upstream content", json.dumps([event, wire]))

    def test_evidence_failure(self):
        original = self.server.node.db
        self.addCleanup(setattr, self.server.node, "db", original)
        self.server.node.db = self.root / "missing.db"
        self.assertEqual(self.post(), (503, {"error": "dependency_unavailable"}, None))

    def test_decision_write_failure_withholds_backend_result(self):
        node = self.server.node
        with evidence.transaction(node.db, write=True) as conn:
            conn.execute("""CREATE TRIGGER refuse_decision BEFORE INSERT ON receipt
                         WHEN json_extract(CAST(NEW.body AS TEXT), '$.reason') = 'allow'
                         BEGIN SELECT RAISE(ABORT, 'decision insert failed'); END""")
        try:
            with patch.object(node.egress, "forward", wraps=node.egress.forward) as forward:
                self.assertEqual(self.post(), (503, {"error": "dependency_unavailable"}, None))
                forward.assert_called_once()
            with evidence.transaction(node.db) as conn:
                (body,) = conn.execute("SELECT body FROM receipt ORDER BY seq DESC LIMIT 1").fetchone()
            self.assertEqual(parse(body)["reason"], "token_mint")
        finally:
            with evidence.transaction(node.db, write=True) as conn:
                conn.execute("DROP TRIGGER refuse_decision")

    def test_modified_receipt(self):
        db = Path(self.temp.name) / "modified.db"
        evidence.initialize(db)
        with evidence.transaction(db, write=True) as conn:
            evidence.append(conn, self.server.node.signer, {"reason": "local_revocation", "txn": "test"})
            conn.execute("UPDATE receipt SET body=?", (b"{}",))
        with self.assertRaises(InvalidSignature):
            evidence.verify(db, self.server.node.signer.public_key())

    def test_signed_anchor_detects_truncation_unrevocation_active_tampering_and_missing_anchor(self):
        """TG-AUD-014: External signed head.anchor.json catches receipt truncation, deleted revocations, rewritten active routes, and anchor deletion."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "anchored"
            lab.init(root)
            node_dir = root / "node"
            key = serialization.load_pem_private_key((node_dir / "audit.key").read_bytes(), None)
            txn = lab.new_txn()
            with evidence.transaction(node_dir / "evidence.db", write=True) as conn:
                conn.execute("INSERT INTO revoked VALUES (?)", (txn,))
                evidence.append(conn, key, {"reason": "local_revocation", "txn": txn})
                evidence.append(conn, key, {"reason": "allow", "txn": txn})
            evidence.sync_anchor(node_dir / "evidence.db", key, allow_revoked_change=True)
            # Startup succeeds when intact.
            Node(node_dir)

            # 1. Deleting a revoked row breaks both local_revocation consistency and signed anchor.
            with evidence.transaction(node_dir / "evidence.db", write=True) as conn:
                conn.execute("DELETE FROM revoked WHERE txn=?", (txn,))
            with self.assertRaises(ValueError):
                Node(node_dir)
            with self.assertRaises(ValueError):
                evidence.verify(node_dir / "evidence.db", key.public_key())
            with evidence.transaction(node_dir / "evidence.db", write=True) as conn:
                conn.execute("INSERT INTO revoked VALUES (?)", (txn,))

            # 2. Truncating the tail receipt breaks the external signed anchor at startup
            # and sync_anchor must refuse to re-sign a truncated receipt chain.
            with evidence.transaction(node_dir / "evidence.db", write=True) as conn:
                saved_seq2 = conn.execute(
                    "SELECT seq, body, signature, wire FROM receipt WHERE seq=2"
                ).fetchone()
                conn.execute("DELETE FROM receipt WHERE seq=2")
            with self.assertRaises(ValueError):
                Node(node_dir)
            with self.assertRaises(ValueError):
                evidence.sync_anchor(node_dir / "evidence.db", key)
            with evidence.transaction(node_dir / "evidence.db", write=True) as conn:
                conn.execute("INSERT INTO receipt VALUES (?, ?, ?, ?)", saved_seq2)
            Node(node_dir)

            # 3. Rewriting active route table without updating the signed anchor is detected.
            with evidence.transaction(node_dir / "evidence.db", write=True) as conn:
                conn.execute("INSERT OR REPLACE INTO active VALUES (1, 99, 'forged')")
            with self.assertRaises(ValueError):
                Node(node_dir)

            # 4. Deleting the external anchor file fails closed at startup and on CLI verify/export.
            (node_dir / evidence.ANCHOR_FILENAME).unlink()
            with self.assertRaises(FileNotFoundError):
                Node(node_dir)
            for cli_cmd in ("verify", "export"):
                proc = subprocess.run(
                    [sys.executable, "-m", "tatarusgate", "--state", str(root), cli_cmd],
                    cwd=Path(__file__).resolve().parents[1],
                    capture_output=True,
                )
                self.assertNotEqual(proc.returncode, 0, f"CLI {cli_cmd} must fail closed without anchor")

    def test_cedar_floor_runs_before_insufficient_scope_mapping(self):
        """M-33-2: Missing catalog scope must still traverse Cedar FLOOR evaluation rather than short-circuiting."""
        token = lab.issue(self.client, self.txn, scope="other")
        with patch("tatarusgate.policy.is_authorized", side_effect=RuntimeError("floor engine fault")):
            status, reply, _ = self.post(token=token)
        self.assertEqual((status, reply), (403, {"error": "policy_error"}))

    def test_non_v4_uuids_are_rejected_in_jti_and_txn(self):
        """AG-AUD-069: Only canonical RFC 4122 UUIDv4 identifiers are accepted for jti and txn."""
        original = lab.issue(self.client, self.txn)
        claims = jwt.decode(original, options={"verify_signature": False})
        non_v4_cases = (
            {"jti": "00000000-0000-0000-0000-000000000000"},
            {"jti": "11111111-1111-1111-8111-111111111111"},
            {"jti": "11111111-1111-4111-0111-111111111111"},
            {"txn": "del-00000000-0000-0000-0000-000000000000"},
            {"txn": "del-11111111-1111-5111-8111-111111111111"},
            {"txn": "del-11111111-1111-4111-c111-111111111111"},
        )
        for change in non_v4_cases:
            with self.subTest(change=change):
                token = low_s(jwt.encode({**claims, **change}, (self.client / "issuer.key").read_bytes(),
                                         algorithm="ES256", headers=jwt.get_unverified_header(original)))
                self.assertEqual(self.post(token=token)[0], 401)


if __name__ == "__main__":
    unittest.main()
