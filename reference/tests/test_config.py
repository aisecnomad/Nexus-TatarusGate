import json
import os
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tatarusgate import evidence, lab
from tatarusgate.config import Snapshot, sign
from tatarusgate.backend import CatalogServer
from tatarusgate.gateway import Server
from tatarusgate.protocol import Refusal


class SignedConfiguration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "rig"
        self.keys = [Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()]
        lab.init(root, reviewers=self.keys)
        self.state = root / "node"
        self.db = self.state / "evidence.db"
        self.path = self.state / "route.json"
        self.payload = json.loads(self.path.read_bytes())["payload"]

    def test_fixture_requires_two_distinct_reviewers_before_creation(self):
        root = self.state.parent.parent / "another-rig"
        with self.assertRaisesRegex(ValueError, "two distinct Ed25519"):
            lab.init(root, reviewers=(self.keys[0], self.keys[0]))
        self.assertFalse(root.exists())

    def save(self, payload, signatures=None):
        if signatures is None:
            signatures = [sign(payload, key) for key in self.keys]
        self.path.write_bytes(rfc8785.dumps({"payload": payload, "signatures": signatures}))

    def test_changed_policy_and_duplicate_signer(self):
        signatures = [sign(self.payload, key) for key in self.keys]
        self.save({**self.payload, "team": "permit(principal,action,resource);"}, signatures)
        with self.assertRaises(InvalidSignature):
            Snapshot(self.state)
        self.save(self.payload, [signatures[0], signatures[0]])
        with self.assertRaises(ValueError):
            Snapshot(self.state)

    def test_route_envelope_requires_exactly_two_signatures(self):
        first, second = [sign(self.payload, key) for key in self.keys]
        for name, signatures in (("none", []), ("first only", [first]), ("second only", [second]),
                                 ("extra", [first, second, first])):
            with self.subTest(name=name):
                self.save(self.payload, signatures)
                with self.assertRaisesRegex(ValueError, "two independent signatures required"):
                    Snapshot(self.state)

    def test_expiry_and_wrong_floor(self):
        for change in ({"expires": 0}, {"floor": "different"}):
            self.save({**self.payload, **change})
            with self.assertRaises(ValueError):
                Snapshot(self.state)

    def test_rollback_equivocation_and_fencing(self):
        first = Snapshot(self.state)
        first.activate(self.db)
        self.save({**self.payload, "generation": 2})
        second = Snapshot(self.state)
        second.activate(self.db)
        with evidence.transaction(self.db) as conn:
            second.current(conn)
            with self.assertRaises(Refusal) as exc:
                first.current(conn)
            self.assertEqual(exc.exception.status, 503)
        for changed in (self.payload, {**self.payload, "generation": 2, "expires": self.payload["expires"] + 1}):
            self.save(changed)
            with self.assertRaises(ValueError):
                Snapshot(self.state).activate(self.db)

    def test_failed_replacement_preserves_active_listener(self):
        root = self.state.parent
        with ExitStack() as stack:
            def serve(server):
                stack.enter_context(server)
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
                thread.start()
                stack.callback(thread.join)
                stack.callback(server.shutdown)
                return server.server_port

            def list_tools(port):
                client = root / "client"
                return lab.post(client, port, lab.issue(client, lab.new_txn()),
                                b'{"jsonrpc":"2.0","method":"tools/list","id":1}')

            backend = serve(CatalogServer(root / "backend", 0))
            first = serve(Server(self.state, 0, backend))
            self.save({**self.payload, "generation": 2})
            with self.assertRaises(OSError):
                Server(self.state, first, backend)
            self.assertEqual(list_tools(first)[0], 200)

            exchange = self.state / "exchange.key"
            original = exchange.read_bytes()
            exchange.write_bytes((self.state / "audit.key").read_bytes())
            with self.assertRaisesRegex(ValueError, "P-256"):
                Server(self.state, 0, backend)
            exchange.write_bytes(original)
            self.assertEqual(list_tools(first)[0], 200)

            second = serve(Server(self.state, 0, backend))
            self.assertEqual(list_tools(first)[:2], (503, {"error": "stale_configuration"}))
            self.assertEqual(list_tools(second)[0], 200)

    def test_activation_rechecks_expiry_under_lock(self):
        snapshot = Snapshot(self.state)
        with patch("tatarusgate.config.time.time", return_value=snapshot.expires):
            with self.assertRaisesRegex(ValueError, "expired"):
                snapshot.activate(self.db)
        with evidence.transaction(self.db) as conn:
            self.assertIsNone(conn.execute("SELECT id FROM active").fetchone())

    def test_private_keys_created_exclusively_with_owner_only_access(self):
        root = self.state.parent.parent / "permissive"
        previous = os.umask(0)
        try:
            lab.init(root)
        finally:
            os.umask(previous)
        secrets = list(root.rglob("*.key"))
        self.assertTrue(secrets)
        for path in secrets:
            with self.subTest(path=path.name):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                with self.assertRaises(FileExistsError):
                    lab.write_secret(path, b"replacement")

    def test_route_envelope_rejects_non_canonical_base64_signature(self):
        import base64

        first, second = [sign(self.payload, key) for key in self.keys]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        sig = first["signature"]
        idx = alphabet.index(sig[-3])
        malleated = sig[:-3] + alphabet[idx ^ 1] + sig[-2:]
        self.assertEqual(base64.b64decode(malleated), base64.b64decode(sig))
        self.save(self.payload, [{**first, "signature": malleated}, second])
        with self.assertRaisesRegex(ValueError, "non-canonical"):
            Snapshot(self.state)
