import json
import tempfile
import unittest
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tatarusgate import evidence, lab
from tatarusgate.config import Snapshot, sign
from tatarusgate.protocol import Refusal


class SignedConfiguration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "rig"
        lab.init(root)
        self.state = root / "node"
        self.db = self.state / "evidence.db"
        self.path = self.state / "route.json"
        self.payload = json.loads(self.path.read_bytes())["payload"]
        self.keys = [Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()]
        for i, key in enumerate(self.keys, start=1):
            (self.state / f"reviewer-{i}.pub").write_bytes(lab.pub(key))
        self.save(self.payload)

    def save(self, payload, signatures=None):
        if signatures is None:
            signatures = [sign(payload, key) for key in self.keys]
        self.path.write_bytes(rfc8785.dumps({"payload": payload, "signatures": signatures}))

    def test_changed_policy_and_duplicate_signer(self):
        signatures = [sign(self.payload, key) for key in self.keys]
        self.save({**self.payload, "team": "permit(principal,action,resource);"}, signatures)
        with self.assertRaises(InvalidSignature):
            Snapshot(self.state, self.db)
        self.save(self.payload, [signatures[0], signatures[0]])
        with self.assertRaises(ValueError):
            Snapshot(self.state, self.db)

    def test_expiry_and_wrong_floor(self):
        for change in ({"expires": 0}, {"floor": "different"}):
            self.save({**self.payload, **change})
            with self.assertRaises(ValueError):
                Snapshot(self.state, self.db)

    def test_rollback_equivocation_and_fencing(self):
        first = Snapshot(self.state, self.db)
        self.save({**self.payload, "generation": 2})
        second = Snapshot(self.state, self.db)
        with evidence.transaction(self.db) as conn:
            second.current(conn)
            with self.assertRaises(Refusal) as exc:
                first.current(conn)
            self.assertEqual(exc.exception.status, 503)
        for changed in (self.payload, {**self.payload, "generation": 2, "expires": self.payload["expires"] + 1}):
            self.save(changed)
            with self.assertRaises(ValueError):
                Snapshot(self.state, self.db)
