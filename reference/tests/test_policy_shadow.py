"""Shadow comparisons of live catalog decisions and signed candidate bundles."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tatarusgate import evidence, lab, shadow
from tatarusgate.config import Snapshot
from tatarusgate.identity import ACTOR
from tatarusgate.protocol import digest, parse
from tests.drill import start_listener
from tests.policy_rollout import signed


def scoped(scope):
    return f'permit(principal, action, resource) when {{ context.scopes.contains("{scope}") }};'


class PolicyShadow(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "rig"
        self.keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        lab.init(self.root, reviewers=self.keys)
        self.node = self.root / "node"
        self.db = self.node / "evidence.db"
        self.route = self.node / "route.json"
        self.payload = dict(parse(self.route.read_bytes())["payload"], team=scoped("old"))
        self.route.write_bytes(signed(self.payload, self.keys))
        self.baseline = Snapshot(self.node)
        self.baseline.activate(self.db)
        self.signer = serialization.load_pem_private_key((self.node / "audit.key").read_bytes(), None)
        evidence.sync_anchor(
            self.db,
            self.signer,
            anchor_path=self.node / evidence.ANCHOR_FILENAME,
            allow_active_change=True,
        )
        self.proposed = dict(self.payload, generation=2, team=scoped("new"))
        self.command = [sys.executable, "-m", "tatarusgate", "--state", str(self.root)]

    def append_sample(self, decision="allow"):
        event = {"actor": ACTOR, "sub": lab.SUBJECT, "policy": self.baseline.id, "reason": "allow",
                 "route_generation": self.baseline.generation, "route_reviewers": self.baseline.reviewers,
                 "policy_sample": {"scopes": ["catalog:read", "old"], "decision": decision}}
        with evidence.transaction(self.db, write=True) as conn:
            return evidence.append(conn, self.signer, event)

    def report(self, envelope, head, output=None):
        if output is None:
            output = io.StringIO()
        shadow.write_report(self.root, envelope, self.signer.public_key(), head, output)
        return [json.loads(line) for line in output.getvalue().splitlines()]

    def test_cli_lists_exactly_the_changed_live_requests_without_enforcing_the_candidate(self):
        body = b'{"jsonrpc":"2.0","id":7,"method":"tools/list"}'
        client = self.root / "client"
        candidate_file = self.root / "proposed.json"
        candidate_file.write_bytes(signed(self.proposed, self.keys))
        with ExitStack() as stack:
            backend = start_listener(stack, [*self.command, "backend"])
            gateway = start_listener(stack, [*self.command, "serve", "--backend-port", str(backend),
                                             "--record-policy-inputs"])
            expected_changes = []
            for scopes, live_status, change in (
                    ("catalog:read old", 200, ("allow", "team_deny")),
                    ("catalog:read new", 403, ("team_deny", "allow")),
                    ("catalog:read new old", 200, None),
                    ("old new", 403, None)):
                token = lab.issue(client, lab.new_txn(), scope=scopes)
                status, _, receipt = lab.post(client, gateway, token, body)
                self.assertEqual(status, live_status)
                if change is not None:
                    expected_changes.append((receipt, *change))
            status, _, head = lab.post(client, gateway, "invalid", body)
            self.assertEqual(status, 401)
            result = subprocess.run([*self.command, "policy-shadow", str(candidate_file), "--head", head,
                                     "--public-key", str(self.root / "audit.pub")], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            *rows, final = [json.loads(line) for line in result.stdout.splitlines()]
            changes = [row["change"] for row in rows]
            self.assertEqual([(row["receipt"], row["from"], row["to"]) for row in changes], expected_changes)
            self.assertEqual([row["sequence"] for row in changes], sorted(row["sequence"] for row in changes))
            summary = final["summary"]
            self.assertEqual((summary["evaluated"], summary["changed"], summary["unrecorded"]), (4, 2, 1))
            self.assertEqual((summary["baseline"], summary["candidate"]), (self.baseline.id, digest(self.proposed)))
            self.assertEqual(evidence.verify(self.db, self.signer.public_key()), (summary["receipt_count"], head))
            self.assertEqual(parse(self.route.read_bytes())["payload"], self.payload)
            with evidence.transaction(self.db) as conn:
                self.baseline.current(conn)
                for local, wire in conn.execute("SELECT body,wire FROM receipt"):
                    event = parse(local)
                    self.assertNotIn(b"policy_sample", wire)
                    self.assertNotIn(b"catalog:read", wire)
                    if event["reason"] == "token_mint":
                        self.assertNotIn("policy_sample", event)
            for private in (lab.SUBJECT.encode(), ACTOR.encode(), b"catalog:read", token.encode()):
                self.assertNotIn(private, result.stdout)

    def test_only_a_new_signed_policy_for_the_active_route_can_run(self):
        head = self.append_sample()
        for label, payload, keys in (
                ("one reviewer", self.proposed, self.keys[:1]),
                ("duplicate", self.proposed, (self.keys[0], self.keys[0])),
                ("expired", dict(self.proposed, expires=1), self.keys),
                ("same generation", self.payload, self.keys),
                ("different pin", dict(self.proposed, pin="sha256:" + "0" * 64), self.keys),
                ("different backend", dict(self.proposed, backend="A" * 43), self.keys)):
            with self.subTest(label=label):
                out = io.StringIO()
                with self.assertRaises(ValueError):
                    self.report(signed(payload, keys), head, out)
                self.assertEqual(out.getvalue(), "")
        self.assertEqual(self.report(signed(self.proposed, self.keys), head)[0]["change"]["to"], "team_deny")

    def test_invalid_tip_or_late_replay_mismatch_releases_no_partial_report(self):
        valid_head = self.append_sample()
        bad_head = self.append_sample("team_deny")
        candidate = signed(self.proposed, self.keys)
        for tip, why in ((valid_head, "retained head"), (bad_head, "baseline replay")):
            with self.subTest(tip=tip):
                out = io.StringIO()
                with self.assertRaisesRegex(ValueError, why):
                    self.report(candidate, tip, out)
                self.assertEqual(out.getvalue(), "")
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("UPDATE receipt SET wire=? WHERE seq=2", (b"{}",))
        out = io.StringIO()
        with self.assertRaisesRegex(ValueError, "broken receipt chain"):
            self.report(candidate, bad_head, out)
        self.assertEqual(out.getvalue(), "")

    def test_without_opt_in_existing_decisions_are_not_used_as_shadow_evidence(self):
        with ExitStack() as stack:
            backend = start_listener(stack, [*self.command, "backend"])
            gateway = start_listener(stack, [*self.command, "serve", "--backend-port", str(backend)])
            client = self.root / "client"
            token = lab.issue(client, lab.new_txn(), scope="catalog:read old")
            status, _, head = lab.post(client, gateway, token, b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
            self.assertEqual(status, 200)
        with self.assertRaisesRegex(ValueError, "no recorded Cedar decisions"):
            self.report(signed(self.proposed, self.keys), head)
