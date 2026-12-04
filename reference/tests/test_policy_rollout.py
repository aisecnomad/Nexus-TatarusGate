"""Exercise release decisions through real reference listeners and signed receipts."""

import contextlib
import io
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature

from tatarusgate import evidence, lab
from tatarusgate.policy import TEAM
from tatarusgate.protocol import digest, parse

from tests import policy_rollout

HEALTHY = 'permit(principal, action == Action::"read", resource == Tool::"catalog_lookup");'
DENY = 'forbid(principal, action, resource);'
POLICY_ERROR = 'permit(principal, action, resource) when { context.unavailable };'


class PolicyQualification(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.parent = Path(self.scratch.name)
        self.stable = self.parent / "rig"

    def route(self, root):
        return parse((root / "node" / "route.json").read_bytes())["payload"]

    def assert_stable_baseline(self):
        payload = self.route(self.stable)
        self.assertEqual(payload["generation"], 1)
        with evidence.transaction(self.stable / "node" / "evidence.db") as conn:
            self.assertEqual(conn.execute("SELECT generation,id FROM active").fetchall(), [(1, digest(payload))])
            events = [parse(body) for body, in conn.execute("SELECT body FROM receipt")]
        self.assertTrue(events)
        self.assertTrue(all(e["route_generation"] == 1 for e in events))

    def test_healthy_and_denied_policy_cli(self):
        for policy, outcome, generation, exit_code, count in (
                (HEALTHY, "promoted", 2, 0, 13), (DENY, "rolled_back", 3, 1, 15)):
            with self.subTest(outcome=outcome):
                root = self.parent / outcome
                source = self.parent / "team.cedar"
                source.write_text(policy, encoding="utf-8")
                output = io.StringIO()
                with patch.object(sys, "argv", ["rollout", "--team-policy", str(source), str(root)]), \
                        contextlib.redirect_stdout(output):
                    self.assertEqual(policy_rollout.main(), exit_code)
                report = json.loads(output.getvalue())
                self.assertEqual(report["outcome"], outcome)
                self.assertEqual(report["published_generation"], generation)
                self.assertEqual((report["stable"]["count"], report["canary"]["count"]), (10, count))
                self.assertEqual((root / "node" / "route.json").read_bytes(),
                                 (root / "canary" / "node" / "route.json").read_bytes())
                payload = self.route(root)
                self.assertEqual(digest(payload), report["published_digest"])
                if outcome == "promoted":
                    self.assertEqual(payload["team"], policy)
                    self.assertEqual(report["candidate_health"], {"allowed": 2, "denied": 0, "errors": 0})
                else:
                    self.assertEqual(payload["team"], TEAM)
                    self.assertEqual(report["candidate_health"], {"allowed": 0, "denied": 2, "errors": 0})

    def test_cedar_evaluation_error_is_counted_as_an_error(self):
        report = policy_rollout.run(self.stable, POLICY_ERROR)
        self.assertEqual(report["outcome"], "rolled_back")
        self.assertEqual(report["candidate_health"], {"allowed": 0, "denied": 0, "errors": 2})

    def unavailable_backend_at(self, generation, port):
        original = policy_rollout.start_listener

        def start(stack, command):
            root = Path(command[command.index("--state") + 1])
            if root == self.stable / "canary" and self.route(root)["generation"] == generation:
                command = command.copy()
                command[command.index("--backend-port") + 1] = str(port)
            return original(stack, command)

        return patch.object(policy_rollout, "start_listener", start)

    def test_signed_backend_errors_trigger_recovery(self):
        with socket.socket() as offline:
            offline.bind(("127.0.0.1", 0))
            with self.unavailable_backend_at(2, offline.getsockname()[1]):
                report = policy_rollout.run(self.stable, HEALTHY)
        self.assertEqual(report["outcome"], "rolled_back")
        self.assertEqual(report["candidate_health"], {"allowed": 0, "denied": 0, "errors": 2})
        self.assertEqual(report["recovery_health"], {"allowed": 2, "denied": 0, "errors": 0})

    def test_one_signed_denial_in_the_window_triggers_recovery(self):
        post = lab.post

        def narrow_one_probe(client, port, token, body):
            request = parse(body)
            txn = request["id"]
            if txn.startswith("candidate-") and request["params"]["arguments"]["protocol"] == "A2A":
                token = lab.issue(client, txn, scope="profile")
            return post(client, port, token, body)

        with patch.object(lab, "post", narrow_one_probe):
            report = policy_rollout.run(self.stable, HEALTHY)
        self.assertEqual(report["candidate_health"], {"allowed": 1, "denied": 1, "errors": 0})
        self.assertEqual(report["outcome"], "rolled_back")

    def test_unhealthy_recovery_keeps_stable_at_baseline(self):
        with socket.socket() as offline:
            offline.bind(("127.0.0.1", 0))
            with self.unavailable_backend_at(3, offline.getsockname()[1]):
                with self.assertRaisesRegex(ValueError, "recovery canary failed"):
                    policy_rollout.run(self.stable, DENY)
        self.assert_stable_baseline()

    def test_missing_response_receipt_holds_stable(self):
        post = lab.post

        def omit_receipt(client, port, token, body):
            status, response, receipt = post(client, port, token, body)
            return status, response, None if parse(body)["id"].startswith("candidate-") else receipt

        with patch.object(lab, "post", omit_receipt), self.assertRaisesRegex(ValueError, "missing.*evidence"):
            policy_rollout.run(self.stable, HEALTHY)
        self.assert_stable_baseline()

    def test_unreadable_and_invalid_policies_exit_before_provisioning(self):
        source = self.parent / "candidate.cedar"
        for content in (None, b"invalid Cedar", b"\xff"):
            with self.subTest(content=content):
                if content is not None:
                    source.write_bytes(content)
                with patch.object(sys, "argv", ["rollout", "--team-policy", str(source), str(self.stable)]), \
                        contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
                    policy_rollout.main()
                self.assertEqual(failure.exception.code, 2)
                self.assertFalse(self.stable.exists())

    def test_changed_observed_history_stops_export_before_publication(self):
        post = lab.post
        canary = self.stable / "canary"

        def alter_old_wire(client, port, token, body):
            response = post(client, port, token, body)
            if parse(body)["id"].startswith("fenced-canary-"):
                with evidence.transaction(canary / "node" / "evidence.db", write=True) as conn:
                    wire, = conn.execute("SELECT wire FROM receipt WHERE seq=1").fetchone()
                    conn.execute("UPDATE receipt SET wire=? WHERE seq=1", (wire + b"\n",))
            return response

        with patch.object(lab, "post", alter_old_wire), self.assertRaisesRegex(ValueError, "broken receipt chain"):
            policy_rollout.run(self.stable, HEALTHY)
        self.assertFalse((canary / "receipts.jsonl").exists())
        self.assert_stable_baseline()

    def test_invalid_canary_evidence_holds_stable(self):
        post = lab.post

        def corrupt_receipt(client, port, token, body):
            response = post(client, port, token, body)
            if parse(body)["id"].startswith("candidate-"):
                with evidence.transaction(self.stable / "canary" / "node" / "evidence.db", write=True) as conn:
                    conn.execute("UPDATE receipt SET signature=zeroblob(64) WHERE seq=(SELECT max(seq) FROM receipt)")
            return response

        with patch.object(lab, "post", corrupt_receipt), self.assertRaises(InvalidSignature):
            policy_rollout.run(self.stable, HEALTHY)
        self.assert_stable_baseline()
