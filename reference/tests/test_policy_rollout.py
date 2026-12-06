"""Exercise release decisions through real reference listeners and signed receipts."""

import contextlib
import io
import json
import os
import socket
import subprocess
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


def append_route_whitespace(root):
    path = root / "node" / "route.json"
    path.write_bytes(path.read_bytes() + b"\n")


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
                comparison = report["shadow"]
                self.assertEqual((comparison["evaluated"], comparison["unrecorded"]), (2, 0))
                self.assertEqual(comparison["changed"], 0 if outcome == "promoted" else 2)
                self.assertEqual(len(comparison["changes"]), comparison["changed"])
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
        self.assertEqual([change["to"] for change in report["shadow"]["changes"]], ["policy_error"] * 2)

    def test_incomplete_shadow_window_stops_before_canary_activation(self):
        compare = policy_rollout.shadow.compare

        def incomplete(*args):
            report = compare(*args)
            report["unrecorded"] += 1
            return report

        with patch.object(policy_rollout.shadow, "compare", incomplete), \
                self.assertRaisesRegex(ValueError, "did not cover"):
            policy_rollout.run(self.stable, HEALTHY)
        self.assert_stable_baseline()
        self.assertEqual(self.route(self.stable / "canary")["generation"], 1)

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
        issue = lab.issue
        transactions = {}

        def issue_probe(client, txn):
            token = issue(client, txn)
            transactions[token] = txn
            return token

        def narrow_one_probe(client, port, token, body):
            request = parse(body)
            if request["id"].startswith("candidate-") and request["params"]["arguments"]["protocol"] == "A2A":
                token = issue(client, transactions[token], scope="profile")
            return post(client, port, token, body)

        with patch.object(lab, "issue", issue_probe), patch.object(lab, "post", narrow_one_probe):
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

    def after_probe(self, label, action):
        original = policy_rollout.ProbeNode.probe

        def observed(node, port, payload, protocol, stage):
            decision = original(node, port, payload, protocol, stage)
            if stage == label:
                action(node)
            return decision

        return patch.object(policy_rollout.ProbeNode, "probe", observed)

    def cli_failure(self, policy=None):
        argv = ["rollout", str(self.stable)]
        if policy is not None:
            source = self.parent / "policy.cedar"
            source.write_text(policy, encoding="utf-8")
            argv.extend(["--team-policy", str(source)])
        errors, output = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", argv), contextlib.redirect_stderr(errors), contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as failure:
                policy_rollout.main()
        self.assertEqual(failure.exception.code, 2)
        self.assertEqual(output.getvalue(), "")
        return errors.getvalue()

    def test_unexpected_exception_and_invalid_signature_are_qualification_failures(self):
        for error, message in ((KeyError("fixture-secret"), "unexpected KeyError"),
                               (InvalidSignature(), "invalid signature")):
            with self.subTest(error=type(error).__name__), patch.object(policy_rollout, "run", side_effect=error):
                output = self.cli_failure(HEALTHY)
                self.assertIn(message, output)
                self.assertNotIn("fixture-secret", output)

    def test_replaying_an_older_generation_requires_its_exact_refusal(self):
        for name, error, message in (("accepted", None, "activated an older signed generation"),
                                     ("other-error", ValueError("storage error"), "storage error")):
            with self.subTest(name=name):
                self.stable = self.parent / name
                with patch.object(policy_rollout.Snapshot, "activate", side_effect=error), \
                        self.assertRaisesRegex(ValueError, message):
                    policy_rollout.run(self.stable, HEALTHY)
                self.assert_stable_baseline()

    def test_prepublication_envelopes_must_match_byte_for_byte(self):
        for target, message in (("canary", "qualified canary envelope changed"),
                                ("stable", "stable restart configuration changed")):
            with self.subTest(target=target):
                self.stable = self.parent / target

                def change_encoding(node):
                    append_route_whitespace(node.root if target == "canary" else self.stable)

                with self.after_probe("fenced-canary", change_encoding), self.assertRaisesRegex(ValueError, message):
                    policy_rollout.run(self.stable, HEALTHY)
                self.assert_stable_baseline()

    def test_active_canary_must_have_the_qualified_digest_and_reviewers(self):
        current = policy_rollout.Snapshot.current
        for field, other in (("id", "0" * 64), ("reviewers", [])):
            with self.subTest(field=field):
                self.stable = self.parent / field

                def inconsistent_snapshot(snapshot, conn):
                    current(snapshot, conn)
                    if snapshot.generation == 2:  # The qualified candidate, after the baseline shadow check.
                        setattr(snapshot, field, other)

                with patch.object(policy_rollout.Snapshot, "current", inconsistent_snapshot), \
                        self.assertRaisesRegex(ValueError, "active canary differs"):
                    policy_rollout.run(self.stable, HEALTHY)
                self.assert_stable_baseline()

    def test_a_shorter_signed_stable_history_blocks_publication(self):
        def shorten_stable_history(_node):
            with evidence.transaction(self.stable / "node" / "evidence.db", write=True) as conn:
                conn.execute("DELETE FROM receipt WHERE seq=(SELECT max(seq) FROM receipt)")

        with self.after_probe("fenced-canary", shorten_stable_history), \
                self.assertRaisesRegex(ValueError, "stable history changed"):
            policy_rollout.run(self.stable, HEALTHY)
        self.assert_stable_baseline()

    def test_source_size_limit_is_checked_before_the_rig_is_created(self):
        with patch.object(policy_rollout, "MAX_BODY", len(HEALTHY.encode()) - 1):
            self.assertIn("team policy exceeds", self.cli_failure(HEALTHY))
        self.assertFalse(self.stable.exists())

    def test_envelope_limit_includes_both_signatures(self):
        with patch.object(policy_rollout, "MAX_BODY", len(HEALTHY.encode()) + 1):
            self.assertIn("signed candidate exceeds", self.cli_failure(HEALTHY))
        with evidence.transaction(self.stable / "node" / "evidence.db") as conn:
            self.assertEqual(conn.execute("SELECT generation FROM active").fetchall(), [])

    def test_builtin_drill_verifies_the_expected_denials_before_publication(self):
        window = policy_rollout.ProbeNode.window
        for name, counts in (("healthy", {"allowed": 2, "denied": 0, "errors": 0}),
                             ("mixed", {"allowed": 0, "denied": 1, "errors": 1})):
            with self.subTest(name=name):
                self.stable = self.parent / name

                def sample(node, port, payload, stage):
                    observed = window(node, port, payload, stage)
                    return counts if stage == "candidate" else observed

                with patch.object(policy_rollout.ProbeNode, "window", sample):
                    self.assertIn("default deny drill", self.cli_failure())
                self.assert_stable_baseline()

    def test_failure_to_start_stable_reports_installed_generation_before_activation(self):
        start = policy_rollout.start_listener

        def start_unless_published(stack, command):
            root = Path(command[command.index("--state") + 1])
            if root == self.stable and "serve" in command and self.route(root)["generation"] == 2:
                raise OSError("fixture listener unavailable")
            return start(stack, command)

        with patch.object(policy_rollout, "start_listener", start_unless_published):
            output = self.cli_failure(HEALTHY)
        self.assertIn("stable restart envelope for generation 2 was installed", output)
        self.assertIn("fixture listener unavailable", output)
        self.assertEqual(self.route(self.stable)["generation"], 2)
        with evidence.transaction(self.stable / "node" / "evidence.db") as conn:
            self.assertEqual(conn.execute("SELECT generation FROM active").fetchone(), (1,))

    def test_changed_stable_envelope_after_activation_reports_publication(self):
        def change_encoding(node):
            append_route_whitespace(node.root)

        with self.after_probe("fenced-stable", change_encoding):
            output = self.cli_failure(HEALTHY)
        self.assertIn("stable restart envelope for generation 2 was installed", output)
        self.assertIn("stable did not receive the qualified envelope", output)
        with evidence.transaction(self.stable / "node" / "evidence.db") as conn:
            self.assertEqual(conn.execute("SELECT generation FROM active").fetchone(), (2,))

    def test_final_export_failure_reports_the_installed_recovery_generation(self):
        export = policy_rollout.ProbeNode.export

        def export_canary_only(node):
            if node.root == self.stable:
                raise OSError("fixture export unavailable")
            return export(node)

        with patch.object(policy_rollout.ProbeNode, "export", export_canary_only):
            output = self.cli_failure(DENY)
        self.assertIn("stable restart envelope for generation 3 was installed", output)
        self.assertIn("fixture export unavailable", output)
        self.assertEqual(self.route(self.stable)["generation"], 3)
        self.assertFalse((self.stable / "receipts.jsonl").exists())

    def run_with_closed_pipe(self, policy, stderr):
        source = self.parent / "policy.cedar"
        source.write_text(policy, encoding="utf-8")
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        with os.fdopen(write_fd, "wb") as closed_pipe:
            return subprocess.run(
                [sys.executable, "-m", "tests.policy_rollout", "--team-policy", str(source), str(self.stable)],
                cwd=Path(__file__).resolve().parents[1],
                stdout=closed_pipe, stderr=stderr, text=True, timeout=60,
            )

    def test_closed_output_pipe_reports_the_installed_rollback_and_exits_two(self):
        result = self.run_with_closed_pipe(DENY, subprocess.PIPE)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("stable restart envelope for generation 3 was installed", result.stderr)
        self.assertIn("Could not complete reporting", result.stderr)
        self.assertNotIn("Exception ignored", result.stderr)
        self.assertEqual(self.route(self.stable)["generation"], 3)

    def test_closed_combined_output_preserves_a_qualification_failure(self):
        result = self.run_with_closed_pipe("invalid Cedar", subprocess.STDOUT)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.stable.exists())

    def test_missing_standard_output_stops_before_provisioning(self):
        errors = io.StringIO()
        with patch.object(sys, "argv", ["rollout", str(self.stable)]), contextlib.redirect_stdout(None), \
                contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as failure:
            policy_rollout.main()
        self.assertEqual(failure.exception.code, 2)
        self.assertIn("standard output is unavailable", errors.getvalue())
        self.assertFalse(self.stable.exists())

    def test_wrong_fence_decision_blocks_publication(self):
        probe = policy_rollout.ProbeNode.probe

        def decide(node, port, payload, protocol, label):
            observed = probe(node, port, payload, protocol, label)
            return (200, "allow") if label == "fenced-canary" else observed

        with patch.object(policy_rollout.ProbeNode, "probe", decide), \
                self.assertRaisesRegex(ValueError, "fenced-canary returned an unexpected catalog decision"):
            policy_rollout.run(self.stable, HEALTHY)
        self.assert_stable_baseline()

    def test_shutdown_failure_reports_published_generation_before_export(self):
        start = policy_rollout.start_listener

        def start_with_cleanup(stack, command):
            port = start(stack, command)
            root = Path(command[command.index("--state") + 1])
            if root == self.stable and "serve" in command and self.route(root)["generation"] == 2:
                def fail_cleanup():
                    raise OSError("fixture cleanup unavailable")
                stack.callback(fail_cleanup)
            return port

        with patch.object(policy_rollout, "start_listener", start_with_cleanup):
            output = self.cli_failure(HEALTHY)
        self.assertIn("stable restart envelope for generation 2 was installed", output)
        self.assertIn("fixture cleanup unavailable", output)
        self.assertFalse((self.stable / "receipts.jsonl").exists())
