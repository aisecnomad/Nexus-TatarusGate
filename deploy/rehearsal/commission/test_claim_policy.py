"""Policy and token controls require positive evidence, including when the run fails."""

import base64
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import claim_policy as review
import read_smoke as smoke


class InstalledControls(unittest.TestCase):
    def test_only_the_requested_policy_refusal_counts(self):
        args = SimpleNamespace(gateway_host="gateway", gateway_port=8443, record="sample-1")
        headers = {"authorization": "opaque"}
        data = {"stage": "gate5", "reason": "policy_denied"}
        error = {"code": -32080, "message": "refused", "data": data}
        reply = {"jsonrpc": "2.0", "id": 3, "error": error}
        with patch.object(smoke, "request", return_value=(403, reply)) as call:
            smoke.check_classified_annotation(args, "agent", headers)
            self.assertIs(call.call_args.args[-1], headers)
            self.assertEqual(call.call_args.args[-2]["params"]["name"], "annotate_record")
            for status, body in ((500, reply), (403, {**reply, "id": 1}), (403, {**reply, "result": {}}),
                                 (403, {**reply, "error": {**error, "data": {**data, "stage": "gate4"}}}),
                                 (403, {**reply, "error": {**error, "data": {**data, "reason": "policy_error"}}})):
                call.return_value = status, body
                with self.assertRaises(SystemExit):
                    smoke.check_classified_annotation(args, "agent", headers)

    def test_parent_window_is_bound_to_the_actual_agent_and_contains_no_bearer(self):
        sender = bytes(range(32))
        jti = "ee1af8aa-6d17-4b91-a73e-1a629afac9ad"
        claims = {"iss": "https://tokens.dev.example", "aud": "https://refund-agent.internal/a2a",
                  "iat": 500, "exp": 560, "jti": jti, "txn": "tx", "pod_uid": "pod",
                  "cnf": {"x5t#S256": base64.urlsafe_b64encode(sender)[:-1].decode("ascii")},
                  "hops_left": 2, "scope": "a2a:invoke"}

        def extract(raw):
            payload = base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")
            return smoke.verified_parent("header." + payload + ".signature", "tx", "pod", sender.hex())

        self.assertEqual(extract(json.dumps(claims)), {
            "issued_ms": 500000, "expires_ms": 560000, "jti_sha256": hashlib.sha256(jti.encode()).hexdigest(),
            "caller_key_sha256": sender.hex(), "bound_key_sha256": sender.hex()})
        for change in ({"exp": 561}, {"iat": True}, {"exp": 500}, {"txn": "other"}, {"pod_uid": "other"},
                       {"cnf": {"x5t#S256": "A" * 43}}, {"aud": ["extra"]}, {"scope": "records:write"},
                       {"approval": "unrelated"}, {"act": None}, {"hops_left": 1}):
            with self.assertRaises(SystemExit):
                extract(json.dumps({**claims, **change}))
        with self.assertRaises(SystemExit):
            extract('{"exp":560,' + json.dumps(claims)[1:])

    def test_positive_read_and_one_complete_audited_operation_are_mandatory(self):
        audit = {"refusal": None, "exit_code": 0, "replicas": 3, "unverified": 0,
                 "records": review.commission.READ_RECORDS, "read_operation_found": True, "records_sha256": "ab" * 32}
        read = {"root_status": 200, "gateway_status": 200, "record_id_matched": True, "record_content_matched": True}
        policy = {"verified_distinct_signers": 2, "floor_sha256": "23" * 32}
        receipt = {"success": True, "release_authorized": False, "read": read, "audit_export": audit,
                   "evaluation_error_refused": True, "installed_policy": policy}
        response = {"classified_annotation_refused": True, "evaluation_error_refused": True}
        data = review.policy_observations(receipt, response)
        for name in ("permitted", "floor_denial", "evaluation_error"):
            self.assertEqual(data["checks"][name], {"attempts": 1, "accepted": int(name == "permitted")})
        for change in ({"success": False}, {"evaluation_error_refused": False}, {"release_authorized": True},
                       {"installed_policy": {**policy, "verified_distinct_signers": 1}},
                       {"read": {**read, "record_content_matched": False}},
                       {"audit_export": {**audit, "unverified": 1}}, {"audit_export": {**audit, "replicas": 2}}):
            with self.assertRaises(RuntimeError):
                review.policy_observations({**receipt, **change}, response)
        for key in response:
            with self.assertRaises(RuntimeError):
                review.policy_observations(receipt, {key: True})

    def test_conformance_refuses_missing_or_duplicated_result(self):
        cases = [f"test {name} ... ok" for name in review.CONFORMANCE]
        for lines in (cases[:-1], cases + cases[:1], cases):
            with patch.object(review.commission, "output", return_value="\n".join(lines).encode()):
                if lines == cases:
                    self.assertEqual(review.conformance("sha", "image")["passed"], list(review.CONFORMANCE))
                else:
                    with self.assertRaises(RuntimeError):
                        review.conformance("sha", "image")

    def test_changed_installation_or_missing_checks_cannot_publish(self):
        sha = "a" * 40
        env = {"GITHUB_SHA": sha, "GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "1",
               "GITHUB_REPOSITORY": "aisecnomad/Nexus-TatarusGate"}
        with patch.dict(os.environ, env), patch.object(review.platform, "machine", return_value="x86_64"), \
                patch.object(review.sys, "platform", "linux"), patch.object(review, "conformance", return_value={}):
            with self.assertRaises(RuntimeError):
                review.run_url("b" * 40)
            instance = review.InstalledReview(None, sha, "image", "chart", "distribution")
        instance.records = []
        instance.before, instance.deployment = {"original": True}, "pin"
        with patch.object(review.claim_installation, "snapshot", return_value=({}, "pin")):
            with self.assertRaisesRegex(RuntimeError, "changed"):
                instance.finish([], None, {}, {})
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "output.json"
            for claims in ([], ["RC-2"], ["RC-3", "RC-2"]):
                instance.reports = [{"claim": c} for c in claims]
                with self.assertRaises(RuntimeError):
                    instance.publish(path)
            self.assertFalse(path.exists())
