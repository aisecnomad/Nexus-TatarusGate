"""The publication rehearsal must not accept unrelated logs or policy errors."""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import claim_publication as publication
import read_smoke


def marker(**changes):
    data = {"txn_sha256": hashlib.sha256(b"tx").hexdigest(),
            "get_record": {"input_sha256": "ab" * 32, "decision": "allow"},
            "annotate_record": {"input_sha256": "cd" * 32, "decision": "deny"}}
    return publication.MARKER + b" " + json.dumps({**data, **changes}).encode() + b"\n"


class Publication(unittest.TestCase):
    def test_no_listing_or_policy_error_is_a_control(self):
        args = SimpleNamespace(gateway_host="gateway", gateway_port=8443)
        reply = {"jsonrpc": "2.0", "id": 4, "result": {"tools": [{"name": "get_record"}]}}
        with patch.object(read_smoke, "request", return_value=(200, reply)) as call:
            read_smoke.record_listing(args, "agent", {})
            self.assertEqual(call.call_args.args[-2]["method"], "tools/list")
            for status, data in ((403, reply), (200, {**reply, "id": 3}),
                                 (200, {**reply, "result": {"tools": []}}),
                                 (200, {**reply, "result": {"tools": [{"name": "annotate_record"}]}}),
                                 (200, {**reply, "result": {**reply["result"], "nextCursor": "more"}})):
                call.return_value = status, data
                with self.assertRaises(SystemExit):
                    read_smoke.record_listing(args, "agent", {})

    def test_both_observations_belong_to_one_complete_log_and_one_audited_transaction(self):
        kube = ["kubectl", "--kubeconfig", "/private/kubeconfig", "--context", "kind-tg-read-0000000000000000",
                "--namespace", "commissioned-read", "--request-timeout", "30s"]
        fixture = Path("/private/fixture")
        with patch.object(publication.commission, "bounded_output", return_value=(0, marker())) as call:
            data = publication.recording(kube, fixture, "tx")
            self.assertEqual(data.keys(), {"get_record", "annotate_record"})
            for bad in (marker(txn_sha256="ab" * 32), marker() + marker(), marker()[:-1], marker(token="secret"),
                        marker(annotate_record={"decision": "error", "input_sha256": "ab" * 32}),
                        marker(get_record={"decision": "allow", "input_sha256": "bad"}),
                        marker().replace(b'"decision": "deny"', b'"decision":"deny","decision":"deny"'),
                        b" " * publication.LOG_LIMIT + marker()):
                call.return_value = 0, bad
                with self.assertRaisesRegex(RuntimeError, "^recorded floor publication rehearsal failed$"):
                    publication.rehearse(kube, fixture, None, None, {}, "tx", "ff" * 32)

    def test_verify_requires_distinct_signers_exact_refusal_reasons_and_pins(self):
        pins = ["01" * 32, "02" * 32, "03" * 32, "04" * 32]
        signers = ["one", "two"]
        reasons = {case: {"candidate_sha256": str(i) * 64, "rule": "rule", "refused_by": reason,
                          "description": "description", "previous": "deny", "candidate": "allow"}
                   for i, (case, reason) in enumerate(publication.REASONS.items(), 1)}
        data = {"version": 2, "floor_sha256": pins[0], "current_sha256": pins[1],
                "corpus_sha256": pins[2], "envelope_sha256": pins[3], "refusals": reasons,
                "signers": signers, "release_authorized": False}
        publication.verify_result(data, *pins, signers)
        public = publication.public_review(data)
        self.assertNotIn("description", json.dumps(public))
        for key, result in public["refusals"].items():
            self.assertEqual(result.keys(), {"candidate_sha256", "refused_by", "witness_sha256"})
            self.assertEqual(result["refused_by"], publication.REASONS[key])
            self.assertEqual(len(result["witness_sha256"]), 64)
        for bad in ({"signers": {"one": None, "two": None}}, {"signers": ["one", "one"]}, {"version": 3}, {"release_authorized": True},
                    {"refusals": {**reasons, "weaker_probe": reasons["weaker_corpus"]}},
                    {"refusals": {}}, {"corpus_sha256": pins[3]}, {"current_sha256": pins[2]}):
            with self.assertRaises(ValueError):
                publication.verify_result({**data, **bad}, *pins, signers)
