"""The publication rehearsal must not accept unrelated logs or policy errors."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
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


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def material():
    """Synthetic byte bindings only. No key or signature verification is simulated."""
    def envelope(payload, names):
        return encode({"payloadType": "application/vnd.tatarusgate.policy-bundle.v1+json", "payload": payload,
                       "signatures": [{"keyid": name, "sig": "test"} for name in names]})

    current = envelope("djE=", ["old1", "old2"])
    proposal = envelope("djI=", ["one"])
    successor = envelope("djI=", ["one", "two"])
    roots = encode({"custody": "evaluation", "trust_domain": "drill.example"})
    corpus = json.loads(marker().split(b" ", 1)[1])
    del corpus["txn_sha256"]
    refusals = {case: {"candidate_sha256": str(i) * 64, "rule": "rule", "refused_by": reason,
                       "description": "private witness", "previous": "deny", "candidate": "allow"}
                for i, (case, reason) in enumerate(publication.REASONS.items(), 1)}
    report = {"version": 2, "floor_sha256": "ab" * 32, "current_sha256": digest(current),
              "corpus_sha256": digest(encode(corpus)), "envelope_sha256": digest(successor), "refusals": refusals,
              "signers": ["person:7f3a9c04", "person:7f3a9c05"], "release_authorized": False}
    source = {"publication-predecessor.dsse": current, "publication-trust-roots.json": roots,
              "publication-corpus.json": encode(corpus), "publication-proposal.dsse": proposal,
              "publication-successor.dsse": successor, "publication-review.json": encode(report) + b"\n"}
    public = {"claim": "RC-8", "scope": "rehearsal", "custody": "same-host", "corpus": corpus,
              "proposal_sha256": digest(proposal), "review": publication.public_review(report),
              "accepted": False, "release_authorized": False}
    return source, public, digest(roots)


class Publication(unittest.TestCase):
    def test_offline_review_requires_the_exact_rehearsal_and_all_witnesses(self):
        source, public, pin = material()
        self.assertCountEqual(publication.PRIVATE_FILES, source)
        with patch.object(publication.commission, "bounded_output") as execute:
            publication.check_material(source, public, pin)
            for key in source:
                with self.subTest(key=key), self.assertRaises(ValueError):
                    publication.check_material({k: v for k, v in source.items() if k != key}, public, pin)
                with self.subTest(changed=key), self.assertRaises(ValueError):
                    publication.check_material({**source, key: source[key] + b"!"}, public, pin)
            for change in ({"custody": "independent"}, {"scope": "measured"}, {"accepted": 0},
                           {"accepted": True}, {"release_authorized": True}, {"proposal_sha256": "cd" * 32},
                           {"review": {**public["review"], "release_authorized": 0}},
                           {"corpus": {**public["corpus"], "txn": "private"}}):
                with self.subTest(changed=next(iter(change))), self.assertRaises(ValueError):
                    publication.check_material(source, {**public, **change}, pin)
            with self.assertRaises(ValueError):
                publication.check_material(source, public, "00" * 32)
            for change in ({"publication-keys": b"private"},
                           {"publication-review.json": source["publication-review.json"].replace(b"witness", b"other")},
                           {"publication-review.json": b'{"version":2,' + source["publication-review.json"][1:]},
                           {"publication-review.json": b" " * (publication.SUMMARY_LIMIT + 1)}):
                with self.assertRaisesRegex(ValueError, "^invalid retained publication material$"):
                    publication.check_material({**source, **change}, public, pin)
            for old, new in ((b"one", b"other"), (b"djI=", b"djM=")):
                proposal = source["publication-proposal.dsse"].replace(old, new)
                with self.subTest(replaced=old), self.assertRaises(ValueError):
                    publication.check_material({**source, "publication-proposal.dsse": proposal},
                                               {**public, "proposal_sha256": digest(proposal)}, pin)
            replay = source["publication-successor.dsse"]
            review = {**json.loads(source["publication-review.json"]), "current_sha256": digest(replay)}
            with self.assertRaises(ValueError):
                publication.check_material(
                    {**source, "publication-predecessor.dsse": replay, "publication-review.json": encode(review)},
                    {**public, "review": publication.public_review(review)}, pin)
            execute.assert_not_called()

    def test_capture_is_opt_in_and_only_copies_public_inputs_envelopes_and_verified_results(self):
        expected, public, pin = material()
        root = Path(self.enterContext(TemporaryDirectory()))
        fixture = root / "fixture"
        config = fixture / "inputs/configs/processor"
        config.mkdir(parents=True)
        (config / "trust-roots.json").write_bytes(expected["publication-trust-roots.json"])
        (config / "policy-bundle.json").write_bytes(expected["publication-predecessor.dsse"])
        (fixture / "publication-keys").mkdir()
        (fixture / "publication-keys/first").write_bytes(b"private signing material")
        (config / "ignored").write_bytes(b"private input")
        (root / "bin").mkdir()
        (root / "bin/tatarusctl").write_bytes(b"test binary")
        deployment = SimpleNamespace(publication_check=True, programs={"tatarusctl": digest(b"test binary")})
        receipt = {"trust_roots_sha256": pin, "installed_policy": {"floor_sha256": public["review"]["floor_sha256"]}}
        inputs = (None, fixture, root, deployment, receipt, "private transaction", public["review"]["current_sha256"])

        def command(args, limit, timeout):
            if "review" in args:
                self.assertNotIn("--signer-key", args)
                return 0, expected["publication-review.json"]
            proposal = "propose" in args
            output = args[args.index("--output") + 1]
            output.write_bytes(expected["publication-proposal.dsse" if proposal else "publication-successor.dsse"])
            report = json.loads(expected["publication-review.json"])
            if proposal:
                report.update(signers=report["signers"][:1], envelope_sha256=digest(output.read_bytes()))
            return 0, encode(report)

        transaction_pin = digest(b"private transaction")
        with patch.object(publication, "recording", return_value=(public["corpus"], transaction_pin)), \
                patch.object(publication.commission, "bounded_output", side_effect=command) as cli:
            self.assertEqual(publication.rehearse(*inputs), public)
            retained = {}
            self.assertEqual(publication.rehearse(*inputs, source=retained), public)
            self.assertEqual(cli.call_count, 6)
            expected["publication-recording.json"] = encode({**public["corpus"], "txn_sha256": transaction_pin})
            self.assertEqual(retained, expected)
            self.assertNotIn("private witness", json.dumps(public))
            with self.assertRaises(RuntimeError):
                publication.rehearse(*inputs, source=retained)
            self.assertEqual(retained, expected)
            (config / "trust-roots.json").write_bytes(b"changed")
            empty = {}
            with self.assertRaisesRegex(RuntimeError, "^recorded floor publication rehearsal failed$"):
                publication.rehearse(*inputs, source=empty)
            self.assertEqual(empty, {})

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
            data, pin = publication.recording(kube, fixture, "tx")
            self.assertEqual(pin, digest(b"tx"))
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
