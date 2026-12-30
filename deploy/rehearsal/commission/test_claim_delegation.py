"""Exercise the installed delegation join with disposable leaf certificates and synthetic records."""

import hashlib
import json
from pathlib import Path
import ssl
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import DEFAULT, patch

import claim_delegation as evidence
import kind_read as commission


TXN = "del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001"
ISSUED = 1_798_568_799_000
ROOT_ID = "5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b0001"
CHILD_ID = "5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b0002"


def hashed(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def read_records():
    agent = commission.AGENT_IDENTITY
    processor = commission.PROCESSOR_IDENTITY
    service = commission.TOKEN_SERVICE_IDENTITY
    call = {"operation_id": "op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001", "request_digest": "aa" * 32}
    subject = {"actor": agent, "txn": TXN, "sub": commission.DOMAIN + "ns/finance/sa/scheduler"}
    mint = {**subject, "kind": "exchange", "hops_left": 2}

    def entry(kind, node, /, **statement):
        return {"kind": kind, "replicas": sorted(commission.WAL_IDENTITIES),
                "writer": {"workload": node, "key_id": "A" * 43},
                "statement": {"node": node, **statement}, "digest": hashed(str(statement))}

    return [
        entry("mint_record", service, **mint, **call, time=ISSUED + 1155, jti=CHILD_ID,
              audience="https://records.internal/mcp", scope=["records:read"]),
        entry("dispatch_outcome", processor, operation_id=call["operation_id"], outcome="committed",
              response_withheld=False),
        entry("mint_record", service, **mint, time=ISSUED + 321, jti=ROOT_ID,
              audience="https://refund-agent.internal/a2a", scope=["a2a:invoke"]),
        entry("dispatch_intent", processor, **subject, **call, target="https://records.internal/mcp",
              tool="get_record", backend="records-connector", high_impact=False, tool_pin=evidence.READ_PIN),
    ]


def line(data):
    return b"TATARUS_DELEGATION_V1 " + json.dumps(data, separators=(",", ":")).encode("ascii") + b"\n"


class Delegation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certificates = {}
        for role in ("agent", "envoy-client"):
            cls.certificates[role] = subprocess.check_output(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                 "-nodes", "-keyout", "/dev/null", "-subj", f"/CN={role}", "-days", "1"],
                stderr=subprocess.DEVNULL, timeout=15)

    def setUp(self):
        private = self.enterContext(TemporaryDirectory())
        self.fixture = Path(private) / "fixture"
        self.kube = ["kubectl", "--kubeconfig", str(Path(private) / "kubeconfig"), "--context",
                     "kind-tg-read-0123456789abcdef", "--namespace", commission.NAMESPACE,
                     "--request-timeout", "30s"]
        self.records = read_records()
        fingerprints = {}
        for role, pem in self.certificates.items():
            path = self.fixture / "identities" / role / "tls.crt"
            path.parent.mkdir(parents=True)
            # An intermediate must never be included in the leaf fingerprint.
            path.write_bytes(pem + self.certificates["agent"])
            der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
            fingerprints[role] = hashlib.sha256(der).hexdigest()
        self.parent = {"caller_key_sha256": fingerprints["agent"], "bound_key_sha256": fingerprints["agent"],
                       "jti_sha256": hashed(ROOT_ID), "issued_ms": ISSUED, "expires_ms": ISSUED + 60000}
        self.child = {"caller_key_sha256": fingerprints["envoy-client"], "bound_key_sha256": fingerprints["envoy-client"],
                      "jti_sha256": hashed(CHILD_ID), "issued_ms": ISSUED + 1000, "expires_ms": ISSUED + 60000,
                      "txn_sha256": hashed(TXN), "issuer": "https://tokens.dev.example",
                      "audience": "https://records.internal/mcp", "granted_scopes": ["records:read"],
                      "checks": {"extra_audience": "audience_mismatch", "wider_scope": "insufficient_scope",
                                 "later_expiry": "expired_or_invalid_window", "wrong_key": "sender_constraint_mismatch"}}
        self.command = self.enterContext(patch.object(commission, "bounded_output"))
        self.command.return_value = (0, b"private log detail\n" + line(self.child))
        self.issued = {"txn_sha256": hashed(TXN), "jti_sha256": hashed(CHILD_ID),
                       "checks": evidence.ISSUER_CONTROLS.copy()}
        self.command.side_effect = lambda args, *_: self.issuer_reply() if args[-2] == "tokend" else DEFAULT

    def issuer_reply(self):
        return 0, evidence.ISSUANCE + b" " + json.dumps(self.issued).encode() + b"\n"

    def test_issuer_requires_all_three_actual_expansions_for_the_same_token(self):
        original = self.issued
        for change in ({"txn_sha256": hashed("other")}, {"jti_sha256": hashed(ROOT_ID)}, {"extra": "private"},
                       {"checks": evidence.CONTROLS}, {"checks": {}},
                       {"checks": {**evidence.ISSUER_CONTROLS, "later_expiry": "expired_or_invalid_window"}}):
            self.issued = {**original, **change}
            self.refused()
        self.issued = original
        good = self.issuer_reply()[1]
        for reply in ((1, good), (0, good[:-1]), (0, good * 2), (0, b"")):
            with patch.object(self, "issuer_reply", return_value=reply):
                self.refused()

    def collect(self):
        return evidence.collect(self.kube, self.fixture, self.parent, self.records, TXN)

    def refused(self):
        with self.assertRaisesRegex(RuntimeError, "^commissioned delegation evidence refused$"):
            self.collect()

    def test_one_verified_read_emits_public_hop_and_explicit_refusal_counts(self):
        data = self.collect()
        self.command.assert_any_call(
            [*self.kube, "logs", "r1a-tokend-0", "-c", "tokend", "--tail=-1"], evidence.LOG_LIMIT, 30)
        self.command.assert_any_call(
            [*self.kube, "logs", "r1a-connector-0", "-c", "connector", "--tail=-1"], evidence.LOG_LIMIT, 30)
        self.assertEqual(data["root_scopes"], {"refund-agent": ["a2a:invoke"], "records-connector": ["records:read"]})
        self.assertEqual(data["checks"], {case: {"attempts": 1, "accepted": 0} for case in evidence.CONTROLS})
        (hop,) = data["hops"]
        self.assertEqual(hop["caller_key_sha256"], self.child["bound_key_sha256"])
        self.assertEqual(hop["parent_issued_ms"], ISSUED)
        self.assertEqual(hop["issued_ms"], ISSUED + 1000)
        self.assertEqual(hop["expires_ms"], ISSUED + 60000)
        self.assertEqual(hop["audiences"], ["records-connector"])
        self.assertEqual(hop["permitted_scopes"], ["records:read"])
        for private in (TXN, CHILD_ID, ROOT_ID, hashed(TXN), hashed(CHILD_ID), "private log detail", "spiffe://"):
            self.assertNotIn(private, json.dumps(data))

    def test_private_observations_replay_offline_without_keys_logs_or_raw_identifiers(self):
        source = {}
        measured = evidence.collect(self.kube, self.fixture, self.parent, self.records, TXN, source=source)
        self.assertEqual(source, {
            "schema": "tatarus.delegation-source.v1",
            "parent": self.parent, "child": self.child, "issued": self.issued,
            "agent_leaf_sha256": self.parent["caller_key_sha256"],
            "envoy_leaf_sha256": self.child["caller_key_sha256"],
        })
        raw = json.dumps(source)
        for private in (TXN, CHILD_ID, ROOT_ID, "private log detail", "CERTIFICATE", "spiffe://"):
            self.assertNotIn(private, raw)
        self.command.reset_mock()
        with patch.object(evidence, "_leaf", side_effect=AssertionError("offline")):
            replayed = evidence.replay(json.loads(raw), list(reversed(self.records)))
        self.command.assert_not_called()
        self.assertEqual(measured, replayed)
        self.parent.clear()
        measured["hops"][0]["granted_scopes"].append("records:write")
        self.assertEqual(source, json.loads(raw))

    def test_no_partial_source_on_failure_or_overwrite(self):
        source = {}
        for transaction, change in ((TXN[:-1] + "9", {}), (TXN, {"token": "private"}),
                                    (TXN, {"checks": {}})):
            self.command.return_value = (0, line(self.child | change))
            with self.assertRaisesRegex(RuntimeError, "^commissioned delegation evidence refused$"):
                evidence.collect(self.kube, self.fixture, self.parent, self.records, transaction, source=source)
            self.assertEqual(source, {})
        source["previous"] = True
        self.command.return_value = (0, line(self.child))
        with self.assertRaises(RuntimeError):
            evidence.collect(self.kube, self.fixture, self.parent, self.records, TXN, source=source)
        self.assertEqual(source, {"previous": True})

    def test_replay_rejects_mixed_or_malformed_sources_and_unrelated_records(self):
        source = {}
        evidence.collect(self.kube, self.fixture, self.parent, self.records, TXN, source=source)

        def reject(observed, records):
            with self.assertRaisesRegex(ValueError, "^commissioned delegation evidence refused$"):
                evidence.replay(observed, records)

        for field in source:
            reject({key: value for key, value in source.items() if key != field}, self.records)
        for change in (
            {"schema": "other"}, {"secret": "private"}, {"agent_leaf_sha256": hashed("other")},
            {"envoy_leaf_sha256": None}, {"parent": self.parent | {"token": "private"}},
            {"issued": self.issued | {"other": "private"}}, {"child": self.child | {"token": "private"}},
            {"parent": self.parent | {"jti_sha256": hashed(CHILD_ID)}},
            {"child": self.child | {"checks": {}}}, {"issued": self.issued | {"checks": {}}},
            {"issued": self.issued | {"jti_sha256": hashed(ROOT_ID)}},
            {"child": self.child | {"expires_ms": ISSUED + 61000}},
            {"agent_leaf_sha256": "private",
             "parent": self.parent | {"caller_key_sha256": "private", "bound_key_sha256": "private"}},
        ):
            with self.subTest(fields=list(change)):
                reject(source | change, self.records)
        other = read_records()
        for row in other:
            if "txn" in row["statement"]:
                row["statement"]["txn"] = TXN[:-1] + "9"
        reject(source, other)
        reject(source, self.records[:-1])
        reject(source, [*self.records[:3], self.records[0]])
        reject(source, [*self.records[:3], self.records[3] | {"digest": self.records[0]["digest"]}])

    def test_ambiguous_incomplete_malformed_or_oversize_logs_never_count(self):
        good = line(self.child)
        for status, raw in (
            (1, good), (False, good), (0, b""), (0, good[:-1]), (0, b"prefix" + good),
            (0, good + good), (0, good + b"TATARUS_DELEGATION_V1"), (0, b"bad\n" * 17000 + good),
            (0, good.replace(b"{", b'{"issuer":"private",', 1)),
            (0, good.replace(b"{", b"{" + b" " * 2048, 1)), (0, b"TATARUS_DELEGATION_V1 \xff\n"),
        ):
            with self.subTest(status=status, length=len(raw)):
                self.command.return_value = (status, raw)
                self.refused()
        self.command.side_effect = OSError("private detail")
        self.refused()

    def test_every_control_requires_its_own_exact_error(self):
        for key in evidence.CONTROLS:
            controls = self.child["checks"].copy()
            controls.pop(key)
            for value in (controls, controls | {key: "unavailable"}, controls | {key: False}):
                with self.subTest(key=key):
                    self.command.return_value = (0, line(self.child | {"checks": value}))
                    self.refused()

    def test_no_substitution_of_child_identity_audience_or_lifetime(self):
        for change in (
            {"issuer": "https://other.example"}, {"audience": "https://refund-agent.internal/a2a"},
            {"granted_scopes": ["records:read", "records:write"]}, {"txn_sha256": hashed("different")},
            {"jti_sha256": hashed(ROOT_ID)}, {"issued_ms": True}, {"issued_ms": ISSUED},
            {"expires_ms": ISSUED + 61000}, {"expires_ms": ISSUED + 59999},
            {"expires_ms": ISSUED + 1000}, {"bound_key_sha256": "a" * 64},
            {"caller_key_sha256": "a" * 64, "bound_key_sha256": "a" * 64}, {"token": "secret"},
        ):
            with self.subTest(fields=list(change)):
                self.command.return_value = (0, line(self.child | change))
                self.refused()

    def test_parent_must_match_signed_root_mint_and_independent_leaf(self):
        valid = self.parent
        for change in (
            {"jti_sha256": hashed(CHILD_ID)}, {"issued_ms": ISSUED + 1}, {"issued_ms": ISSUED - 1000},
            {"expires_ms": ISSUED + 59000}, {"expires_ms": ISSUED + 61000}, {"expires_ms": True},
            {"caller_key_sha256": self.child["caller_key_sha256"], "bound_key_sha256": self.child["caller_key_sha256"]},
            {"bound_key_sha256": "b" * 64}, {"unknown": "private"},
        ):
            with self.subTest(fields=list(change)):
                self.parent = valid | change
                self.refused()
        self.parent = valid
        self.parent.pop("issued_ms")
        self.refused()

    def test_only_the_matching_commissioned_read_and_all_three_replicas_count(self):
        for index, change in (
            (0, {"scope": ["records:write"]}), (0, {"txn": TXN[:-1] + "9"}),
            (0, {"request_digest": "bb" * 32}), (0, {"jti": ROOT_ID}),
            (1, {"outcome": "unknown"}), (2, {"scope": []}), (2, {"time": ISSUED + 1000}),
            (3, {"backend": "other"}), (3, {"tool": "annotate_record"}),
            (3, {"tool_pin": "ff" * 32}), (3, {"high_impact": True}),
        ):
            with self.subTest(index=index, fields=list(change)):
                self.records = read_records()
                self.records[index]["statement"].update(change)
                self.refused()
        self.records = read_records()
        self.records[0]["replicas"].pop()
        self.refused()
        self.records = read_records() + [read_records()[0]]
        self.refused()

    def test_other_context_or_namespace_never_queries_the_connector(self):
        original = self.kube
        for index, value in ((2, "/other/cluster"), (4, "production"), (6, "default")):
            self.kube = original.copy()
            self.kube[index] = value
            self.refused()
        self.command.assert_not_called()

    def test_oversize_malformed_and_linked_leaf_are_refused(self):
        path = self.fixture / "identities" / "envoy-client" / "tls.crt"
        for bad in (b"x" * (evidence.CERT_LIMIT + 1), b"not a certificate", self.certificates["agent"]):
            path.write_bytes(bad)
            self.refused()
        path.write_bytes(self.certificates["envoy-client"])
        target = path.with_suffix(".copy")
        path.rename(target)
        path.symlink_to(target)
        self.refused()
