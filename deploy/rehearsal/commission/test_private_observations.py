"""Replay synthetic policy and delegation sources against one four-record WAL export."""

import subprocess
import unittest

import claim_delegation as delegation
import claim_private as private
import kind_read as commission
from test_claim_delegation import CHILD_ID, ISSUED, ROOT_ID, TXN, hashed, read_records


def observations(commit, roots, access, floor):
    """Minimal retained files and public review fields for one successful read."""
    heads = {identity: {"replica": identity, "access_digest": access, "access_version": 1,
                        "conflicts_refused": 0, "dropped_bytes_at_open": 0, "last_position": 4}
             for identity in commission.WAL_IDENTITIES}
    listing = {"at": ISSUED + 2222, "custody": commission.ROOT_CUSTODY, "deployment": commission.WAL_DEPLOYMENT,
               "heads": heads, "profile": commission.EXPORT_PROFILE, "schema": commission.EXPORT_SCHEMA,
               "trust_roots_sha256": roots, "verified": read_records(), "unverified": []}
    raw = private.encode(listing).removesuffix(b"\n")  # WAL canonical JSON has no trailing newline.
    audit = {"refusal": None, "exit_code": 0, "read_operation_found": True, "replicas": 3, "unverified": 0,
             "records": {"dispatch_intent": 1, "dispatch_outcome": 1, "mint_record": 2},
             "records_sha256": private.digest(raw)}
    policy = {"floor_sha256": floor, "processors": 1, "version": 1, "verified_distinct_signers": 2}
    sources = private.Sources()
    sources.record_policy({"installed_policy": policy}, {
        "root_status": 200, "gateway_status": 200, "record_id_matched": True, "record_content_matched": True,
        "txn": TXN, "classified_annotation_refused": True, "evaluation_error_refused": True,
    })
    agent, envoy = hashed("agent"), hashed("envoy-client")
    source = {
        "schema": delegation.SOURCE_SCHEMA, "agent_leaf_sha256": agent, "envoy_leaf_sha256": envoy,
        "parent": {"caller_key_sha256": agent, "bound_key_sha256": agent, "jti_sha256": hashed(ROOT_ID),
                   "issued_ms": ISSUED, "expires_ms": ISSUED + 60000},
        "child": {"caller_key_sha256": envoy, "bound_key_sha256": envoy, "jti_sha256": hashed(CHILD_ID),
                  "issued_ms": ISSUED + 1000, "expires_ms": ISSUED + 60000, "txn_sha256": hashed(TXN),
                  "issuer": delegation.ISSUER, "audience": delegation.AUDIENCE, "granted_scopes": ["records:read"],
                  "checks": delegation.CONTROLS},
        "issued": {"txn_sha256": hashed(TXN), "jti_sha256": hashed(CHILD_ID), "checks": delegation.ISSUER_CONTROLS},
    }
    files = {"values.json": private.encode({"walAccess": {"sha256": access}, "trustRootsSha256": roots}),
             "records.json": raw, "policy-controls.json": private.encode(sources.policy),
             "delegation.json": private.encode(source)}
    return files, {"candidate": {"commit": commit}, "audit_export": audit}


class PrivateObservations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        cls.floor = private.checker.floor_sha256_for_commit(cls.commit)

    def setUp(self):
        self.files, self.review = observations(self.commit, hashed("roots"), hashed("access"), self.floor)

    def test_replay_emits_both_captures_without_private_identifiers(self):
        policy, exchange = private._observations(self.files, self.review)
        self.assertEqual(policy, {"floor_sha256": self.floor, "checks": {
            "permitted": {"attempts": 1, "accepted": 1},
            "floor_denial": {"attempts": 1, "accepted": 0},
            "evaluation_error": {"attempts": 1, "accepted": 0},
        }})
        self.assertEqual(exchange["checks"], {case: {"attempts": 1, "accepted": 0} for case in delegation.CONTROLS})
        hop, = exchange["hops"]
        self.assertEqual(hop["bound_key_sha256"], hashed("envoy-client"))
        self.assertEqual(hop["granted_scopes"], ["records:read"])
        for identifier in (TXN, ROOT_ID, CHILD_ID, hashed(TXN), hashed(ROOT_ID), hashed(CHILD_ID), "spiffe://"):
            self.assertNotIn(identifier.encode(), private.encode([policy, exchange]))

    def test_requires_complete_consistent_policy_controls_for_the_audited_transaction(self):
        name = "policy-controls.json"
        controls = private.parse(self.files[name])
        read, installed = controls["read"], controls["installed_policy"]
        for change in ({"txn": TXN}, {"transaction_sha256": hashed("other")},
                       {"classified_annotation_refused": 1}, {"evaluation_error_refused": False},
                       {"read": {**read, "record_content_matched": False}}, {"read": {**read, "extra": True}},
                       {"read": {**read, "reason": "policy_denied"}}, {"read": {**read, "stage": "gate5"}},
                       {"installed_policy": {**installed, "floor_sha256": hashed("other")}},
                       {"installed_policy": {**installed, "version": True}}):
            with self.subTest(change=change), self.assertRaises((ValueError, RuntimeError)):
                private._observations({**self.files, name: private.encode(controls | change)}, self.review)

    def test_review_must_match_the_full_audit_and_its_typed_counts(self):
        for change in ({"records_sha256": hashed("other")}, {"exit_code": False}, {"replicas": 2}):
            review = {**self.review, "audit_export": self.review["audit_export"] | change}
            with self.subTest(change=change), self.assertRaises(ValueError):
                private._observations(self.files, review)

    def test_rechecks_wal_even_when_the_public_digest_matches(self):
        for mismatch in ("roots", "access", "outcome"):
            listing = private.parse(self.files["records.json"])
            if mismatch == "roots":
                listing["trust_roots_sha256"] = hashed("other")
            elif mismatch == "access":
                listing["heads"][commission.WAL_IDENTITIES[0]]["access_digest"] = hashed("other")
            else:
                outcome, = (row for row in listing["verified"] if row["kind"] == "dispatch_outcome")
                outcome["statement"]["response_withheld"] = True
            raw = private.encode(listing).removesuffix(b"\n")
            self.review["audit_export"]["records_sha256"] = private.digest(raw)
            with self.subTest(mismatch=mismatch), self.assertRaises(commission.ExportRefused):
                private._observations({**self.files, "records.json": raw}, self.review)

    def test_valid_policy_cannot_substitute_for_the_audited_exchange(self):
        source = private.parse(self.files["delegation.json"])
        for actor in ("child", "issued"):
            source[actor]["txn_sha256"] = hashed("other")
        with self.assertRaisesRegex(ValueError, delegation.REFUSED):
            private._observations({**self.files, "delegation.json": private.encode(source)}, self.review)
