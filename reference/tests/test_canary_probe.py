"""A canary must authenticate the individual records used to qualify a catalog read."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tatarusgate import evidence, lab
from tatarusgate.canary import ProbeNode
from tatarusgate.identity import ACTOR, is_canonical_txn
from tatarusgate.protocol import CATALOG, TOOL, admission_pin, digest, parse
from tatarusgate.symbiote import envelope

PAYLOAD = {"generation": 2, "pin": admission_pin(TOOL)}
REVIEWERS = ["1" * 64, "2" * 64]
MINT_LIST = {"method": "tools/list", "status": 200, "reason": "token_mint"}
MINT_CALL = {"method": "tools/call", "status": 200, "reason": "token_mint"}
ALLOW = {"method": "tools/call", "status": 200, "reason": "allow"}
DENY = {"method": "tools/call", "status": 403, "reason": "team_deny"}
ADMISSION = (MINT_LIST, MINT_CALL, ALLOW)


class SignedProbe(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519PrivateKey.generate()

    def fresh_node(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "node").mkdir()
        (root / "audit.pub").write_bytes(lab.pub(self.signer))
        evidence.initialize(root / "node" / "evidence.db")
        return ProbeNode(root, None, REVIEWERS)

    def probe(self, node, rows=ADMISSION, *, status=200, body=None, receipt=None,
              event_change=None, wire_change=None, position=-1, protocol="MCP", payload=PAYLOAD):
        # Use the real receipt writer, signer and verifier. Only the transport and
        # the supplied fixture fields vary. The local record and wire projection
        # must each match the request, even when the other matches perfectly.
        def post(client, port, txn, request):
            request_id = parse(request)["id"]
            self.assertTrue(is_canonical_txn(txn))
            self.assertTrue(request_id.startswith("qualification-"))
            self.assertNotIn(txn, request_id)
            binding = {"txn": txn, "actor": ACTOR, "sub": lab.SUBJECT, "route_generation": payload["generation"],
                       "policy": digest(payload), "pin": payload["pin"], "route_reviewers": REVIEWERS}
            head = evidence.GENESIS
            changed_index = len(rows) - 1 if position == -1 else position
            with evidence.transaction(node.db, write=True) as conn:
                for index, row in enumerate(rows):
                    expected = binding | row
                    if index == changed_index:
                        wire_event = expected | (wire_change or {})

                        def project(_record, sequence, previous, signer):
                            return envelope(wire_event, sequence, previous, signer)

                        with patch.object(evidence, "envelope", project):
                            head = evidence.append(conn, self.signer, expected | (event_change or {}))
                    else:
                        head = evidence.append(conn, self.signer, expected)
            if status == 200:
                expected_body = {"jsonrpc": "2.0", "id": request_id,
                                 "result": {"content": [{"type": "text", "text": CATALOG[protocol]}]}}
            else:
                expected_body = {"error": rows[-1]["reason"]}
            return status, expected_body if body is None else body, head if receipt is None else receipt

        def issue(client, txn):
            return txn

        with patch.object(lab, "issue", issue), patch.object(lab, "post", post):
            return node.probe(0, payload, protocol, "qualification")

    def refuses(self, message, rows=ADMISSION, **changes):
        node = self.fresh_node()
        with self.assertRaisesRegex(ValueError, message):
            self.probe(node, rows, **changes)
        self.assertEqual((node.count, node.head), (0, evidence.GENESIS))

    def test_complete_signed_probe_exports_the_observed_chain(self):
        node = self.fresh_node()
        self.assertEqual(self.probe(node, protocol="A2A"), (200, "allow"))
        self.assertEqual(node.count, 3)
        self.assertEqual(node.export(), {"count": 3, "head": node.head})
        with evidence.transaction(node.db) as conn:
            rows = conn.execute("SELECT wire FROM receipt ORDER BY seq").fetchall()
        self.assertEqual((node.root / "receipts.jsonl").read_bytes(), b"".join(row[0] + b"\n" for row in rows))

    def test_response_matches_receipt_head_status_and_catalog_value(self):
        self.refuses("different receipt", receipt=evidence.GENESIS)
        self.refuses("response or mint sequence", status=403)
        self.refuses("catalog response differs", body={"jsonrpc": "2.0", "result": {"content": []}})
        wrong_id = {"jsonrpc": "2.0", "id": "qualification-other",
                    "result": {"content": [{"type": "text", "text": CATALOG["MCP"]}]}}
        self.refuses("catalog response differs", body=wrong_id)
        self.refuses("catalog response differs", (DENY,), status=403, body={"error": "another_refusal"})

    def test_receipt_count_is_bounded(self):
        self.refuses("missing or unexpected", ())
        self.refuses("missing or unexpected", (MINT_LIST, *ADMISSION))

    def test_admission_requires_both_mints_in_order_and_the_final_allowed_call(self):
        for rows, message in (
                ((ALLOW,), "incomplete signed catalog admission"),
                ((MINT_LIST, ALLOW), "incomplete signed catalog admission"),
                ((MINT_CALL, MINT_LIST, ALLOW), "response or mint sequence"),
                ((MINT_LIST, MINT_CALL | {"status": 503}, ALLOW), "response or mint sequence"),
                ((MINT_LIST, MINT_CALL, ALLOW | {"reason": "unexpected"}), "incomplete signed catalog admission"),
                ((MINT_LIST, MINT_CALL, ALLOW | {"method": "tools/list"}), "incomplete signed catalog admission")):
            with self.subTest(rows=rows):
                self.refuses(message, rows)

    def test_refusal_requires_a_failure_status_and_a_matching_call(self):
        for status in (399, 600):
            with self.subTest(status=status):
                self.refuses("invalid signed catalog refusal", (DENY | {"status": status},), status=status)
        for reason in ("allow", "token_mint", "", None, 7):
            with self.subTest(reason=reason):
                self.refuses("invalid signed catalog refusal", (DENY | {"reason": reason},), status=403)
        self.refuses("refusal does not identify", (DENY | {"method": "tools/list"},), status=403)
        self.refuses("refusal does not identify", ({"status": 403, "reason": "team_deny"},), status=403)

    def test_pre_request_refusals_can_omit_the_method_only_before_any_mint(self):
        for reason, status in (("stale_configuration", 503), ("revoked_or_expired", 401)):
            with self.subTest(reason=reason):
                refusal = {"status": status, "reason": reason}
                self.assertEqual(self.probe(self.fresh_node(), (refusal,), status=status), (status, reason))
                self.refuses("refusal does not identify", (MINT_LIST, refusal), status=status)
                self.refuses("refusal does not identify", (refusal | {"status": 403},), status=403)
        self.assertEqual(self.probe(self.fresh_node(), (MINT_LIST, DENY), status=403), (403, "team_deny"))

    def test_each_local_record_binds_the_request_identity_and_route(self):
        changes = {"txn": "del-00000000-0000-4000-8000-000000000000",
                   "actor": "spiffe://fixture/other", "sub": "usr_1111111111111111",
                   "pin": "sha256:" + "0" * 64, "route_generation": 3,
                   "policy": "0" * 64, "route_reviewers": REVIEWERS[:1]}
        for field, value in changes.items():
            for position in range(len(ADMISSION)):
                with self.subTest(field=field, position=position):
                    self.refuses("does not identify this probe", event_change={field: value}, position=position)

    def test_each_signed_wire_projection_binds_the_snapshot_independently(self):
        for field, value in (("route_generation", 3), ("policy", "0" * 64), ("route_reviewers", REVIEWERS[:1])):
            for position in range(len(ADMISSION)):
                with self.subTest(field=field, position=position):
                    self.refuses("does not identify this probe", wire_change={field: value}, position=position)

    def test_generation_one_requires_a_json_integer_in_both_signed_records(self):
        baseline = PAYLOAD | {"generation": 1}
        for field in ("event_change", "wire_change"):
            with self.subTest(field=field):
                self.refuses("does not identify this probe", payload=baseline, **{field: {"route_generation": True}})

    def test_existing_chain_cannot_start_a_new_qualification(self):
        node = self.fresh_node()
        self.probe(node)
        with self.assertRaisesRegex(ValueError, "requires a fresh node"):
            ProbeNode(node.root, None, REVIEWERS)

    def test_export_requires_the_same_count_and_terminal_hash(self):
        for mismatch in ("count", "head"):
            with self.subTest(mismatch=mismatch):
                node = self.fresh_node()
                self.probe(node)
                if mismatch == "count":
                    node.count -= 1
                    pattern = "exported chain differs"
                else:
                    node.head = evidence.GENESIS
                    pattern = "receipt head differs from the expected head"
                with self.assertRaisesRegex(ValueError, pattern):
                    node.export()
                self.assertFalse((node.root / "receipts.jsonl").exists())
