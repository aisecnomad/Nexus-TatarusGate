"""Qualify a reference catalog snapshot using fresh, authenticated probe decisions."""

import os
import secrets
import tempfile

import rfc8785
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from . import evidence, lab
from .identity import ACTOR
from .protocol import CATALOG, TOOL, digest


def matches_fields(record, expected):
    for field, value in expected.items():
        actual = record.get(field)
        # JSON booleans and integers are distinct even though Python compares True equal to 1.
        if type(actual) is not type(value) or actual != value:
            return False
    return True


class ProbeNode:
    """Track one exclusively owned reference node from its empty chain."""

    def __init__(self, root, client, reviewers):
        self.root = root
        self.client = client
        self.db = root / "node" / "evidence.db"
        self.key = load_pem_public_key((root / "audit.pub").read_bytes())
        self.reviewers = reviewers
        self.count, self.head = evidence.verify(self.db, self.key)
        if self.count:
            raise ValueError("qualification requires a fresh node")

    def probe(self, port, payload, protocol, label):
        txn = lab.new_txn()
        request_id = f"{label}-{secrets.token_hex(16)}"
        request = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                   "params": {"name": TOOL["name"], "arguments": {"protocol": protocol}}}
        status, response, receipt = lab.post(self.client, port, lab.issue(self.client, txn), rfc8785.dumps(request))
        # A single catalog call may mint at most two leaves before the final decision.
        with evidence.transaction(self.db) as conn:
            rows = conn.execute("SELECT seq,body,signature,wire FROM receipt WHERE seq>? ORDER BY seq LIMIT 4",
                                (self.count,)).fetchall()
        if not receipt or not 1 <= len(rows) <= 3:
            raise ValueError("missing or unexpected probe evidence")
        head = self.head
        events = []
        policy_id = digest(payload)
        binding = {"txn": txn, "actor": ACTOR, "sub": lab.SUBJECT, "route_generation": payload["generation"],
                   "policy": policy_id, "pin": payload["pin"], "route_reviewers": self.reviewers}
        projection = {"snapshot_signers": self.reviewers, "snapshot_serial": payload["generation"],
                      "snapshot_digest": "sha256:" + policy_id}
        for seq, row in enumerate(rows, self.count + 1):
            event, wire = evidence.verified_record(row, self.key, seq, head)
            if not matches_fields(event, binding) or not matches_fields(wire, projection):
                raise ValueError("evidence does not identify this probe and signed snapshot")
            events.append(event)
            head = digest(event)

        if head != receipt:
            raise ValueError("response refers to a different receipt")
        reason = validate_response(events, status, response, request_id, protocol)
        self.count, self.head = self.count + len(rows), head
        return status, reason

    def window(self, port, payload, label):
        counts = {"allowed": 0, "denied": 0, "errors": 0}
        for protocol in CATALOG:
            status, reason = self.probe(port, payload, protocol, label)
            if status >= 500 or reason == "policy_error":
                counts["errors"] += 1
            elif status == 200:
                counts["allowed"] += 1
            else:
                counts["denied"] += 1
        return counts

    def export(self):
        """Recheck and export exactly the chain observed in this run."""
        head = evidence.GENESIS
        count = 0
        with tempfile.NamedTemporaryFile(dir=self.root) as staged:
            with evidence.transaction(self.db) as conn:
                for row in conn.execute("SELECT seq,body,signature,wire FROM receipt ORDER BY seq"):
                    count += 1
                    event, _ = evidence.verified_record(row, self.key, count, head)
                    head = digest(event)
                    staged.write(row[3] + b"\n")
            if (count, head) != (self.count, self.head):
                raise ValueError("exported chain differs from observed probe evidence")
            staged.flush()
            os.link(staged.name, self.root / "receipts.jsonl")
        return {"count": count, "head": head}


def validate_response(events, status, response, request_id, protocol):
    final = events[-1]
    reason = final.get("reason")
    mints = [(e["reason"], e.get("method"), e["status"]) for e in events[:-1]]
    expected_mints = [("token_mint", "tools/list", 200), ("token_mint", "tools/call", 200)]
    if mints != expected_mints[:len(mints)] or final["status"] != status:
        raise ValueError("response or mint sequence differs from signed probe evidence")
    if status == 200:
        expected = {"jsonrpc": "2.0", "id": request_id,
                    "result": {"content": [{"type": "text", "text": CATALOG[protocol]}]}}
        if mints != expected_mints or reason != "allow" or final.get("method") != "tools/call":
            raise ValueError("incomplete signed catalog admission")
    else:
        expected = {"error": reason}
        if not 400 <= status < 600 or not isinstance(reason, str) or not reason or reason in ("allow", "token_mint"):
            raise ValueError("invalid signed catalog refusal")
        before_request = ("method" not in final and not mints
                          and (status, reason) in ((503, "stale_configuration"), (401, "revoked_or_expired")))
        if final.get("method") != "tools/call" and not before_request:
            raise ValueError("refusal does not identify the catalog call")
    if response != expected:
        raise ValueError("catalog response differs from the signed decision or expected public value")
    return reason
