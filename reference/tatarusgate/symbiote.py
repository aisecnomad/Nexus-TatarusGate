"""Signed JSONL projection for the Nexus-Symbiote runtime-receipt/v1 verifier."""

import base64
import hashlib
from datetime import datetime, timezone

import rfc8785
from cryptography.hazmat.primitives import serialization

from .protocol import digest

SCHEMA = "nexus-symbiote/runtime-receipt/v1"


def envelope(event, index, previous, signer):
    body = {
        "schema_version": SCHEMA, "seq": index, "prev_hash": previous,
        "admitted": event.get("status") == 200, "reason": event["reason"],
        "time": datetime.now(timezone.utc).isoformat(), "server_id": "reference",
        "tool_name": "catalog_lookup" if event.get("method") == "tools/call" else "",
        "action": event.get("method", "control"), "resource": "public-catalog",
        "store_id": None, "request_digest": None, "tenant": None, "deployment_id": "reference",
        "agent_id": None, "workload_identity": event.get("actor"), "trust_serial": None,
        "trust_digest": None, "snapshot_serial": None, "snapshot_digest": None,
        "approval_digest": None, "approval_actor": None,
        "trust_signers": [], "snapshot_signers": [], "approval_signers": [],
    }
    der = signer.public_key().public_bytes(serialization.Encoding.DER,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    signature = signer.sign(SCHEMA.encode() + b"\n" + rfc8785.dumps(body))
    return dict(body, receipt_hash="sha256:" + digest(body), signer_key_id=hashlib.sha256(der).hexdigest(),
                signature=base64.b64encode(signature).decode())
