"""Review and activate a signed read-only route snapshot.

Replay protection (TG-AUD H-05): route envelopes carry a monotonic
``generation`` integer and an ``expires`` timestamp.  ``activate()`` rejects
rollback (lower generation) and equivocation (same generation, different id).
This provides adequate replay protection for the reference rig.  A production
deployment should additionally embed a monotonic wall-clock timestamp and a
nonce in each signed payload so that two honest signers cannot independently
produce valid envelopes at the same generation.
"""

import base64
import hashlib
import re
import time

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import evidence
from .policy import FLOOR, Policy
from .protocol import MAX_BODY, Refusal, digest, parse
from .symbiote import signer_key_id

DOMAIN = b"nexus-tatarusgate/reference-route/v1\x00"


def key_id(key):
    return hashlib.sha256(key.public_bytes_raw()).hexdigest()


def sign(payload, key):
    return {"key": key_id(key.public_key()), "signature": base64.b64encode(
        key.sign(DOMAIN + rfc8785.dumps(payload))).decode()}


def verify(envelope, roots, now):
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "signatures"}:
        raise ValueError("invalid route envelope")
    payload = envelope["payload"]
    if not isinstance(payload, dict) or set(payload) != {"route", "generation", "expires", "floor", "team", "pin", "backend"}:
        raise ValueError("invalid route payload")
    if (payload["route"] != "/mcp/catalog" or type(payload["generation"]) is not int
            or payload["generation"] < 1 or type(payload["expires"]) is not int
            or payload["expires"] <= now or payload["floor"] != digest(FLOOR)
            or not isinstance(payload["team"], str)
            or not isinstance(payload["pin"], str)
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", payload["pin"])
            or not isinstance(payload["backend"], str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", payload["backend"])):
        raise ValueError("invalid or expired route")
    signers = {key_id(k): k for k in roots if isinstance(k, Ed25519PublicKey)}
    signatures = envelope["signatures"]
    if len(signers) != 2 or not isinstance(signatures, list) or len(signatures) != 2:
        raise ValueError("two independent signatures required")
    message = DOMAIN + rfc8785.dumps(payload)
    for item in signatures:
        if not isinstance(item, dict) or set(item) != {"key", "signature"}:
            raise ValueError("invalid signature entry")
        if not isinstance(item["key"], str) or not isinstance(item["signature"], str):
            raise ValueError("invalid signature entry")
        key = signers.pop(item["key"], None)
        if key is None:
            raise ValueError("untrusted or repeated signer")
        sig_b64 = item["signature"]
        sig = base64.b64decode(sig_b64, validate=True)
        if len(sig) != 64 or base64.b64encode(sig).decode("ascii") != sig_b64:
            raise ValueError("non-canonical signature encoding")
        key.verify(sig, message)
    return payload


class Snapshot:
    def __init__(self, state):
        self.roots = tuple(serialization.load_pem_public_key((state / f"reviewer-{i}.pub").read_bytes())
                           for i in (1, 2))
        with (state / "route.json").open("rb") as source:
            envelope = parse(source.read(MAX_BODY + 1))
        payload = verify(envelope, self.roots, time.time())
        self.id = digest(payload)
        self.policy = Policy(payload["team"])
        self.expires = payload["expires"]
        self.pin = payload["pin"]
        self.backend = payload["backend"]
        self.generation = payload["generation"]
        self.reviewers = sorted(signer_key_id(key) for key in self.roots)

    def activate_in(self, conn):
        if self.expires <= time.time():
            raise ValueError("expired route at activation")
        old = conn.execute("SELECT generation,id FROM active WHERE singleton=1").fetchone()
        if old and (old[0] > self.generation or old[0] == self.generation and old[1] != self.id):
            raise ValueError("route rollback or equivocation")
        conn.execute("INSERT OR REPLACE INTO active VALUES (1,?,?)", (self.generation, self.id))

    def activate(self, db):
        with evidence.transaction(db, write=True) as conn:
            self.activate_in(conn)

    def current(self, conn):
        row = conn.execute("SELECT id FROM active WHERE singleton=1").fetchone()
        if self.expires <= time.time() or row != (self.id,):
            raise Refusal(503, "stale_configuration")
