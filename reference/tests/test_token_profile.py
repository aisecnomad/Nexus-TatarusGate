"""Replay the portable Phase 0 token profile through the ingress verifier."""

import base64
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import jwt

from tatarusgate import identity
from tatarusgate.protocol import Refusal


FIXTURE = Path(__file__).resolve().parents[2] / "conformance" / "vectors" / "token-profile.json"
VALID_CASE = "valid-es256-opaque-subject"
OMITTED = object()
# Changes to the signed header and payload relative to the accepted case.
CASE_CHANGES = {
    VALID_CASE: ({}, {}),
    "missing-client-id": ({}, {"client_id": OMITTED}),
    "empty-client-id": ({}, {"client_id": ""}),
    "unregistered-client-id": ({}, {"client_id": "another-client"}),
    "email-subject": ({}, {"sub": "someone@example.test"}),
    "named-subject": ({}, {"sub": "Example Person"}),
    "wrong-token-type": ({"typ": "JWT"}, {}),
    "unknown-key-id": ({"kid": "unknown-issuer-key"}, {}),
    "unpinned-signing-key": ({}, {}),
    "rs256-with-es256-issuer-pin": ({"alg": "RS256"}, {}),
}


def compact_jws(vector):
    jws = vector["jws"]
    return ".".join(jws[part] for part in ("protected", "payload", "signature"))


class SignedTokenProfile(unittest.TestCase):
    def test_reference_verifier_enforces_the_token_profile(self):
        profile = json.loads(FIXTURE.read_bytes())
        self.assertEqual(profile["profile"], "tatarusgate-reference-ingress-token-v1")
        registration = profile["registration"]
        self.assertEqual(registration["issuer"], identity.ISSUER)
        self.assertEqual(registration["audience"], identity.AUDIENCE)
        self.assertEqual(registration["client_id"], identity.CLIENT)
        self.assertEqual(registration["actor"], identity.ACTOR)
        self.assertEqual(registration["pod_uid"], identity.POD)
        certificate = base64.b64decode(registration["peer_certificate_der_base64"], validate=True)
        pin = profile["issuer_pin"]
        self.assertEqual((pin["algorithm"], pin["key_id"]), ("ES256", "reference-issuer"))

        vectors = profile["vectors"]
        expectations = {vector["id"]: vector["expected_http"] for vector in vectors}
        self.assertEqual(len(expectations), len(vectors))
        self.assertEqual(expectations,
                         {case: 200 if case == VALID_CASE else 401 for case in CASE_CHANGES})
        baseline_token = next(compact_jws(vector) for vector in vectors if vector["id"] == VALID_CASE)
        baseline_header = {"alg": pin["algorithm"], "kid": pin["key_id"], "typ": "at+jwt"}
        binding = {"issuer": registration["issuer"], "audience": registration["audience"]}

        # Hold the JWT clock at the corpus's verification time. Signature,
        # audience, lifetime and identity binding still use the real verifier.
        with patch("jwt.api_jwt.datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.fromtimestamp(profile["verify_at"], timezone.utc)
            baseline_claims = jwt.decode(baseline_token, pin["public_key_pem"],
                                         algorithms=[pin["algorithm"]], **binding)
            for vector in vectors:
                with self.subTest(case=vector["id"]):
                    case = vector["id"]
                    token = compact_jws(vector)
                    header_changes, claim_changes = CASE_CHANGES[case]
                    header = baseline_header | header_changes
                    expected_claims = {
                        name: value for name, value in (baseline_claims | claim_changes).items()
                        if value is not OMITTED
                    }
                    self.assertEqual(jwt.get_unverified_header(token), header)
                    key = pin["public_key_pem"]
                    # Verify the fixture before testing the ingress refusal. Each
                    # named mismatch needs a valid signature over its exact claims.
                    signer = key
                    if case == "rs256-with-es256-issuer-pin":
                        signer = vector["verification_key_pem"]
                        self.assertNotEqual(signer, key)
                    elif case == "unpinned-signing-key":
                        signer = vector["fixture_signer_public_key_pem"]
                        self.assertNotEqual(signer, key)
                        with self.assertRaises(jwt.InvalidSignatureError):
                            jwt.decode(token, key, algorithms=[header["alg"]], **binding)
                    claims = jwt.decode(token, signer, algorithms=[header["alg"]], **binding)
                    self.assertEqual(claims, expected_claims)
                    authorization = "Bearer " + token
                    if vector["expected_http"] == 200:
                        claims = identity.authenticate(authorization, certificate, key)
                        self.assertEqual(claims["client_id"], registration["client_id"])
                        self.assertEqual(claims["sub"], registration["subject"])
                    else:
                        self.assertEqual(vector["expected_http"], 401)
                        with self.assertRaises(Refusal) as refusal:
                            identity.authenticate(authorization, certificate, key)
                        self.assertEqual((refusal.exception.status, refusal.exception.reason),
                                         (401, "invalid_token"))
