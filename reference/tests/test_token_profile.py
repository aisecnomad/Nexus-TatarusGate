"""Replay the portable Phase 0 token profile through the ingress verifier."""

import base64
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from tatarusgate import identity
from tatarusgate.protocol import Refusal


FIXTURE = Path(__file__).resolve().parents[2] / "conformance" / "vectors" / "token-profile.json"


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
        for case, status in {
            "valid-es256-opaque-subject": 200,
            "missing-client-id": 401,
            "email-subject": 401,
            "rs256-with-es256-issuer-pin": 401,
        }.items():
            self.assertEqual(expectations[case], status)

        # Hold the JWT clock at the corpus's verification time. Signature,
        # audience, lifetime and identity binding still use the real verifier.
        with patch("jwt.api_jwt.datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.fromtimestamp(profile["verify_at"], timezone.utc)
            for vector in vectors:
                with self.subTest(case=vector["id"]):
                    jws = vector["jws"]
                    token = ".".join(jws[part] for part in ("protected", "payload", "signature"))
                    authorization = "Bearer " + token
                    key = vector.get("verification_key_pem", pin["public_key_pem"])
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
