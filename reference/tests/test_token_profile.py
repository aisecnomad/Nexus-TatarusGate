"""Replay the portable Phase 0 token profile through the ingress verifier."""

import base64
import hashlib
import hmac
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tatarusgate import identity
from tatarusgate.protocol import Refusal


FIXTURE = Path(__file__).resolve().parents[2] / "conformance" / "vectors" / "token-profile.json"
VALID_CASE = "valid-es256-opaque-subject"
# The order of the P-256 base point, written out so that the test does not
# trust the implementation's constant.
P256_ORDER = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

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
    # TG-AUD-042 expanded negative vectors:
    "expired": ({}, {"iat": 1795478340, "exp": 1795478400}),
    "overlong-ttl": ({}, {"iat": 1795478400, "exp": 1795478461}),
    "wrong-issuer": ({}, {"iss": "https://other-issuer.tatarusgate.test"}),
    "wrong-audience": ({}, {"aud": "https://other.tatarusgate.test/mcp/catalog"}),
    "cnf-mismatch": ({}, {"cnf": {"x5t#S256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}),
    "wrong-actor": ({}, {"act": {"sub": "spiffe://tatarusgate.test/ns/reference/sa/other"}}),
    "wrong-pod-uid": ({}, {"pod_uid": "reference-reader-other"}),
    "alg-none": ({"alg": "none"}, {}),
    "hs256-alg-confusion": ({"alg": "HS256"}, {}),
    # The accepted token with the other spelling of its signature, (r, n - s):
    # valid under the issuer's key, but not the spelling the issuer writes.
    "high-s-spelling": ({}, {}),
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
                    # named mismatch needs a valid signature (or exact forged MAC /
                    # empty alg=none signature) over its exact claims.
                    if case == "alg-none":
                        self.assertEqual(vector["jws"]["signature"], "")
                        raw_payload = base64.urlsafe_b64decode(
                            vector["jws"]["payload"] + "=" * (-len(vector["jws"]["payload"]) % 4)
                        )
                        self.assertEqual(json.loads(raw_payload), expected_claims)
                    elif case == "hs256-alg-confusion":
                        signing_input = f"{vector['jws']['protected']}.{vector['jws']['payload']}".encode("ascii")
                        expected_mac = base64.urlsafe_b64encode(
                            hmac.new(pin["public_key_pem"].encode("ascii"), signing_input, hashlib.sha256).digest()
                        ).rstrip(b"=").decode("ascii")
                        self.assertEqual(vector["jws"]["signature"], expected_mac)
                        raw_payload = base64.urlsafe_b64decode(
                            vector["jws"]["payload"] + "=" * (-len(vector["jws"]["payload"]) % 4)
                        )
                        self.assertEqual(json.loads(raw_payload), expected_claims)
                    else:
                        signer = key
                        if case == "rs256-with-es256-issuer-pin":
                            signer = vector["verification_key_pem"]
                            self.assertNotEqual(signer, key)
                        elif case == "unpinned-signing-key":
                            signer = vector["fixture_signer_public_key_pem"]
                            self.assertNotEqual(signer, key)
                            with self.assertRaises(jwt.InvalidSignatureError):
                                jwt.decode(token, key, algorithms=[header["alg"]], **binding)
                        decode_opts = {}
                        decode_binding = dict(binding)
                        if case == "expired":
                            decode_opts["verify_exp"] = False
                        if case == "wrong-issuer":
                            decode_binding["issuer"] = expected_claims["iss"]
                        if case == "wrong-audience":
                            decode_binding["audience"] = expected_claims["aud"]
                        claims = jwt.decode(
                            token,
                            signer,
                            algorithms=[header["alg"]],
                            options=decode_opts,
                            **decode_binding,
                        )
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

    def test_every_es256_vector_carries_the_low_s_spelling(self):
        profile = json.loads(FIXTURE.read_bytes())
        vectors = {vector["id"]: vector for vector in profile["vectors"]}
        valid = vectors[VALID_CASE]
        twin = vectors["high-s-spelling"]
        for case, vector in vectors.items():
            with self.subTest(case=case):
                header = jwt.get_unverified_header(compact_jws(vector))
                signature = base64.urlsafe_b64decode(
                    vector["jws"]["signature"] + "=" * (-len(vector["jws"]["signature"]) % 4))
                if header["alg"] == "ES256":
                    self.assertEqual(identity.is_low_s(signature), case != "high-s-spelling")
                else:
                    self.assertFalse(identity.is_low_s(signature))
        # The twin is the accepted token's text with s replaced by n - s and
        # nothing else: normalising it gives the accepted token back.
        self.assertEqual((twin["jws"]["protected"], twin["jws"]["payload"]),
                         (valid["jws"]["protected"], valid["jws"]["payload"]))
        self.assertNotEqual(twin["jws"]["signature"], valid["jws"]["signature"])
        self.assertEqual(identity.low_s(compact_jws(twin)), compact_jws(valid))

    def test_the_issuer_writes_one_spelling_and_the_reader_takes_only_that_one(self):
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
        # One signature and its twin (r, n - s) give both spellings
        # deterministically; exactly one of the two is low.
        token = jwt.encode({"sub": "x"}, key, algorithm="ES256")
        signing_input, signature = token.rsplit(".", 1)
        raw = bytes(base64.urlsafe_b64decode(signature + "=="))
        twin = raw[:32] + (P256_ORDER - int.from_bytes(raw[32:], "big")).to_bytes(32, "big")
        low, high = sorted((raw, twin), key=lambda sig: int.from_bytes(sig[32:], "big"))
        self.assertTrue(identity.is_low_s(low))
        self.assertFalse(identity.is_low_s(high))
        low_text = signing_input + "." + b64url(low)
        for sig in (low, high):
            text = signing_input + "." + b64url(sig)
            # Both spellings verify: that is the hazard low_s removes.
            self.assertEqual(jwt.decode(text, pem, algorithms=["ES256"]), {"sub": "x"})
            self.assertEqual(identity.low_s(text), low_text)
        self.assertEqual(identity.low_s(low_text), low_text)
        with self.assertRaises(ValueError):
            identity.low_s("a.b.c")

    def test_a_token_has_one_text(self):
        # The signature segment is 86 base64url characters for 64 bytes, so
        # its last character has four unused bits that the standard library's
        # decoder ignores: fifteen other texts decode to the accepted
        # signature. The ingress verifier takes only the canonical text, as
        # the Rust reader's strict decoder does, and does not leave that to
        # the JWT library (the pinned PyJWT happens to refuse them as well).
        profile = json.loads(FIXTURE.read_bytes())
        registration = profile["registration"]
        certificate = base64.b64decode(registration["peer_certificate_der_base64"], validate=True)
        pin = profile["issuer_pin"]
        valid = next(vector for vector in profile["vectors"] if vector["id"] == VALID_CASE)
        token = compact_jws(valid)
        signing_input, signature = token.rsplit(".", 1)
        self.assertEqual(len(signature), 86)
        raw = base64.urlsafe_b64decode(signature + "==")
        index = B64URL_ALPHABET.index(signature[-1])
        aliases = [signature[:-1] + B64URL_ALPHABET[(index & ~0xF) | low_bits]
                   for low_bits in range(16) if (index & ~0xF) | low_bits != index]
        self.assertEqual(len(aliases), 15)
        with patch("jwt.api_jwt.datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.fromtimestamp(profile["verify_at"], timezone.utc)
            identity.authenticate("Bearer " + token, certificate, pin["public_key_pem"])
            for alias in aliases:
                with self.subTest(alias=alias[-1]):
                    self.assertEqual(base64.urlsafe_b64decode(alias + "=="), raw)
                    alias_token = signing_input + "." + alias
                    with self.assertRaises(Refusal) as refusal:
                        identity.authenticate("Bearer " + alias_token, certificate, pin["public_key_pem"])
                    self.assertEqual(refusal.exception.status, 401)

    def test_header_and_payload_reject_non_canonical_base64url(self):
        # Craft a valid ES256 token whose header or payload base64url segment
        # has non-zero unused trailing bits, and sign THAT exact malleated
        # signing_input so the cryptographic signature verifies — only strict
        # canonical base64url enforcement rejects it.
        issuer_key = ec.generate_private_key(ec.SECP256R1())
        issuer_pem = issuer_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        profile = json.loads(FIXTURE.read_bytes())
        registration = profile["registration"]
        certificate = base64.b64decode(registration["peer_certificate_der_base64"], validate=True)
        valid = next(vector for vector in profile["vectors"] if vector["id"] == VALID_CASE)
        header_bytes = base64.urlsafe_b64decode(valid["jws"]["protected"] + "==")
        # Ensure header length % 3 != 0 so its base64url encoding has trailing pad bits.
        header_obj = json.loads(header_bytes)
        header_raw = json.dumps(header_obj, separators=(",", ":")).encode("ascii")
        if len(header_raw) % 3 == 0:
            header_raw = b" " + header_raw
        claims_obj = json.loads(base64.urlsafe_b64decode(valid["jws"]["payload"] + "=="))
        claims_raw = json.dumps(claims_obj, separators=(",", ":")).encode("ascii")
        if len(claims_raw) % 3 == 0:
            claims_raw = b" " + claims_raw

        def flip_trailing_bit(encoded: str) -> str:
            idx = B64URL_ALPHABET.index(encoded[-1])
            return encoded[:-1] + B64URL_ALPHABET[idx ^ 1]

        def sign_parts(h_seg: str, p_seg: str) -> str:
            signing_input = f"{h_seg}.{p_seg}".encode("ascii")
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

            der = issuer_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
            r, s = decode_dss_signature(der)
            if s > P256_ORDER // 2:
                s = P256_ORDER - s
            raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            return f"{h_seg}.{p_seg}.{b64url(raw_sig)}"

        h_canon = b64url(header_raw)
        p_canon = b64url(claims_raw)
        with patch("jwt.api_jwt.datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.fromtimestamp(profile["verify_at"], timezone.utc)
            # Baseline canonical encoding passes.
            identity.authenticate("Bearer " + sign_parts(h_canon, p_canon), certificate, issuer_pem)
            # Non-canonical header or payload trailing bits must be refused with 401.
            for label, h_seg, p_seg in (
                ("header", flip_trailing_bit(h_canon), p_canon),
                ("payload", h_canon, flip_trailing_bit(p_canon)),
            ):
                with self.subTest(segment=label):
                    malleated = sign_parts(h_seg, p_seg)
                    with self.assertRaises(Refusal) as refusal:
                        identity.authenticate("Bearer " + malleated, certificate, issuer_pem)
                    self.assertEqual(refusal.exception.status, 401)

    def test_delegation_token_schema_matches_wire_invariants(self):
        import re

        schema_path = FIXTURE.parents[2] / "schemas" / "delegation-token.schema.json"
        schema = json.loads(schema_path.read_text())
        self.assertFalse(schema["additionalProperties"])
        # Root tokens omit `act`, so `act` must NOT be required (NTG-SWARM-021).
        self.assertNotIn("act", schema["required"])
        props = schema["properties"]
        self.assertNotIn("session_started_at", props)

        # `cnf` accepts either `x5t#S256` or `jkt` (both 43-char base64url).
        cnf_variants = props["cnf"]["oneOf"]
        self.assertEqual({tuple(v["required"]) for v in cnf_variants}, {("x5t#S256",), ("jkt",)})
        for variant in cnf_variants:
            key_name = variant["required"][0]
            pat = re.compile(variant["properties"][key_name]["pattern"])
            self.assertIsNotNone(pat.fullmatch("A" * 43))
            self.assertIsNone(pat.fullmatch("a"))

        # `sub` and `client_id` patterns accept valid corpus values and reject 401 vectors.
        sub_pat = re.compile(props["sub"]["pattern"])
        client_pat = re.compile(props["client_id"]["pattern"])
        self.assertIsNotNone(sub_pat.fullmatch("usr_7c1f3a9e5b2d4f08"))
        self.assertIsNotNone(sub_pat.fullmatch("spiffe://tatarusgate.test/ns/reference/sa/reader"))
        self.assertIsNone(sub_pat.fullmatch("someone@example.test"))
        self.assertIsNone(sub_pat.fullmatch("Example Person"))
        self.assertIsNotNone(client_pat.fullmatch("catalog-reader"))
        self.assertIsNone(client_pat.fullmatch(""))

        # `act` chain is statically bounded to MAX_ACTOR_DEPTH = 8 (actor1..actor8).
        defs = schema["$defs"]
        for i in range(1, 9):
            self.assertIn(f"actor{i}", defs)
        self.assertNotIn("act", defs["actor8"]["properties"])
