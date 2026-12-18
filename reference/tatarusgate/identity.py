"""Verify the local issuer's certificate-bound RFC 9068 access token."""

import base64
import hashlib
import hmac
import re

import jwt
from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from .protocol import Refusal, parse

ISSUER = "https://issuer.tatarusgate.test"
AUDIENCE = "https://gateway.tatarusgate.test/mcp/catalog"
ACTOR = "spiffe://tatarusgate.test/ns/reference/sa/reader"
SERVICE_SUBJECT = "spiffe://tatarusgate.test/ns/reference/sa/catalog-owner"
CLIENT = "catalog-reader"
POD = "reference-reader-1"
LEAF_ISSUER = "https://exchange.tatarusgate.test"
LEAF_AUDIENCE = "https://catalog.tatarusgate.test/mcp/catalog"
EGRESS = "spiffe://tatarusgate.test/ns/reference/sa/gateway"
REQUIRED = ["iss", "aud", "exp", "iat", "sub", "jti", "txn", "scope", "client_id",
            "hops_left", "pod_uid", "cnf", "act"]
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
_JTI = re.compile(_UUID)
_TXN = re.compile("del-" + _UUID)
_USER_SUBJECT = re.compile(r"usr_[0-9a-f]{16}")
_B64URL = re.compile("[A-Za-z0-9_-]*")
# The order of the P-256 base point. An ECDSA signature (r, s) has a twin
# (r, n - s) that verifies under the same key; s is "low" when it is at most
# (n - 1) / 2, and exactly one of the two values is.
_P256_ORDER = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
_P256_HALF_ORDER = (_P256_ORDER - 1) // 2


def thumbprint(der):
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode().rstrip("=")


def _unb64url(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def is_low_s(signature: bytes) -> bool:
    """Whether a raw 64-byte ES256 signature carries the lower of its two values of s."""
    return len(signature) == 64 and int.from_bytes(signature[32:], "big") <= _P256_HALF_ORDER


def low_s(token: str) -> str:
    """The low-S spelling of a compact ES256 JWS.

    Every issuer here writes this spelling after ``jwt.encode`` and
    :func:`authenticate` takes only this spelling, as the Rust Token Service
    does (known limit C1), so a token has one text: nobody who holds a token
    can write a second one that a reader of the product's tokens accepts.
    """
    signing_input, signature = token.rsplit(".", 1)
    raw = bytearray(_unb64url(signature))
    if len(raw) != 64:
        raise ValueError("not a raw ES256 signature")
    s = int.from_bytes(raw[32:], "big")
    if s > _P256_HALF_ORDER:
        raw[32:] = (_P256_ORDER - s).to_bytes(32, "big")
    return signing_input + "." + base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def is_canonical_txn(value: object) -> bool:
    return isinstance(value, str) and _TXN.fullmatch(value) is not None


def is_reference_subject(value: object) -> bool:
    return isinstance(value, str) and (value == SERVICE_SUBJECT or _USER_SUBJECT.fullmatch(value) is not None)


def authenticate(authorization, der, issuer_key, *, leaf=False):
    if leaf:
        issuer, audience, actor, kid = LEAF_ISSUER, LEAF_AUDIENCE, EGRESS, "reference-exchange"
        chain, client, pod = {"sub": EGRESS, "act": {"sub": ACTOR}}, "gateway", "reference-gateway-1"
    else:
        issuer, audience, actor, kid = ISSUER, AUDIENCE, ACTOR, "reference-issuer"
        chain, client, pod = {"sub": ACTOR}, CLIENT, POD
    try:
        scheme, token = authorization.split(" ", 1)
        if scheme.lower() != "bearer" or len(token) > 8192:
            raise ValueError()
        header_part, claims_part, signature_part = token.split(".")
        for part in (header_part, claims_part):
            if not re.fullmatch("[A-Za-z0-9_-]+", part):
                raise ValueError()
            decoded = _unb64url(part)
            if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != part:
                raise ValueError()
            parse(decoded)
        header = jwt.get_unverified_header(token)
        if header != {"typ": "at+jwt", "alg": "ES256", "kid": kid}:
            raise ValueError()
        # Only the text the issuer writes (``low_s``): the canonical base64url
        # of the low-S signature. Python's decoder ignores the unused bits of
        # the last character, so sixteen texts decode to one signature, and the
        # other spelling of s verifies too; taking either would give every
        # token more than one text.
        if not _B64URL.fullmatch(signature_part):
            raise ValueError()
        signature = _unb64url(signature_part)
        if base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii") != signature_part:
            raise ValueError()
        if not is_low_s(signature):
            raise ValueError()
        claims = jwt.decode(token, issuer_key, algorithms=["ES256"], issuer=issuer,
                            audience=audience, options={"require": REQUIRED, "strict_aud": True})
        cert = x509.load_der_x509_certificate(der)
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        if sans.get_values_for_type(x509.UniformResourceIdentifier) != [actor]:
            raise ValueError()
        if claims["act"] != chain or claims["client_id"] != client or claims["pod_uid"] != pod:
            raise ValueError()
        if not hmac.compare_digest(claims["cnf"]["x5t#S256"], thumbprint(der)):
            raise ValueError()
        if any(type(claims[k]) is not int for k in ("exp", "iat", "hops_left")):
            raise ValueError()
        if not 0 < claims["exp"] - claims["iat"] <= 60 or claims["hops_left"] != 0:
            raise ValueError()
        if not is_reference_subject(claims["sub"]):
            raise ValueError()
        if not _JTI.fullmatch(claims["jti"]) or not is_canonical_txn(claims["txn"]):
            raise ValueError()
        if not isinstance(claims["scope"], str):
            raise ValueError()
        return claims
    except (jwt.PyJWTError, Refusal, ValueError, TypeError, KeyError, AttributeError,
            x509.ExtensionNotFound, OverflowError) as err:
        raise Refusal(401, "invalid_token") from err
