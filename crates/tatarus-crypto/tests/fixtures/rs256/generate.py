#!/usr/bin/env python3
"""Write the RS256 vectors that tests/rs256.rs replays against tatarus-crypto.

The vectors are made by Python's `cryptography` package on OpenSSL, not by
AWS-LC and not by this crate, so a test that passes shows two implementations
agreeing. Keys are generated afresh on every run and only their public halves
are written: running this again gives a different, equally valid file.

    python3 -I crates/tatarus-crypto/tests/fixtures/rs256/generate.py \
        > crates/tatarus-crypto/tests/fixtures/rs256/vectors.json
"""

import base64
import hashlib
import json
import platform
import sys

import cryptography
from cryptography.hazmat.backends.openssl import backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def uint(value: int) -> bytes:
    """The shortest big-endian encoding, as RFC 7518 section 2 requires."""
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def jwk(public: rsa.RSAPublicKey) -> dict:
    numbers = public.public_numbers()
    return {"kty": "RSA", "n": b64url(uint(numbers.n)), "e": b64url(uint(numbers.e))}


def thumbprint(key: dict) -> str:
    canonical = '{"e":"%s","kty":"RSA","n":"%s"}' % (key["e"], key["n"])
    return b64url(hashlib.sha256(canonical.encode("ascii")).digest())


def token(private: rsa.RSAPrivateKey, header: bytes, payload: bytes, scheme: str) -> dict:
    """A JWS in the flattened JSON form of RFC 7515 section 7.2.2. The test
    joins the members into the compact form; storing them apart keeps the
    file free of strings that a secret scanner reads as live tokens."""
    signing_input = (b64url(header) + "." + b64url(payload)).encode("ascii")
    if scheme == "RS256":
        signature = private.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif scheme == "RS384":
        signature = private.sign(signing_input, padding.PKCS1v15(), hashes.SHA384())
    elif scheme == "PS256":
        signature = private.sign(
            signing_input,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
    else:
        raise ValueError(scheme)
    return {"protected": b64url(header), "payload": b64url(payload),
            "signature": b64url(signature)}


def generate(bits: int, exponent: int = 65537) -> rsa.RSAPrivateKey:
    if bits < 2048:
        raise ValueError("RSA key generation requires at least 2048 bits")
    return rsa.generate_private_key(public_exponent=exponent, key_size=bits)


def main() -> None:
    accepted = {name: generate(bits) for name, bits in
                [("rsa2048", 2048), ("rsa2048_other", 2048), ("rsa3072", 3072), ("rsa4096", 4096)]}
    keys = {}
    for name, private in accepted.items():
        key = jwk(private.public_key())
        keys[name] = {"jwk": key, "bits": private.key_size, "thumbprint": thumbprint(key)}

    base = jwk(accepted["rsa2048"].public_key())
    modulus = base64.urlsafe_b64decode(base["n"] + "=" * (-len(base["n"]) % 4))
    short_modulus = bytes([modulus[0] | 0x80]) + modulus[1:127] + bytes([modulus[127] | 0x01])
    refused = [
        {"name": "1024_bits", "jwk": {"kty": "RSA", "n": b64url(short_modulus), "e": "AQAB"}, "error": "InvalidLength"},
        {"name": "4104_bits", "jwk": jwk(generate(4104).public_key()), "error": "InvalidLength"},
        {"name": "exponent_3", "jwk": jwk(generate(2048, 3).public_key()), "error": "InvalidEncoding"},
        {"name": "exponent_with_a_leading_zero",
         "jwk": {"kty": "RSA", "n": base["n"], "e": b64url(b"\x00\x01\x00\x01")},
         "error": "InvalidEncoding"},
        {"name": "modulus_with_a_leading_zero",
         "jwk": {"kty": "RSA", "n": b64url(b"\x00" + modulus), "e": "AQAB"},
         "error": "InvalidEncoding"},
        {"name": "even_modulus",
         "jwk": {"kty": "RSA", "n": b64url(modulus[:-1] + bytes([modulus[-1] & 0xFE])), "e": "AQAB"},
         "error": "InvalidEncoding"},
    ]

    payload = b'{"iss":"https://idp.example","jti":"vector"}'
    key2048 = accepted["rsa2048"]
    tokens = [
        {"name": "rs256_2048", "verify_with": "rsa2048", "expect": "ok",
         "jws": token(key2048, b'{"alg":"RS256","typ":"secevent+jwt"}', payload, "RS256")},
        {"name": "rs256_3072", "verify_with": "rsa3072", "expect": "ok",
         "jws": token(accepted["rsa3072"], b'{"alg":"RS256"}', payload, "RS256")},
        {"name": "rs256_4096", "verify_with": "rsa4096", "expect": "ok",
         "jws": token(accepted["rsa4096"], b'{"alg":"RS256"}', payload, "RS256")},
        {"name": "signed_by_another_key", "verify_with": "rsa2048", "expect": "signature",
         "jws": token(accepted["rsa2048_other"], b'{"alg":"RS256"}', payload, "RS256")},
        {"name": "rs384_signature", "verify_with": "rsa2048", "expect": "signature",
         "jws": token(key2048, b'{"alg":"RS384"}', payload, "RS384")},
        {"name": "ps256_signature", "verify_with": "rsa2048", "expect": "signature",
         "jws": token(key2048, b'{"alg":"PS256"}', payload, "PS256")},
        {"name": "header_names_rs512", "verify_with": "rsa2048", "expect": "alg_mismatch",
         "jws": token(key2048, b'{"alg":"RS512"}', payload, "RS256")},
        {"name": "header_names_none", "verify_with": "rsa2048", "expect": "alg_mismatch",
         "jws": token(key2048, b'{"alg":"none"}', payload, "RS256")},
        {"name": "header_without_alg", "verify_with": "rsa2048", "expect": "alg_mismatch",
         "jws": token(key2048, b'{"typ":"JWT"}', payload, "RS256")},
        {"name": "header_with_crit", "verify_with": "rsa2048", "expect": "critical",
         "jws": token(key2048, b'{"alg":"RS256","crit":["exp"],"exp":1}', payload, "RS256")},
        {"name": "header_with_alg_twice", "verify_with": "rsa2048", "expect": "header",
         "jws": token(key2048, b'{"alg":"RS256","alg":"RS256"}', payload, "RS256")},
    ]

    json.dump(
        {
            "generator": "crates/tatarus-crypto/tests/fixtures/rs256/generate.py",
            "made_with": "Python %s, cryptography %s, %s" % (
                platform.python_version(), cryptography.__version__,
                backend.openssl_version_text()),
            "payload": payload.decode("ascii"),
            "keys": keys,
            "refused_keys": refused,
            "tokens": tokens,
        },
        sys.stdout,
        indent=1,
        sort_keys=True,
    )
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
