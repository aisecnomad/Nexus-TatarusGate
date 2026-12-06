//! RS256 verification under an identity provider's key, against vectors that
//! another implementation wrote.
//!
//! `fixtures/rs256/vectors.json` was written by `generate.py` beside it, with
//! Python's `cryptography` package on its own OpenSSL: not AWS-LC, and not this
//! crate. Each accepted token therefore shows two implementations agreeing on
//! a signature, and each refused one shows this crate refusing what the other
//! implementation produced on purpose: a short key, a small exponent, another
//! padding, another hash, a header that lies. The cases built here in Rust are
//! mutations of tokens that verify, so the mutation is the only reason for the
//! refusal.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use serde::Deserialize;
use tatarus_crypto::jws::{JwsError, split_compact, verify_compact_rs256_pinned};
use tatarus_crypto::{
    KeyError, PublicKey, RsaPublicKey, SignatureAlgorithm, SignatureError, SigningKey,
    b64url_decode_strict, b64url_encode,
};

const MAX: usize = 16 * 1024;

#[derive(Deserialize)]
struct Vectors {
    made_with: String,
    payload: String,
    keys: BTreeMap<String, AcceptedKey>,
    refused_keys: Vec<RefusedKey>,
    tokens: Vec<TokenCase>,
}

#[derive(Deserialize)]
struct AcceptedKey {
    jwk: serde_json::Value,
    bits: usize,
    thumbprint: String,
}

#[derive(Deserialize)]
struct RefusedKey {
    name: String,
    jwk: serde_json::Value,
    error: String,
}

/// A JWS in the flattened JSON form (RFC 7515 section 7.2.2). The fixture
/// keeps the members apart so that it holds no string a secret scanner reads
/// as a live token; [`TokenCase::compact`] joins them.
#[derive(Deserialize)]
struct Flattened {
    protected: String,
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
struct TokenCase {
    name: String,
    verify_with: String,
    expect: String,
    jws: Flattened,
}

impl TokenCase {
    fn compact(&self) -> String {
        format!(
            "{}.{}.{}",
            self.jws.protected, self.jws.payload, self.jws.signature
        )
    }
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("fixtures/rs256/vectors.json")).unwrap()
}

fn key(vectors: &Vectors, name: &str) -> RsaPublicKey {
    RsaPublicKey::from_jwk(vectors.keys[name].jwk.to_string().as_bytes()).unwrap()
}

fn outcome(token: &str, key: &RsaPublicKey) -> &'static str {
    let parts = split_compact(token, MAX).unwrap();
    match verify_compact_rs256_pinned(&parts, key) {
        Ok(_) => "ok",
        Err(JwsError::Signature(_)) => "signature",
        Err(JwsError::AlgMismatch) => "alg_mismatch",
        Err(JwsError::Critical) => "critical",
        Err(JwsError::Header) => "header",
        Err(other) => panic!("unexpected error {other:?}"),
    }
}

#[test]
fn the_vectors_came_from_another_implementation() {
    let v = vectors();
    assert!(v.made_with.contains("cryptography"), "{}", v.made_with);
    assert!(v.made_with.contains("OpenSSL"), "{}", v.made_with);
}

#[test]
fn accepted_keys_have_the_size_and_thumbprint_the_other_implementation_computed() {
    let v = vectors();
    assert_eq!(v.keys.len(), 4);
    for (name, expected) in &v.keys {
        let key = key(&v, name);
        assert_eq!(key.modulus_bits(), expected.bits, "{name}");
        assert_eq!(key.key_id().as_str(), expected.thumbprint, "{name}");
    }
}

#[test]
fn every_refused_key_is_refused_for_its_reason() {
    let v = vectors();
    assert_eq!(v.refused_keys.len(), 6);
    for case in &v.refused_keys {
        let error = RsaPublicKey::from_jwk(case.jwk.to_string().as_bytes()).unwrap_err();
        let expected = match case.error.as_str() {
            "InvalidLength" => KeyError::InvalidLength,
            "InvalidEncoding" => KeyError::InvalidEncoding,
            other => panic!("unknown expectation {other}"),
        };
        assert_eq!(error, expected, "{}", case.name);
    }
}

#[test]
fn every_token_gets_the_answer_the_vector_names() {
    let v = vectors();
    assert_eq!(v.tokens.len(), 11);
    for case in &v.tokens {
        let key = key(&v, &case.verify_with);
        assert_eq!(outcome(&case.compact(), &key), case.expect, "{}", case.name);
    }
}

#[test]
fn an_accepted_token_yields_its_authenticated_payload() {
    let v = vectors();
    let case = v.tokens.iter().find(|t| t.name == "rs256_2048").unwrap();
    let token = case.compact();
    let parts = split_compact(&token, MAX).unwrap();
    let verified = verify_compact_rs256_pinned(&parts, &key(&v, "rsa2048")).unwrap();
    assert_eq!(verified.payload(), v.payload.as_bytes());
    assert_eq!(
        verified.header(),
        br#"{"alg":"RS256","typ":"secevent+jwt"}"#
    );
}

/// The three segments of a token that verifies under `rsa2048`.
fn good_segments(v: &Vectors) -> (String, String, Vec<u8>) {
    let case = v.tokens.iter().find(|t| t.name == "rs256_2048").unwrap();
    (
        case.jws.protected.clone(),
        case.jws.payload.clone(),
        b64url_decode_strict(&case.jws.signature).unwrap(),
    )
}

fn assemble(header: &str, payload: &str, signature: &[u8]) -> String {
    format!("{header}.{payload}.{}", b64url_encode(signature))
}

#[test]
fn a_signature_of_the_wrong_length_is_refused_before_the_library_sees_it() {
    let v = vectors();
    let key = key(&v, "rsa2048");
    let (header, payload, signature) = good_segments(&v);
    assert_eq!(signature.len(), 256);

    let mut longer = vec![0_u8];
    longer.extend_from_slice(&signature);
    let mut shorter = signature.clone();
    shorter.remove(0);
    for (case, bytes) in [
        ("a zero byte in front", longer),
        ("one byte short", shorter),
    ] {
        let token = assemble(&header, &payload, &bytes);
        let parts = split_compact(&token, MAX).unwrap();
        assert_eq!(
            verify_compact_rs256_pinned(&parts, &key).unwrap_err(),
            JwsError::Signature(SignatureError::InvalidLength),
            "{case}"
        );
    }
}

#[test]
fn any_flipped_bit_in_the_signature_or_the_signed_bytes_is_refused() {
    let v = vectors();
    let key = key(&v, "rsa2048");
    let (header, payload, signature) = good_segments(&v);

    // Every byte of the signature, one bit each.
    for index in 0..signature.len() {
        let mut bad = signature.clone();
        bad[index] ^= 0x01;
        let token = assemble(&header, &payload, &bad);
        assert_eq!(outcome(&token, &key), "signature", "signature byte {index}");
    }
    // A changed payload under the original signature.
    let other_payload = b64url_encode(br#"{"iss":"https://idp.example","jti":"vectoR"}"#);
    assert_eq!(
        outcome(&assemble(&header, &other_payload, &signature), &key),
        "signature"
    );
    // A changed header under the original signature.
    let other_header = b64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    assert_eq!(
        outcome(&assemble(&other_header, &payload, &signature), &key),
        "signature"
    );
}

#[test]
fn a_key_of_another_family_cannot_stand_in() {
    // The RS256 path takes only an RSA key, and the ES256 path never reads
    // an RS256 signature as one of its own: the lengths differ.
    let v = vectors();
    let case = v.tokens.iter().find(|t| t.name == "rs256_2048").unwrap();
    let token = case.compact();
    let parts = split_compact(&token, MAX).unwrap();
    let es256: PublicKey = SigningKey::generate(SignatureAlgorithm::Es256)
        .unwrap()
        .public_key();
    assert_eq!(
        tatarus_crypto::jws::verify_compact_pinned(&parts, &es256).unwrap_err(),
        JwsError::Signature(SignatureError::InvalidLength)
    );
}

#[test]
fn the_jwk_reader_refuses_what_does_not_belong_in_a_public_rsa_key() {
    let v = vectors();
    let n = v.keys["rsa2048"].jwk["n"].as_str().unwrap().to_owned();
    let jwk = |extra: &str| format!(r#"{{"kty":"RSA","n":"{n}","e":"AQAB"{extra}}}"#);
    use tatarus_crypto::sig::JwkError;
    let cases: [(&str, KeyError); 12] = [
        (r#","d":"AQAB""#, JwkError::PrivateKey.into()),
        (r#","p":"AQAB""#, JwkError::PrivateKey.into()),
        (r#","qi":"AQAB""#, JwkError::PrivateKey.into()),
        (r#","alg":"RS384""#, JwkError::AlgorithmMismatch.into()),
        (r#","alg":"PS256""#, JwkError::AlgorithmMismatch.into()),
        (r#","use":"enc""#, JwkError::UseMismatch.into()),
        (
            r#","crv":"P-256""#,
            JwkError::UnexpectedMember("crv").into(),
        ),
        (r#","x":"AQAB""#, JwkError::UnexpectedMember("x").into()),
        (r#","n":"AQAB""#, JwkError::Syntax.into()),
        (r#","e":"AQAB""#, JwkError::Syntax.into()),
        (r#","alg":null"#, JwkError::Syntax.into()),
        (r#","kty":"EC""#, JwkError::Syntax.into()),
    ];
    for (extra, expected) in cases {
        assert_eq!(
            RsaPublicKey::from_jwk(jwk(extra).as_bytes()).unwrap_err(),
            expected,
            "{extra}"
        );
    }
    // Accepted alongside: the members a JWK may carry that this reader does
    // not act on.
    let with_extras = jwk(r#","alg":"RS256","use":"sig","kid":"k1","x5t":"abc""#);
    assert!(RsaPublicKey::from_jwk(with_extras.as_bytes()).is_ok());

    for (text, expected) in [
        (
            r#"{"n":"AQAB","e":"AQAB"}"#.to_owned(),
            JwkError::MissingMember("kty"),
        ),
        (
            r#"{"kty":"RSA","e":"AQAB"}"#.to_owned(),
            JwkError::MissingMember("n"),
        ),
        (
            format!(r#"{{"kty":"RSA","n":"{n}"}}"#),
            JwkError::MissingMember("e"),
        ),
        (
            r#"{"kty":"oct","k":"AQAB"}"#.to_owned(),
            JwkError::PrivateKey,
        ),
        (
            r#"{"kty":"OKP","crv":"Ed25519","x":"AQAB"}"#.to_owned(),
            JwkError::UnsupportedKeyType,
        ),
        (r#"["RSA","AQAB","AQAB"]"#.to_owned(), JwkError::Syntax),
        (format!("{} ", jwk("")) + "x", JwkError::Syntax),
    ] {
        assert_eq!(
            RsaPublicKey::from_jwk(text.as_bytes()).unwrap_err(),
            KeyError::Jwk(expected),
            "{text}"
        );
    }
}

#[test]
fn the_modulus_must_be_canonical_base64url() {
    let v = vectors();
    let n = v.keys["rsa2048"].jwk["n"].as_str().unwrap().to_owned();
    for bad in [format!("{n}="), format!(" {n}"), n.replace('_', "/")] {
        if bad == n {
            continue;
        }
        let text = format!(r#"{{"kty":"RSA","n":"{bad}","e":"AQAB"}}"#);
        assert_eq!(
            RsaPublicKey::from_jwk(text.as_bytes()).unwrap_err(),
            KeyError::InvalidEncoding,
            "{bad}"
        );
    }
    // Text longer than any 4096-bit modulus is refused before it is decoded.
    let long = "A".repeat(2000);
    let text = format!(r#"{{"kty":"RSA","n":"B{long}","e":"AQAB"}}"#);
    assert_eq!(
        RsaPublicKey::from_jwk(text.as_bytes()).unwrap_err(),
        KeyError::InvalidLength
    );
    // A JWK over 16 KiB is refused whatever it holds.
    let huge = format!(
        r#"{{"kty":"RSA","n":"{n}","e":"AQAB","x5c":["{}"]}}"#,
        "A".repeat(17_000)
    );
    assert_eq!(
        RsaPublicKey::from_jwk(huge.as_bytes()).unwrap_err(),
        KeyError::Jwk(tatarus_crypto::sig::JwkError::Syntax)
    );
}

#[test]
fn from_components_checks_the_same_rules() {
    let v = vectors();
    let n = b64url_decode_strict(v.keys["rsa2048"].jwk["n"].as_str().unwrap()).unwrap();
    let e = [0x01, 0x00, 0x01];
    assert!(RsaPublicKey::from_components(&n, &e).is_ok());
    assert_eq!(
        RsaPublicKey::from_components(&[], &e).unwrap_err(),
        KeyError::InvalidLength
    );
    assert_eq!(
        RsaPublicKey::from_components(&n, &[0x03]).unwrap_err(),
        KeyError::InvalidEncoding
    );
    assert_eq!(
        RsaPublicKey::from_components(&n, &[0x01, 0x00, 0x00, 0x01]).unwrap_err(),
        KeyError::InvalidEncoding
    );
    // 2047 bits: the top bit of a 256-byte number cleared.
    let mut short = n.clone();
    short[0] = 0x7f;
    assert_eq!(
        RsaPublicKey::from_components(&short, &e).unwrap_err(),
        KeyError::InvalidLength
    );
}

#[test]
fn the_modulus_equality_and_hash_are_the_keys() {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let v = vectors();
    let one = key(&v, "rsa2048");
    let other = key(&v, "rsa2048_other");
    let n = b64url_decode_strict(v.keys["rsa2048"].jwk["n"].as_str().unwrap()).unwrap();
    assert_eq!(one.modulus(), n.as_slice());
    assert_eq!(one, key(&v, "rsa2048"));
    assert_ne!(one, other);
    let hash = |k: &RsaPublicKey| {
        let mut hasher = DefaultHasher::new();
        k.hash(&mut hasher);
        hasher.finish()
    };
    assert_eq!(hash(&one), hash(&key(&v, "rsa2048")));
    assert_ne!(hash(&one), hash(&other));
}

#[test]
fn a_jwk_of_exactly_16_kib_is_read_and_one_byte_more_is_not() {
    let v = vectors();
    let n = v.keys["rsa2048"].jwk["n"].as_str().unwrap().to_owned();
    let jwk = |len: usize| {
        let bare = format!(r#"{{"kty":"RSA","n":"{n}","e":"AQAB","x5c":[""]}}"#);
        let filler = "A".repeat(len - bare.len());
        let text = format!(r#"{{"kty":"RSA","n":"{n}","e":"AQAB","x5c":["{filler}"]}}"#);
        assert_eq!(text.len(), len);
        text
    };
    assert!(RsaPublicKey::from_jwk(jwk(16 * 1024).as_bytes()).is_ok());
    assert_eq!(
        RsaPublicKey::from_jwk(jwk(16 * 1024 + 1).as_bytes()).unwrap_err(),
        KeyError::Jwk(tatarus_crypto::sig::JwkError::Syntax)
    );
}

#[test]
fn a_split_or_verified_token_prints_lengths_only() {
    let v = vectors();
    let case = v.tokens.iter().find(|t| t.name == "rs256_2048").unwrap();
    let token = case.compact();
    let parts = split_compact(&token, MAX).unwrap();
    let text = format!("{parts:?}");
    assert!(text.contains("payload_len"), "{text}");
    assert!(!text.contains("idp.example"), "{text}");
    let verified = verify_compact_rs256_pinned(&parts, &key(&v, "rsa2048")).unwrap();
    let text = format!("{verified:?}");
    assert!(text.contains("payload_len"), "{text}");
    assert!(!text.contains("idp.example"), "{text}");
}
