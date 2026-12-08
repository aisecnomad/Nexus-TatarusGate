//! Replay the signed reference access-token corpus against the Rust identifier types.

use serde::Deserialize;
use tatarus_core::{Jti, Subject, Txn};
use tatarus_crypto::jws::{split_compact, verify_compact_pinned};
use tatarus_crypto::{PublicKey, SignatureAlgorithm, b64_decode_strict};

#[derive(Deserialize)]
struct Corpus {
    issuer_pin: IssuerPin,
    registration: Registration,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct IssuerPin {
    public_key_pem: String,
}

#[derive(Deserialize)]
struct Registration {
    subject: Subject,
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    expected_http: u16,
    jws: FlattenedJws,
}

#[derive(Deserialize)]
struct FlattenedJws {
    protected: String,
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
struct TokenIds {
    #[serde(rename = "jti")]
    _jti: Jti,
    #[serde(rename = "txn")]
    _txn: Txn,
    sub: Subject,
}

#[test]
fn every_accepted_reference_token_has_canonical_signed_identifiers() {
    let corpus: Corpus = serde_json::from_str(include_str!(
        "../../../conformance/vectors/token-profile.json"
    ))
    .expect("read the Phase 0 token corpus");
    let pem = corpus.issuer_pin.public_key_pem.trim_end_matches('\n');
    let spki: String = pem
        .strip_prefix("-----BEGIN PUBLIC KEY-----\n")
        .and_then(|body| body.strip_suffix("\n-----END PUBLIC KEY-----"))
        .expect("fixture issuer is a public key in PEM format")
        .lines()
        .collect();
    let der = b64_decode_strict(&spki).expect("decode the PEM body");
    let key = PublicKey::from_spki_der(&der).expect("load the pinned issuer key");
    assert_eq!(key.algorithm(), SignatureAlgorithm::Es256);

    let mut accepted = corpus
        .vectors
        .iter()
        .filter(|vector| vector.expected_http == 200)
        .peekable();
    assert!(
        accepted.peek().is_some(),
        "the corpus must include an accepted token"
    );
    for vector in accepted {
        let jws = &vector.jws;
        let token = format!("{}.{}.{}", jws.protected, jws.payload, jws.signature);
        let parts = split_compact(&token, 8192).expect("parse the compact token");
        let verified = verify_compact_pinned(&parts, &key).expect("authenticate the fixture");
        let ids: TokenIds = serde_json::from_slice(verified.payload()).unwrap_or_else(|error| {
            panic!("{} failed Rust identifier decoding: {error}", vector.id)
        });
        assert_eq!(ids.sub, corpus.registration.subject, "{}", vector.id);
    }

    // TG-AUD-042: Cryptographic negative vectors must fail pinned JWS verification.
    for negative_id in [
        "unpinned-signing-key",
        "rs256-with-es256-issuer-pin",
        "alg-none",
        "hs256-alg-confusion",
    ] {
        let vector = corpus
            .vectors
            .iter()
            .find(|v| v.id == negative_id)
            .unwrap_or_else(|| panic!("missing negative corpus vector {negative_id}"));
        assert_eq!(vector.expected_http, 401, "{negative_id}");
        let jws = &vector.jws;
        let token = format!("{}.{}.{}", jws.protected, jws.payload, jws.signature);
        let outcome = split_compact(&token, 8192)
            .and_then(|parts| verify_compact_pinned(&parts, &key).map(|_| ()));
        assert!(
            outcome.is_err(),
            "negative vector {negative_id} unexpectedly passed pinned JWS verification"
        );
    }
}
