//! The limits, pinned to their values and tested at their edges.

use std::time::Duration;

use serde_json::{Value, json};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_edge_auth::{
    DEFAULT_CAPACITY, DEFAULT_EXP_LEEWAY, DEFAULT_LEEWAY, DEFAULT_MAX_TOKEN_LIFETIME,
    DEFAULT_SESSION_HOLD, EdgeConfig, HttpsUri, IssuerKey, MAX_CLAIM_LEN, MAX_EXP_LEEWAY,
    MAX_ISSUER_LEN, MAX_ISSUERS, MAX_JTI_LEN, MAX_KEYS_PER_ISSUER, MAX_KID_LEN, MAX_LEEWAY,
    MAX_MAX_AUTH_AGE, MAX_MAX_TOKEN_LIFETIME, MAX_PROOF_JTI_LEN, MAX_PROOF_LEN, MAX_SESSION_HOLD,
    MAX_TOKEN_LEN, MAX_URI_LEN, MIN_MAX_TOKEN_LIFETIME, MIN_SESSION_HOLD, PinnedKey, ProofRefusal,
    ProofRequest, TokenRefusal, verify_access_token, verify_proof,
};

use crate::common::*;

const DAY: u64 = 24 * 60 * 60;

/// The values ADR 0025 gives, as amended by review CR-09: `exp` gets no
/// leeway (the ADR's 60 s applies to `iat`, `nbf` and `auth_time` only), the
/// default maximum lifetime is an hour rather than a day, and a day is the
/// most that can be configured rather than a week.
#[test]
fn every_limit_has_the_value_adr_0025_gives() {
    assert_eq!(DEFAULT_LEEWAY, Duration::from_secs(60));
    assert_eq!(MAX_LEEWAY, Duration::from_secs(300));
    assert_eq!(DEFAULT_EXP_LEEWAY, Duration::ZERO);
    assert_eq!(MAX_EXP_LEEWAY, Duration::from_secs(30));
    assert!(MAX_EXP_LEEWAY < MIN_MAX_TOKEN_LIFETIME);
    assert_eq!(DEFAULT_MAX_TOKEN_LIFETIME, Duration::from_secs(3600));
    assert_eq!(MIN_MAX_TOKEN_LIFETIME, Duration::from_secs(60));
    assert_eq!(MAX_MAX_TOKEN_LIFETIME, Duration::from_secs(DAY));
    assert_eq!(DEFAULT_SESSION_HOLD, Duration::from_secs(DAY));
    assert_eq!(MIN_SESSION_HOLD, Duration::from_secs(3600));
    assert_eq!(MAX_SESSION_HOLD, Duration::from_secs(30 * DAY));
    assert_eq!(MAX_MAX_AUTH_AGE, Duration::from_secs(30 * DAY));
    assert_eq!(MAX_ISSUERS, 16);
    assert_eq!(MAX_KEYS_PER_ISSUER, 8);
    assert_eq!(MAX_ISSUER_LEN, 512);
    assert_eq!(MAX_KID_LEN, 256);
    assert_eq!(MAX_TOKEN_LEN, 16 * 1024);
    assert_eq!(MAX_CLAIM_LEN, 1024);
    assert_eq!(MAX_JTI_LEN, 256);
    assert_eq!(MAX_PROOF_LEN, 8 * 1024);
    assert_eq!(MAX_PROOF_JTI_LEN, 256);
    assert_eq!(MAX_URI_LEN, 2048);
    assert_eq!(DEFAULT_CAPACITY, 1_000_000);
}

/// The length of the unpadded base64url encoding of `n` bytes.
fn b64_len(n: usize) -> usize {
    (4 * n).div_ceil(3)
}

/// Pads `header` and `claims` so that their compact JWS, with a signature
/// of `signature_chars` characters, is exactly `target` bytes long.
fn fit(header: &Value, claims: &Value, signature_chars: usize, target: usize) -> (Value, Value) {
    for header_pad in 0..4 {
        let mut header = header.clone();
        header["p"] = json!("x".repeat(header_pad));
        let header_len = b64_len(header.to_string().len());
        let mut claims = claims.clone();
        claims["p"] = json!("");
        let base = claims.to_string().len();
        for claims_pad in 0..target {
            let total = header_len + 1 + b64_len(base + claims_pad) + 1 + signature_chars;
            if total == target {
                claims["p"] = json!("x".repeat(claims_pad));
                return (header, claims);
            }
            if total > target {
                break;
            }
        }
    }
    panic!("no padding reaches {target} bytes");
}

#[test]
fn a_token_of_exactly_the_limit_is_read_and_one_byte_more_is_not() {
    let signer = &keys().keycloak;
    let claims = claims(KEYCLOAK);
    for (target, expected) in [
        (MAX_TOKEN_LEN, Ok(())),
        (MAX_TOKEN_LEN + 1, Err(TokenRefusal::NotCompact)),
    ] {
        let (header, claims) = fit(&header_for(signer), &claims, 86, target);
        let token = sign_jwt(&header, &claims, signer);
        assert_eq!(token.len(), target);
        let verdict = verify_access_token(&token, &config(), now()).map(|_| ());
        assert_eq!(verdict, expected, "{target}");
    }
}

#[test]
fn a_proof_of_exactly_the_limit_is_read_and_one_byte_more_is_not() {
    let client = Client::es256();
    let token = "a.b.c";
    let endpoint = HttpsUri::parse(RESOURCE).unwrap();
    let request = ProofRequest {
        method: "POST",
        endpoint: &endpoint,
        access_token: token,
    };
    let claims = client.proof_claims("POST", RESOURCE, token);
    for (target, expected) in [
        (MAX_PROOF_LEN, Ok(())),
        (MAX_PROOF_LEN + 1, Err(ProofRefusal::NotCompact)),
    ] {
        let (header, claims) = fit(&client.proof_header(), &claims, 86, target);
        let proof = client.sign(&header, &claims);
        assert_eq!(proof.len(), target);
        let verdict = verify_proof(&proof, &request, now()).map(|_| ());
        assert_eq!(verdict, expected, "{target}");
    }
}

#[test]
fn an_issuer_may_pin_exactly_eight_keys() {
    let mut spec = spec();
    spec.issuers[1].keys = (0..MAX_KEYS_PER_ISSUER)
        .map(|n| PinnedKey {
            kid: Some(format!("k{n}")),
            key: if n == 0 {
                keys().keycloak.pinned().key
            } else {
                IssuerKey::es256(
                    SigningKey::generate(SignatureAlgorithm::Es256)
                        .unwrap()
                        .public_key(),
                )
                .unwrap()
            },
        })
        .collect();
    let config = EdgeConfig::new(spec).unwrap();
    assert_eq!(config.issuer(KEYCLOAK).unwrap().keys().len(), 8);
}

#[test]
fn a_sign_in_exactly_a_leeway_ahead_is_accepted() {
    let mut claims = claims(OKTA);
    claims["auth_time"] = json!(NOW_SECS + 60);
    let token = okta_token(&claims);
    let config = config();
    let verified = verify_access_token(&token, &config, now()).unwrap();
    assert_eq!(verified.auth_time(), Some(secs(60)));
    assert_eq!(verified.jti(), claims["jti"].as_str().unwrap());
    let debug = format!("{verified:?}");
    assert!(debug.starts_with("VerifiedAccessToken"));
    assert!(debug.contains("subject_len: 20"));
}
