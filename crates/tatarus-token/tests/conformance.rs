#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
//! Token profile conformance suite.
//!
//! This integration test validates that the delegation token implementation
//! conforms to the TatarusGate token profile:
//!
//! | Requirement | Rule |
//! |---|---|
//! | **Algorithm** | Only Ed25519 (via `tatarus-crypto`) |
//! | **Token type** | `at+jwt` |
//! | **Subject** | Opaque (`Subject` wraps a `UserHandle`, not a human-readable name) |
//! | **Audience** | Exactly one `ResourceUri` |
//! | **Lifetime** | At most 60 seconds |
//! | **Hop budget** | At most 3 |
//! | **Issuer** | Present and checked |
//! | **Presenter binding** | `cnf.jkt` matches a `KeyId` (JWK thumbprint) |
//! | **State isolation** | Carried in every token |
//! | **Exchange** | Authority only narrows: child ≤ parent in lifetime, hops, audience |
//! | **Canonical payload** | RFC 8785 canonical JSON |
//! | **Clock skew** | 5 seconds tolerance |

use std::time::Duration;

use base64::prelude::*;
use tatarus_core::{
    KeyId, ManualClock, Namespace, ResourceUri, StateIsolation, Subject, UnixMillis, UserHandle,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_token::{MintRequest, MintedToken, TokenExchange, TokenMint, TokenVerifier};

const ISSUER: &str = "tatarus-conformance";

fn setup() -> (SigningKey, ManualClock) {
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let clock = ManualClock::new(UnixMillis::from_secs(1_700_000_000));
    (key, clock)
}

fn test_subject() -> Subject {
    Subject::User(UserHandle::from_bytes([0x42; 8]))
}

fn test_resource() -> ResourceUri {
    ResourceUri::parse("https://api.example.com/v1").unwrap()
}

fn test_namespace() -> Namespace {
    Namespace::parse("conformance-tenant").unwrap()
}

fn test_presenter() -> KeyId {
    KeyId::parse("presenter-thumbprint-01").unwrap()
}

fn child_presenter() -> KeyId {
    KeyId::parse("child-presenter-thumbprint").unwrap()
}

fn mint_root(key: &SigningKey, clock: &ManualClock) -> MintedToken {
    let mint = TokenMint::new(ISSUER.into(), key, clock);
    mint.mint(MintRequest {
        sub: test_subject(),
        aud: test_resource(),
        ns: test_namespace(),
        presenter_key: test_presenter(),
        hops: 3,
        state_isolation: StateIsolation::PerRequest,
        lifetime_secs: 30,
    })
    .unwrap()
}

fn b64url_decode(input: &str) -> Vec<u8> {
    BASE64_URL_SAFE_NO_PAD
        .decode(input)
        .unwrap_or_default()
}

fn extract_header(compact: &str) -> serde_json::Value {
    let header_b64 = compact.split('.').next().unwrap_or("");
    let bytes = b64url_decode(header_b64);
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn extract_payload(compact: &str) -> serde_json::Value {
    let mut parts = compact.split('.');
    let _header = parts.next();
    let payload_b64 = parts.next().unwrap_or("");
    let bytes = b64url_decode(payload_b64);
    serde_json::from_slice(&bytes).unwrap_or_default()
}

// ── PROFILE CONFORMANCE ────────────────────────────────────────────

#[test]
fn c01_algorithm_is_ed25519() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);
    let header = extract_header(&minted.compact);
    assert_eq!(header.get("alg").and_then(|v| v.as_str()), Some("Ed25519"));
}

#[test]
fn c02_token_type_is_at_jwt() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);
    let header = extract_header(&minted.compact);
    assert_eq!(header.get("typ").and_then(|v| v.as_str()), Some("at+jwt"));
}

#[test]
fn c03_audience_is_single_resource_uri() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);
    assert!(minted.claims.audience_matches(&test_resource()));
    assert!(!minted
        .claims
        .audience_matches(&ResourceUri::parse("https://other.example.com").unwrap()));
}

#[test]
fn c04_lifetime_capped_at_60_seconds() {
    let (key, clock) = setup();
    let mint = TokenMint::new(ISSUER.into(), &key, &clock);

    let over = mint.mint(MintRequest {
        sub: test_subject(),
        aud: test_resource(),
        ns: test_namespace(),
        presenter_key: test_presenter(),
        hops: 1,
        state_isolation: StateIsolation::PerRequest,
        lifetime_secs: 61,
    });
    assert!(over.is_err(), "conformance: >60s lifetime must be rejected");

    let at_cap = mint
        .mint(MintRequest {
            sub: test_subject(),
            aud: test_resource(),
            ns: test_namespace(),
            presenter_key: test_presenter(),
            hops: 1,
            state_isolation: StateIsolation::PerRequest,
            lifetime_secs: 60,
        })
        .unwrap();
    assert_eq!(at_cap.claims.lifetime_secs(), 60);
}

#[test]
fn c05_hop_budget_capped_at_3() {
    let (key, clock) = setup();
    let mint = TokenMint::new(ISSUER.into(), &key, &clock);

    let over = mint.mint(MintRequest {
        sub: test_subject(),
        aud: test_resource(),
        ns: test_namespace(),
        presenter_key: test_presenter(),
        hops: 4,
        state_isolation: StateIsolation::PerRequest,
        lifetime_secs: 30,
    });
    assert!(over.is_err(), "conformance: >3 hops must be rejected");
}

#[test]
fn c06_issuer_verified_on_check() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);

    let wrong_verifier = TokenVerifier::new("wrong-issuer".into(), &clock);
    let result = wrong_verifier.verify(
        &minted.compact,
        &key.public_key(),
        &test_resource(),
        &test_presenter(),
    );
    assert!(result.is_err(), "conformance: wrong issuer must be rejected");
}

#[test]
fn c07_presenter_binding_checked() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);

    let verifier = TokenVerifier::new(ISSUER.into(), &clock);
    let wrong_key = KeyId::parse("wrong-presenter-key").unwrap();
    let result = verifier.verify(
        &minted.compact,
        &key.public_key(),
        &test_resource(),
        &wrong_key,
    );
    assert!(
        result.is_err(),
        "conformance: wrong presenter key must be rejected"
    );
}

#[test]
fn c08_state_isolation_carried_through_exchange() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);
    assert_eq!(minted.claims.state_isolation(), StateIsolation::PerRequest);

    let verifier = TokenVerifier::new(ISSUER.into(), &clock);
    let verified = verifier
        .verify(
            &minted.compact,
            &key.public_key(),
            &test_resource(),
            &test_presenter(),
        )
        .unwrap();

    let exchange = TokenExchange::new(&key, &clock);
    let child = exchange
        .exchange(
            &verified,
            test_subject(),
            &test_resource(),
            &child_presenter(),
            15,
        )
        .unwrap();

    assert_eq!(child.claims.state_isolation(), StateIsolation::PerRequest);
}

#[test]
fn c09_exchange_spends_exactly_one_hop() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);
    assert_eq!(minted.claims.hops_remaining(), 3);

    let verifier = TokenVerifier::new(ISSUER.into(), &clock);
    let verified = verifier
        .verify(
            &minted.compact,
            &key.public_key(),
            &test_resource(),
            &test_presenter(),
        )
        .unwrap();

    let exchange = TokenExchange::new(&key, &clock);
    let child = exchange
        .exchange(
            &verified,
            test_subject(),
            &test_resource(),
            &child_presenter(),
            15,
        )
        .unwrap();
    assert_eq!(child.claims.hops_remaining(), 2);
}

#[test]
fn c10_child_cannot_outlive_parent() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);

    let verifier = TokenVerifier::new(ISSUER.into(), &clock);
    let verified = verifier
        .verify(
            &minted.compact,
            &key.public_key(),
            &test_resource(),
            &test_presenter(),
        )
        .unwrap();

    clock.advance(Duration::from_secs(20));

    let exchange = TokenExchange::new(&key, &clock);
    let child = exchange
        .exchange(
            &verified,
            test_subject(),
            &test_resource(),
            &child_presenter(),
            60,
        )
        .unwrap();

    assert!(
        child.claims.lifetime_secs() <= 10,
        "conformance: child lifetime {} exceeds parent remaining ~10s",
        child.claims.lifetime_secs()
    );
}

#[test]
fn c11_expired_token_rejected_with_skew_tolerance() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);

    clock.advance(Duration::from_secs(34));
    let verifier = TokenVerifier::new(ISSUER.into(), &clock);
    let result = verifier.verify(
        &minted.compact,
        &key.public_key(),
        &test_resource(),
        &test_presenter(),
    );
    assert!(
        result.is_ok(),
        "conformance: within 5s skew window should still pass"
    );

    clock.advance(Duration::from_secs(2));
    let result2 = verifier.verify(
        &minted.compact,
        &key.public_key(),
        &test_resource(),
        &test_presenter(),
    );
    assert!(
        result2.is_err(),
        "conformance: past 5s skew window must be rejected"
    );
}

#[test]
fn c12_zero_lifetime_rejected() {
    let (key, clock) = setup();
    let mint = TokenMint::new(ISSUER.into(), &key, &clock);

    let result = mint.mint(MintRequest {
        sub: test_subject(),
        aud: test_resource(),
        ns: test_namespace(),
        presenter_key: test_presenter(),
        hops: 1,
        state_isolation: StateIsolation::PerRequest,
        lifetime_secs: 0,
    });
    assert!(result.is_err(), "conformance: zero lifetime must be rejected");
}

#[test]
fn c13_canonical_payload_determinism() {
    let (key, clock) = setup();
    let m1 = mint_root(&key, &clock);
    let m2 = mint_root(&key, &clock);

    let p1 = extract_payload(&m1.compact);
    let p2 = extract_payload(&m2.compact);

    assert_eq!(p1.get("iss"), p2.get("iss"));
    assert_eq!(p1.get("aud"), p2.get("aud"));
    assert_eq!(p1.get("iat"), p2.get("iat"));
    assert_eq!(p1.get("exp"), p2.get("exp"));
}

#[test]
fn c14_child_cannot_widen_audience() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);

    let verifier = TokenVerifier::new(ISSUER.into(), &clock);
    let verified = verifier
        .verify(
            &minted.compact,
            &key.public_key(),
            &test_resource(),
            &test_presenter(),
        )
        .unwrap();

    let exchange = TokenExchange::new(&key, &clock);
    let wider = ResourceUri::parse("https://wider.example.com").unwrap();
    let result = exchange.exchange(
        &verified,
        test_subject(),
        &wider,
        &child_presenter(),
        15,
    );
    assert!(result.is_err(), "conformance: child cannot widen audience");
}

#[test]
fn c15_signature_verified_against_issuer_key() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);

    let other_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let verifier = TokenVerifier::new(ISSUER.into(), &clock);
    let result = verifier.verify(
        &minted.compact,
        &other_key.public_key(),
        &test_resource(),
        &test_presenter(),
    );
    assert!(
        result.is_err(),
        "conformance: wrong key must fail signature check"
    );
}

#[test]
fn c16_jti_is_unique_per_mint() {
    let (key, clock) = setup();
    let m1 = mint_root(&key, &clock);
    let m2 = mint_root(&key, &clock);
    assert_ne!(m1.claims.jti(), m2.claims.jti());
}

#[test]
fn c17_txn_is_unique_per_root() {
    let (key, clock) = setup();
    let m1 = mint_root(&key, &clock);
    let m2 = mint_root(&key, &clock);
    assert_ne!(m1.claims.txn(), m2.claims.txn());
}

#[test]
fn c18_exchange_preserves_tree_identity() {
    let (key, clock) = setup();
    let minted = mint_root(&key, &clock);

    let verifier = TokenVerifier::new(ISSUER.into(), &clock);
    let verified = verifier
        .verify(
            &minted.compact,
            &key.public_key(),
            &test_resource(),
            &test_presenter(),
        )
        .unwrap();

    let parent_txn = verified.claims().txn().clone();

    let exchange = TokenExchange::new(&key, &clock);
    let child = exchange
        .exchange(
            &verified,
            test_subject(),
            &test_resource(),
            &child_presenter(),
            15,
        )
        .unwrap();

    assert_eq!(child.claims.txn(), &parent_txn);
}
