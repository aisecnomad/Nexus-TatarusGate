#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
)]
//! Adapter fixture replay: drives the token adapter through deterministic
//! test vectors loaded from `tests/fixtures/contracts/adapters/token_vectors.json`.

use std::path::PathBuf;

use tatarus_core::{KeyId, ManualClock, ResourceUri, StateIsolation, Subject, UnixMillis, UserHandle};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_token::{TokenExchange, TokenMint, TokenVerifier};

const EPOCH: i64 = 1_700_000_000;

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/contracts/adapters/token_vectors.json")
}

fn load_vectors() -> serde_json::Value {
    let text = std::fs::read_to_string(fixture_path())
        .expect("token_vectors.json must exist");
    serde_json::from_str(&text).expect("valid JSON")
}

fn subject_from_hex(hex: &str) -> Subject {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&bytes[..8]);
    Subject::User(UserHandle::from_bytes(arr))
}

fn isolation_from_str(s: &str) -> StateIsolation {
    match s {
        "per_request" => StateIsolation::PerRequest,
        "single_user" => StateIsolation::SingleUser,
        _ => panic!("unknown isolation: {s}"),
    }
}

#[test]
fn replay_root_token_roundtrip() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "root_token_roundtrip")
        .expect("vector not found");

    let issuer = v["issuer"].as_str().unwrap();
    let sub = subject_from_hex(v["subject_handle_hex"].as_str().unwrap());
    let aud = ResourceUri::parse(v["audience"].as_str().unwrap()).unwrap();
    let presenter = KeyId::parse(v["presenter_key_id"].as_str().unwrap()).unwrap();
    let isolation = isolation_from_str(v["state_isolation"].as_str().unwrap());
    let expected_lifetime = v["expected_lifetime_secs"].as_i64().unwrap();
    let expected_hops = v["expected_hop_remaining"].as_u64().unwrap() as u8;

    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let clock = ManualClock::new(UnixMillis::from_secs(EPOCH));
    let mint = TokenMint::new(issuer, &key, &clock);

    let minted = mint.mint_root(sub, aud.clone(), presenter.clone(), isolation).unwrap();

    assert_eq!(minted.claims().lifetime_secs(), expected_lifetime);
    assert_eq!(minted.claims().hop_remaining(), expected_hops);

    let verifier = TokenVerifier::new(issuer, &clock);
    let verified = verifier.verify(
        minted.compact(),
        &key.public_key(),
        &aud,
        &presenter,
    );
    assert!(verified.is_ok(), "root token must verify");
}

#[test]
fn replay_exchange_narrows_hops() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "exchange_narrows_hops")
        .expect("vector not found");

    let issuer = v["issuer"].as_str().unwrap();
    let sub = subject_from_hex(v["subject_handle_hex"].as_str().unwrap());
    let aud = ResourceUri::parse(v["audience"].as_str().unwrap()).unwrap();
    let presenter = KeyId::parse(v["presenter_key_id"].as_str().unwrap()).unwrap();
    let child_presenter = KeyId::parse(v["child_presenter_key_id"].as_str().unwrap()).unwrap();
    let isolation = isolation_from_str(v["state_isolation"].as_str().unwrap());
    let expected_child_hops = v["expected_child_hops"].as_u64().unwrap() as u8;

    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let clock = ManualClock::new(UnixMillis::from_secs(EPOCH));
    let mint = TokenMint::new(issuer, &key, &clock);

    let minted = mint.mint_root(sub.clone(), aud.clone(), presenter.clone(), isolation).unwrap();

    let verifier = TokenVerifier::new(issuer, &clock);
    let verified = verifier.verify(
        minted.compact(),
        &key.public_key(),
        &aud,
        &presenter,
    ).unwrap();

    let exchange = TokenExchange::new(issuer, &key, &clock);
    let child = exchange.exchange(
        &verified,
        sub,
        &aud,
        child_presenter,
        true,
        isolation,
    ).unwrap();

    assert_eq!(child.claims().hops_remaining(), expected_child_hops);
}

#[test]
fn replay_wrong_issuer_rejected() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "wrong_issuer_rejected")
        .expect("vector not found");

    let issuer = v["issuer"].as_str().unwrap();
    let wrong_issuer = v["wrong_issuer"].as_str().unwrap();
    let sub = subject_from_hex(v["subject_handle_hex"].as_str().unwrap());
    let aud = ResourceUri::parse(v["audience"].as_str().unwrap()).unwrap();
    let presenter = KeyId::parse(v["presenter_key_id"].as_str().unwrap()).unwrap();
    let isolation = isolation_from_str(v["state_isolation"].as_str().unwrap());

    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let clock = ManualClock::new(UnixMillis::from_secs(EPOCH));
    let mint = TokenMint::new(issuer, &key, &clock);

    let minted = mint.mint_root(sub, aud.clone(), presenter.clone(), isolation).unwrap();

    let wrong_verifier = TokenVerifier::new(wrong_issuer, &clock);
    let result = wrong_verifier.verify(
        minted.compact(),
        &key.public_key(),
        &aud,
        &presenter,
    );
    assert!(result.is_err(), "wrong issuer must be rejected");
}

#[test]
fn replay_wrong_key_rejected() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "wrong_key_rejected")
        .expect("vector not found");

    let issuer = v["issuer"].as_str().unwrap();
    let sub = subject_from_hex(v["subject_handle_hex"].as_str().unwrap());
    let aud = ResourceUri::parse(v["audience"].as_str().unwrap()).unwrap();
    let presenter = KeyId::parse(v["presenter_key_id"].as_str().unwrap()).unwrap();
    let isolation = isolation_from_str(v["state_isolation"].as_str().unwrap());

    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let wrong_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let clock = ManualClock::new(UnixMillis::from_secs(EPOCH));
    let mint = TokenMint::new(issuer, &key, &clock);

    let minted = mint.mint_root(sub, aud.clone(), presenter.clone(), isolation).unwrap();

    let verifier = TokenVerifier::new(issuer, &clock);
    let result = verifier.verify(
        minted.compact(),
        &wrong_key.public_key(),
        &aud,
        &presenter,
    );
    assert!(result.is_err(), "wrong signing key must be rejected");
}
