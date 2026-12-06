#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
//! Adapter fixture replay: drives the HTTP signature adapter through
//! deterministic test vectors loaded from
//! `tests/fixtures/contracts/adapters/httpsig_vectors.json`.

use std::path::PathBuf;

use tatarus_core::{ManualClock, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_httpsig::{
    HttpSigner, HttpVerifier,
    component::{ComponentId, MessageComponents},
};

const EPOCH: i64 = 1_700_000_000;

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/contracts/adapters/httpsig_vectors.json")
}

fn load_vectors() -> serde_json::Value {
    let text = std::fs::read_to_string(fixture_path())
        .expect("httpsig_vectors.json must exist");
    serde_json::from_str(&text).expect("valid JSON")
}

fn build_request_components(v: &serde_json::Value) -> MessageComponents {
    let mut mc = MessageComponents::new();
    if let Some(method) = v.get("method").and_then(|m| m.as_str()) {
        mc.set(ComponentId::Method, method);
    }
    if let Some(uri) = v.get("target_uri").and_then(|m| m.as_str()) {
        mc.set(ComponentId::TargetUri, uri);
    }
    if let Some(auth) = v.get("authority").and_then(|m| m.as_str()) {
        mc.set(ComponentId::Authority, auth);
    }
    if let Some(ct) = v.get("content_type").and_then(|m| m.as_str()) {
        mc.set(ComponentId::Header("content-type".to_owned()), ct);
    }
    mc
}

fn build_response_components(v: &serde_json::Value) -> MessageComponents {
    let mut mc = MessageComponents::new();
    if let Some(status) = v.get("status").and_then(|m| m.as_str()) {
        mc.set(ComponentId::Status, status);
    }
    if let Some(ct) = v.get("content_type").and_then(|m| m.as_str()) {
        mc.set(ComponentId::Header("content-type".to_owned()), ct);
    }
    mc
}

#[test]
fn replay_sign_verify_roundtrip() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "sign_verify_roundtrip")
        .expect("vector not found");

    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let clock = ManualClock::new(UnixMillis::from_secs(EPOCH));
    let signer = HttpSigner::new(&key, &clock);
    let mc = build_request_components(v);
    let signed = signer.sign_request(&mc, None).unwrap();

    let pub_key = key.public_key();
    let verifier = HttpVerifier::new(&pub_key, &clock);
    let result = verifier.verify(&signed.signature, &signed.signature_input, &mc, None);

    let expect = v["expect_verify"].as_str().unwrap_or("pass");
    if expect == "pass" {
        assert!(result.is_ok(), "sign_verify_roundtrip must pass");
    } else {
        assert!(result.is_err(), "sign_verify_roundtrip must fail");
    }
}

#[test]
fn replay_tampered_method_rejected() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "tampered_method_rejected")
        .expect("vector not found");

    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let clock = ManualClock::new(UnixMillis::from_secs(EPOCH));
    let signer = HttpSigner::new(&key, &clock);
    let mc = build_request_components(v);
    let signed = signer.sign_request(&mc, None).unwrap();

    let tampered_method = v["tampered_method"].as_str().unwrap();
    let mut tampered = mc.clone();
    tampered.set(ComponentId::Method, tampered_method);

    let pub_key = key.public_key();
    let verifier = HttpVerifier::new(&pub_key, &clock);
    let result = verifier.verify(&signed.signature, &signed.signature_input, &tampered, None);
    assert!(result.is_err(), "tampered method must be rejected");
}

#[test]
fn replay_wrong_key_rejected() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "wrong_key_rejected")
        .expect("vector not found");

    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let wrong_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let clock = ManualClock::new(UnixMillis::from_secs(EPOCH));
    let signer = HttpSigner::new(&key, &clock);
    let mc = build_request_components(v);
    let signed = signer.sign_request(&mc, None).unwrap();

    let wrong_pub = wrong_key.public_key();
    let verifier = HttpVerifier::new(&wrong_pub, &clock);
    let result = verifier.verify(&signed.signature, &signed.signature_input, &mc, None);
    assert!(result.is_err(), "wrong key must be rejected");
}

#[test]
fn replay_response_sign_verify() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "response_sign_verify")
        .expect("vector not found");

    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let clock = ManualClock::new(UnixMillis::from_secs(EPOCH));
    let signer = HttpSigner::new(&key, &clock);
    let mc = build_response_components(v);
    let signed = signer.sign_response(&mc, None).unwrap();

    let pub_key = key.public_key();
    let verifier = HttpVerifier::new(&pub_key, &clock);
    let result = verifier.verify(&signed.signature, &signed.signature_input, &mc, None);
    assert!(result.is_ok(), "response sign-verify must pass");
}
