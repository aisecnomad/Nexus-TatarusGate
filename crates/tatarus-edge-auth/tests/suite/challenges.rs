//! The answers: status codes, error codes and `WWW-Authenticate`
//! challenges, exactly.

use std::time::Duration;

use serde_json::json;
use tatarus_edge_auth::{ErrorCode, Gate, MemoryDpopSessions, Reason, metadata_url};

use crate::common::*;

const METADATA: &str = "https://gate.example/.well-known/oauth-protected-resource/mcp";
const ALGS: &str = r#"algs="ES256 EdDSA""#;

fn bearer(error: Option<&str>) -> String {
    match error {
        None => format!(r#"Bearer resource_metadata="{METADATA}""#),
        Some(code) => format!(
            r#"Bearer error="{code}", error_description="{}", resource_metadata="{METADATA}""#,
            description(code)
        ),
    }
}

fn dpop(error: Option<&str>) -> String {
    match error {
        None => format!(r#"DPoP {ALGS}, resource_metadata="{METADATA}""#),
        Some(code) => format!(
            r#"DPoP error="{code}", error_description="{}", {ALGS}, resource_metadata="{METADATA}""#,
            description(code)
        ),
    }
}

fn description(code: &str) -> &'static str {
    match code {
        "invalid_request" => "The request's credentials are malformed",
        "invalid_token" => "The access token is not valid for this resource",
        "invalid_dpop_proof" => "The DPoP proof is not valid for this request",
        "insufficient_user_authentication" => "A more recent sign-in is required",
        other => panic!("unknown code {other}"),
    }
}

#[test]
fn the_metadata_url_follows_rfc_9728() {
    assert_eq!(metadata_url(config().resource()), METADATA);
}

#[test]
fn no_credentials_get_both_challenges_without_an_error() {
    let gate = gate();
    let refusal = Req::post().admit(&gate, &open_route(), now()).unwrap_err();
    assert_eq!(refusal.status(), 401);
    assert_eq!(refusal.error_code(), None);
    assert_eq!(refusal.retry_after_secs(), None);
    assert_eq!(
        refusal.www_authenticate(gate.config()),
        vec![bearer(None), dpop(None)]
    );
    // On a route that requires DPoP, only the DPoP challenge.
    let refusal = Req::post().admit(&gate, &dpop_route(), now()).unwrap_err();
    assert_eq!(refusal.www_authenticate(gate.config()), vec![dpop(None)]);
}

#[test]
fn a_bad_bearer_token_is_invalid_token_on_the_bearer_challenge() {
    let gate = gate();
    let mut expired = claims(OKTA);
    expired["exp"] = json!(NOW_SECS - 61);
    expired["iat"] = json!(NOW_SECS - 120);
    let token = okta_token(&expired);
    let refusal = Req::bearer(&token)
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.status(), 401);
    assert_eq!(refusal.error_code(), Some(ErrorCode::InvalidToken));
    let challenges = refusal.www_authenticate(gate.config());
    assert_eq!(challenges, vec![bearer(Some("invalid_token")), dpop(None)]);
    // Nothing of the token or its subject is quoted back.
    let segments: Vec<&str> = token.split('.').collect();
    for challenge in &challenges {
        for segment in &segments {
            assert!(!challenge.contains(segment));
        }
        assert!(!challenge.contains("00u1a2b3c4d5e6f7g8h9"));
    }
}

#[test]
fn a_bad_proof_is_invalid_dpop_proof_on_the_dpop_challenge() {
    let gate = gate();
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let proof = Client::es256().proof("POST", RESOURCE, &token);
    let refusal = Req::dpop(&token, &proof)
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.reason(), Reason::KeyMismatch);
    assert_eq!(refusal.status(), 401);
    assert_eq!(
        refusal.www_authenticate(gate.config()),
        vec![bearer(None), dpop(Some("invalid_dpop_proof"))]
    );
}

#[test]
fn when_only_dpop_can_succeed_only_the_dpop_challenge_is_sent() {
    let gate = gate();
    let client = Client::es256();
    // A bearer token on a route that requires DPoP.
    let token = okta_token(&claims(OKTA));
    let refusal = Req::bearer(&token)
        .admit(&gate, &dpop_route(), now())
        .unwrap_err();
    assert_eq!(
        refusal.www_authenticate(gate.config()),
        vec![dpop(Some("invalid_token"))]
    );
    // A bound token as a bearer token.
    let bound_token = okta_token(&bound(claims(OKTA), &client));
    let refusal = Req::bearer(&bound_token)
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(
        refusal.www_authenticate(gate.config()),
        vec![dpop(Some("invalid_token"))]
    );
    // A session held to DPoP.
    let proof = client.proof("POST", RESOURCE, &bound_token);
    assert!(
        Req::dpop(&bound_token, &proof)
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
    let refusal = Req::bearer(&token)
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.reason(), Reason::SessionHeldToDpop);
    assert_eq!(
        refusal.www_authenticate(gate.config()),
        vec![dpop(Some("invalid_token"))]
    );
}

#[test]
fn a_stale_sign_in_gets_a_step_up_challenge_with_max_age() {
    let gate = gate();
    let route = open_route()
        .with_max_auth_age(Duration::from_secs(300))
        .unwrap();
    let token = okta_token(&claims(OKTA));
    let refusal = Req::bearer(&token).admit(&gate, &route, now()).unwrap_err();
    assert_eq!(refusal.status(), 401);
    assert_eq!(
        refusal.error_code(),
        Some(ErrorCode::InsufficientUserAuthentication)
    );
    assert_eq!(
        refusal.www_authenticate(gate.config()),
        vec![
            format!(
                r#"Bearer error="insufficient_user_authentication", error_description="A more recent sign-in is required", max_age="300", resource_metadata="{METADATA}""#
            ),
            dpop(None),
        ]
    );
}

#[test]
fn malformed_credentials_are_a_400_invalid_request() {
    let gate = gate();
    let token = okta_token(&claims(OKTA));
    let refusal = Req::bearer(&token)
        .authorization("Bearer x")
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.status(), 400);
    assert_eq!(refusal.error_code(), Some(ErrorCode::InvalidRequest));
    assert_eq!(
        refusal.www_authenticate(gate.config()),
        vec![bearer(Some("invalid_request")), dpop(None)]
    );
    let refusal = Req::bearer(&token)
        .proof("a.b.c")
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.status(), 400);
}

#[test]
fn an_outage_is_a_503_with_retry_after_and_no_challenge() {
    let gate = Gate::new(config(), DownStore, MemoryDpopSessions::new(1));
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", RESOURCE, &token);
    let refusal = Req::dpop(&token, &proof)
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.status(), 503);
    assert_eq!(refusal.error_code(), None);
    assert_eq!(refusal.retry_after_secs(), Some(1));
    assert!(refusal.www_authenticate(gate.config()).is_empty());
}

#[test]
fn every_error_code_has_its_wire_name_and_a_fixed_description() {
    for (code, name) in [
        (ErrorCode::InvalidRequest, "invalid_request"),
        (ErrorCode::InvalidToken, "invalid_token"),
        (ErrorCode::InvalidDpopProof, "invalid_dpop_proof"),
        (
            ErrorCode::InsufficientUserAuthentication,
            "insufficient_user_authentication",
        ),
    ] {
        assert_eq!(code.as_str(), name);
        assert_eq!(code.description(), description(name));
    }
}
