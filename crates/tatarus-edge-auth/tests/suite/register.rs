//! The register's verifications for the edge, one test each, in the
//! register's words. Each test name starts with the requirement's ID.

use std::time::Duration;

use serde_json::{Value, json};
use tatarus_edge_auth::{Binding, Reason, Route, TokenRefusal, metadata_document};

use crate::common::*;

fn reason(result: Result<tatarus_edge_auth::Admitted, tatarus_edge_auth::Refusal>) -> Reason {
    result.unwrap_err().reason()
}

/// LIFE-014: "Send a request with a DPoP-bound token and (a) a valid proof,
/// (b) a proof signed by another key and (c) a proof made for a different
/// method and URL. (a) passes; (b) and (c) get 401."
#[test]
fn life_014_gate_1_validates_an_offered_dpop_proof() {
    let gate = gate();
    let route = Route::new(TOOLS).unwrap();
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));

    let valid = client.proof("POST", TOOLS, &token);
    assert!(
        Req::dpop(&token, &valid)
            .admit(&gate, &route, now())
            .is_ok()
    );

    let other_key = Client::es256().proof("POST", TOOLS, &token);
    let refusal = Req::dpop(&token, &other_key)
        .admit(&gate, &route, now())
        .unwrap_err();
    assert_eq!(refusal.status(), 401);

    let elsewhere = client.proof("GET", PAYMENTS, &token);
    let refusal = Req::dpop(&token, &elsewhere)
        .admit(&gate, &route, now())
        .unwrap_err();
    assert_eq!(refusal.status(), 401);
}

/// LIFE-018: "Present an otherwise valid token whose type header is JWT, and
/// an ID token: both get 401. The same claims in a token of type at+jwt
/// pass."
#[test]
fn life_018_gate_2_accepts_only_at_jwt() {
    let gate = gate();
    let claims = claims(OKTA);
    let mut jwt_header = header_for(&keys().okta_1);
    jwt_header["typ"] = json!("JWT");
    let typed_jwt = sign_jwt(&jwt_header, &claims, &keys().okta_1);
    let refusal = Req::bearer(&typed_jwt)
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.status(), 401);
    assert_eq!(refusal.reason(), Reason::Token(TokenRefusal::NotTyped));

    let mut id_claims: Value = claims.clone();
    id_claims["aud"] = json!("mcp-desktop");
    id_claims["nonce"] = json!("n-0S6_WzA2Mj");
    id_claims["auth_time"] = json!(NOW_SECS - 30);
    let id_token = sign_jwt(&jwt_header, &id_claims, &keys().okta_1);
    let refusal = Req::bearer(&id_token)
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.status(), 401);

    let access = okta_token(&claims);
    assert!(
        Req::bearer(&access)
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
}

/// IDN-017: "On a route without requireDpop send a request with a valid DPoP
/// proof and a DPoP-bound token; it is accepted and the session records the
/// key. Send one with an invalid proof; it is refused."
#[test]
fn idn_017_the_edge_accepts_dpop_when_offered() {
    let gate = gate();
    let route = open_route();
    assert!(!route.requires_dpop());
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", RESOURCE, &token);
    let admitted = Req::dpop(&token, &proof)
        .admit(&gate, &route, now())
        .unwrap();
    assert_eq!(
        admitted.binding(),
        &Binding::Dpop {
            key: client.key.public_key().key_id()
        }
    );
    // The session now refuses a bearer token: it recorded DPoP.
    let unbound = okta_token(&claims(OKTA));
    assert_eq!(
        reason(Req::bearer(&unbound).admit(&gate, &route, now())),
        Reason::SessionHeldToDpop
    );

    let mut late = client.proof_claims("POST", RESOURCE, &token);
    late["iat"] = json!(NOW_SECS - 120);
    let invalid = client.sign(&client.proof_header(), &late);
    let refusal = Req::dpop(&token, &invalid)
        .admit(&gate, &route, now())
        .unwrap_err();
    assert_eq!(refusal.status(), 401);
}

/// IDN-018: "Establish a session with DPoP key K. Replay the session's token
/// without a proof, and again with a proof from key K2; both are refused. A
/// request with a fresh proof from K is accepted."
#[test]
fn idn_018_a_dpop_session_cannot_fall_back_to_bearer() {
    let gate = gate();
    let route = open_route();
    let k = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &k));
    let proof = k.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &route, now())
            .is_ok()
    );

    assert!(Req::bearer(&token).admit(&gate, &route, secs(1)).is_err());
    let k2 = Client::es256();
    let other = k2.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &other)
            .admit(&gate, &route, secs(1))
            .is_err()
    );

    let fresh = k.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &fresh)
            .admit(&gate, &route, secs(1))
            .is_ok()
    );
}

/// IDN-019: "Set requireDpop on a route and send a bearer-only request from
/// a new session; it is refused. The same request on a route without the
/// setting is accepted."
#[test]
fn idn_019_a_route_can_require_dpop() {
    let gate = gate();
    let token = okta_token(&claims(OKTA));
    let required = Route::new(TOOLS).unwrap().requiring_dpop();
    let refusal = Req::bearer(&token)
        .admit(&gate, &required, now())
        .unwrap_err();
    assert_eq!(refusal.status(), 401);
    assert_eq!(refusal.reason(), Reason::DpopRequired);
    let open = Route::new(TOOLS).unwrap();
    assert!(Req::bearer(&token).admit(&gate, &open, now()).is_ok());
}

/// IDN-020: "Set maxAuthAge on a route. A request whose token's
/// authentication time is older than the limit is not served; one within
/// the limit is served."
#[test]
fn idn_020_a_route_can_require_a_recent_sign_in() {
    let gate = gate();
    let route = open_route()
        .with_max_auth_age(Duration::from_secs(600))
        .unwrap();
    let signed_in = |ago: i64| {
        let mut claims = claims(OKTA);
        claims["auth_time"] = json!(NOW_SECS - ago);
        okta_token(&claims)
    };
    assert!(
        Req::bearer(&signed_in(601))
            .admit(&gate, &route, now())
            .is_err()
    );
    assert!(
        Req::bearer(&signed_in(599))
            .admit(&gate, &route, now())
            .is_ok()
    );
}

/// IDN-041: "On a path where TLS is terminated in front of the verifier,
/// present a DPoP-bound token with no proof and with a proof from another
/// key; both are refused. A proof from the bound key is accepted."
#[test]
fn idn_041_a_token_bound_to_a_dpop_key_needs_that_key() {
    let gate = gate();
    let route = open_route();
    let client = Client::ed25519();
    let token = keycloak_token(&bound(claims(KEYCLOAK), &client));
    assert_eq!(
        reason(Req::bearer(&token).admit(&gate, &route, now())),
        Reason::BoundTokenAsBearer
    );
    let other = Client::ed25519().proof("POST", RESOURCE, &token);
    assert_eq!(
        reason(Req::dpop(&token, &other).admit(&gate, &route, now())),
        Reason::KeyMismatch
    );
    let proof = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &route, now())
            .is_ok()
    );
}

/// IDN-043: "Send a request with a valid DPoP proof, then send the
/// identical proof again; the second request is refused."
#[test]
fn idn_043_the_edge_refuses_a_proof_it_has_seen() {
    let gate = gate();
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", RESOURCE, &token);
    let request = Req::dpop(&token, &proof);
    assert!(request.admit(&gate, &open_route(), now()).is_ok());
    let refusal = request.admit(&gate, &open_route(), now()).unwrap_err();
    assert_eq!(refusal.reason(), Reason::ProofReplayed);
    assert_eq!(refusal.status(), 401);
}

/// IDN-099: "Call each exposed MCP endpoint with no token, an expired token
/// and a token with a bad signature; each is refused with 401 and a
/// WWW-Authenticate challenge."
#[test]
fn idn_099_every_endpoint_is_an_oauth_resource_server() {
    let gate = gate();
    let mut expired = claims(OKTA);
    expired["iat"] = json!(NOW_SECS - 600);
    expired["exp"] = json!(NOW_SECS - 300);
    let expired = okta_token(&expired);
    let forged = sign_jwt(&header_for(stranger()), &claims(OKTA), stranger());
    for endpoint in [RESOURCE, TOOLS, PAYMENTS] {
        for route in [
            Route::new(endpoint).unwrap(),
            Route::new(endpoint).unwrap().requiring_dpop(),
        ] {
            for request in [Req::post(), Req::bearer(&expired), Req::bearer(&forged)] {
                let refusal = request.admit(&gate, &route, now()).unwrap_err();
                assert_eq!(refusal.status(), 401);
                let challenges = refusal.www_authenticate(gate.config());
                assert!(!challenges.is_empty());
                assert!(challenges.iter().all(|challenge| challenge.contains(
                    "resource_metadata=\"https://gate.example/.well-known/oauth-protected-resource/mcp\""
                )));
            }
        }
    }
}

/// IDN-100: "Fetch the protected resource metadata with two different Host
/// headers; the resource value is identical in both responses and equals
/// the configured value." The document takes no request input at all, so
/// no header can change it; the bytes are the same for every request.
#[test]
fn idn_100_the_metadata_resource_is_fixed_by_configuration() {
    let config = config();
    let for_one_host = metadata_document(&config, false);
    let for_another_host = metadata_document(&config, false);
    assert_eq!(for_one_host, for_another_host);
    let document: Value = serde_json::from_str(&for_one_host).unwrap();
    assert_eq!(document["resource"], json!(RESOURCE));
}

/// IDN-101: "Obtain a token from the IdP without a resource parameter, and
/// one with another resource, and present each at an MCP endpoint; both are
/// refused. A token requested with the gateway's resource is accepted." An
/// authorization server without a resource parameter addresses the token to
/// itself or to the client; with another resource, to that resource.
#[test]
fn idn_101_the_token_must_name_this_resource() {
    let gate = gate();
    for aud in [
        json!(OKTA),
        json!("mcp-desktop"),
        json!("https://other.example/mcp"),
    ] {
        let mut claims = claims(OKTA);
        claims["aud"] = aud;
        let refusal = Req::bearer(&okta_token(&claims))
            .admit(&gate, &open_route(), now())
            .unwrap_err();
        assert_eq!(refusal.reason(), Reason::Token(TokenRefusal::WrongAudience));
        assert_eq!(refusal.status(), 401);
    }
    assert!(
        Req::bearer(&okta_token(&claims(OKTA)))
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
}
