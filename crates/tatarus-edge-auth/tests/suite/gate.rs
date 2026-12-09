//! Both gates together: the headers, the binding rules, `requireDpop`,
//! `maxAuthAge`, the replay cache and the session hold.

use std::time::Duration;

use serde_json::json;
use tatarus_edge_auth::{
    Binding, EdgeSpec, Gate, MemoryDpopSessions, MemoryProofReplay, ProofRefusal, Reason, Route,
    SessionId, TokenRefusal,
};

use crate::common::*;

fn reason(result: Result<tatarus_edge_auth::Admitted, tatarus_edge_auth::Refusal>) -> Reason {
    result.unwrap_err().reason()
}

#[test]
fn a_bearer_token_without_a_binding_is_admitted_on_an_open_route() {
    let gate = gate();
    let token = okta_token(&claims(OKTA));
    let admitted = Req::bearer(&token)
        .admit(&gate, &open_route(), now())
        .unwrap();
    assert_eq!(admitted.issuer(), OKTA);
    assert_eq!(admitted.subject(), "00u1a2b3c4d5e6f7g8h9");
    assert_eq!(admitted.client_id(), "mcp-desktop");
    assert_eq!(admitted.binding(), &Binding::Bearer);
    assert_eq!(admitted.expires_at(), secs(290));
    assert_eq!(admitted.session(), SessionId::of_sid(OKTA, "sid-1"));
    assert!(!format!("{admitted:?}").contains("00u1a2b3c4d5e6f7g8h9"));
}

#[test]
fn an_admitted_request_reports_the_token_and_the_sign_in() {
    let gate = gate();
    let mut claims = claims(OKTA);
    claims["auth_time"] = json!(NOW_SECS - 30);
    let token = okta_token(&claims);
    let admitted = Req::bearer(&token)
        .admit(&gate, &open_route(), now())
        .unwrap();
    assert_eq!(admitted.token_id(), claims["jti"].as_str().unwrap());
    assert_eq!(admitted.auth_time(), Some(secs(-30)));
    let debug = format!("{admitted:?}");
    assert!(debug.starts_with("Admitted"));
    assert!(debug.contains("subject_len: 20"));
    assert!(debug.contains("mcp-desktop"));
}

#[test]
fn stores_behind_references_and_arcs_are_the_same_stores() {
    let proofs = std::sync::Arc::new(MemoryProofReplay::new(10, secs(-60)));
    let sessions = std::sync::Arc::new(lapsed_sessions(10));
    let by_arc = Gate::new(config(), proofs.clone(), sessions.clone());
    let by_ref = Gate::new(config(), &*proofs, &*sessions);
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&by_arc, &open_route(), now())
            .is_ok()
    );
    // The proof and the hold went into the shared stores.
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&by_ref, &open_route(), now())),
        Reason::ProofReplayed
    );
    let unbound = okta_token(&claims(OKTA));
    assert_eq!(
        reason(Req::bearer(&unbound).admit(&by_ref, &open_route(), now())),
        Reason::SessionHeldToDpop
    );
    let mut other = claims(OKTA);
    other["sid"] = json!("sid-9");
    other["sub"] = json!("00u-other");
    let other = okta_token(&other);
    assert!(
        Req::bearer(&other)
            .admit(&by_ref, &open_route(), now())
            .is_ok()
    );
    assert!(
        Req::bearer(&other)
            .admit(&by_arc, &open_route(), now())
            .is_ok()
    );
    // A hold made through a reference is seen through the Arc.
    let second = Client::es256();
    let mut third = bound(claims(OKTA), &second);
    third["sid"] = json!("sid-10");
    third["sub"] = json!("00u-third");
    let third = okta_token(&third);
    let proof = second.proof("POST", RESOURCE, &third);
    assert!(
        Req::dpop(&third, &proof)
            .admit(&by_ref, &open_route(), now())
            .is_ok()
    );
    let mut fourth = claims(OKTA);
    fourth["sid"] = json!("sid-10");
    fourth["sub"] = json!("00u-fourth");
    assert_eq!(
        reason(Req::bearer(&okta_token(&fourth)).admit(&by_arc, &open_route(), now())),
        Reason::SessionHeldToDpop
    );
}

#[test]
fn a_bound_token_with_a_proof_from_its_key_is_admitted() {
    for client in [Client::es256(), Client::ed25519()] {
        let gate = gate();
        let token = okta_token(&bound(claims(OKTA), &client));
        let proof = client.proof("POST", RESOURCE, &token);
        let admitted = Req::dpop(&token, &proof)
            .admit(&gate, &open_route(), now())
            .unwrap();
        assert_eq!(
            admitted.binding(),
            &Binding::Dpop {
                key: client.key.public_key().key_id()
            }
        );
    }
}

#[test]
fn the_headers_must_be_one_credential_and_at_most_one_proof() {
    let gate = gate();
    let route = open_route();
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", RESOURCE, &token);

    assert_eq!(
        reason(Req::post().admit(&gate, &route, now())),
        Reason::NoCredentials
    );
    assert_eq!(
        reason(
            Req::post()
                .authorization("Basic dTpw")
                .admit(&gate, &route, now())
        ),
        Reason::NoCredentials
    );
    assert_eq!(
        reason(
            Req::bearer(&token)
                .authorization(&format!("Bearer {token}"))
                .admit(&gate, &route, now())
        ),
        Reason::MalformedCredentials
    );
    assert_eq!(
        reason(
            Req::post()
                .authorization("Bearer")
                .admit(&gate, &route, now())
        ),
        Reason::MalformedCredentials
    );
    assert_eq!(
        reason(
            Req::bearer(&token)
                .proof(&proof)
                .admit(&gate, &route, now())
        ),
        Reason::ProofWithBearer
    );
    assert_eq!(
        reason(
            Req::post()
                .authorization(&format!("DPoP {token}"))
                .admit(&gate, &route, now())
        ),
        Reason::ProofMissing
    );
    assert_eq!(
        reason(
            Req::dpop(&token, &proof)
                .proof(&proof)
                .admit(&gate, &route, now())
        ),
        Reason::ProofsRepeated
    );
    assert_eq!(
        reason(Req::dpop(&token, "not a proof").admit(&gate, &route, now())),
        Reason::Proof(ProofRefusal::NotCompact)
    );
    // None of these used the proof: it is still fresh.
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &route, now())
            .is_ok()
    );
}

#[test]
fn a_bound_token_cannot_be_used_as_a_bearer_token_or_with_another_key() {
    let gate = gate();
    let route = open_route();
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    assert_eq!(
        reason(Req::bearer(&token).admit(&gate, &route, now())),
        Reason::BoundTokenAsBearer
    );
    let thief = Client::es256();
    let proof = thief.proof("POST", RESOURCE, &token);
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &route, now())),
        Reason::KeyMismatch
    );
}

#[test]
fn the_dpop_scheme_needs_a_bound_token() {
    let gate = gate();
    let client = Client::es256();
    let token = okta_token(&claims(OKTA));
    let proof = client.proof("POST", RESOURCE, &token);
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &open_route(), now())),
        Reason::UnboundTokenWithDpop
    );
}

#[test]
fn the_proof_must_fit_this_request() {
    let gate = gate();
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let tools = Route::new(TOOLS).unwrap();
    // Made for the resource's root, sent to the tools route.
    let proof = client.proof("POST", RESOURCE, &token);
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &tools, now())),
        Reason::Proof(ProofRefusal::WrongUri)
    );
    let proof = client.proof("POST", TOOLS, &token);
    assert_eq!(
        reason(
            Req::dpop(&token, &proof)
                .method("GET")
                .admit(&gate, &tools, now())
        ),
        Reason::Proof(ProofRefusal::WrongMethod)
    );
    // Made for another token of the same key.
    let other = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", TOOLS, &other);
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &tools, now())),
        Reason::Proof(ProofRefusal::WrongTokenHash)
    );
    let proof = client.proof("POST", TOOLS, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &tools, now())
            .is_ok()
    );
}

#[test]
fn a_proof_is_used_once() {
    let gate = gate();
    let route = open_route();
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &route, now())
            .is_ok()
    );
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &route, secs(1))),
        Reason::ProofReplayed
    );
    // At the edge of its window it is still refused as a replay.
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &route, secs(60))),
        Reason::ProofReplayed
    );
    // Past its window it is refused for its age before the store is asked.
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &route, secs(61))),
        Reason::Proof(ProofRefusal::OutOfWindow)
    );
    // A fresh proof from the same key passes.
    let fresh = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &fresh)
            .admit(&gate, &route, secs(2))
            .is_ok()
    );
}

#[test]
fn a_proof_made_before_the_replay_memory_began_is_refused() {
    let gate = Gate::new(
        config(),
        MemoryProofReplay::new(100, now()),
        lapsed_sessions(100),
    );
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let mut early = client.proof_claims("POST", RESOURCE, &token);
    early["iat"] = json!(NOW_SECS - 1);
    let proof = client.sign(&client.proof_header(), &early);
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &open_route(), now())),
        Reason::ProofPredatesMemory
    );
    // A proof made now could have been accepted from 10 s before it, so it
    // too predates the memory; one made 10 s later does not.
    let proof = client.proof("POST", RESOURCE, &token);
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &open_route(), now())),
        Reason::ProofPredatesMemory
    );
    let mut later = client.proof_claims("POST", RESOURCE, &token);
    later["iat"] = json!(NOW_SECS + 10);
    let later = client.sign(&client.proof_header(), &later);
    assert!(
        Req::dpop(&token, &later)
            .admit(&gate, &open_route(), secs(10))
            .is_ok()
    );
}

#[test]
fn a_route_that_requires_dpop_refuses_a_bearer_token() {
    let gate = gate();
    let route = dpop_route();
    let token = okta_token(&claims(OKTA));
    assert_eq!(
        reason(Req::bearer(&token).admit(&gate, &route, now())),
        Reason::DpopRequired
    );
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", PAYMENTS, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &route, now())
            .is_ok()
    );
}

#[test]
fn a_session_that_used_dpop_cannot_fall_back_to_a_bearer_token() {
    let gate = gate();
    let route = open_route();
    let client = Client::es256();
    // The session presents a bound token with a proof.
    let token = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &route, now())
            .is_ok()
    );

    // Another token of the same session, not bound, as a bearer token.
    let unbound = okta_token(&claims(OKTA));
    assert_eq!(
        reason(Req::bearer(&unbound).admit(&gate, &route, secs(1))),
        Reason::SessionHeldToDpop
    );
    // From another issuer's session of the same name: not held.
    assert!(
        Req::bearer(&keycloak_token(&claims(KEYCLOAK)))
            .admit(&gate, &route, secs(1))
            .is_ok()
    );
    // Another session of the same user and client: held too, since the
    // user and the client are held with the sid.
    let mut other = claims(OKTA);
    other["sid"] = json!("sid-2");
    assert_eq!(
        reason(Req::bearer(&okta_token(&other)).admit(&gate, &route, secs(1))),
        Reason::SessionHeldToDpop
    );
    // Another user of the same issuer: not held.
    let mut someone = claims(OKTA);
    someone["sid"] = json!("sid-2");
    someone["sub"] = json!("00u-someone-else");
    assert!(
        Req::bearer(&okta_token(&someone))
            .admit(&gate, &route, secs(1))
            .is_ok()
    );

    // The hold lasts its configured time after the last DPoP request.
    let hold = gate.config().session_hold();
    let last = secs(1);
    let mut late = client.proof_claims("POST", RESOURCE, &token);
    late["iat"] = json!(NOW_SECS + 1);
    let late = client.sign(&client.proof_header(), &late);
    assert!(Req::dpop(&token, &late).admit(&gate, &route, last).is_ok());
    let mut fresh = claims(OKTA);
    fresh["iat"] = json!(last.plus(hold).as_secs() - 10);
    fresh["exp"] = json!(last.plus(hold).as_secs() + 290);
    let fresh = okta_token(&fresh);
    assert_eq!(
        reason(Req::bearer(&fresh).admit(&gate, &route, last.plus(hold))),
        Reason::SessionHeldToDpop
    );
    assert!(
        Req::bearer(&fresh)
            .admit(
                &gate,
                &route,
                last.plus(hold).plus(Duration::from_millis(1))
            )
            .is_ok()
    );
}

#[test]
fn without_sid_the_session_is_the_subject_and_the_client() {
    let gate = gate();
    let route = open_route();
    let client = Client::es256();
    let mut first = bound(claims(OKTA), &client);
    first.as_object_mut().unwrap().remove("sid");
    let token = okta_token(&first);
    let proof = client.proof("POST", RESOURCE, &token);
    let admitted = Req::dpop(&token, &proof)
        .admit(&gate, &route, now())
        .unwrap();
    assert_eq!(
        admitted.session(),
        SessionId::of_subject(OKTA, "00u1a2b3c4d5e6f7g8h9", "mcp-desktop")
    );

    let mut same = claims(OKTA);
    same.as_object_mut().unwrap().remove("sid");
    assert_eq!(
        reason(Req::bearer(&okta_token(&same)).admit(&gate, &route, now())),
        Reason::SessionHeldToDpop
    );
    let mut other_client = same.clone();
    other_client["client_id"] = json!("another-client");
    assert!(
        Req::bearer(&okta_token(&other_client))
            .admit(&gate, &route, now())
            .is_ok()
    );
}

#[test]
fn a_second_client_instance_with_its_own_key_is_not_locked_out() {
    // Two instances of one client, one session at the identity provider,
    // each with its own DPoP key and its own bound tokens.
    let gate = gate();
    let route = open_route();
    let (first, second) = (Client::es256(), Client::es256());
    let token_1 = okta_token(&bound(claims(OKTA), &first));
    let token_2 = okta_token(&bound(claims(OKTA), &second));
    let proof_1 = first.proof("POST", RESOURCE, &token_1);
    let proof_2 = second.proof("POST", RESOURCE, &token_2);
    assert!(
        Req::dpop(&token_1, &proof_1)
            .admit(&gate, &route, now())
            .is_ok()
    );
    assert!(
        Req::dpop(&token_2, &proof_2)
            .admit(&gate, &route, now())
            .is_ok()
    );
    // Each token stays held to its own key.
    let crossed = second.proof("POST", RESOURCE, &token_1);
    assert_eq!(
        reason(Req::dpop(&token_1, &crossed).admit(&gate, &route, now())),
        Reason::KeyMismatch
    );
}

#[test]
fn max_auth_age_asks_for_a_recent_sign_in() {
    let gate = gate();
    let route = open_route()
        .with_max_auth_age(Duration::from_secs(300))
        .unwrap();
    let signed_in = |offset: i64| {
        let mut claims = claims(OKTA);
        claims["auth_time"] = json!(NOW_SECS + offset);
        okta_token(&claims)
    };
    assert!(
        Req::bearer(&signed_in(-300))
            .admit(&gate, &route, now())
            .is_ok()
    );
    assert!(
        Req::bearer(&signed_in(30))
            .admit(&gate, &route, now())
            .is_ok()
    );
    assert_eq!(
        reason(Req::bearer(&signed_in(-301)).admit(&gate, &route, now())),
        Reason::SignInTooOld
    );
    assert_eq!(
        reason(Req::bearer(&okta_token(&claims(OKTA))).admit(&gate, &route, now())),
        Reason::SignInTooOld
    );
    // A refused DPoP request does not use its proof.
    let client = Client::es256();
    let mut old = bound(claims(OKTA), &client);
    old["auth_time"] = json!(NOW_SECS - 301);
    let token = okta_token(&old);
    let proof = client.proof("POST", RESOURCE, &token);
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&gate, &route, now())),
        Reason::SignInTooOld
    );
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
}

#[test]
fn a_store_that_cannot_answer_admits_nothing() {
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let bearer = okta_token(&claims(OKTA));

    let no_replay = Gate::new(config(), DownStore, lapsed_sessions(10));
    let proof = client.proof("POST", RESOURCE, &token);
    let refusal = Req::dpop(&token, &proof)
        .admit(&no_replay, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.reason(), Reason::StoreUnavailable);
    assert_eq!(refusal.status(), 503);
    assert_eq!(refusal.retry_after_secs(), Some(1));

    let no_sessions = Gate::new(config(), MemoryProofReplay::new(10, secs(-60)), DownStore);
    let proof = client.proof("POST", RESOURCE, &token);
    assert_eq!(
        reason(Req::dpop(&token, &proof).admit(&no_sessions, &open_route(), now())),
        Reason::StoreUnavailable
    );
    assert_eq!(
        reason(Req::bearer(&bearer).admit(&no_sessions, &open_route(), now())),
        Reason::StoreUnavailable
    );
    // A request refused for its token never reaches the store.
    let expired = {
        let mut claims = claims(OKTA);
        claims["exp"] = json!(NOW_SECS - 61);
        claims["iat"] = json!(NOW_SECS - 120);
        okta_token(&claims)
    };
    assert_eq!(
        reason(Req::bearer(&expired).admit(&no_sessions, &open_route(), now())),
        Reason::Token(TokenRefusal::Expired)
    );
}

#[test]
fn a_full_store_refuses_rather_than_forgets() {
    let gate = Gate::new(
        config(),
        MemoryProofReplay::new(1, secs(-60)),
        lapsed_sessions(10),
    );
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let first = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &first)
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
    let second = client.proof("POST", RESOURCE, &token);
    assert_eq!(
        reason(Req::dpop(&token, &second).admit(&gate, &open_route(), now())),
        Reason::StoreUnavailable
    );
}

#[test]
fn refused_requests_write_nothing() {
    let proofs = MemoryProofReplay::new(100, secs(-60));
    let sessions = lapsed_sessions(100);
    let gate = Gate::new(config(), &proofs, &sessions);
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let attempts = [
        Req::bearer(&token),
        Req::dpop(&token, &Client::es256().proof("POST", RESOURCE, &token)),
        Req::dpop(&token, &client.proof("GET", RESOURCE, &token)),
        Req::dpop(
            &okta_token(&claims(OKTA)),
            &client.proof("POST", RESOURCE, &token),
        ),
    ];
    for attempt in &attempts {
        assert!(attempt.admit(&gate, &open_route(), now()).is_err());
    }
    let route = Route::new(PAYMENTS)
        .unwrap()
        .requiring_dpop()
        .with_max_auth_age(Duration::from_secs(60))
        .unwrap();
    let proof = client.proof("POST", PAYMENTS, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &route, now())
            .is_err()
    );
    assert!(proofs.is_empty());
    assert!(sessions.is_empty());
    // A proof that suits its route is admitted, and both stores fill.
    let proof = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
    assert!(!proofs.is_empty());
    assert!(!sessions.is_empty());
}

#[test]
fn a_configured_session_hold_is_used() {
    let mut spec: EdgeSpec = spec();
    spec.session_hold = Some(Duration::from_secs(3600));
    let gate = Gate::new(
        tatarus_edge_auth::EdgeConfig::new(spec).unwrap(),
        MemoryProofReplay::new(10, secs(-60)),
        lapsed_sessions(10),
    );
    let client = Client::es256();
    let token = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", RESOURCE, &token);
    assert!(
        Req::dpop(&token, &proof)
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
    let mut later = claims(OKTA);
    later["iat"] = json!(NOW_SECS + 3590);
    later["exp"] = json!(NOW_SECS + 3900);
    let later = okta_token(&later);
    assert_eq!(
        reason(Req::bearer(&later).admit(&gate, &open_route(), secs(3600))),
        Reason::SessionHeldToDpop
    );
    assert!(
        Req::bearer(&later)
            .admit(&gate, &open_route(), secs(3601))
            .is_ok()
    );
}

#[test]
fn ag_aud_054_atomic_session_hold_failure_never_burns_proof_or_partially_holds() {
    // 1. Capacity = 3: first DPoP request holds 2 distinct sessions ([sid, by_subject]),
    // leaving 1 free slot (capacity - 1). A second distinct request needing 2 slots must
    // fail atomically with 503 BEFORE inserting either session AND WITHOUT burning its proof!
    let proofs = std::sync::Arc::new(MemoryProofReplay::new(100, secs(-60)));
    let sessions = std::sync::Arc::new(lapsed_sessions(3));
    let gate = Gate::new(config(), proofs.clone(), sessions.clone());
    let client = Client::es256();

    let first_token = okta_token(&bound(claims(OKTA), &client));
    let first_proof = client.proof("POST", RESOURCE, &first_token);
    assert!(
        Req::dpop(&first_token, &first_proof)
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
    assert_eq!(sessions.len(), 2);
    assert_eq!(proofs.len(), 1);

    let mut second_claims = bound(claims(OKTA), &client);
    second_claims["sub"] = json!("00u-second-user");
    second_claims["sid"] = json!("sid-second-user");
    let second_token = okta_token(&second_claims);
    let second_proof = client.proof("POST", RESOURCE, &second_token);
    let refusal = Req::dpop(&second_token, &second_proof)
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.reason(), Reason::StoreUnavailable);
    assert_eq!(refusal.status(), 503);
    // Neither session of the second user was partially held, and the proof was NOT burned.
    assert_eq!(sessions.len(), 2);
    assert_eq!(proofs.len(), 1);
    let mut unbound_second = claims(OKTA);
    unbound_second["sub"] = json!("00u-second-user");
    unbound_second["sid"] = json!("sid-second-user");
    assert!(
        Req::bearer(&okta_token(&unbound_second))
            .admit(&gate, &open_route(), now())
            .is_ok(),
        "partial sid hold must not exist after failed batch hold"
    );

    // 2. A DownStore sessions backend must also NOT burn the proof in MemoryProofReplay.
    let proofs_down = std::sync::Arc::new(MemoryProofReplay::new(100, secs(-60)));
    let down_gate = Gate::new(config(), proofs_down.clone(), DownStore);
    let refusal = Req::dpop(&second_token, &second_proof)
        .admit(&down_gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.reason(), Reason::StoreUnavailable);
    assert!(
        proofs_down.is_empty(),
        "DownStore sessions must not burn proof"
    );

    // Once sessions recovers, the exact same second_proof succeeds!
    let recovered = Gate::new(config(), proofs_down, lapsed_sessions(10));
    assert!(
        Req::dpop(&second_token, &second_proof)
            .admit(&recovered, &open_route(), now())
            .is_ok()
    );
}

#[test]
fn ag_aud_054_one_key_cannot_exhaust_sessions_for_other_keys() {
    let proofs = std::sync::Arc::new(MemoryProofReplay::new(100, secs(-60)));
    let sessions = std::sync::Arc::new(lapsed_sessions(100).with_per_key_limit(2));
    let gate = Gate::new(config(), proofs.clone(), sessions.clone());

    let attacker = Client::es256();
    let mut c1 = bound(claims(OKTA), &attacker);
    c1["sub"] = json!("attacker-1");
    c1["sid"] = json!("sid-a1");
    let t1 = okta_token(&c1);
    assert!(
        Req::dpop(&t1, &attacker.proof("POST", RESOURCE, &t1))
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
    assert_eq!(sessions.len(), 2);

    // Second distinct session for attacker needs 2 more slots (exceeding per_key=2) -> 429.
    let mut c2 = bound(claims(OKTA), &attacker);
    c2["sub"] = json!("attacker-2");
    c2["sid"] = json!("sid-a2");
    let t2 = okta_token(&c2);
    let p2 = attacker.proof("POST", RESOURCE, &t2);
    let refusal = Req::dpop(&t2, &p2)
        .admit(&gate, &open_route(), now())
        .unwrap_err();
    assert_eq!(refusal.reason(), Reason::SessionQuotaExceeded);
    assert_eq!(refusal.status(), 429);
    assert_eq!(refusal.retry_after_secs(), Some(1));
    assert_eq!(
        proofs.len(),
        1,
        "over-quota session hold must not burn proof"
    );

    // Victim with another key is completely unaffected.
    let victim = Client::es256();
    let mut vc = bound(claims(OKTA), &victim);
    vc["sub"] = json!("victim");
    vc["sid"] = json!("sid-v");
    let vt = okta_token(&vc);
    assert!(
        Req::dpop(&vt, &victim.proof("POST", RESOURCE, &vt))
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
}

/// `CCA-028`, at the gate: a session store made at a restart fails closed
/// for bearer requests of sessions it has not seen until its guard window
/// lapses, admits DPoP requests throughout, and reports a real hold as a
/// hold rather than as an outage. There is no way to make a store without
/// the guard: `MemoryDpopSessions::new` takes it.
#[test]
fn after_a_restart_bearer_requests_are_refused_until_the_guard_lapses_and_dpop_is_admitted() {
    let restarted = MemoryDpopSessions::new(10, now(), Duration::from_secs(3600));
    assert_eq!(restarted.guard_until(), secs(3600));
    let gate = Gate::new(config(), MemoryProofReplay::new(10, secs(-60)), restarted);
    // A bearer token of a session this store has never seen, good for the
    // whole window.
    let mut other = claims(OKTA);
    other["sub"] = json!("someone-else");
    other["sid"] = json!("sid-other");
    other["iat"] = json!(NOW_SECS);
    other["exp"] = json!(NOW_SECS + 3600);
    let bearer = okta_token(&other);
    for at in [now(), secs(1), secs(3599)] {
        let refusal = Req::bearer(&bearer)
            .admit(&gate, &open_route(), at)
            .unwrap_err();
        assert_eq!(refusal.reason(), Reason::StoreUnavailable, "{at:?}");
        assert_eq!(refusal.status(), 503);
    }

    // A DPoP request is admitted during the window, and holds its session.
    let client = Client::es256();
    let bound_token = okta_token(&bound(claims(OKTA), &client));
    let proof = client.proof("POST", RESOURCE, &bound_token);
    assert!(
        Req::dpop(&bound_token, &proof)
            .admit(&gate, &open_route(), now())
            .is_ok()
    );
    // That session's bearer token is refused as held, which is an answer,
    // not an outage.
    let same_session = okta_token(&claims(OKTA));
    assert_eq!(
        reason(Req::bearer(&same_session).admit(&gate, &open_route(), secs(1))),
        Reason::SessionHeldToDpop
    );

    // Once the window has lapsed the unseen session is answered. The first
    // token expires at that very second (an hour is also the longest a token
    // may live), so the session presents one issued then.
    let mut later = other.clone();
    later["jti"] = json!(fresh_id("at"));
    later["iat"] = json!(NOW_SECS + 3600);
    later["exp"] = json!(NOW_SECS + 3600 + 300);
    let admitted = Req::bearer(&okta_token(&later))
        .admit(&gate, &open_route(), secs(3600))
        .unwrap();
    assert_eq!(admitted.session(), SessionId::of_sid(OKTA, "sid-other"));
}
