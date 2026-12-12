//! How the Keycloak adapter reads the grant claims `gty` and `grant_type`, pinned at the
//! crate boundary so that the rule does not rest on a caller's end-to-end test.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use serde_json::{Value, json};
use tatarus_core::{Namespace, UnixMillis};
use tatarus_crypto::jws::sign_compact;
use tatarus_crypto::sig::{SignatureAlgorithm, SigningKey};
use tatarus_federation::{
    AuthFlow, FederationError, KeycloakAdapter, KeycloakConfig, PinnedKeySet,
};

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const ISSUER: &str = "https://idp.eval.example/realms/finance";
/// Registered for service accounts only.
const SERVICE_ONLY: &str = "kc-sa-only";
/// Registered for users only.
const USER_ONLY: &str = "kc-web-only";
/// Registered for both flows, so a service token needs a positive marker.
const SHARED: &str = "kc-shared";
const SERVICE_GRANT: &str = "client_credentials";
const USER_GRANT: &str = "authorization_code";

fn sign_jwt(key: &SigningKey, claims: &Value) -> String {
    let header = json!({ "alg": "ES256", "kid": "kc-k1", "typ": "JWT" });
    let header = serde_json::to_vec(&header).unwrap();
    let payload = serde_json::to_vec(claims).unwrap();
    sign_compact(&header, &payload, key).unwrap()
}

fn realm() -> (KeycloakAdapter, SigningKey) {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut keys = PinnedKeySet::new();
    keys.insert("kc-k1", key.public_key()).unwrap();
    let adapter = KeycloakAdapter::new(KeycloakConfig {
        issuer: ISSUER.to_owned(),
        audience: "tatarus-gateway".to_owned(),
        two_legged_clients: BTreeSet::from([SERVICE_ONLY.to_owned(), SHARED.to_owned()]),
        three_legged_clients: BTreeSet::from([USER_ONLY.to_owned(), SHARED.to_owned()]),
        allowed_typs: BTreeSet::from(["JWT".to_owned()]),
        namespace: Namespace::parse("finance").unwrap(),
        keys,
    });
    (adapter, key)
}

/// A credential of `flow`'s shape for `client`, carrying the given grant claims.
fn credential(
    key: &SigningKey,
    flow: AuthFlow,
    client: &str,
    jti: &str,
    gty: Option<&str>,
    grant_type: Option<&str>,
) -> String {
    let (sub, sid) = match flow {
        AuthFlow::TwoLegged => ("sa-uuid-1", None),
        AuthFlow::ThreeLegged => ("user-alice", Some("kc-sess-77")),
    };
    let mut claims = json!({
        "iss": ISSUER,
        "aud": "tatarus-gateway",
        "sub": sub,
        "azp": client,
        "jti": jti,
        "iat": NOW.as_secs(),
        "exp": NOW.as_secs().saturating_add(600),
    });
    // An absent claim is left out: the adapter refuses an explicit null.
    let members = claims.as_object_mut().unwrap();
    for (name, value) in [("sid", sid), ("gty", gty), ("grant_type", grant_type)] {
        if let Some(value) = value {
            members.insert(name.to_owned(), json!(value));
        }
    }
    sign_jwt(key, &claims)
}

#[test]
fn keycloak_refuses_disagreeing_grant_claims_in_both_flows_and_in_either_order() {
    let (adapter, key) = realm();
    for (flow, clients) in [
        (AuthFlow::TwoLegged, [SERVICE_ONLY, SHARED]),
        (AuthFlow::ThreeLegged, [USER_ONLY, SHARED]),
    ] {
        for client in clients {
            // Read alone, `gty` would admit the first and last pair as a service
            // account and the two between as a user's session.
            for (gty, grant_type) in [
                (SERVICE_GRANT, USER_GRANT),
                (USER_GRANT, SERVICE_GRANT),
                (USER_GRANT, "password"),
                (SERVICE_GRANT, "CLIENT_CREDENTIALS"),
            ] {
                let jti = format!("{client}-{gty}-{grant_type}");
                let token = credential(&key, flow, client, &jti, Some(gty), Some(grant_type));
                assert_eq!(
                    adapter.verify(&token, flow, NOW).unwrap_err(),
                    FederationError::FlowMismatch,
                    "{flow:?} {client} gty={gty} grant_type={grant_type}"
                );
            }
        }
    }
}

#[test]
fn keycloak_refuses_disagreeing_grant_claims_before_the_token_id_is_admitted_for_replay() {
    // Without the refusal `gty` would decide, and each credential would be admitted.
    for (flow, gty, grant_type) in [
        (AuthFlow::TwoLegged, SERVICE_GRANT, USER_GRANT),
        (AuthFlow::ThreeLegged, USER_GRANT, SERVICE_GRANT),
    ] {
        // One slot: a refusal that recorded anything would leave no room.
        let (adapter, key) = realm();
        let adapter = adapter.with_replay_capacity(1);
        for jti in ["first", "other", "first"] {
            let conflict = credential(&key, flow, SHARED, jti, Some(gty), Some(grant_type));
            assert_eq!(
                adapter.verify(&conflict, flow, NOW).unwrap_err(),
                FederationError::FlowMismatch,
                "{flow:?} {jti}"
            );
        }

        // The refused token's own ID is still unused and the slot is still free.
        let honest = credential(&key, flow, SHARED, "first", Some(gty), Some(gty));
        let identity = adapter.verify(&honest, flow, NOW).unwrap();
        assert_eq!(identity.flow, flow);

        // The probe is live: an accepted ID is remembered and fills the one slot.
        assert_eq!(
            adapter.verify(&honest, flow, NOW).unwrap_err(),
            FederationError::ReplayDetected,
            "{flow:?}"
        );
        let next = credential(&key, flow, SHARED, "other", Some(gty), Some(gty));
        assert_eq!(
            adapter.verify(&next, flow, NOW).unwrap_err(),
            FederationError::ReplayStoreFull,
            "{flow:?}"
        );
    }
}

#[test]
fn keycloak_accepts_agreeing_service_grant_claims_as_two_legged_only() {
    let (adapter, key) = realm();
    for client in [SERVICE_ONLY, SHARED] {
        let grant = Some(SERVICE_GRANT);
        let jti = format!("{client}-service");
        let token = credential(&key, AuthFlow::TwoLegged, client, &jti, grant, grant);
        assert_eq!(
            adapter
                .verify(&token, AuthFlow::ThreeLegged, NOW)
                .unwrap_err(),
            FederationError::FlowMismatch,
            "{client}"
        );
        let identity = adapter.verify(&token, AuthFlow::TwoLegged, NOW).unwrap();
        assert_eq!(identity.flow, AuthFlow::TwoLegged);
        assert_eq!(
            identity.principal,
            format!("keycloak:sa:{client}:sa-uuid-1")
        );
        assert_eq!(identity.session_id, None);
    }

    // The same agreement on a credential with a session is not a user's.
    let grant = Some(SERVICE_GRANT);
    let token = credential(&key, AuthFlow::ThreeLegged, SHARED, "session", grant, grant);
    for flow in [AuthFlow::ThreeLegged, AuthFlow::TwoLegged] {
        assert_eq!(
            adapter.verify(&token, flow, NOW).unwrap_err(),
            FederationError::FlowMismatch,
            "{flow:?}"
        );
    }
}

#[test]
fn keycloak_reads_either_grant_claim_alone_as_the_grant() {
    let (adapter, key) = realm();
    // On the shared client nothing but the marker separates the two flows.
    let unmarked = credential(&key, AuthFlow::TwoLegged, SHARED, "unmarked", None, None);
    assert_eq!(
        adapter
            .verify(&unmarked, AuthFlow::TwoLegged, NOW)
            .unwrap_err(),
        FederationError::FlowMismatch
    );
    // A client registered for service accounts alone needs no marker.
    let unmarked = credential(&key, AuthFlow::TwoLegged, SERVICE_ONLY, "plain", None, None);
    assert!(adapter.verify(&unmarked, AuthFlow::TwoLegged, NOW).is_ok());

    for claim in ["gty", "grant_type"] {
        let alone = |flow: AuthFlow, client: &str, grant: &str| {
            let (gty, grant_type) = match claim {
                "gty" => (Some(grant), None),
                _ => (None, Some(grant)),
            };
            let jti = format!("{claim}-{flow:?}-{client}-{grant}");
            credential(&key, flow, client, &jti, gty, grant_type)
        };

        // The service grant is the marker, and it never opens a user session.
        let service = alone(AuthFlow::TwoLegged, SHARED, SERVICE_GRANT);
        let identity = adapter.verify(&service, AuthFlow::TwoLegged, NOW).unwrap();
        assert_eq!(identity.principal, "keycloak:sa:kc-shared:sa-uuid-1");
        assert_eq!(identity.session_id, None);
        for client in [USER_ONLY, SHARED] {
            let service = alone(AuthFlow::ThreeLegged, client, SERVICE_GRANT);
            assert_eq!(
                adapter
                    .verify(&service, AuthFlow::ThreeLegged, NOW)
                    .unwrap_err(),
                FederationError::FlowMismatch,
                "{claim} {client}"
            );
        }

        // Any other grant is a user's, and never a service account.
        for client in [SERVICE_ONLY, SHARED] {
            let user = alone(AuthFlow::TwoLegged, client, USER_GRANT);
            assert_eq!(
                adapter.verify(&user, AuthFlow::TwoLegged, NOW).unwrap_err(),
                FederationError::FlowMismatch,
                "{claim} {client}"
            );
        }
    }
}

#[test]
fn keycloak_three_legged_sessions_are_unaffected_by_absent_or_agreeing_user_grant_claims() {
    let (adapter, key) = realm();
    let flow = AuthFlow::ThreeLegged;
    for client in [USER_ONLY, SHARED] {
        for (case, gty, grant_type) in [
            ("neither", None, None),
            ("gty", Some(USER_GRANT), None),
            ("grant_type", None, Some(USER_GRANT)),
            ("both", Some(USER_GRANT), Some(USER_GRANT)),
        ] {
            let jti = format!("{client}-{case}");
            let token = credential(&key, flow, client, &jti, gty, grant_type);
            let identity = adapter.verify(&token, flow, NOW).unwrap();
            assert_eq!(identity.flow, flow, "{client} {case}");
            assert_eq!(identity.principal, "keycloak:user:user-alice");
            assert_eq!(identity.session_id.as_deref(), Some("kc-sess-77"));
            assert_eq!(identity.client_id.as_deref(), Some(client));
            // A session is never a service account, whatever the client allows.
            assert_eq!(
                adapter
                    .verify(&token, AuthFlow::TwoLegged, NOW)
                    .unwrap_err(),
                FederationError::FlowMismatch,
                "{client} {case}"
            );
        }
    }
}
