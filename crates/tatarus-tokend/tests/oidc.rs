//! Signed federation routes on the mTLS server. No adapter or verifier is mocked.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::time::Duration;

use common::{
    Harness, T0, Workload, assert_fixed_refusal, catalog_doc, name, pod, refusal, root_body,
    scopes, spiffe,
};
use http::StatusCode;
use serde_json::{Value, json};
use tatarus_core::{Namespace, Reason, Subject};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, jws::sign_compact, sha256};
use tatarus_token_service::oidc::Binding;
use tatarus_tokend::AdmissionLimits;
use tatarus_tokend::wire::{
    ConfirmationBody, FEDERATED_ROOT_PATH, FederatedRootBody, FlowBody, ProviderBody, ROOT_PATH,
    TokenResponse,
};

const EDGE: &str = "https://edge.example/finance";
const REALM: &str = "https://idp.example/realms/finance";
const DIRECTORY: &str = "65571180-fa4b-4c3d-a940-f61dcfa814fa";

fn binding(provider: ProviderBody, issuer: &str, key: &SigningKey) -> Binding {
    serde_json::from_value(json!({
        "name": "finance-idp",
        "provider": provider,
        "edge": spiffe("tatarus-system", "gateway-edge"),
        "entry_agent": "planner-agent",
        "issuer": issuer,
        "audience": EDGE,
        "client_id": "edge-web",
        "keys": {"current": key.public_key()},
    }))
    .unwrap()
}

async fn start(route: Binding) -> (Harness, Workload) {
    let mut catalog = catalog_doc();
    catalog.federation.push(route);
    // The other edge can open ordinary roots in an unbound catalog but
    // cannot present a credential for this route.
    catalog
        .edge_initiators
        .insert(spiffe("tatarus-system", "other-edge"));
    let h =
        Harness::with_catalog(Duration::from_secs(5), AdmissionLimits::default(), catalog).await;
    let edge = h.workload(&spiffe("tatarus-system", "gateway-edge"), pod(90));
    (h, edge)
}

fn claims(issuer: &str) -> Value {
    json!({
        "iss": issuer, "aud": EDGE, "sub": "person",
        "client_id": "edge-web", "azp": "edge-web",
        "sid": "session", "jti": "first", "scope": "a2a:invoke",
        "iat": T0.minus(Duration::from_secs(15)).as_secs(), "exp": T0.plus(Duration::from_secs(30)).as_secs(),
    })
}

fn request(
    provider: ProviderBody,
    key: &SigningKey,
    claims: &Value,
    typ: &str,
) -> FederatedRootBody {
    let header = serde_json::to_vec(&json!({"alg": "ES256", "kid": "current", "typ":typ})).unwrap();
    FederatedRootBody {
        client_id: "edge-web".to_owned(),
        provider,
        flow: FlowBody::ThreeLegged,
        tenant: Namespace::parse("finance").unwrap(),
        credential: sign_compact(&header, &serde_json::to_vec(claims).unwrap(), key).unwrap(),
        session_started_at: None,
        session_issuer: None,
        entry_agent: name("planner-agent"),
        agent_pod_uid: pod(1),
        agent_cnf: ConfirmationBody::X5tS256(sha256(b"planner")),
        audience: name("specialist-agent"),
        tool: None,
        scope: scopes(&["a2a:invoke"]),
        requested_hops: Some(2),
        requested_tree_ttl_secs: None,
        high_assurance: false,
        advisory_label: None,
    }
}

async fn denied(h: &Harness, who: &Workload, req: &FederatedRootBody, expected: Reason) {
    let before = h.records();
    let (status, answer) = h.post(who, FEDERATED_ROOT_PATH, req).await;
    assert!(status.is_client_error(), "{status}");
    assert_fixed_refusal(&answer);
    assert_eq!(refusal(&answer).reason, expected);
    assert!(!String::from_utf8_lossy(&answer).contains(&req.credential));
    assert_eq!(h.records(), before);
}

async fn with_replay(
    key: &SigningKey,
    store: std::sync::Arc<tatarus_tokend::MemoryReplayStore>,
) -> (Harness, Workload) {
    let mut catalog = catalog_doc();
    catalog
        .federation
        .push(binding(ProviderBody::Keycloak, REALM, key));
    let h = Harness::start_configured(
        Duration::from_secs(5),
        AdmissionLimits::default(),
        catalog,
        false,
        Some(store),
    )
    .await;
    let edge = h.workload(&spiffe("tatarus-system", "gateway-edge"), pod(90));
    (h, edge)
}

#[tokio::test]
async fn one_provider_jti_can_open_only_one_tree_across_independent_endpoints() {
    use std::sync::Arc;
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let store = Arc::new(tatarus_tokend::MemoryReplayStore::new(Arc::new(
        tatarus_core::ManualClock::new(T0),
    )));
    let (a, first) = with_replay(&key, store.clone()).await;
    let (b, other) = with_replay(&key, store.clone()).await;
    let mut jwt = claims(REALM);
    let req = request(ProviderBody::Keycloak, &key, &jwt, "at+jwt");
    let (left, right) = tokio::join!(
        a.post(&first, FEDERATED_ROOT_PATH, &req),
        b.post(&other, FEDERATED_ROOT_PATH, &req)
    );
    let (winner, loser, refused) = match (left.0, right.0) {
        (StatusCode::OK, StatusCode::UNAUTHORIZED) => (&a, &b, right.1),
        (StatusCode::UNAUTHORIZED, StatusCode::OK) => (&b, &a, left.1),
        pair => panic!("unexpected statuses {pair:?}"),
    };
    assert_eq!(winner.records().len(), 1);
    assert!(loser.records().is_empty());
    assert_eq!(refusal(&refused).reason, Reason::Unauthenticated);
    drop((a, b));
    let (c, client) = with_replay(&key, store).await;
    // A new signature and changed claims do not change the replay identity.
    jwt["sid"] = json!("another-session");
    let again = request(ProviderBody::Keycloak, &key, &jwt, "at+jwt");
    assert_ne!(req.credential, again.credential);
    denied(&c, &client, &again, Reason::Unauthenticated).await;
    jwt["jti"] = json!("fresh");
    let fresh = request(ProviderBody::Keycloak, &key, &jwt, "at+jwt");
    assert_eq!(
        c.post(&client, FEDERATED_ROOT_PATH, &fresh).await.0,
        StatusCode::OK
    );
    assert_eq!(c.records().len(), 1);
}

#[tokio::test]
async fn a_full_shared_replay_authority_cannot_fall_back_to_a_new_local_cache() {
    use std::sync::Arc;
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let store = Arc::new(tatarus_tokend::MemoryReplayStore::with_capacity(
        Arc::new(tatarus_core::ManualClock::new(T0)),
        0,
    ));
    let (h, edge) = with_replay(&key, store).await;
    let req = request(ProviderBody::Keycloak, &key, &claims(REALM), "at+jwt");
    let (status, answer) = h.post(&edge, FEDERATED_ROOT_PATH, &req).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&answer).reason, Reason::DependencyUnavailable);
    assert!(h.records().is_empty());
}

#[tokio::test]
async fn each_provider_opens_one_expiry_bounded_user_tree_and_replay_mints_nothing() {
    let entra = format!("https://login.microsoftonline.com/{DIRECTORY}/v2.0");
    for (provider, issuer) in [
        (ProviderBody::Keycloak, REALM),
        (ProviderBody::Entra, entra.as_str()),
        (ProviderBody::Okta, "https://okta.example/oauth2/main"),
    ] {
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let (h, edge) = start(binding(provider, issuer, &key)).await;
        let mut token = claims(issuer);
        if provider == ProviderBody::Entra {
            token["tid"] = json!(DIRECTORY);
            token["scp"] = json!("a2a:invoke");
        }
        if provider == ProviderBody::Okta {
            token["cid"] = json!("edge-web");
            token["uid"] = json!("okta-user");
            token["scp"] = json!(["a2a:invoke"]);
        }
        let mut body = request(provider, &key, &token, "at+jwt");
        let (status, answer) = h.post(&edge, FEDERATED_ROOT_PATH, &body).await;
        assert_eq!(status, StatusCode::OK, "{provider:?}");
        let reply: TokenResponse = serde_json::from_slice(&answer).unwrap();
        assert_eq!(reply.expires_in, 30);
        assert_eq!(reply.scope, "a2a:invoke");
        let records = h.records();
        assert_eq!(records.len(), 1);
        assert_eq!(reply.txn, records[0].txn);
        assert_eq!(reply.jti, records[0].jti);
        assert!(matches!(records[0].sub, Subject::User(_)));
        body.agent_pod_uid = pod(2); // eliminate per-transaction pod binding as a reason
        denied(&h, &edge, &body, Reason::Unauthenticated).await;
    }
}

#[tokio::test]
async fn the_signed_edge_tenant_client_and_policy_cannot_be_selected_away() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let provider = ProviderBody::Keycloak;
    let (h, edge) = start(binding(provider, REALM, &key)).await;
    let other = h.workload(&spiffe("tatarus-system", "other-edge"), pod(92));
    let body = request(provider, &key, &claims(REALM), "at+jwt");
    denied(&h, &other, &body, Reason::Unauthenticated).await;
    let mut wrong = body.clone();
    wrong.tenant = Namespace::parse("unrelated").unwrap();
    denied(&h, &edge, &wrong, Reason::Unauthenticated).await;
    let mut wrong = body.clone();
    wrong.client_id = "different-client".to_owned();
    denied(&h, &edge, &wrong, Reason::Unauthenticated).await;
    let mut wrong = body.clone();
    wrong.session_issuer = Some("other".to_owned());
    denied(&h, &edge, &wrong, Reason::Unauthenticated).await;
    let mut wrong = body.clone();
    wrong.entry_agent = name("specialist-agent");
    denied(&h, &edge, &wrong, Reason::Unauthenticated).await;
    let mut wrong = body.clone();
    wrong.flow = FlowBody::TwoLegged;
    denied(&h, &edge, &wrong, Reason::Unauthenticated).await;
    let (status, answer) = h
        .post(&edge, ROOT_PATH, &root_body(sha256(b"planner"), 1))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refusal(&answer).reason, Reason::RouteForbidden);
    assert!(h.records().is_empty());
    // A refusal above must not have consumed the authentic credential.
    assert_eq!(
        h.post(&edge, FEDERATED_ROOT_PATH, &body).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn only_a_valid_access_token_with_the_requested_scope_opens_a_tree() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let provider = ProviderBody::Keycloak;
    let (h, edge) = start(binding(provider, REALM, &key)).await;
    let other = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    for (signer, typ) in [(&other, "at+jwt"), (&key, "JWT")] {
        denied(
            &h,
            &edge,
            &request(provider, signer, &claims(REALM), typ),
            Reason::Unauthenticated,
        )
        .await;
    }
    for (field, value) in [
        ("iss", json!("https://different.example")),
        ("aud", json!("https://other.example/finance")),
        ("client_id", json!("other-web")),
        ("azp", json!("different-client")),
        ("exp", json!(T0.as_secs())),
        ("cnf", json!({"jkt": "A".repeat(43)})),
    ] {
        let mut token = claims(REALM);
        token[field] = value;
        denied(
            &h,
            &edge,
            &request(provider, &key, &token, "at+jwt"),
            Reason::Unauthenticated,
        )
        .await;
    }
    let mut token = claims(REALM);
    token["scope"] = json!("openid");
    denied(
        &h,
        &edge,
        &request(provider, &key, &token, "at+jwt"),
        Reason::InsufficientScope,
    )
    .await;
    assert!(h.records().is_empty());
}

#[tokio::test]
async fn hosted_sessions_require_an_explicit_policy_for_the_signed_route() {
    use std::sync::Arc;
    use tatarus_token_service::{
        IntrospectionReply, Introspector, IssuerName, NoAnswer, SessionKey, SessionPolicy, Signals,
        TreeEnding, TreeRevocationSink, service::SessionSinkUnavailable,
    };
    use tatarus_tokend::{SessionChecks, TokenEndpoint};

    struct Unused;
    impl Introspector for Unused {
        fn introspect(&self, _: &SessionKey) -> Result<IntrospectionReply, NoAnswer> {
            panic!("the explicit expiry-only policy never polls")
        }
    }
    impl TreeRevocationSink for Unused {
        fn end_trees(&self, _: &TreeEnding) -> Result<(), SessionSinkUnavailable> {
            panic!("no session has ended")
        }
    }

    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let provider = ProviderBody::Keycloak;
    let req = request(provider, &key, &claims(REALM), "at+jwt");
    assert!(req.session_issuer.is_none());
    for issuer in ["other-idp", "finance-idp"] {
        let mut catalog = catalog_doc();
        catalog.federation.push(binding(provider, REALM, &key));
        let checks = SessionChecks {
            policies: [(
                IssuerName::parse(issuer).unwrap(),
                SessionPolicy::with_defaults(Signals::Neither),
            )]
            .into(),
            provider: Arc::new(Unused),
            sink: Arc::new(Unused),
        };
        let h = Harness::start_with_parts(
            Duration::from_secs(5),
            AdmissionLimits::default(),
            catalog,
            true,
            None,
            T0,
            |parts| TokenEndpoint::new_with_session_checks(parts, checks),
        )
        .await;
        let edge = h.workload(&spiffe("tatarus-system", "gateway-edge"), pod(90));
        if issuer == "finance-idp" {
            assert_eq!(
                h.post(&edge, FEDERATED_ROOT_PATH, &req).await.0,
                StatusCode::OK
            );
            assert_eq!(h.records().len(), 1);
        } else {
            denied(&h, &edge, &req, Reason::Unauthenticated).await;
        }
    }
}

#[tokio::test]
async fn an_edge_cannot_move_a_session_beyond_the_signed_authentication_time() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let provider = ProviderBody::Keycloak;
    let (h, edge) = start(binding(provider, REALM, &key)).await;
    let mut token = claims(REALM);
    token["auth_time"] = json!(T0.minus(Duration::from_secs(60)).as_secs());
    let initial = request(provider, &key, &token, "at+jwt");
    assert_eq!(
        h.post(&edge, FEDERATED_ROOT_PATH, &initial).await.0,
        StatusCode::OK
    );
    h.revoke(tatarus_token_service::RevocationSelector::SessionCutoff {
        sub: h.records()[0].sub.clone(),
        cutoff: T0.minus(Duration::from_secs(30)),
    });
    // An access token issued after logout still belongs to an older sign-in.
    token["jti"] = json!("refresh");
    let mut refresh = request(provider, &key, &token, "at+jwt");
    refresh.session_started_at = Some(T0);
    refresh.agent_pod_uid = pod(2);
    denied(&h, &edge, &refresh, Reason::Revoked).await;

    // A new sign-in after the cutoff is still allowed for the same person.
    token["jti"] = json!("next");
    token["sid"] = json!("different-session");
    token["auth_time"] = json!(T0.minus(Duration::from_secs(20)).as_secs());
    let mut new_session = request(provider, &key, &token, "at+jwt");
    new_session.agent_pod_uid = pod(2);
    assert_eq!(
        h.post(&edge, FEDERATED_ROOT_PATH, &new_session).await.0,
        StatusCode::OK
    );
    assert_eq!(h.records().len(), 2);
}
