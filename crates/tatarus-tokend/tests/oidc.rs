//! Signed federation routes on the mTLS server. No adapter or verifier is mocked.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;
#[path = "common/provider.rs"]
mod provider;

use std::time::Duration;

use common::{
    Harness, T0, Workload, assert_fixed_refusal, catalog_doc, name, pod, refusal, root_body,
    scopes, spiffe,
};
use http::StatusCode;
use provider::{REALM, binding, request};
use serde_json::{Value, json};
use tatarus_core::{Namespace, Reason, Subject};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_token_service::oidc::{Binding, Provider};
use tatarus_tokend::AdmissionLimits;
use tatarus_tokend::wire::{
    ConfirmationBody, FEDERATED_ROOT_PATH, FederatedRootBody, FlowBody, ProviderBody, ROOT_PATH,
    TokenResponse,
};

const DIRECTORY: &str = "65571180-fa4b-4c3d-a940-f61dcfa814fa";

async fn start(route: Binding) -> (Harness, Workload) {
    let mut catalog = catalog_doc();
    catalog.federation.push(route);
    // The other edge can open ordinary roots in an unbound catalog but
    // cannot present a credential for this route.
    catalog
        .edge_initiators
        .insert(spiffe("tatarus-system", "other-edge"));
    let replay = std::sync::Arc::new(tatarus_tokend::MemoryReplayStore::new(std::sync::Arc::new(
        tatarus_core::ManualClock::new(T0),
    )));
    let h = Harness::start_configured(
        Duration::from_secs(5),
        AdmissionLimits::default(),
        catalog,
        false,
        Some(replay),
    )
    .await;
    let edge = h.workload(&spiffe("tatarus-system", "gateway-edge"), pod(90));
    (h, edge)
}

#[tokio::test]
async fn federated_root_fails_closed_when_replay_store_is_absent() {
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut catalog = catalog_doc();
    catalog
        .federation
        .push(binding(ProviderBody::Keycloak, REALM, &key));
    let h =
        Harness::with_catalog(Duration::from_secs(5), AdmissionLimits::default(), catalog).await;
    let edge = h.workload(&spiffe("tatarus-system", "gateway-edge"), pod(90));
    let req = request(ProviderBody::Keycloak, &key, &claims(REALM), "at+jwt");
    let (status, answer) = h.post(&edge, FEDERATED_ROOT_PATH, &req).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_fixed_refusal(&answer);
    assert_eq!(refusal(&answer).reason, Reason::DependencyUnavailable);
    assert!(h.records().is_empty());
}

fn claims(issuer: &str) -> Value {
    provider::claims(issuer, T0)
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

    // A refreshed access token that omits `auth_time` completely cannot use an
    // edge-supplied `session_started_at` or fresh `iat` to bypass the cutoff either.
    let mut no_auth_time = token.clone();
    no_auth_time.as_object_mut().unwrap().remove("auth_time");
    no_auth_time["jti"] = json!("refresh-no-auth-time");
    no_auth_time["iat"] = json!(T0.as_secs());
    let mut refresh_without_auth = request(provider, &key, &no_auth_time, "at+jwt");
    refresh_without_auth.session_started_at = Some(T0);
    refresh_without_auth.agent_pod_uid = pod(2);
    denied(&h, &edge, &refresh_without_auth, Reason::Revoked).await;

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

fn workload_request(provider: ProviderBody, key: &SigningKey, token: &Value) -> FederatedRootBody {
    let mut body = request(provider, key, token, "at+jwt");
    body.flow = FlowBody::TwoLegged;
    body
}

fn workload_route(provider: ProviderBody, issuer: &str, key: &SigningKey) -> Binding {
    let mut route = serde_json::to_value(binding(provider, issuer, key)).unwrap();
    route["workload"] = json!({
        "subject": if provider == ProviderBody::Okta {"edge-web"} else {"batch-principal"},
        "spiffe_id": spiffe("finance", "planner-agent"),
        "owner": "usr_7c1f3a9e5b2d4f08"
    });
    if provider == ProviderBody::Entra {
        route["workload"]["entra_object_id"] = json!("8637734b-b23e-4150-9af8-e966be9ef30b");
    }
    serde_json::from_value(route).unwrap()
}

fn workload_claims(provider: Provider, issuer: &str) -> Value {
    let mut token = claims(issuer);
    token.as_object_mut().unwrap().remove("sid");
    token["sub"] = json!("batch-principal");
    match provider {
        Provider::Keycloak => token["gty"] = json!("client_credentials"),
        Provider::Entra => {
            token["tid"] = json!(DIRECTORY);
            token["idtyp"] = json!("app");
            token["oid"] = json!("8637734b-b23e-4150-9af8-e966be9ef30b");
            token["roles"] = json!(["a2a:invoke"]);
        }
        Provider::Okta => {
            token["cid"] = json!("edge-web");
            token["sub"] = json!("edge-web");
            token["scp"] = json!(["a2a:invoke"]);
        }
    }
    token
}

#[tokio::test]
async fn only_the_signed_workload_can_open_a_revocable_service_tree_for_each_provider() {
    let entra = format!("https://login.microsoftonline.com/{DIRECTORY}/v2.0");
    for (provider, issuer) in [
        (ProviderBody::Keycloak, REALM),
        (ProviderBody::Entra, entra.as_str()),
        (ProviderBody::Okta, "https://okta.example/oauth2/main"),
    ] {
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let route = workload_route(provider, issuer, &key);
        let profile = route.provider;
        let (h, edge) = start(route).await;
        let mut token = workload_claims(profile, issuer);
        let mut body = workload_request(provider, &key, &token);
        let mut other = body.clone();
        other.tenant = Namespace::parse("unrelated").unwrap();
        denied(&h, &edge, &other, Reason::Unauthenticated).await;
        let mut other = body.clone();
        other.entry_agent = name("specialist-agent");
        denied(&h, &edge, &other, Reason::Unauthenticated).await;
        let mut other = body.clone();
        other.flow = FlowBody::ThreeLegged;
        denied(&h, &edge, &other, Reason::Unauthenticated).await;
        let mut other = body.clone();
        other.session_issuer = Some("finance-idp".to_owned());
        denied(&h, &edge, &other, Reason::Unauthenticated).await;
        let mut other = body.clone();
        other.session_started_at = Some(T0);
        denied(&h, &edge, &other, Reason::Unauthenticated).await;
        let mut other = body.clone();
        other.agent_cnf = ConfirmationBody::Jkt(sha256(b"unregistered"));
        denied(&h, &edge, &other, Reason::Unauthenticated).await;
        let mut different = token.clone();
        different["sub"] = json!("different-workload");
        different["jti"] = json!("other");
        denied(
            &h,
            &edge,
            &workload_request(provider, &key, &different),
            Reason::Unauthenticated,
        )
        .await;
        let mut mixed = token.clone();
        mixed["jti"] = json!("mixed");
        match profile {
            Provider::Entra => mixed["oid"] = json!("8637734b-b23e-4150-9af8-e966be9ef30c"),
            Provider::Keycloak => {
                mixed.as_object_mut().unwrap().remove("gty");
            }
            Provider::Okta => mixed["uid"] = json!("person"),
        }
        denied(
            &h,
            &edge,
            &workload_request(provider, &key, &mixed),
            Reason::Unauthenticated,
        )
        .await;
        let (status, answer) = h.post(&edge, FEDERATED_ROOT_PATH, &body).await;
        assert_eq!(status, StatusCode::OK, "{provider:?}");
        let reply: TokenResponse = serde_json::from_slice(&answer).unwrap();
        assert_eq!(reply.expires_in, 30);
        assert_eq!(reply.scope, "a2a:invoke");
        assert_eq!(reply.cnf, body.agent_cnf);
        let records = h.records();
        assert_eq!(records.len(), 1);
        assert_eq!(reply.txn, records[0].txn);
        assert_eq!(reply.jti, records[0].jti);
        let subject = Subject::Service(spiffe("finance", "planner-agent"));
        assert_eq!(records[0].sub, subject);
        body.agent_pod_uid = pod(2);
        denied(&h, &edge, &body, Reason::Unauthenticated).await;
        h.revoke(tatarus_token_service::RevocationSelector::Subject(subject));
        token["jti"] = json!("fresh");
        let mut fresh = workload_request(provider, &key, &token);
        fresh.agent_pod_uid = pod(2);
        denied(&h, &edge, &fresh, Reason::Revoked).await;
    }
}

#[tokio::test]
async fn a_workload_needs_both_grants_and_cannot_use_an_ordinary_or_user_route() {
    let provider = ProviderBody::Keycloak;
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let (h, edge) = start(workload_route(provider, REALM, &key)).await;
    let token = workload_claims(Provider::Keycloak, REALM);
    let body = workload_request(provider, &key, &token);
    let other = h.workload(&spiffe("tatarus-system", "other-edge"), pod(92));
    denied(&h, &other, &body, Reason::Unauthenticated).await;
    let mut signed = token.clone();
    signed["scope"] = json!("payments:refund");
    let mut request_scope = workload_request(provider, &key, &signed);
    denied(&h, &edge, &request_scope, Reason::InsufficientScope).await;
    signed["jti"] = json!("outside-grant");
    request_scope = workload_request(provider, &key, &signed);
    request_scope.scope = scopes(&["payments:refund"]);
    request_scope.audience = name("payments-mcp");
    denied(&h, &edge, &request_scope, Reason::InsufficientScope).await;
    let ordinary = root_body(sha256(b"planner"), 1);
    assert_eq!(
        h.post(&edge, ROOT_PATH, &ordinary).await.0,
        StatusCode::FORBIDDEN
    );
    assert!(h.records().is_empty());
    let (user_only, user_edge) = start(binding(provider, REALM, &key)).await;
    denied(&user_only, &user_edge, &body, Reason::Unauthenticated).await;
    let mut mislabeled = body;
    mislabeled.flow = FlowBody::ThreeLegged;
    denied(&user_only, &user_edge, &mislabeled, Reason::Unauthenticated).await;
}

#[tokio::test]
async fn a_valid_credential_cannot_follow_the_same_edge_to_another_enrolled_tenant() {
    let provider = ProviderBody::Keycloak;
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut catalog = catalog_doc();
    let mut agent = catalog.agents[0].clone();
    agent.name = name("other-agent");
    agent.namespace = Namespace::parse("other").unwrap();
    agent.spiffe_id = spiffe("other", "other-agent");
    agent.resource_uri =
        Some(tatarus_core::ResourceUri::parse("https://other.internal/a2a").unwrap());
    agent.allowed_targets.clear();
    agent.supported_scopes = scopes(&["a2a:invoke"]);
    agent
        .allowed_targets
        .insert(agent.name.clone(), agent.supported_scopes.clone());
    let issuer = "https://idp.example/realms/other";
    let mut other = workload_route(provider, issuer, &key);
    other.name = name("other-idp");
    other.entry_agent = agent.name.clone();
    other.workload.as_mut().unwrap().spiffe_id = agent.spiffe_id.clone();
    catalog.agents.push(agent);
    catalog.federation = vec![workload_route(provider, REALM, &key), other];
    let replay = std::sync::Arc::new(tatarus_tokend::MemoryReplayStore::new(std::sync::Arc::new(
        tatarus_core::ManualClock::new(T0),
    )));
    let h = Harness::start_configured(
        Duration::from_secs(5),
        AdmissionLimits::default(),
        catalog,
        false,
        Some(replay),
    )
    .await;
    let edge = h.workload(&spiffe("tatarus-system", "gateway-edge"), pod(90));
    let body = workload_request(provider, &key, &workload_claims(Provider::Keycloak, REALM));
    let mut redirected = body.clone();
    redirected.tenant = Namespace::parse("other").unwrap();
    redirected.audience = name("other-agent");
    redirected.entry_agent = name("other-agent");
    denied(&h, &edge, &redirected, Reason::Unauthenticated).await;
    assert_eq!(
        h.post(&edge, FEDERATED_ROOT_PATH, &body).await.0,
        StatusCode::OK
    );
    // Prove the other route is usable with its own issuer, even with the same public key.
    redirected.credential =
        workload_request(provider, &key, &workload_claims(Provider::Keycloak, issuer)).credential;
    redirected.agent_pod_uid = pod(3);
    assert_eq!(
        h.post(&edge, FEDERATED_ROOT_PATH, &redirected).await.0,
        StatusCode::OK
    );
    let records = h.records();
    assert_eq!(records.len(), 2);
    assert_eq!(
        records[0].sub,
        Subject::Service(spiffe("finance", "planner-agent"))
    );
    assert_eq!(
        records[1].sub,
        Subject::Service(spiffe("other", "other-agent"))
    );
}

#[tokio::test]
async fn keycloak_requires_consistent_grant_claims_before_mint_or_replay_admission() {
    let provider = ProviderBody::Keycloak;
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let (service, edge) = start(workload_route(provider, REALM, &key)).await;
    let mut token = workload_claims(Provider::Keycloak, REALM);
    token["grant_type"] = json!("authorization_code");
    let mixed = workload_request(provider, &key, &token);
    denied(&service, &edge, &mixed, Reason::Unauthenticated).await;
    // The corrected credential with the same jti must still be usable.
    token["grant_type"] = json!("client_credentials");
    let valid = workload_request(provider, &key, &token);
    let (status, _) = service.post(&edge, FEDERATED_ROOT_PATH, &valid).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(service.records().len(), 1);

    let (user, edge) = start(binding(provider, REALM, &key)).await;
    let mut token = claims(REALM);
    token["gty"] = json!("authorization_code");
    token["grant_type"] = json!("client_credentials");
    let mixed = request(provider, &key, &token, "at+jwt");
    denied(&user, &edge, &mixed, Reason::Unauthenticated).await;
}
