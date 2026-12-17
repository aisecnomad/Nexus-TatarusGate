//! `RMP-032` / `RMP-034`: a federated credential opens a delegation tree through the Token
//! Service. The edge presents the credential, the service verifies it through its
//! `FederationRouter` and opens the tree for the person it names, bounded by the credential's
//! expiry and run under the provider's session.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::json;
use support::{Phase1World, T0, cnf_for, name, pod, scopes, spiffe};
use tatarus_core::{Namespace, Subject, ToolName};
use tatarus_crypto::jws::sign_compact;
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_federation::{KeycloakAdapter, KeycloakConfig, PinnedKeySet};
use tatarus_token_service::{
    AuthFlow, FederatedMint, FederatedRootMintRequest, FederationError, FederationRouter,
    IntrospectionReply, Introspector, IssuerName, MintError, NoAnswer, ProviderKind, RevocationSet,
    SessionKey, SessionPolicy, Signals, TokenService, TreeEnding, TreeRevocationSink,
};

const REALM: &str = "https://idp.eval.example/realms/finance";
const AUDIENCE: &str = "tatarus-gateway";
const EDGE_APP: &str = "kc-edge-app";
const AGENT_CLIENT: &str = "kc-agent-client";
const SID: &str = "kc-sess-77";
const ALICE: &str = "user-alice";
const POLICY_NAME: &str = "keycloak-finance";
/// The credential expires ten minutes after `T0`, inside the default tree lifetime.
const CREDENTIAL_LIFE: Duration = Duration::from_secs(600);

fn ns(text: &str) -> Namespace {
    Namespace::parse(text).unwrap()
}

fn policy_name() -> IssuerName {
    IssuerName::parse(POLICY_NAME).unwrap()
}

/// A router with the realm's adapter configured for `tenant`.
fn router(key: &SigningKey, tenant: &str) -> FederationRouter {
    let mut keys = PinnedKeySet::new();
    keys.insert("kc-k1", key.public_key()).unwrap();
    let mut router = FederationRouter::new();
    router
        .register_keycloak(KeycloakAdapter::new(KeycloakConfig {
            issuer: REALM.to_owned(),
            audience: AUDIENCE.to_owned(),
            two_legged_clients: BTreeSet::from([AGENT_CLIENT.to_owned()]),
            three_legged_clients: BTreeSet::from([EDGE_APP.to_owned()]),
            allowed_typs: BTreeSet::from(["JWT".to_owned()]),
            namespace: ns(tenant),
            keys,
        }))
        .unwrap();
    router
}

fn sign(key: &SigningKey, claims: &serde_json::Value) -> String {
    let header =
        serde_json::to_vec(&json!({ "alg": "ES256", "kid": "kc-k1", "typ": "JWT" })).unwrap();
    sign_compact(&header, &serde_json::to_vec(claims).unwrap(), key).unwrap()
}

/// Alice's access token from the realm, issued a minute before `T0`, with `jti`.
fn user_credential(key: &SigningKey, jti: &str) -> String {
    sign(
        key,
        &json!({
            "iss": REALM,
            "aud": AUDIENCE,
            "sub": ALICE,
            "azp": EDGE_APP,
            "sid": SID,
            "jti": jti,
            "scope": "openid profile",
            "iat": T0.minus(Duration::from_secs(60)).as_secs(),
            "exp": T0.plus(CREDENTIAL_LIFE).as_secs(),
        }),
    )
}

/// A client-credentials token of the agent client.
fn workload_credential(key: &SigningKey) -> String {
    sign(
        key,
        &json!({
            "iss": REALM,
            "aud": AUDIENCE,
            "sub": "service-account-kc-agent-client",
            "azp": AGENT_CLIENT,
            "gty": "client_credentials",
            "preferred_username": "service-account-kc-agent-client",
            "jti": "wl-1",
            "iat": T0.minus(Duration::from_secs(60)).as_secs(),
            "exp": T0.plus(CREDENTIAL_LIFE).as_secs(),
        }),
    )
}

struct Scripted(std::sync::Mutex<Vec<IntrospectionReply>>);

impl Introspector for Scripted {
    fn introspect(&self, _session: &SessionKey) -> Result<IntrospectionReply, NoAnswer> {
        self.0.lock().unwrap().pop().ok_or(NoAnswer)
    }
}

#[derive(Default)]
struct List(std::sync::Mutex<Vec<TreeEnding>>);

impl TreeRevocationSink for List {
    fn end_trees(&self, ending: &TreeEnding) -> Result<(), tatarus_idp_events::Unavailable> {
        self.0.lock().unwrap().push(ending.clone());
        Ok(())
    }
}

struct Federated {
    world: Phase1World,
    svc: TokenService,
    key: SigningKey,
}

impl Federated {
    /// A service with the realm's adapter for `finance` and a session policy that polls it.
    fn new() -> Self {
        let world = Phase1World::new();
        let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let mut svc = world.new_service();
        svc.set_federation_router(router(&key, "finance"));
        svc.set_session_policy(
            policy_name(),
            SessionPolicy::with_defaults(Signals::IntrospectionOnly),
        );
        Self { world, svc, key }
    }

    fn request(&self, credential: String) -> FederatedRootMintRequest {
        FederatedRootMintRequest {
            edge_caller: self.world.edge_spiffe.clone(),
            edge_pod: None,
            client_id: EDGE_APP.to_owned(),
            provider: ProviderKind::Keycloak,
            flow: AuthFlow::ThreeLegged,
            tenant: ns("finance"),
            credential,
            session_started_at: None,
            session_issuer: Some(policy_name()),
            entry_agent: name("planner-agent"),
            agent_pod_uid: pod(1),
            agent_cnf: cnf_for(b"planner"),
            target_backend: name("specialist-agent"),
            target_tool: None,
            requested_scopes: scopes(&["a2a:invoke"]),
            requested_hops: Some(2),
            requested_tree_ttl: None,
            high_assurance: false,
            advisory_label: None,
        }
    }

    fn mint(&mut self, request: FederatedRootMintRequest) -> Result<FederatedMint, MintError> {
        self.svc.mint_root_federated(
            request,
            &self.world.km,
            &self.world.roots,
            &RevocationSet::new(),
            T0,
        )
    }
}

#[test]
fn a_persons_credential_opens_a_tree_for_their_handle_under_their_session() {
    let mut fed = Federated::new();
    let credential = user_credential(&fed.key, "jti-1");
    let minted = fed.mint(fed.request(credential.clone())).unwrap();

    // The subject is the handle the edge path derives for the same person at the same
    // provider: one person, one handle, whichever path verified them.
    let handle = fed
        .svc
        .derive_user_handle(&fed.world.km, &ns("finance"), REALM, ALICE)
        .unwrap();
    assert_eq!(minted.token.claims.sub, Subject::User(handle));
    assert_eq!(
        minted.token.claims.aud.as_str(),
        "https://specialist.internal/a2a"
    );

    // The tree ends with the credential, not with the default lifetime, and started no later
    // than the credential was issued.
    let record = fed.svc.txn_record(&minted.token.claims.txn).unwrap();
    assert_eq!(record.expires_at, T0.plus(CREDENTIAL_LIFE));
    assert_eq!(
        record.session_started_at,
        Some(T0.minus(Duration::from_secs(60)))
    );

    // The receipt gets the identity, with the credential's digest and never the credential.
    assert_eq!(
        minted.identity.credential_digest,
        sha256(credential.as_bytes())
    );
    assert_eq!(minted.identity.session_id.as_deref(), Some(SID));
    assert_eq!(minted.identity.subject, ALICE);
    assert_eq!(minted.identity.principal, format!("keycloak:user:{ALICE}"));

    // The session is on record and due for its first check.
    assert_eq!(fed.svc.store_size().sessions, 1);
    assert_eq!(fed.svc.next_session_check(T0), Some(T0));

    // The same credential opens no second tree.
    let replayed = fed.mint(fed.request(credential));
    assert!(
        matches!(
            replayed,
            Err(MintError::Federation(FederationError::ReplayDetected))
        ),
        "{replayed:?}"
    );
}

#[test]
fn a_payment_root_refusal_preserves_the_one_use_federated_credential() {
    use tatarus_approval::{RelyingParty, payment::PaymentRoute};
    use tatarus_core::ScopeName;
    use tatarus_registry::CredentialId;
    use tatarus_token_service::ApprovalRefusal;

    let mut fed = Federated::new();
    let mut catalog = fed.world.default_catalog_doc();
    catalog.version = catalog.version.checked_add(1).unwrap();
    let backend = catalog
        .backends
        .iter_mut()
        .find(|entry| entry.name == name("payments-mcp"))
        .unwrap();
    let scope = ScopeName::parse("payments:refund").unwrap();
    backend.destructive_scopes.insert(scope.clone());
    let route = PaymentRoute {
        tenant: ns("finance"),
        backend: backend.name.clone(),
        tool: ToolName::parse("refund.create").unwrap(),
        tool_pin: sha256(b"payment-tool"),
        target: backend.resource_uri.clone(),
        rp: RelyingParty::new("https://approve.example", "approve.example").unwrap(),
        instrument: "Treasury".to_owned(),
        credential_ids: [CredentialId::parse("AAAAAAAAAAAAAAAAAAAAAA").unwrap()].into(),
    };
    fed.svc
        .update_catalog(fed.world.sign_and_load_catalog(&catalog).1)
        .unwrap();
    fed.svc = fed.svc.with_required_payment(route, scope).unwrap();

    let credential = user_credential(&fed.key, "jti-payment");
    let mut req = fed.request(credential.clone());
    req.entry_agent = name("specialist-agent");
    req.target_backend = name("payments-mcp");
    req.target_tool = Some(ToolName::parse("refund.create").unwrap());
    req.requested_scopes = scopes(&["payments:refund"]);
    let before = fed.svc.store_size();
    assert_eq!(
        fed.mint(req).err(),
        Some(MintError::Approval(ApprovalRefusal::PaymentRequired))
    );
    assert_eq!(fed.svc.store_size(), before);
    // The refusal must precede bootstrap, which would consume this credential.
    fed.mint(fed.request(credential)).unwrap();
}

#[test]
fn a_federated_root_cannot_open_a_tree_for_a_marked_tool() {
    let mut fed = Federated::new();
    let mut catalog = fed.world.default_catalog_doc();
    catalog.version = catalog.version.checked_add(1).unwrap();
    let payments = name("payments-mcp");
    let tool = ToolName::parse("refund.create").unwrap();
    catalog
        .backends
        .iter_mut()
        .find(|b| b.name == payments)
        .unwrap()
        .high_impact_tools
        .insert(tool.clone());
    fed.svc
        .update_catalog(fed.world.sign_and_load_catalog(&catalog).1)
        .unwrap();
    let credential = user_credential(&fed.key, "jti-marked");
    let mut req = fed.request(credential.clone());
    req.entry_agent = name("specialist-agent");
    req.target_backend = payments.clone();
    req.requested_scopes = scopes(&["payments:refund"]);
    req.target_tool = Some(tool.clone());
    let before = fed.svc.store_size();
    assert_eq!(
        fed.mint(req).err(),
        Some(MintError::OperationRequired {
            backend: payments,
            tool
        })
    );
    assert_eq!(fed.svc.store_size(), before);
    // No verification was needed for this refusal. The edge can still use the
    // credential to open a tree for the agent, then exchange under an intent.
    fed.mint(fed.request(credential)).unwrap();
}

#[test]
fn the_providers_answer_about_the_session_is_judged_against_the_credential() {
    let mut fed = Federated::new();
    let minted = fed
        .mint(fed.request(user_credential(&fed.key, "jti-1")))
        .unwrap();
    let list = List::default();

    // An answer about another person, or for another client, is a failed check, not proof.
    let provider = Scripted(std::sync::Mutex::new(vec![IntrospectionReply {
        status: 200,
        content_type: Some("application/json".to_owned()),
        body: format!(
            r#"{{"active":true,"sub":"user-mallory","iss":"{REALM}","client_id":"{EDGE_APP}","sid":"{SID}"}}"#
        )
        .into_bytes(),
    }]));
    let sweep = fed.svc.check_due_sessions(&provider, &list, T0);
    assert_eq!(sweep.checked, 1);
    assert_eq!(sweep.sessions_ended, 0);

    // The realm ends the session: the tree ends, here and on the list.
    let provider = Scripted(std::sync::Mutex::new(vec![IntrospectionReply {
        status: 200,
        content_type: Some("application/json".to_owned()),
        body: br#"{"active":false}"#.to_vec(),
    }]));
    let later = T0.plus(Duration::from_secs(60));
    let sweep = fed.svc.check_due_sessions(&provider, &list, later);
    assert_eq!(sweep.sessions_ended, 1);
    assert_eq!(sweep.trees_ended, 1);
    let endings = list.0.lock().unwrap();
    assert_eq!(endings.len(), 1);
    assert_eq!(endings[0].trees, vec![minted.token.claims.txn.clone()]);
    assert_eq!(endings[0].issuer, policy_name());
}

#[test]
fn a_tree_without_a_session_policy_is_bounded_by_the_credential_alone() {
    let mut fed = Federated::new();
    let mut request = fed.request(user_credential(&fed.key, "jti-1"));
    request.session_issuer = None;
    let minted = fed.mint(request).unwrap();
    assert_eq!(
        fed.svc
            .txn_record(&minted.token.claims.txn)
            .unwrap()
            .expires_at,
        T0.plus(CREDENTIAL_LIFE)
    );
    assert_eq!(fed.svc.store_size().sessions, 0);

    // Where sessions are required, such a mint is refused before the credential is spent.
    fed.svc.require_edge_sessions(true);
    let mut request = fed.request(user_credential(&fed.key, "jti-2"));
    request.session_issuer = None;
    let refused = fed.mint(request);
    assert!(
        matches!(refused, Err(MintError::SessionRequired)),
        "{refused:?}"
    );
}

#[test]
fn a_session_policy_the_service_does_not_have_is_refused_before_the_credential_is_spent() {
    let mut fed = Federated::new();
    let credential = user_credential(&fed.key, "jti-1");
    let mut request = fed.request(credential.clone());
    request.session_issuer = Some(IssuerName::parse("keycloak-staging").unwrap());
    let refused = fed.mint(request);
    assert!(
        matches!(refused, Err(MintError::UnknownSessionIssuer(_))),
        "{refused:?}"
    );
    // The credential was not verified, so it still opens the tree once the policy is there.
    fed.svc.set_session_policy(
        IssuerName::parse("keycloak-staging").unwrap(),
        SessionPolicy::with_defaults(Signals::PushOnly),
    );
    let mut request = fed.request(credential);
    request.session_issuer = Some(IssuerName::parse("keycloak-staging").unwrap());
    fed.mint(request).unwrap();
}

#[test]
fn an_edge_the_file_does_not_name_gets_no_credential_verified() {
    let mut fed = Federated::new();
    let credential = user_credential(&fed.key, "jti-1");
    let mut request = fed.request(credential.clone());
    request.edge_caller = spiffe("finance", "rogue-edge");
    let refused = fed.mint(request);
    assert!(
        matches!(refused, Err(MintError::UnauthorizedEdgeInitiator(_))),
        "{refused:?}"
    );
    // Nothing was consumed: the real edge opens the tree with the same credential.
    fed.mint(fed.request(credential)).unwrap();
}

#[test]
fn a_service_without_a_router_opens_no_federated_tree() {
    let world = Phase1World::new();
    let svc = world.new_service();
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut fed = Federated { world, svc, key };
    let mut request = fed.request(user_credential(&fed.key, "jti-1"));
    request.session_issuer = None;
    let refused = fed.mint(request);
    assert!(
        matches!(refused, Err(MintError::FederationNotConfigured)),
        "{refused:?}"
    );
}

#[test]
fn a_provider_with_no_adapter_is_refused() {
    let mut fed = Federated::new();
    let mut request = fed.request(user_credential(&fed.key, "jti-1"));
    request.provider = ProviderKind::Okta;
    let refused = fed.mint(request);
    assert!(
        matches!(
            refused,
            Err(MintError::Federation(
                FederationError::ProviderNotConfigured
            ))
        ),
        "{refused:?}"
    );
}

#[test]
fn a_credential_opens_trees_in_its_own_tenant_alone() {
    // The realm is configured for `marketing`; every agent of the file is in `finance`.
    let world = Phase1World::new();
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let mut svc = world.new_service();
    svc.set_federation_router(router(&key, "marketing"));
    svc.set_session_policy(
        policy_name(),
        SessionPolicy::with_defaults(Signals::IntrospectionOnly),
    );
    let mut fed = Federated { world, svc, key };

    // Asking for `finance` finds no adapter for the tenant: the router refuses.
    let refused = fed.mint(fed.request(user_credential(&fed.key, "jti-1")));
    assert!(
        matches!(
            refused,
            Err(MintError::Federation(FederationError::TenantMismatch))
        ),
        "{refused:?}"
    );
    // Asking for `marketing` with a `finance` agent is refused before the credential is read.
    let mut request = fed.request(user_credential(&fed.key, "jti-2"));
    request.tenant = ns("marketing");
    let refused = fed.mint(request);
    assert!(
        matches!(
            refused,
            Err(MintError::FederatedTenantMismatch {
                ref credential,
                ref agent,
            }) if *credential == ns("marketing") && *agent == ns("finance")
        ),
        "{refused:?}"
    );
}

#[test]
fn a_workload_credential_opens_no_tree_yet() {
    let mut fed = Federated::new();
    let mut request = fed.request(workload_credential(&fed.key));
    request.flow = AuthFlow::TwoLegged;
    request.session_issuer = None;
    let refused = fed.mint(request);
    assert!(
        matches!(refused, Err(MintError::FederatedWorkloadUnsupported)),
        "{refused:?}"
    );
    // A person's credential presented as a workload's is the adapter's refusal.
    let mut request = fed.request(user_credential(&fed.key, "jti-1"));
    request.flow = AuthFlow::TwoLegged;
    request.session_issuer = None;
    let refused = fed.mint(request);
    assert!(
        matches!(
            refused,
            Err(MintError::Federation(FederationError::FlowMismatch))
        ),
        "{refused:?}"
    );
}

#[test]
fn an_expired_or_foreign_credential_is_refused() {
    let mut fed = Federated::new();
    let expired = fed.mint(fed.request(user_credential(&fed.key, "jti-1")));
    assert!(expired.is_ok());
    let late = fed.svc.mint_root_federated(
        fed.request(user_credential(&fed.key, "jti-2")),
        &fed.world.km,
        &fed.world.roots,
        &RevocationSet::new(),
        T0.plus(CREDENTIAL_LIFE),
    );
    assert!(
        matches!(
            late,
            Err(MintError::Federation(FederationError::TimeWindow))
        ),
        "{late:?}"
    );
    let rogue = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let forged = fed.mint(fed.request(user_credential(&rogue, "jti-3")));
    assert!(
        matches!(
            forged,
            Err(MintError::Federation(FederationError::InvalidSignature))
        ),
        "{forged:?}"
    );
}

#[test]
fn the_request_debugs_without_the_credential() {
    let fed = Federated::new();
    let request = fed.request(user_credential(&fed.key, "jti-1"));
    let text = format!("{request:?}");
    assert!(!text.contains("eyJ"), "{text}");
    assert!(text.contains("credential_len"), "{text}");
}

#[test]
fn pending_roots_are_single_instance_and_recheck_expiry_and_revocation_after_waiting() {
    use tatarus_token_service::RevocationSelector;
    let mut first = Federated::new();
    let pending = |fed: &Federated, id: &str| {
        fed.svc
            .prepare_federated_root(
                fed.request(user_credential(&fed.key, id)),
                &fed.world.km,
                T0,
            )
            .unwrap()
    };
    let mut other = Federated::new();
    let before = first.svc.store_size();
    let foreign = pending(&first, "foreign");
    assert!(
        other
            .svc
            .complete_federated_root(foreign, &other.world.roots, &RevocationSet::new(), T0)
            .is_err()
    );
    let expired = pending(&first, "expired");
    let (_, expiry) = expired.replay_slot();
    assert!(
        first
            .svc
            .complete_federated_root(expired, &first.world.roots, &RevocationSet::new(), expiry)
            .is_err()
    );
    let rollback = pending(&first, "rollback");
    assert!(
        first
            .svc
            .complete_federated_root(
                rollback,
                &first.world.roots,
                &RevocationSet::new(),
                T0.minus(Duration::from_millis(1))
            )
            .is_err()
    );
    let revoked = pending(&first, "revoked");
    let mut set = RevocationSet::new();
    set.insert(RevocationSelector::PodInstance(pod(1)));
    assert!(
        first
            .svc
            .complete_federated_root(revoked, &first.world.roots, &set, T0)
            .is_err()
    );
    assert_eq!(before, first.svc.store_size());
    let old_catalog = pending(&first, "before-update");
    let mut next = first.world.default_catalog_doc();
    next.version = next.version.checked_add(1).unwrap();
    first
        .svc
        .update_catalog(first.world.sign_and_load_catalog(&next).1)
        .unwrap();
    assert!(matches!(
        first.svc.complete_federated_root(
            old_catalog,
            &first.world.roots,
            &RevocationSet::new(),
            T0,
        ),
        Err(MintError::TreeExpiredOrExhausted)
    ));
    let old_router = pending(&first, "before-router-change");
    first
        .svc
        .set_federation_router(router(&first.key, "finance"));
    assert!(matches!(
        first.svc.complete_federated_root(
            old_router,
            &first.world.roots,
            &RevocationSet::new(),
            T0,
        ),
        Err(MintError::TreeExpiredOrExhausted)
    ));
    assert_eq!(before, first.svc.store_size());
    let valid = pending(&first, "fresh");
    first
        .svc
        .complete_federated_root(valid, &first.world.roots, &RevocationSet::new(), T0)
        .unwrap();
}
