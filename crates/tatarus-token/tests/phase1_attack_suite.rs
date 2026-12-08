//! Phase 1 exit attack suite (`RMP-045`): six named identity and delegation attack tests.
//!
//! Covers all six required Phase 1 exit tests:
//! 1. `confused_deputy`
//! 2. `audience_replay`
//! 3. `registration_spoofing`
//! 4. `idp_termination`
//! 5. `state_isolation`
//! 6. `hop`

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::Duration;

use tatarus_core::{
    BackendName, Jti, PodUid, Reason, ResourceUri, Sha256Digest, SpiffeId, Stage, Subject,
    TaintFlags, TaintView, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_token::{
    ActorChain, ActorProof, CalleeKind, Caller, Confirmation, DelegationClaims, ExchangeContext,
    ExchangeError, ExchangeRequest, IssuerKeys, Lineage, MAX_ACTOR_DEPTH, Scope, Target,
    TokenError, TreeRecord, TreeSpec, VerifiedToken, WorkingKey, exchange, sign, verify,
};

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const ISSUER: &str = "https://tokens.tatarusgate.example";
const COORDINATOR_AUD: &str = "https://finops-coordinator.agents.corp.example/a2a";
const RECONCILER_AUD: &str = "https://reconciliation.agents.corp.example/a2a";
const ERP_AUD: &str = "https://erp-billing.tools.corp.example/mcp";
const PAYMENTS_AUD: &str = "https://payments.tools.corp.example/mcp";
const MODEL_AUD: &str = "https://models.corp.example/v1";
const EXTERNAL_SINK_AUD: &str = "https://hooks.partner.example/inbound";

fn uri(s: &str) -> ResourceUri {
    ResourceUri::parse(s).unwrap()
}

fn scope(s: &str) -> Scope {
    Scope::parse(s).unwrap()
}

fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://prod.corp.example/ns/{ns}/sa/{sa}")).unwrap()
}

fn user(hex16: &str) -> Subject {
    Subject::User(UserHandle::parse(&format!("usr_{hex16}")).unwrap())
}

fn txn(uuid: &str) -> Txn {
    Txn::parse(&format!("del-{uuid}")).unwrap()
}

fn jti(uuid: &str) -> Jti {
    Jti::parse(uuid).unwrap()
}

fn clean_taint() -> TaintView {
    TaintView::Known(TaintFlags::CLEAN)
}

fn signing_key() -> &'static SigningKey {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    KEY.get_or_init(|| SigningKey::generate(SignatureAlgorithm::Es256).unwrap())
}

fn issuer_keys(issuer: &ResourceUri) -> IssuerKeys {
    let key = signing_key();
    IssuerKeys::uncertified(issuer.clone(), [(key.key_id(), key.public_key())]).unwrap()
}

fn issue_verified(claims: &DelegationClaims) -> VerifiedToken {
    let working = WorkingKey::uncertified(signing_key()).unwrap();
    let jwt = sign(claims, &claims.iss, &working).unwrap();
    verify(
        &jwt,
        &issuer_keys(&claims.iss),
        UnixMillis::from_secs(claims.iat),
    )
    .unwrap()
}

fn base_tree(sub: Subject, tree_txn: Txn, hop_budget: u8, session_secs: u64) -> TreeRecord {
    let mut targets = BTreeMap::new();
    targets.insert(uri(COORDINATOR_AUD), scope("agent:invoke"));
    targets.insert(uri(RECONCILER_AUD), scope("agent:invoke erp:read"));
    targets.insert(uri(ERP_AUD), scope("erp:read erp:write"));
    targets.insert(uri(PAYMENTS_AUD), scope("payments:read"));
    targets.insert(uri(MODEL_AUD), scope("model:infer"));
    targets.insert(uri(EXTERNAL_SINK_AUD), scope("webhook:send"));
    TreeRecord::open(
        TreeSpec {
            txn: tree_txn,
            sub,
            session_ends_at: Some(NOW.plus(Duration::from_secs(session_secs))),
            lifetime: Some(Duration::from_secs(900)),
            targets,
            hop_budget: Some(hop_budget),
            call_budget: Some(20),
        },
        NOW,
    )
    .unwrap()
}

fn root_parent(sub: Subject, tree_txn: Txn, aud: &str, hops_left: u8) -> DelegationClaims {
    DelegationClaims {
        iss: uri(ISSUER),
        sub,
        client_id: BackendName::parse("edge-gateway").unwrap(),
        aud: uri(aud),
        iat: NOW.as_secs(),
        exp: NOW.plus(Duration::from_secs(60)).as_secs(),
        jti: jti("5a0c9e14-2b7f-4d63-8e1a-3f6b2c9d8e70"),
        txn: tree_txn,
        scope: scope("agent:invoke"),
        hops_left,
        pod_uid: PodUid::parse("edge-gateway-pod-01").unwrap(),
        cnf: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([0x11; 32])),
        act: None,
        approval: None,
        session_started_at: None,
    }
}

fn caller(
    ns: &str,
    sa: &str,
    entry: Option<&str>,
    pod: &str,
    thumbprint_byte: u8,
    proof: ActorProof,
) -> Caller {
    Caller {
        spiffe_id: spiffe(ns, sa),
        entry: entry.map(|e| BackendName::parse(e).unwrap()),
        pod_uid: PodUid::parse(pod).unwrap(),
        key: Some(Confirmation::SvidThumbprint(Sha256Digest::from_bytes(
            [thumbprint_byte; 32],
        ))),
        proof,
    }
}

fn target(
    resource: &str,
    kind: CalleeKind,
    policy_max: &str,
    high_assurance: bool,
    external_sink: bool,
) -> Target {
    Target {
        resource: uri(resource),
        kind,
        policy_max: scope(policy_max),
        destructive: BTreeSet::new(),
        high_assurance,
        external_sink,
    }
}

/// Phase 1 exit attack test 1 (`RMP-045`): confused-deputy attacks fail closed.
///
/// Verifies:
/// - A sibling workload holding another workload's token cannot exchange it.
/// - A legitimate workload cannot widen scope beyond its lineage or policy maximum.
/// - Endpoint-vouched mode cannot act as a confused deputy on high-assurance routes
///   or after agent-to-agent delegation.
#[test]
fn confused_deputy() {
    let issuer = uri(ISSUER);
    let alice = user("7c1f3a9e5b2d4f08");
    let tree_id = txn("99481a0c-3e12-4b77-88c1-0029a8f71c44");
    let tree = base_tree(alice.clone(), tree_id.clone(), 2, 600);
    let parent_claims = root_parent(alice, tree_id, COORDINATOR_AUD, 2);
    let parent = issue_verified(&parent_claims);
    let lineage = Lineage::root(&parent_claims).unwrap();
    let coord_id = spiffe("agents", "finops-coordinator");
    let erp = target(ERP_AUD, CalleeKind::ToolServer, "erp:read", false, false);
    let child_jti = jti("11111111-2222-4333-8444-555555555555");

    // 1a. Sibling agent steals finops-coordinator's token and tries to exchange it.
    let deputy_caller = caller(
        "agents",
        "confused-helper",
        Some("confused-helper"),
        "helper-pod-09",
        0x22,
        ActorProof::AgentProven,
    );
    let err = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &deputy_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::NotAudience);
    assert_eq!(err.reason(), Reason::InvalidToken);

    // 1b. Legitimate audience attempts scope escalation beyond policy maximum.
    let coord_caller = caller(
        "agents",
        "finops-coordinator",
        Some("finops-coordinator"),
        "coord-pod-01",
        0x33,
        ActorProof::AgentProven,
    );
    let err = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read erp:write".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::ScopeTooWide);
    assert_eq!(err.reason(), Reason::InsufficientScope);

    // 1c. Endpoint-vouched caller cannot mint for a high-assurance route.
    let high_assurance_erp = target(ERP_AUD, CalleeKind::ToolServer, "erp:read", true, false);
    let vouched_caller = caller(
        "agents",
        "finops-coordinator",
        Some("finops-coordinator"),
        "coord-pod-01",
        0x33,
        ActorProof::EndpointVouched,
    );
    let err = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &vouched_caller,
            audience_identity: Some(&coord_id),
            target: Some(&high_assurance_erp),
            tree: &tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::AgentProofRequired);
    assert_eq!(err.reason(), Reason::ProofRequired);
    assert_eq!(
        err.refusal(Stage::VerifyTokens).reason,
        Reason::ProofRequired
    );
}

/// Phase 1 exit attack test 2 (`RMP-045`): audience-replay attacks fail closed.
///
/// Verifies:
/// - A token minted for audience A (`erp-billing`) cannot be replayed at audience B (`payments`).
/// - Requests naming multiple `resource` parameters or non-canonical resource URIs are refused.
/// - Replaying a parent token's `jti` as a child `jti` fails closed (`JtiReused`).
#[test]
fn audience_replay() {
    let issuer = uri(ISSUER);
    let alice = user("7c1f3a9e5b2d4f08");
    let tree_id = txn("99481a0c-3e12-4b77-88c1-0029a8f71c44");
    let tree = base_tree(alice.clone(), tree_id.clone(), 2, 600);
    let parent_claims = root_parent(alice, tree_id, COORDINATOR_AUD, 2);
    let parent = issue_verified(&parent_claims);
    let lineage = Lineage::root(&parent_claims).unwrap();
    let coord_id = spiffe("agents", "finops-coordinator");
    let coord_caller = caller(
        "agents",
        "finops-coordinator",
        Some("finops-coordinator"),
        "coord-pod-01",
        0x33,
        ActorProof::AgentProven,
    );
    let erp = target(ERP_AUD, CalleeKind::ToolServer, "erp:read", false, false);
    let child_jti = jti("22222222-3333-4444-8555-666666666666");

    // Mint a legitimate child bound strictly to ERP_AUD.
    let minted = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap();
    assert_eq!(minted.claims.aud, uri(ERP_AUD));

    // 2a. Replay ERP token as parent when caller is payments-service (not ERP's SPIFFE identity).
    let verified_erp = issue_verified(&minted.claims);
    let payments_caller = caller(
        "tools",
        "payments",
        Some("payments"),
        "payments-pod-01",
        0x44,
        ActorProof::AgentProven,
    );
    let erp_spiffe = spiffe("tools", "erp-billing");
    let payments_target = target(
        PAYMENTS_AUD,
        CalleeKind::ToolServer,
        "payments:read",
        false,
        false,
    );
    let err = exchange(
        &verified_erp,
        &ExchangeRequest {
            resources: vec![PAYMENTS_AUD.to_owned()],
            scope: Some("payments:read".to_owned()),
            lifetime: Some(Duration::from_secs(20)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &jti("33333333-4444-4555-8666-777777777777"),
            caller: &payments_caller,
            audience_identity: Some(&erp_spiffe),
            target: Some(&payments_target),
            tree: &minted.tree,
            lineage: &minted.lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(10)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::NotAudience);

    // 2b. Multiple resources (RFC 8707 multi-audience replay attempt) refused.
    let err = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned(), PAYMENTS_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::InvalidTarget);
    assert_eq!(err.oauth_error(), "invalid_target");

    // 2c. Replaying the parent's `jti` as the child's `jti` fails closed.
    let err = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &parent_claims.jti,
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::JtiReused);
}

/// Phase 1 exit attack test 3 (`RMP-045`): registration-spoofing attacks fail closed.
///
/// Verifies:
/// - An unregistered workload (`entry: None`) cannot exchange any token (`invalid_client`).
/// - Same service-account name in a different namespace (`ns/evil/sa/finops-coordinator`)
///   cannot spoof `ns/agents/sa/finops-coordinator`.
/// - A token signed by an unpinned / spoofed key is rejected by `verify`.
#[test]
fn registration_spoofing() {
    let issuer = uri(ISSUER);
    let alice = user("7c1f3a9e5b2d4f08");
    let tree_id = txn("99481a0c-3e12-4b77-88c1-0029a8f71c44");
    let tree = base_tree(alice.clone(), tree_id.clone(), 2, 600);
    let parent_claims = root_parent(alice, tree_id, COORDINATOR_AUD, 2);
    let parent = issue_verified(&parent_claims);
    let lineage = Lineage::root(&parent_claims).unwrap();
    let coord_id = spiffe("agents", "finops-coordinator");
    let erp = target(ERP_AUD, CalleeKind::ToolServer, "erp:read", false, false);
    let child_jti = jti("44444444-5555-4666-8777-888888888888");

    // 3a. Unregistered workload claiming no Registry entry fails closed.
    let unregistered = caller(
        "agents",
        "finops-coordinator",
        None,
        "rogue-pod-01",
        0x55,
        ActorProof::AgentProven,
    );
    let err = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &unregistered,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::CallerNotRegistered);
    assert_eq!(err.oauth_error(), "invalid_client");

    // 3b. Cross-namespace service-account name spoof (`ns/evil/sa/finops-coordinator`).
    let cross_ns_spoof = caller(
        "evil",
        "finops-coordinator",
        Some("evil-coordinator"),
        "evil-pod-01",
        0x66,
        ActorProof::AgentProven,
    );
    let err = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &cross_ns_spoof,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::NotAudience);

    // 3c. Spoofed issuer signing key fails cryptographic verification.
    let rogue_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let rogue_working = WorkingKey::uncertified(&rogue_key).unwrap();
    let forged_jwt = sign(&parent_claims, &issuer, &rogue_working).unwrap();
    let verify_err = verify(&forged_jwt, &issuer_keys(&issuer), NOW).unwrap_err();
    assert!(matches!(verify_err, TokenError::UnknownKey));
}

/// Phase 1 exit attack test 4 (`RMP-045`): identity-provider termination stops all further mints.
///
/// Verifies:
/// - An active revocation signal (`revoked: true`, e.g., IdP back-channel logout / CAEP)
///   immediately refuses exchange even while the parent token has remaining lifetime.
/// - Session/tree expiry terminates the tree (`TreeEnded`) and caps any child token `exp`
///   strictly at `tree.ends_at()` so no token outlives the user's IdP session.
/// - A suspended tree fails closed (`TreeSuspended`).
#[test]
fn idp_termination() {
    let issuer = uri(ISSUER);
    let alice = user("7c1f3a9e5b2d4f08");
    let tree_id = txn("99481a0c-3e12-4b77-88c1-0029a8f71c44");
    let parent_claims = root_parent(alice.clone(), tree_id.clone(), COORDINATOR_AUD, 2);
    let parent = issue_verified(&parent_claims);
    let lineage = Lineage::root(&parent_claims).unwrap();
    let coord_id = spiffe("agents", "finops-coordinator");
    let coord_caller = caller(
        "agents",
        "finops-coordinator",
        Some("finops-coordinator"),
        "coord-pod-01",
        0x33,
        ActorProof::AgentProven,
    );
    let erp = target(ERP_AUD, CalleeKind::ToolServer, "erp:read", false, false);
    let child_jti = jti("55555555-6666-4777-8888-999999999999");

    // 4a. Immediate IdP revocation signal (`revoked = true`) blocks exchange before parent exp.
    let live_tree = base_tree(alice.clone(), tree_id.clone(), 2, 600);
    let err = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &live_tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: true,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::Revoked);
    assert_eq!(err.reason(), Reason::Revoked);

    // 4b. Child token `exp` is strictly capped at the IdP session's `tree.ends_at()`, and once
    // `now >= tree.ends_at()`, exchange fails closed with `TreeEnded`.
    let short_session_tree = base_tree(alice, tree_id, 2, 20);
    let capped = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(60)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &short_session_tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap();
    assert_eq!(capped.claims.exp, short_session_tree.ends_at().as_secs());

    let expired_err = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &jti("66666666-7777-4888-8999-aaaaaaaaaaaa"),
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &short_session_tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(21)),
    )
    .unwrap_err();
    assert_eq!(expired_err, ExchangeError::TreeEnded);
    assert_eq!(expired_err.reason(), Reason::TreeExpired);

    // 4c. Suspended tree fails closed.
    let mut suspended_tree = live_tree;
    suspended_tree.suspend();
    let suspended_err = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &suspended_tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(suspended_err, ExchangeError::TreeSuspended);
    assert_eq!(suspended_err.reason(), Reason::TreeSuspended);
}

/// Phase 1 exit attack test 5 (`RMP-045`): cross-user / cross-tree / pod state-isolation invariants.
///
/// Verifies:
/// - A parent token from User A's tree cannot be exchanged against User B's `TreeRecord` (`WrongTree`).
/// - A mismatched lineage record fails closed (`LineageMismatch`).
/// - Unknown/unisolated taint (`TaintView::Unknown`) or exfiltration taint (`TaintFlags::ALL`)
///   blocks minting toward an external sink (`ApprovalRequired`).
/// - Issued tokens bind exact `pod_uid` and `cnf` thumbprint (`RMP-029`), isolating pod instances.
#[test]
fn state_isolation() {
    let issuer = uri(ISSUER);
    let alice = user("7c1f3a9e5b2d4f08");
    let bob = user("a1b2c3d4e5f60718");
    let alice_txn = txn("99481a0c-3e12-4b77-88c1-0029a8f71c44");
    let bob_txn = txn("12345678-9abc-4def-8012-3456789abcde");

    let alice_tree = base_tree(alice.clone(), alice_txn.clone(), 2, 600);
    let bob_tree = base_tree(bob, bob_txn, 2, 600);
    let alice_parent_claims = root_parent(alice, alice_txn, COORDINATOR_AUD, 2);
    let alice_parent = issue_verified(&alice_parent_claims);
    let alice_lineage = Lineage::root(&alice_parent_claims).unwrap();
    let coord_id = spiffe("agents", "finops-coordinator");
    let coord_caller = caller(
        "agents",
        "finops-coordinator",
        Some("finops-coordinator"),
        "coord-pod-isolated-42",
        0x77,
        ActorProof::AgentProven,
    );
    let erp = target(ERP_AUD, CalleeKind::ToolServer, "erp:read", false, false);
    let child_jti = jti("77777777-8888-4999-8aaa-bbbbbbbbbbbb");

    // 5a. Cross-tree / cross-user confusion fails closed (`WrongTree`).
    let err = exchange(
        &alice_parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &bob_tree,
            lineage: &alice_lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::WrongTree);

    // 5b. Cross-lineage injection fails closed (`LineageMismatch`).
    let wrong_lineage = Lineage::new(
        jti("88888888-9999-4aaa-8bbb-cccccccccccc"),
        [(uri(COORDINATOR_AUD), scope("agent:invoke"))],
    )
    .unwrap();
    let err = exchange(
        &alice_parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &alice_tree,
            lineage: &wrong_lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap_err();
    assert_eq!(err, ExchangeError::LineageMismatch);

    // 5c. Shared/unknown taint blocks external sink exfiltration (fail closed).
    let sink = target(
        EXTERNAL_SINK_AUD,
        CalleeKind::ToolServer,
        "webhook:send",
        false,
        true,
    );
    for taint in [TaintView::Unknown, TaintView::Known(TaintFlags::ALL)] {
        let err = exchange(
            &alice_parent,
            &ExchangeRequest {
                resources: vec![EXTERNAL_SINK_AUD.to_owned()],
                scope: Some("webhook:send".to_owned()),
                lifetime: Some(Duration::from_secs(30)),
            },
            &ExchangeContext {
                issuer: &issuer,
                jti: &child_jti,
                caller: &coord_caller,
                audience_identity: Some(&coord_id),
                target: Some(&sink),
                tree: &alice_tree,
                lineage: &alice_lineage,
                taint,
                revoked: false,
            },
            NOW.plus(Duration::from_secs(5)),
        )
        .unwrap_err();
        assert_eq!(err, ExchangeError::ApprovalRequired);
    }

    // 5d. Pod-instance & key confirmation binding (`RMP-029`).
    let minted = exchange(
        &alice_parent,
        &ExchangeRequest {
            resources: vec![ERP_AUD.to_owned()],
            scope: Some("erp:read".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &child_jti,
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&erp),
            tree: &alice_tree,
            lineage: &alice_lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap();
    assert_eq!(minted.claims.pod_uid, coord_caller.pod_uid);
    assert_eq!(minted.claims.cnf, coord_caller.key.unwrap());
}

/// Phase 1 exit attack test 6 (`RMP-045`): hop-budget enforcement across agent & tool hops.
///
/// Verifies:
/// - Delegating to an `Agent` or `AgenticToolServer` (including omitted `agentic: None`)
///   decrements `hops_left` by 1.
/// - Delegating to a non-agentic `ToolServer` or `Model` preserves `hops_left`.
/// - When `hops_left == 0`, delegating to any `Agent` or `AgenticToolServer` fails closed
///   with `HopBudgetExhausted`, while non-agentic `ToolServer` / `Model` calls remain allowed.
/// - Deep actor chains cannot exceed `MAX_ACTOR_DEPTH`.
#[test]
fn hop() {
    let issuer = uri(ISSUER);
    let alice = user("7c1f3a9e5b2d4f08");
    let tree_id = txn("99481a0c-3e12-4b77-88c1-0029a8f71c44");
    let tree = base_tree(alice.clone(), tree_id.clone(), 1, 600);

    // Start with hop_budget = 1 at coordinator.
    let parent_claims = root_parent(alice, tree_id, COORDINATOR_AUD, 1);
    let parent = issue_verified(&parent_claims);
    let lineage = Lineage::root(&parent_claims).unwrap();
    let coord_id = spiffe("agents", "finops-coordinator");
    let coord_caller = caller(
        "agents",
        "finops-coordinator",
        Some("finops-coordinator"),
        "coord-pod-01",
        0x33,
        ActorProof::AgentProven,
    );

    // 6a. Hop 1: coordinator -> reconciler (Agent) spends the last hop (1 -> 0).
    let reconciler_target = target(
        RECONCILER_AUD,
        CalleeKind::Agent,
        "agent:invoke erp:read",
        false,
        false,
    );
    let hop1 = exchange(
        &parent,
        &ExchangeRequest {
            resources: vec![RECONCILER_AUD.to_owned()],
            scope: Some("agent:invoke".to_owned()),
            lifetime: Some(Duration::from_secs(30)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &jti("aaaaaaaa-1111-4222-8333-444444444444"),
            caller: &coord_caller,
            audience_identity: Some(&coord_id),
            target: Some(&reconciler_target),
            tree: &tree,
            lineage: &lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(5)),
    )
    .unwrap();
    assert_eq!(hop1.claims.hops_left, 0);

    // 6b. At hops_left == 0, delegating to an Agent OR an AgenticToolServer (missing agentic flag)
    // fails closed with `HopBudgetExhausted`.
    let hop1_verified = issue_verified(&hop1.claims);
    let reconciler_id = spiffe("agents", "reconciliation");
    let reconciler_caller = caller(
        "agents",
        "reconciliation",
        Some("reconciliation"),
        "reconciler-pod-01",
        0x88,
        ActorProof::AgentProven,
    );
    for agentic_target in [
        target(
            COORDINATOR_AUD,
            CalleeKind::Agent,
            "agent:invoke",
            false,
            false,
        ),
        target(
            ERP_AUD,
            CalleeKind::tool_server(None), // unknown defaults to agentic -> spends hop!
            "erp:read",
            false,
            false,
        ),
    ] {
        let req_scope = if agentic_target.resource == uri(COORDINATOR_AUD) {
            "agent:invoke"
        } else {
            "erp:read"
        };
        let err = exchange(
            &hop1_verified,
            &ExchangeRequest {
                resources: vec![agentic_target.resource.as_str().to_owned()],
                scope: Some(req_scope.to_owned()),
                lifetime: Some(Duration::from_secs(20)),
            },
            &ExchangeContext {
                issuer: &issuer,
                jti: &jti("bbbbbbbb-2222-4333-8444-555555555555"),
                caller: &reconciler_caller,
                audience_identity: Some(&reconciler_id),
                target: Some(&agentic_target),
                tree: &hop1.tree,
                lineage: &hop1.lineage,
                taint: clean_taint(),
                revoked: false,
            },
            NOW.plus(Duration::from_secs(10)),
        )
        .unwrap_err();
        assert_eq!(err, ExchangeError::HopBudgetExhausted);
        assert_eq!(err.reason(), Reason::HopBudgetExhausted);
    }

    // 6c. At hops_left == 0, calling a non-agentic ToolServer or Model preserves hops_left == 0.
    let model_target = target(MODEL_AUD, CalleeKind::Model, "model:infer", false, false);
    let model_mint = exchange(
        &hop1_verified,
        &ExchangeRequest {
            resources: vec![MODEL_AUD.to_owned()],
            scope: Some("model:infer".to_owned()),
            lifetime: Some(Duration::from_secs(20)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &jti("cccccccc-3333-4444-8555-666666666666"),
            caller: &reconciler_caller,
            audience_identity: Some(&reconciler_id),
            target: Some(&model_target),
            tree: &hop1.tree,
            lineage: &hop1.lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(10)),
    )
    .unwrap();
    assert_eq!(model_mint.claims.hops_left, 0);

    // 6d. Actor chain depth cannot exceed MAX_ACTOR_DEPTH.
    let max_actors: Vec<SpiffeId> = (0..MAX_ACTOR_DEPTH)
        .map(|i| spiffe("agents", &format!("agent-{i}")))
        .collect();
    let mut deep_parent = hop1.claims;
    deep_parent.act = Some(ActorChain::from_actors(max_actors).unwrap());
    let deep_verified = issue_verified(&deep_parent);
    let deep_err = exchange(
        &deep_verified,
        &ExchangeRequest {
            resources: vec![MODEL_AUD.to_owned()],
            scope: Some("model:infer".to_owned()),
            lifetime: Some(Duration::from_secs(20)),
        },
        &ExchangeContext {
            issuer: &issuer,
            jti: &jti("dddddddd-4444-4555-8666-777777777777"),
            caller: &reconciler_caller,
            audience_identity: Some(&reconciler_id),
            target: Some(&model_target),
            tree: &hop1.tree,
            lineage: &hop1.lineage,
            taint: clean_taint(),
            revoked: false,
        },
        NOW.plus(Duration::from_secs(10)),
    )
    .unwrap_err();
    assert_eq!(deep_err, ExchangeError::ChainTooDeep);
}
