//! The exchange rules of the specification's *Delegation* section, one test
//! group per rule, and the property that authority only narrows.
//!
//! The fixture is the specification's own example: Alice's request reaches the
//! ERP billing tool through the FinOps coordinator and the reconciliation
//! agent. The third token it mints is the one the specification lists.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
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

use proptest::prelude::*;
use tatarus_core::limits::delegation::{RENEWAL_WINDOW, TOKEN_MAX_TTL};
use tatarus_core::{
    BackendName, Jti, PodUid, Reason, ReasonKind, Refusal, ResourceUri, ScopeName, Sha256Digest,
    SpiffeId, Stage, Subject, TaintFlags, TaintView, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::jws::sign_compact;
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_token::{
    ActorChain, ActorProof, CalleeKind, Caller, Confirmation, DelegationClaims, ExchangeContext,
    ExchangeError, ExchangeRequest, IssuerKeys, Lineage, MAX_ACTOR_DEPTH, MAX_TOKEN_LEN, Minted,
    Scope, SigningError, Target, TokenError, TreeRecord, TreeSpec, VerifiedToken, WorkingKey,
    exchange, verify,
};

/// The example token's `iat`.
const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const ISSUER: &str = "https://tokens.tatarusgate.example";

const COORDINATOR: &str = "https://finops-coordinator.agents.corp.example/a2a";
const RECONCILER: &str = "https://reconciliation.agents.corp.example/a2a";
const ERP: &str = "https://erp-billing.tools.corp.example/mcp";
const PARTNER: &str = "https://hooks.partner.example/inbound";
const PAYMENTS: &str = "https://payments.tools.corp.example/mcp";
const SUMMARISER: &str = "https://summariser.tools.corp.example/mcp";
const MODEL: &str = "https://models.corp.example/v1";

fn uri(s: &str) -> ResourceUri {
    ResourceUri::parse(s).unwrap()
}

fn scope(s: &str) -> Scope {
    Scope::parse(s).unwrap()
}

fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://prod.corp.example/ns/{ns}/sa/{sa}")).unwrap()
}

fn user() -> Subject {
    Subject::User(UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap())
}

fn txn() -> Txn {
    Txn::parse("del-99481a0c-3e12-4b77-88c1-0029a8f71c44").unwrap()
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// The Token Service's signing key for these tests, made once.
fn signing_key() -> &'static SigningKey {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    KEY.get_or_init(|| SigningKey::generate(SignatureAlgorithm::Es256).unwrap())
}

/// The keys a reader pins for `issuer`: the test key, with no certificate.
/// The certificate rules are tested in `certified_keys.rs`.
fn pinned_for(issuer: &ResourceUri) -> IssuerKeys {
    let key = signing_key();
    IssuerKeys::uncertified(issuer.clone(), [(key.key_id(), key.public_key())]).unwrap()
}

/// Signs as the Token Service does, with the test key and no certificate.
fn sign(
    claims: &DelegationClaims,
    issuer: &ResourceUri,
    signer: &SigningKey,
) -> Result<String, SigningError> {
    tatarus_token::sign(claims, issuer, &WorkingKey::uncertified(signer)?)
}

/// A parent as the Token Service holds it once the token it was shown has
/// passed `verify`: signed for the issuer it names, checked at its `iat`.
fn verified(claims: &DelegationClaims) -> VerifiedToken {
    let token = sign(claims, &claims.iss, signing_key()).unwrap();
    verify(
        &token,
        &pinned_for(&claims.iss),
        UnixMillis::from_secs(claims.iat),
    )
    .unwrap()
}

/// The lineage record of a parent written out by hand as the first token of
/// its lineage: its own audience and scope, named entry by entry. A parent
/// that carries an actor chain has no record from `Lineage::root`, which
/// makes one only for a root token.
fn own_record(parent: &DelegationClaims) -> Lineage {
    Lineage::new(
        parent.jti.clone(),
        [(parent.aud.clone(), parent.scope.clone())],
    )
    .unwrap()
}

/// The `jti` the Token Service would choose for a child of `parent`. It is
/// fresh, so never the parent's: each depth of a chain has its own, and a
/// chain grows one actor at every exchange. A child of a root token gets the
/// world's `jti`.
fn child_jti(parent: &DelegationClaims) -> Jti {
    let depth = parent.act.as_ref().map_or(0, ActorChain::depth);
    let first = 0x0b6e_2a51_usize + depth;
    Jti::parse(&format!("{first:08x}-7c3d-4f18-9a2e-5d4c3b2a1f00")).unwrap()
}

/// A workload the Registry knows: its resource, identity and pod.
#[derive(Clone)]
struct Workload {
    spiffe: SpiffeId,
    entry: BackendName,
    pod: PodUid,
    key: Confirmation,
}

/// Everything the Token Service would have read before an exchange.
struct World {
    issuer: ResourceUri,
    jti: Jti,
    tree: TreeRecord,
    registry: BTreeMap<ResourceUri, (Workload, Target)>,
    taint: TaintView,
    revoked: bool,
    /// The approval the Token Service verified for the call, if any.
    approval: Option<Sha256Digest>,
}

/// One Registry row: resource, namespace, service account (also the entry's
/// name), kind, policy maximum and the destructive scopes. The payments tool
/// is the high-impact route and the partner hook the external sink.
type Row = (
    &'static str,
    &'static str,
    &'static str,
    CalleeKind,
    &'static str,
    &'static str,
);

const ROWS: [Row; 7] = [
    (
        COORDINATOR,
        "agents",
        "finops-coordinator",
        CalleeKind::Agent,
        "agent:invoke",
        "",
    ),
    (
        RECONCILER,
        "agents",
        "reconciliation-agent",
        CalleeKind::Agent,
        "agent:invoke",
        "",
    ),
    (
        ERP,
        "tools",
        "erp-billing",
        CalleeKind::ToolServer,
        "ledger:read ledger:write ledger:delete",
        "ledger:delete",
    ),
    (
        PARTNER,
        "egress",
        "partner-hooks",
        CalleeKind::ToolServer,
        "hook:send",
        "",
    ),
    (
        PAYMENTS,
        "tools",
        "payments",
        CalleeKind::ToolServer,
        "payment:create",
        "",
    ),
    (
        SUMMARISER,
        "tools",
        "summariser",
        CalleeKind::AgenticToolServer,
        "summary:create",
        "",
    ),
    (
        MODEL,
        "models",
        "gateway",
        CalleeKind::Model,
        "model:infer",
        "",
    ),
];

impl World {
    fn new() -> Self {
        Self::with_spec(|_| {})
    }

    fn with_spec(edit: impl FnOnce(&mut TreeSpec)) -> Self {
        let mut registry = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for (i, (resource, ns, sa, kind, max, destructive)) in ROWS.into_iter().enumerate() {
            let byte = u8::try_from(i).unwrap() + 1;
            let pod = if sa == "reconciliation-agent" {
                "8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33".to_owned()
            } else {
                format!("{sa}-7d9f")
            };
            let workload = Workload {
                spiffe: spiffe(ns, sa),
                entry: BackendName::parse(sa).unwrap(),
                pod: PodUid::parse(&pod).unwrap(),
                key: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([byte; 32])),
            };
            let target = Target {
                resource: uri(resource),
                kind,
                policy_max: scope(max),
                destructive: destructive
                    .split(' ')
                    .filter(|s| !s.is_empty())
                    .map(|s| ScopeName::parse(s).unwrap())
                    .collect(),
                high_assurance: resource == PAYMENTS,
                external_sink: resource == PARTNER,
            };
            targets.insert(uri(resource), scope(max));
            registry.insert(uri(resource), (workload, target));
        }
        let mut spec = TreeSpec {
            txn: txn(),
            sub: user(),
            session_ends_at: Some(NOW.plus(secs(8 * 3600))),
            lifetime: None,
            targets,
            hop_budget: None,
            call_budget: None,
        };
        edit(&mut spec);
        Self {
            issuer: uri(ISSUER),
            jti: Jti::parse("0b6e2a51-7c3d-4f18-9a2e-5d4c3b2a1f00").unwrap(),
            tree: TreeRecord::open(spec, NOW).unwrap(),
            registry,
            taint: TaintView::Known(TaintFlags::CLEAN),
            revoked: false,
            approval: None,
        }
    }

    fn workload(&self, resource: &str) -> &Workload {
        &self.registry[&uri(resource)].0
    }

    fn target(&self, resource: &str) -> &Target {
        &self.registry[&uri(resource)].1
    }

    /// The registered workload at `resource`, as the Token Service would
    /// verify it calling in.
    fn caller(&self, resource: &str, proof: ActorProof) -> Caller {
        let w = self.workload(resource);
        Caller {
            spiffe_id: w.spiffe.clone(),
            entry: Some(w.entry.clone()),
            pod_uid: w.pod.clone(),
            key: Some(w.key),
            proof,
        }
    }

    /// The root token the edge asked for on Alice's behalf, presented to the
    /// coordinator.
    fn root(&self) -> DelegationClaims {
        DelegationClaims {
            operation: None,
            iss: self.issuer.clone(),
            sub: user(),
            client_id: BackendName::parse("edge-gateway").unwrap(),
            aud: uri(COORDINATOR),
            iat: NOW.as_secs(),
            exp: NOW.as_secs() + 60,
            jti: Jti::parse("5a0c9e14-2b7f-4d63-8e1a-3f6b2c9d8e70").unwrap(),
            txn: txn(),
            scope: scope("agent:invoke"),
            hops_left: self.tree.hop_budget(),
            pod_uid: PodUid::parse("edge-gateway-4c2a").unwrap(),
            cnf: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([0xE0; 32])),
            act: None,
            approval: None,
        }
    }

    /// Runs one exchange from `parent` as the first token of its lineage,
    /// which every parent written out by hand in these tests is, with
    /// [`own_record`] as the record read for it.
    fn run(
        &self,
        caller: &Caller,
        parent: &DelegationClaims,
        request: &ExchangeRequest,
        now: UnixMillis,
    ) -> Result<Minted, ExchangeError> {
        self.run_in(caller, parent, &own_record(parent), request, now)
    }

    /// Runs one exchange from a token this world minted, with the lineage
    /// record its mint returned.
    fn run_from(
        &self,
        caller: &Caller,
        parent: &Minted,
        request: &ExchangeRequest,
        now: UnixMillis,
    ) -> Result<Minted, ExchangeError> {
        self.run_in(caller, &parent.claims, &parent.lineage, request, now)
    }

    /// Runs one exchange with the context the Token Service would build,
    /// with `lineage` as the record it read for the parent.
    fn run_in(
        &self,
        caller: &Caller,
        parent: &DelegationClaims,
        lineage: &Lineage,
        request: &ExchangeRequest,
        now: UnixMillis,
    ) -> Result<Minted, ExchangeError> {
        let target = match request.resources.as_slice() {
            [one] => ResourceUri::parse(one)
                .ok()
                .and_then(|r| self.registry.get(&r))
                .map(|(_, t)| t),
            _ => None,
        };
        let jti = child_jti(parent);
        let ctx = ExchangeContext {
            operation: None,
            issuer: &self.issuer,
            jti: &jti,
            caller,
            audience_identity: self.registry.get(&parent.aud).map(|(w, _)| &w.spiffe),
            target,
            tree: &self.tree,
            lineage,
            taint: self.taint,
            revoked: self.revoked,
            approval: self.approval,
        };
        exchange(&verified(parent), request, &ctx, now)
    }

    /// The coordinator delegating to the reconciler, in default mode.
    fn to_reconciler(&self) -> DelegationClaims {
        let caller = self.caller(COORDINATOR, ActorProof::EndpointVouched);
        let minted = self.run(&caller, &self.root(), &ask(RECONCILER, "agent:invoke"), NOW);
        minted.unwrap().claims
    }
}

fn ask(resource: &str, scope: &str) -> ExchangeRequest {
    ExchangeRequest {
        resources: vec![resource.to_owned()],
        scope: Some(scope.to_owned()),
        lifetime: None,
    }
}

fn refused(result: Result<Minted, ExchangeError>) -> ExchangeError {
    result.err().unwrap()
}

// ---------------------------------------------------------------------------
// The specification's example, end to end.

#[test]
fn the_specifications_example_chain_is_minted() {
    let world = World::new();

    // Hop 1: the coordinator delegates to the reconciler, an agent, in
    // default mode. One hop is spent.
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let first = world
        .run(
            &coordinator,
            &world.root(),
            &ask(RECONCILER, "agent:invoke"),
            NOW,
        )
        .unwrap();
    assert_eq!(first.claims.hops_left, 1);
    assert_eq!(
        first.claims.act,
        Some(ActorChain::new(spiffe("agents", "finops-coordinator")))
    );
    assert_eq!(first.tree.calls_made(), 1);

    // Hop 2: the reconciler, delegated to by an agent, proves itself and
    // calls the ERP tool. A tool server spends no hop.
    let world = World {
        tree: first.tree.clone(),
        ..world
    };
    let reconciler = world.caller(RECONCILER, ActorProof::AgentProven);
    let second = world
        .run_from(&reconciler, &first, &ask(ERP, "ledger:read"), NOW)
        .unwrap();
    let claims = &second.claims;

    assert_eq!(claims.iss, uri(ISSUER));
    assert_eq!(claims.sub, user());
    assert_eq!(claims.client_id.as_str(), "reconciliation-agent");
    assert_eq!(claims.aud, uri(ERP));
    assert_eq!(claims.iat, 1_795_478_400);
    assert_eq!(claims.exp, 1_795_478_460);
    assert_eq!(claims.txn, txn());
    assert_eq!(claims.scope.to_claim(), "ledger:read");
    assert_eq!(claims.hops_left, 1);
    assert_eq!(
        claims.pod_uid.as_str(),
        "8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33"
    );
    assert_eq!(claims.cnf, world.workload(RECONCILER).key);
    let actors: Vec<&str> = claims
        .act
        .as_ref()
        .unwrap()
        .actors()
        .map(SpiffeId::as_str)
        .collect();
    assert_eq!(
        actors,
        [
            "spiffe://prod.corp.example/ns/agents/sa/reconciliation-agent",
            "spiffe://prod.corp.example/ns/agents/sa/finops-coordinator",
        ]
    );
    assert_eq!(claims.approval, None);
    assert_eq!(second.tree.calls_made(), 2);
}

#[test]
fn the_input_tree_is_never_changed() {
    let world = World::new();
    let before = world.tree.clone();
    let caller = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let minted = world
        .run(
            &caller,
            &world.root(),
            &ask(RECONCILER, "agent:invoke"),
            NOW,
        )
        .unwrap();
    assert_eq!(world.tree, before);
    assert_eq!(minted.tree.calls_made(), before.calls_made() + 1);
}

// ---------------------------------------------------------------------------
// Rule 2: only the audience exchanges (confused deputy, stolen token).

#[test]
fn only_the_audience_exchanges() {
    let world = World::new();
    let root = world.root();

    // The reconciler holds a copy of the coordinator's token.
    let sibling = world.caller(RECONCILER, ActorProof::AgentProven);
    assert_eq!(
        refused(world.run(&sibling, &root, &ask(ERP, "ledger:read"), NOW)),
        ExchangeError::NotAudience
    );

    // The same service account name in another namespace is another caller.
    let mut lookalike = world.caller(COORDINATOR, ActorProof::AgentProven);
    lookalike.spiffe_id = spiffe("sandbox", "finops-coordinator");
    assert_eq!(
        refused(world.run(&lookalike, &root, &ask(RECONCILER, "agent:invoke"), NOW)),
        ExchangeError::NotAudience
    );

    // An audience the Registry does not know has no one who may exchange.
    let mut orphan = root.clone();
    orphan.aud = uri("https://retired.agents.corp.example/a2a");
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    assert_eq!(
        refused(world.run(&coordinator, &orphan, &ask(RECONCILER, "agent:invoke"), NOW)),
        ExchangeError::NotAudience
    );
}

#[test]
fn a_caller_that_is_not_the_audience_learns_nothing_about_the_tree() {
    let mut world = World::new();
    world.revoked = true;
    world.tree.suspend();
    let sibling = world.caller(RECONCILER, ActorProof::AgentProven);
    let error = refused(world.run(&sibling, &world.root(), &ask(ERP, "ledger:read"), NOW));
    assert_eq!(error, ExchangeError::NotAudience);
    assert_eq!(error.reason(), Reason::InvalidToken);
}

#[test]
fn an_unregistered_caller_is_refused_first() {
    let world = World::new();
    let mut caller = world.caller(COORDINATOR, ActorProof::AgentProven);
    caller.entry = None;
    let error = refused(world.run(
        &caller,
        &world.root(),
        &ask(RECONCILER, "agent:invoke"),
        NOW,
    ));
    assert_eq!(error, ExchangeError::CallerNotRegistered);
    assert_eq!(error.oauth_error(), "invalid_client");
    assert_eq!(error.reason(), Reason::Unauthenticated);
}

// ---------------------------------------------------------------------------
// Rule 7: live lineage, and the parent token itself.

#[test]
fn nothing_is_minted_for_a_revoked_suspended_or_ended_tree() {
    let coordinator = |w: &World| w.caller(COORDINATOR, ActorProof::EndpointVouched);
    let request = ask(RECONCILER, "agent:invoke");

    let mut world = World::new();
    world.revoked = true;
    let error = refused(world.run(&coordinator(&world), &world.root(), &request, NOW));
    assert_eq!(error, ExchangeError::Revoked);

    let mut world = World::new();
    world.tree.suspend();
    let error = refused(world.run(&coordinator(&world), &world.root(), &request, NOW));
    assert_eq!(error, ExchangeError::TreeSuspended);

    // The tree's own lifetime (15 minutes by default) has run out, though
    // the session has not. The parent is fresh, so only the tree is at fault.
    let world = World::new();
    let later = world.tree.expires_at();
    let mut parent = world.root();
    parent.iat = later.as_secs();
    parent.exp = later.as_secs() + 60;
    let error = refused(world.run(&coordinator(&world), &parent, &request, later));
    assert_eq!(error, ExchangeError::TreeEnded);
}

#[test]
fn a_parent_of_another_tree_or_subject_is_refused() {
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let request = ask(RECONCILER, "agent:invoke");

    let mut parent = world.root();
    parent.txn = Txn::parse("del-11111111-2222-4333-8444-555555555555").unwrap();
    assert_eq!(
        refused(world.run(&coordinator, &parent, &request, NOW)),
        ExchangeError::WrongTree
    );

    let mut parent = world.root();
    parent.sub = Subject::User(UserHandle::parse("usr_0000000000000bad").unwrap());
    assert_eq!(
        refused(world.run(&coordinator, &parent, &request, NOW)),
        ExchangeError::WrongTree
    );
}

#[test]
fn a_parent_is_refused_from_its_last_second_on_and_not_before() {
    // The tree outlives the parent here, so the parent's expiry is what
    // binds. A child expires no later than its parent, so the parent's last
    // second is too late: the child would have less than a second to live.
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let request = ask(RECONCILER, "agent:invoke");
    let exp = UnixMillis::from_secs(world.root().exp);
    let last_second = exp.minus(Duration::from_secs(1));
    let minted = world
        .run(&coordinator, &world.root(), &request, last_second)
        .unwrap();
    assert_eq!(minted.claims.exp, world.root().exp);
    for now in [
        last_second.plus(Duration::from_millis(1)),
        exp.minus(Duration::from_millis(1)),
        exp,
        exp.plus(Duration::from_secs(1)),
    ] {
        assert_eq!(
            refused(world.run(&coordinator, &world.root(), &request, now)),
            ExchangeError::ParentExpired
        );
    }
}

#[test]
fn a_parent_these_rules_could_not_have_minted_is_refused() {
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let request = ask(RECONCILER, "agent:invoke");
    // Authentic tokens that this tree's rules could not have minted: another
    // issuer's, and one with more hops than the tree started with.
    let edits: [fn(&mut DelegationClaims); 2] = [
        |p| p.iss = uri("https://tokens.elsewhere.example"),
        |p| p.hops_left = 3,
    ];
    for edit in edits {
        let mut parent = world.root();
        edit(&mut parent);
        assert_eq!(
            refused(world.run(&coordinator, &parent, &request, NOW)),
            ExchangeError::ParentOutOfBounds,
            "{parent:?}"
        );
    }
    // A lifetime outside one to sixty seconds is never signed, and a token
    // that carries one anyway is refused before it can become a parent.
    let edits: [fn(&mut DelegationClaims); 3] = [
        |p| p.exp = p.iat + 61,
        |p| p.iat = p.exp,
        |p| p.iat = p.exp + 1,
    ];
    let key = signing_key();
    let header = format!(
        r#"{{"alg":"ES256","kid":"{}","typ":"at+jwt"}}"#,
        key.key_id().as_str()
    );
    for edit in edits {
        let mut parent = world.root();
        edit(&mut parent);
        assert_eq!(
            sign(&parent, &world.issuer, key),
            Err(SigningError::OutOfBounds),
            "{parent:?}"
        );
        let forged = sign_compact(header.as_bytes(), &parent.to_json().unwrap(), key).unwrap();
        assert_eq!(
            verify(&forged, &pinned_for(&world.issuer), NOW),
            Err(TokenError::OutOfBounds),
            "{parent:?}"
        );
    }
}

#[test]
fn a_removed_audience_cannot_delegate_onward() {
    let mut world = World::new();
    let reconciler_token = world.to_reconciler();
    world.tree.narrow_target(&uri(RECONCILER), None).unwrap();
    let reconciler = world.caller(RECONCILER, ActorProof::AgentProven);
    assert_eq!(
        refused(world.run(
            &reconciler,
            &reconciler_token,
            &ask(ERP, "ledger:read"),
            NOW
        )),
        ExchangeError::ParentAudienceRemoved
    );
}

// ---------------------------------------------------------------------------
// Rule 5: a tree that a user started never outlives the user's session.

#[test]
fn the_identity_providers_logout_ends_the_tree() {
    let mut world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let request = ask(RECONCILER, "agent:invoke");

    world.tree.end_session(NOW.plus(secs(30)));
    let minted = world
        .run(&coordinator, &world.root(), &request, NOW)
        .unwrap();
    assert_eq!(
        minted.claims.exp,
        NOW.as_secs() + 30,
        "capped at the session's end"
    );

    world.tree.end_session(NOW.plus(Duration::from_millis(500)));
    assert_eq!(
        refused(world.run(&coordinator, &world.root(), &request, NOW)),
        ExchangeError::TreeEnded,
        "less than a second left"
    );

    world.tree.end_session(NOW);
    assert_eq!(
        refused(world.run(&coordinator, &world.root(), &request, NOW)),
        ExchangeError::TreeEnded
    );
}

#[test]
fn a_token_lives_sixty_seconds_at_most() {
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let mut request = ask(RECONCILER, "agent:invoke");
    for (asked, expected) in [
        (None, 60),
        (Some(secs(30)), 30),
        (Some(secs(3600)), 60),
        (Some(secs(2)), 2),
    ] {
        request.lifetime = asked;
        let claims = world
            .run(&coordinator, &world.root(), &request, NOW)
            .unwrap()
            .claims;
        assert_eq!(claims.exp - claims.iat, expected, "{asked:?}");
    }
    // `exp` is rounded down to a whole second, so a request for less than two
    // seconds could leave a token less than one second to live.
    for asked in [
        Duration::ZERO,
        Duration::from_millis(999),
        secs(1),
        Duration::from_millis(1999),
    ] {
        request.lifetime = Some(asked);
        assert_eq!(
            refused(world.run(&coordinator, &world.root(), &request, NOW)),
            ExchangeError::MalformedLifetime
        );
    }
}

/// Finding 5 of the read in ledger comment 7420242981: `exp` is rounded down
/// to a whole second, so a mint late in the tree's last second was given a
/// token with milliseconds to live, and the tree was charged for it.
#[test]
fn no_token_is_minted_with_less_than_a_second_to_live() {
    let ms = Duration::from_millis;
    let mut world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let request = ask(RECONCILER, "agent:invoke");

    world.tree.end_session(NOW.plus(secs(1)));
    for late in [ms(1), ms(900), ms(999)] {
        assert_eq!(
            refused(world.run(&coordinator, &world.root(), &request, NOW.plus(late))),
            ExchangeError::TreeEnded,
            "{late:?} into the tree's last second"
        );
    }
    let minted = world
        .run(&coordinator, &world.root(), &request, NOW)
        .unwrap();
    assert_eq!(
        minted.claims.exp,
        NOW.as_secs() + 1,
        "exactly a second left"
    );

    // A session's end is only ever brought forward, so a new tree. It ends
    // while the parent still has half its life, so the tree is what binds.
    let mut world = World::new();
    world.tree.end_session(NOW.plus(secs(30)));
    assert_eq!(
        refused(world.run(&coordinator, &world.root(), &request, NOW.plus(ms(29_999)))),
        ExchangeError::TreeEnded
    );
    let minted = world
        .run(&coordinator, &world.root(), &request, NOW.plus(ms(29_000)))
        .unwrap();
    assert_eq!(minted.claims.exp, NOW.as_secs() + 30);

    // Away from the tree's end, the shortest lifetime a request may ask for
    // leaves at least a second at any millisecond of the mint.
    let world = World::new();
    let mut short = ask(RECONCILER, "agent:invoke");
    short.lifetime = Some(secs(2));
    for late in [ms(0), ms(1), ms(500), ms(999)] {
        let now = NOW.plus(late);
        let claims = world
            .run(&coordinator, &world.root(), &short, now)
            .unwrap()
            .claims;
        assert!(
            UnixMillis::from_secs(claims.exp).since(now) >= secs(1),
            "{late:?}"
        );
    }
}

/// Finding 1 of the same read: the mint could produce claims whose token is
/// longer than any reader accepts, and charge the tree for them. A parent
/// carried by seven agents with long identities, exchanged by an eighth
/// toward a resource with a long URI, is refused before the charge.
#[test]
fn a_token_too_long_for_any_reader_is_never_minted() {
    let long = |i: usize| {
        let head = format!("spiffe://prod.corp.example/ns/agents/sa/a{i}-");
        SpiffeId::parse(&format!("{head}{}", "x".repeat(588 - head.len()))).unwrap()
    };
    let far = uri(&format!(
        "https://erp-billing.tools.corp.example/{}",
        "p".repeat(1961)
    ));
    let world = World::with_spec(|spec| {
        spec.targets.insert(far.clone(), scope("ledger:read"));
    });
    let mut parent = world.root();
    parent.aud = uri(RECONCILER);
    parent.act = ActorChain::from_actors((1..MAX_ACTOR_DEPTH).map(long).collect());
    parent.hops_left = 1;
    let lineage = own_record(&parent);
    let parent = verified(&parent);
    let mut caller = world.caller(RECONCILER, ActorProof::AgentProven);
    caller.spiffe_id = long(0);
    let target = Target {
        resource: far.clone(),
        kind: CalleeKind::ToolServer,
        policy_max: scope("ledger:read"),
        destructive: BTreeSet::new(),
        high_assurance: false,
        external_sink: false,
    };
    let ctx = ExchangeContext {
        operation: None,
        issuer: &world.issuer,
        jti: &world.jti,
        caller: &caller,
        audience_identity: Some(&caller.spiffe_id),
        target: Some(&target),
        tree: &world.tree,
        lineage: &lineage,
        taint: world.taint,
        revoked: false,
        approval: None,
    };
    assert_eq!(
        exchange(&parent, &ask(far.as_str(), "ledger:read"), &ctx, NOW),
        Err(ExchangeError::TokenTooLong)
    );

    // The same chain toward a resource with a short URI is minted, and its
    // token is signed and verifies.
    let near = world.target(ERP).clone();
    let ctx = ExchangeContext {
        target: Some(&near),
        ..ctx
    };
    let minted = exchange(&parent, &ask(ERP, "ledger:read"), &ctx, NOW).unwrap();
    let token = sign(&minted.claims, &world.issuer, signing_key()).unwrap();
    assert!(token.len() <= MAX_TOKEN_LEN);
    assert_eq!(
        verify(&token, &pinned_for(&world.issuer), NOW)
            .unwrap()
            .into_claims(),
        minted.claims
    );
}

#[test]
fn a_child_expires_no_later_than_its_parent() {
    // `exp = min(now + ttl, parent.exp, tree.ends_at())` (INV-02 vector 2.1).
    // Work that outlives one hop's token is renewed: a child that outlived
    // its parent would keep authority the parent's holder no longer has.
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let mut parent = world.root();
    parent.exp = NOW.as_secs() + 5;
    let claims = world
        .run(&coordinator, &parent, &ask(RECONCILER, "agent:invoke"), NOW)
        .unwrap()
        .claims;
    assert_eq!(claims.exp, NOW.as_secs() + 5);
    assert!(claims.exp <= parent.exp);

    // When parent has a full 60s remaining and a shorter 15s TTL is requested,
    // `now + ttl` binds.
    let full_parent = world.root();
    let mut short_req = ask(RECONCILER, "agent:invoke");
    short_req.lifetime = Some(Duration::from_secs(15));
    let short_claims = world
        .run(&coordinator, &full_parent, &short_req, NOW)
        .unwrap()
        .claims;
    assert_eq!(short_claims.exp, NOW.as_secs() + 15);
}

#[test]
fn a_parent_with_less_than_a_second_left_is_not_exchanged() {
    // `exp` is in whole seconds. A parent that expires at the next whole
    // second has not expired 900 ms into this one, and a child capped at it
    // would live 100 ms: useless to its holder, and charged to the tree.
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let mut parent = world.root();
    parent.exp = NOW.as_secs() + 1;
    let request = ask(RECONCILER, "agent:invoke");

    // A whole second is the least a child may have, and it is all this one
    // gets.
    let minted = world.run(&coordinator, &parent, &request, NOW).unwrap();
    assert_eq!(minted.claims.exp, parent.exp);
    assert_eq!(minted.tree.calls_made(), world.tree.calls_made() + 1);

    for late in [1, 100, 900, 999] {
        let now = NOW.plus(Duration::from_millis(late));
        assert_eq!(
            refused(world.run(&coordinator, &parent, &request, now)),
            ExchangeError::ParentExpired,
            "{late} ms into the parent's last second"
        );
    }
}

#[test]
fn the_parents_expiry_is_asked_before_the_trees_end() {
    // The parent's expiry needs nothing the Token Service stores, so it is
    // asked first, before the tree is read. Which refusal a caller sees at
    // the end of a tree follows from that order.
    let ms = Duration::from_millis;
    let coordinator = World::new().caller(COORDINATOR, ActorProof::EndpointVouched);
    let request = ask(RECONCILER, "agent:invoke");

    // A parent that expires with its tree, which is the common case since
    // every token is capped at the tree's end. In their last second, and
    // after it, the answer is the parent's: the same before and after the
    // tree ends.
    let mut world = World::new();
    let end = UnixMillis::from_secs(world.root().exp);
    world.tree.end_session(end);
    assert_eq!(world.tree.ends_at(), end);
    for now in [end.minus(ms(999)), end.minus(ms(1)), end, end.plus(secs(1))] {
        assert_eq!(
            refused(world.run(&coordinator, &world.root(), &request, now)),
            ExchangeError::ParentExpired
        );
    }
    // A second before that, the child is minted and expires with both.
    let minted = world
        .run(&coordinator, &world.root(), &request, end.minus(secs(1)))
        .unwrap();
    assert_eq!(minted.claims.exp, world.root().exp);

    // A tree cut short while the parent is still good, as a logout does:
    // the parent is not what stops the exchange, and the answer says so.
    let mut world = World::new();
    world.tree.end_session(NOW.plus(secs(10)));
    assert!(world.root().exp > NOW.as_secs() + 10);
    for now in [NOW.plus(ms(9_001)), NOW.plus(secs(10)), NOW.plus(secs(11))] {
        assert_eq!(
            refused(world.run(&coordinator, &world.root(), &request, now)),
            ExchangeError::TreeEnded
        );
    }
}

// ---------------------------------------------------------------------------
// Rule 3: a single target.

#[test]
fn exactly_one_canonical_resource_the_tree_may_reach() {
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let root = world.root();
    let with = |resources: &[&str]| ExchangeRequest {
        resources: resources.iter().map(|&r| r.to_owned()).collect(),
        scope: Some("agent:invoke".to_owned()),
        lifetime: None,
    };
    let bad: [&[&str]; 6] = [
        &[],
        &[RECONCILER, RECONCILER],
        &[RECONCILER, ERP],
        &["https://reconciliation.agents.corp.example/a2a/"],
        &["https://Reconciliation.agents.corp.example/a2a"],
        &["https://reconciliation.agents.corp.example:443/a2a"],
    ];
    for resources in bad {
        let error = refused(world.run(&coordinator, &root, &with(resources), NOW));
        assert_eq!(error, ExchangeError::InvalidTarget, "{resources:?}");
        assert_eq!(error.oauth_error(), "invalid_target");
    }

    // A target the Registry knows but the tree may not reach.
    let world = World::with_spec(|spec| {
        spec.targets.remove(&uri(RECONCILER));
    });
    assert_eq!(
        refused(world.run(&coordinator, &root, &ask(RECONCILER, "agent:invoke"), NOW)),
        ExchangeError::InvalidTarget
    );
}

#[test]
fn the_registry_record_must_be_for_the_resource_asked_for() {
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let lineage = Lineage::root(&world.root()).unwrap();
    let ctx = ExchangeContext {
        operation: None,
        issuer: &world.issuer,
        jti: &world.jti,
        caller: &coordinator,
        audience_identity: Some(&world.workload(COORDINATOR).spiffe),
        target: Some(world.target(ERP)),
        tree: &world.tree,
        lineage: &lineage,
        taint: world.taint,
        revoked: false,
        approval: None,
    };
    assert_eq!(
        exchange(
            &verified(&world.root()),
            &ask(RECONCILER, "agent:invoke"),
            &ctx,
            NOW
        ),
        Err(ExchangeError::InvalidTarget)
    );
    let ctx = ExchangeContext {
        target: None,
        ..ctx
    };
    assert_eq!(
        exchange(
            &verified(&world.root()),
            &ask(RECONCILER, "agent:invoke"),
            &ctx,
            NOW
        ),
        Err(ExchangeError::InvalidTarget)
    );
}

// ---------------------------------------------------------------------------
// Rule 6: what spends a hop.

#[test]
fn agents_and_agentic_tool_servers_spend_a_hop_and_nothing_else_does() {
    assert!(CalleeKind::Agent.spends_hop());
    assert!(CalleeKind::AgenticToolServer.spends_hop());
    assert!(!CalleeKind::ToolServer.spends_hop());
    assert!(!CalleeKind::Model.spends_hop());
    assert_eq!(CalleeKind::tool_server(Some(false)), CalleeKind::ToolServer);
    assert_eq!(
        CalleeKind::tool_server(Some(true)),
        CalleeKind::AgenticToolServer
    );
    assert_eq!(CalleeKind::tool_server(None), CalleeKind::AgenticToolServer);
}

#[test]
fn at_zero_hops_tools_and_models_remain_and_agents_do_not() {
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    let mut parent = world.root();
    parent.hops_left = 0;
    for (resource, scope) in [(RECONCILER, "agent:invoke"), (SUMMARISER, "summary:create")] {
        let error = refused(world.run(&coordinator, &parent, &ask(resource, scope), NOW));
        assert_eq!(error, ExchangeError::HopBudgetExhausted, "{resource}");
        assert_eq!(error.reason(), Reason::HopBudgetExhausted);
    }
    for (resource, scope) in [(ERP, "ledger:read"), (MODEL, "model:infer")] {
        let claims = world
            .run(&coordinator, &parent, &ask(resource, scope), NOW)
            .unwrap()
            .claims;
        assert_eq!(claims.hops_left, 0, "{resource}");
    }
}

#[test]
fn the_hop_budget_ends_a_chain_of_agents() {
    // Coordinator to reconciler to coordinator: two agents, two hops, and
    // the third delegation to an agent is refused.
    let world = World::new();
    let first = world.to_reconciler();
    assert_eq!(first.hops_left, 1);
    let reconciler = world.caller(RECONCILER, ActorProof::AgentProven);
    let second = world
        .run(&reconciler, &first, &ask(COORDINATOR, "agent:invoke"), NOW)
        .unwrap()
        .claims;
    assert_eq!(second.hops_left, 0);
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    assert_eq!(
        refused(world.run(&coordinator, &second, &ask(RECONCILER, "agent:invoke"), NOW)),
        ExchangeError::HopBudgetExhausted
    );
}

// ---------------------------------------------------------------------------
// Rules 4, 9 and 12: scope only narrows, and only at one audience.

#[test]
fn scope_must_be_asked_for_and_well_formed() {
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    let mut request = ask(ERP, "ledger:read");
    for text in [
        None,
        Some(""),
        Some("ledger:read  ledger:write"),
        Some("Ledger:read"),
        Some("ledger:read ledger:read"),
    ] {
        request.scope = text.map(str::to_owned);
        let error = refused(world.run(&coordinator, &world.root(), &request, NOW));
        assert_eq!(error, ExchangeError::MalformedScope, "{text:?}");
        assert_eq!(error.oauth_error(), "invalid_scope");
    }
}

#[test]
fn scope_never_passes_the_trees_ceiling_or_the_policy_maximum() {
    // The tree may only read the ledger, though policy would allow writing.
    let world = World::with_spec(|spec| {
        spec.targets.insert(uri(ERP), scope("ledger:read"));
    });
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    let error = refused(world.run(&coordinator, &world.root(), &ask(ERP, "ledger:write"), NOW));
    assert_eq!(error, ExchangeError::ScopeTooWide);
    assert_eq!(error.reason(), Reason::InsufficientScope);

    // Policy allows only reading, though the tree's ceiling has more.
    let mut world = World::new();
    world.registry.get_mut(&uri(ERP)).unwrap().1.policy_max = scope("ledger:read");
    let error = refused(world.run(&coordinator, &world.root(), &ask(ERP, "ledger:write"), NOW));
    assert_eq!(error, ExchangeError::ScopeTooWide);

    // A ceiling narrowed after the root binds every later exchange.
    let mut world = World::new();
    world
        .tree
        .narrow_target(&uri(ERP), Some(scope("ledger:read")))
        .unwrap();
    let error = refused(world.run(&coordinator, &world.root(), &ask(ERP, "ledger:write"), NOW));
    assert_eq!(error, ExchangeError::ScopeTooWide);
}

#[test]
fn at_the_same_audience_the_child_never_holds_more_than_its_parent() {
    let world = World::new();
    let mut parent = world.root();
    parent.aud = uri(ERP);
    parent.scope = scope("ledger:read");
    let erp = world.caller(ERP, ActorProof::AgentProven);
    assert_eq!(
        refused(world.run(&erp, &parent, &ask(ERP, "ledger:read ledger:write"), NOW)),
        ExchangeError::ScopeTooWide
    );
    assert!(
        world
            .run(&erp, &parent, &ask(ERP, "ledger:read"), NOW)
            .is_ok()
    );
}

#[test]
fn a_scope_string_grants_nothing_at_another_audience() {
    // The coordinator's own token happens to say `hook:send`. At the partner
    // hook the tree's ceiling is what counts, and there it is absent.
    let world = World::with_spec(|spec| {
        spec.targets.insert(uri(PARTNER), scope("hook:ping"));
    });
    let mut parent = world.root();
    parent.scope = scope("hook:send");
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    assert_eq!(
        refused(world.run(&coordinator, &parent, &ask(PARTNER, "hook:send"), NOW)),
        ExchangeError::ScopeTooWide
    );
}

/// Finding 3 of the read in ledger comment 7420242981. With a hop budget of
/// three, the reconciler's token holds `agent:invoke`. The reconciler
/// delegates to the summariser, and the summariser delegates back. The second
/// token for the reconciler is compared with the first, which its lineage
/// holds, and not only with its parent, which was for the summariser.
#[test]
fn a_round_trip_through_another_audience_never_widens_scope() {
    let mut world = World::with_spec(|spec| {
        spec.hop_budget = Some(3);
        spec.targets
            .insert(uri(RECONCILER), scope("agent:invoke agent:admin"));
    });
    world
        .registry
        .get_mut(&uri(RECONCILER))
        .unwrap()
        .1
        .policy_max = scope("agent:invoke agent:admin");
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let reconciler = world.caller(RECONCILER, ActorProof::AgentProven);
    let summariser = world.caller(SUMMARISER, ActorProof::AgentProven);

    let a = world
        .run(
            &coordinator,
            &world.root(),
            &ask(RECONCILER, "agent:invoke"),
            NOW,
        )
        .unwrap();
    world.tree = a.tree.clone();
    let b = world
        .run_from(&reconciler, &a, &ask(SUMMARISER, "summary:create"), NOW)
        .unwrap();
    world.tree = b.tree.clone();

    // The child's record is the parent's, with the child's own scope.
    assert_eq!(b.lineage.jti(), &b.claims.jti);
    assert_eq!(b.lineage.len(), 3);
    assert_eq!(
        b.lineage.scope_at(&uri(COORDINATOR)),
        Some(&world.root().scope)
    );
    assert_eq!(
        b.lineage.scope_at(&uri(RECONCILER)),
        Some(&scope("agent:invoke"))
    );
    assert_eq!(
        b.lineage.scope_at(&uri(SUMMARISER)),
        Some(&scope("summary:create"))
    );

    for wider in ["agent:invoke agent:admin", "agent:admin"] {
        assert_eq!(
            refused(world.run_from(&summariser, &b, &ask(RECONCILER, wider), NOW)),
            ExchangeError::ScopeTooWide,
            "{wider}"
        );
    }
    let c = world
        .run_from(&summariser, &b, &ask(RECONCILER, "agent:invoke"), NOW)
        .unwrap();
    assert_eq!(c.claims.scope, scope("agent:invoke"));
    assert_eq!(c.claims.hops_left, 0);

    // The record is what refuses: the same parent with a record that forgot
    // the reconciler gets the wider scope. That is why a record the Token
    // Service cannot read is an outage and never a new lineage, and why
    // `Lineage::root` makes none for a child.
    assert_eq!(Lineage::root(&b.claims), None);
    assert!(
        world
            .run(
                &summariser,
                &b.claims,
                &ask(RECONCILER, "agent:invoke agent:admin"),
                NOW
            )
            .is_ok()
    );
}

/// Two children of one token are not in each other's lineage, so a narrow
/// grant on one branch never narrows the other, and no tree-wide ceiling is
/// lowered. Each branch stays within what its own lineage held.
#[test]
fn sibling_branches_do_not_narrow_each_other() {
    let mut world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let reconciler = world.caller(RECONCILER, ActorProof::AgentProven);
    let erp = world.caller(ERP, ActorProof::AgentProven);
    let a = world
        .run(
            &coordinator,
            &world.root(),
            &ask(RECONCILER, "agent:invoke"),
            NOW,
        )
        .unwrap();
    world.tree = a.tree.clone();
    let narrow = world
        .run_from(&reconciler, &a, &ask(ERP, "ledger:read"), NOW)
        .unwrap();
    world.tree = narrow.tree.clone();
    let wide = world
        .run_from(&reconciler, &a, &ask(ERP, "ledger:read ledger:write"), NOW)
        .unwrap();
    world.tree = wide.tree.clone();
    assert_eq!(wide.claims.scope, scope("ledger:read ledger:write"));
    assert_eq!(
        world.tree.ceiling(&uri(ERP)),
        Some(&world.target(ERP).policy_max)
    );

    let both = ask(ERP, "ledger:read ledger:write");
    assert_eq!(
        refused(world.run_from(&erp, &narrow, &both, NOW)),
        ExchangeError::ScopeTooWide
    );
    assert!(world.run_from(&erp, &wide, &both, NOW).is_ok());
}

/// Finding 8 of the read in ledger comment 7421906992. Only a root token,
/// which carries no actor chain, starts a lineage. Every token `exchange`
/// mints carries one, so a child can never be given a new lineage in place
/// of the record its mint built.
#[test]
fn only_a_root_token_starts_a_lineage() {
    let mut world = World::new();
    let root = world.root();
    let record = Lineage::root(&root).unwrap();
    assert_eq!(record.jti(), &root.jti);
    assert_eq!(
        record.entries().collect::<Vec<_>>(),
        vec![(&root.aud, &root.scope)]
    );

    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let reconciler = world.caller(RECONCILER, ActorProof::AgentProven);
    let erp = world.caller(ERP, ActorProof::AgentProven);
    let a = world
        .run(&coordinator, &root, &ask(RECONCILER, "agent:invoke"), NOW)
        .unwrap();
    world.tree = a.tree.clone();
    let b = world
        .run_from(&reconciler, &a, &ask(ERP, "ledger:read"), NOW)
        .unwrap();
    world.tree = b.tree.clone();
    let c = world
        .run_from(&erp, &b, &ask(ERP, "ledger:read"), NOW)
        .unwrap();
    for minted in [&a, &b, &c] {
        assert!(minted.claims.act.is_some());
        assert_eq!(Lineage::root(&minted.claims), None);
    }
}

/// Finding 9 of the read in ledger comment 7421906992. The child's record is
/// stored under the child's `jti`, so the parent's `jti` for the child would
/// replace the parent's record. That reuse is refused as a decision that
/// could not be computed; any other `jti` is minted.
#[test]
fn a_child_never_takes_its_parents_jti() {
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let root = world.root();
    let lineage = Lineage::root(&root).unwrap();
    let ctx = ExchangeContext {
        operation: None,
        issuer: &world.issuer,
        jti: &root.jti,
        caller: &coordinator,
        audience_identity: Some(&world.workload(COORDINATOR).spiffe),
        target: Some(world.target(RECONCILER)),
        tree: &world.tree,
        lineage: &lineage,
        taint: world.taint,
        revoked: false,
        approval: None,
    };
    let request = ask(RECONCILER, "agent:invoke");
    let error = exchange(&verified(&root), &request, &ctx, NOW).unwrap_err();
    assert_eq!(error, ExchangeError::JtiReused);
    assert_eq!(error.reason(), Reason::PolicyError);

    let ctx = ExchangeContext {
        jti: &world.jti,
        ..ctx
    };
    let minted = exchange(&verified(&root), &request, &ctx, NOW).unwrap();
    assert_eq!(minted.claims.jti, world.jti);
    assert_eq!(minted.lineage.jti(), &world.jti);
    assert_eq!(minted.lineage.scope_at(&root.aud), Some(&root.scope));
}

#[test]
fn the_lineage_record_must_be_the_parents() {
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let reconciler = world.caller(RECONCILER, ActorProof::AgentProven);
    let a = world
        .run(
            &coordinator,
            &world.root(),
            &ask(RECONCILER, "agent:invoke"),
            NOW,
        )
        .unwrap();
    let request = ask(ERP, "ledger:read");
    let record = |jti: &Jti, entries: &[(&str, &str)]| {
        Lineage::new(
            jti.clone(),
            entries.iter().map(|(aud, held)| (uri(aud), scope(held))),
        )
        .unwrap()
    };
    let other = Jti::parse("7f4b7d20-9a11-4e82-8019-b3f2a1c0d5e6").unwrap();
    let jti = &a.claims.jti;
    let wrong = [
        // Kept for another token.
        record(
            &other,
            &[(COORDINATOR, "agent:invoke"), (RECONCILER, "agent:invoke")],
        ),
        // Another scope at the parent's own audience.
        record(
            jti,
            &[
                (COORDINATOR, "agent:invoke"),
                (RECONCILER, "agent:invoke agent:admin"),
            ],
        ),
        // Nothing at the parent's own audience.
        record(jti, &[(COORDINATOR, "agent:invoke")]),
        // More audiences than one exchange after the root can have reached.
        record(
            jti,
            &[
                (COORDINATOR, "agent:invoke"),
                (RECONCILER, "agent:invoke"),
                (ERP, "ledger:read ledger:write"),
            ],
        ),
    ];
    for lineage in &wrong {
        assert_eq!(
            refused(world.run_in(&reconciler, &a.claims, lineage, &request, NOW)),
            ExchangeError::LineageMismatch,
            "{lineage:?}"
        );
    }
    assert_eq!(
        &a.lineage,
        &record(
            jti,
            &[(COORDINATOR, "agent:invoke"), (RECONCILER, "agent:invoke")]
        )
    );
    assert!(world.run_from(&reconciler, &a, &request, NOW).is_ok());

    // A caller that is not the parent's audience is refused for that first,
    // and learns nothing about the record.
    let erp = world.caller(ERP, ActorProof::AgentProven);
    assert_eq!(
        refused(world.run_in(&erp, &a.claims, &wrong[0], &request, NOW)),
        ExchangeError::NotAudience
    );
}

// ---------------------------------------------------------------------------
// Rule 11: approvals are checked at the mint. None can be attached yet.

#[test]
fn a_destructive_scope_needs_an_approval() {
    let world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    for text in ["ledger:delete", "ledger:read ledger:delete"] {
        let error = refused(world.run(&coordinator, &world.root(), &ask(ERP, text), NOW));
        assert_eq!(error, ExchangeError::ApprovalRequired, "{text}");
        assert_eq!(error.reason(), Reason::ApprovalRequired);
        assert_eq!(error.oauth_error(), "invalid_scope");
    }
    assert!(
        world
            .run(
                &coordinator,
                &world.root(),
                &ask(ERP, "ledger:read ledger:write"),
                NOW
            )
            .is_ok()
    );
}

#[test]
fn an_approval_the_service_verified_is_carried_and_admits_the_destructive_scope() {
    let mut world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    let h = Sha256Digest::from_bytes([0xA5; 32]);
    world.approval = Some(h);
    for text in ["ledger:delete", "ledger:read ledger:delete"] {
        let minted = world
            .run(&coordinator, &world.root(), &ask(ERP, text), NOW)
            .unwrap();
        assert_eq!(minted.claims.approval, Some(h), "{text}");
        assert_eq!(minted.claims.scope, Scope::parse(text).unwrap(), "{text}");
    }
    // The approval lifts rule 11 and no other: with it in hand, a scope outside the policy
    // maximum is still too wide, and a revoked tree still mints nothing.
    assert_eq!(
        refused(world.run(&coordinator, &world.root(), &ask(ERP, "ledger:admin"), NOW)),
        ExchangeError::ScopeTooWide
    );
    world.revoked = true;
    assert_eq!(
        refused(world.run(&coordinator, &world.root(), &ask(ERP, "ledger:delete"), NOW)),
        ExchangeError::Revoked
    );
    world.revoked = false;
    // A token minted while the service verified nothing carries nothing.
    world.approval = None;
    let minted = world
        .run(&coordinator, &world.root(), &ask(ERP, "ledger:read"), NOW)
        .unwrap();
    assert_eq!(minted.claims.approval, None);
}

#[test]
fn an_approval_the_service_verified_admits_the_external_sink_to_a_tainted_tree() {
    let mut world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    let to_sink = ask(PARTNER, "hook:send");
    let h = Sha256Digest::from_bytes([0x5A; 32]);
    for taint in [
        TaintView::Known(TaintFlags {
            untrusted_content: true,
            sensitive_data: true,
        }),
        TaintView::Unknown,
    ] {
        world.taint = taint;
        world.approval = None;
        assert_eq!(
            refused(world.run(&coordinator, &world.root(), &to_sink, NOW)),
            ExchangeError::ApprovalRequired,
            "{taint:?}"
        );
        world.approval = Some(h);
        let minted = world
            .run(&coordinator, &world.root(), &to_sink, NOW)
            .unwrap();
        assert_eq!(minted.claims.approval, Some(h), "{taint:?}");
    }
}

#[test]
fn an_external_sink_needs_an_approval_once_the_tree_holds_untrusted_content_and_sensitive_data() {
    let mut world = World::new();
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    let to_sink = ask(PARTNER, "hook:send");
    let flags = |untrusted_content, sensitive_data| TaintFlags {
        untrusted_content,
        sensitive_data,
    };
    for (taint, allowed) in [
        (TaintView::Known(flags(false, false)), true),
        (TaintView::Known(flags(true, false)), true),
        (TaintView::Known(flags(false, true)), true),
        (TaintView::Known(flags(true, true)), false),
        (TaintView::Unknown, false),
    ] {
        world.taint = taint;
        let result = world.run(&coordinator, &world.root(), &to_sink, NOW);
        if allowed {
            assert!(result.is_ok(), "{taint:?}");
        } else {
            assert_eq!(
                refused(result),
                ExchangeError::ApprovalRequired,
                "{taint:?}"
            );
        }
    }
    // Missing taint means tainted, but the rule is about sinks: an internal
    // tool is still reachable.
    world.taint = TaintView::Unknown;
    assert!(
        world
            .run(&coordinator, &world.root(), &ask(ERP, "ledger:read"), NOW)
            .is_ok()
    );
}

// ---------------------------------------------------------------------------
// Rule 8: key binding.

#[test]
fn an_unbound_token_is_never_issued() {
    let world = World::new();
    let mut coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    coordinator.key = None;
    let error = refused(world.run(
        &coordinator,
        &world.root(),
        &ask(RECONCILER, "agent:invoke"),
        NOW,
    ));
    assert_eq!(error, ExchangeError::NoKeyToBind);
    assert_eq!(error.reason(), Reason::ProofRequired);

    let dpop = Confirmation::DpopThumbprint(Sha256Digest::from_bytes([0xD0; 32]));
    coordinator.key = Some(dpop);
    let claims = world
        .run(
            &coordinator,
            &world.root(),
            &ask(RECONCILER, "agent:invoke"),
            NOW,
        )
        .unwrap()
        .claims;
    assert_eq!(claims.cnf, dpop);
}

// ---------------------------------------------------------------------------
// Rule 1: actor pinning.

#[test]
fn the_actor_chain_is_bounded() {
    let world = World::new();
    let actors: Vec<SpiffeId> = (0..MAX_ACTOR_DEPTH)
        .map(|i| spiffe("agents", &format!("a{i}")))
        .collect();
    let mut parent = world.root();
    parent.act = Some(ActorChain::from_actors(actors).unwrap());
    let coordinator = world.caller(COORDINATOR, ActorProof::AgentProven);
    let error = refused(world.run(&coordinator, &parent, &ask(ERP, "ledger:read"), NOW));
    assert_eq!(error, ExchangeError::ChainTooDeep);
    assert_eq!(error.reason(), Reason::PolicyDenied);
}

// ---------------------------------------------------------------------------
// Default and high-assurance modes.

#[test]
fn a_high_impact_route_needs_the_agents_own_proof() {
    let world = World::new();
    let request = ask(PAYMENTS, "payment:create");
    let vouched = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let error = refused(world.run(&vouched, &world.root(), &request, NOW));
    assert_eq!(error, ExchangeError::AgentProofRequired);
    assert_eq!(error.reason(), Reason::ProofRequired);
    let proven = world.caller(COORDINATOR, ActorProof::AgentProven);
    assert!(world.run(&proven, &world.root(), &request, NOW).is_ok());
}

#[test]
fn an_agent_another_agent_delegated_to_must_prove_itself() {
    let world = World::new();
    let from_coordinator = world.to_reconciler();
    let vouched = world.caller(RECONCILER, ActorProof::EndpointVouched);
    assert_eq!(
        refused(world.run(&vouched, &from_coordinator, &ask(ERP, "ledger:read"), NOW)),
        ExchangeError::AgentProofRequired
    );
}

#[test]
fn the_renewal_window_closes_after_fifteen_minutes_and_reopens_on_the_agents_proof() {
    let world = World::with_spec(|spec| spec.lifetime = Some(secs(3600)));
    let request = ask(ERP, "ledger:read");
    let at = |t: UnixMillis| {
        let mut parent = world.root();
        parent.iat = t.as_secs();
        parent.exp = t.as_secs() + 60;
        parent
    };

    let edge = NOW.plus(RENEWAL_WINDOW).minus(Duration::from_millis(1));
    let vouched = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let minted = world.run(&vouched, &at(edge), &request, edge).unwrap();
    // An enforcement point's word does not reopen the window.
    assert!(!minted.tree.renewal_window_open(NOW.plus(RENEWAL_WINDOW)));

    let closed = NOW.plus(RENEWAL_WINDOW);
    assert_eq!(
        refused(world.run(&vouched, &at(closed), &request, closed)),
        ExchangeError::AgentProofRequired
    );

    // The agent proves itself once; the window reopens from then.
    let proven = world.caller(COORDINATOR, ActorProof::AgentProven);
    let minted = world.run(&proven, &at(closed), &request, closed).unwrap();
    assert!(minted.tree.renewal_window_open(closed));
    let world = World {
        tree: minted.tree,
        ..world
    };
    let later = closed.plus(secs(600));
    let mut parent = world.root();
    parent.iat = later.as_secs();
    parent.exp = later.as_secs() + 60;
    assert!(world.run(&vouched, &parent, &request, later).is_ok());
}

// ---------------------------------------------------------------------------
// The call budget.

#[test]
fn the_call_budget_is_spent_one_mint_at_a_time() {
    let mut world = World::with_spec(|spec| spec.call_budget = Some(2));
    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let request = ask(ERP, "ledger:read");
    for remaining in [1, 0] {
        let minted = world
            .run(&coordinator, &world.root(), &request, NOW)
            .unwrap();
        assert_eq!(minted.tree.remaining_calls(), remaining);
        world.tree = minted.tree;
    }
    let error = refused(world.run(&coordinator, &world.root(), &request, NOW));
    assert_eq!(error, ExchangeError::CallBudgetExhausted);
    assert_eq!(error.reason(), Reason::CallBudgetExhausted);
}

// ---------------------------------------------------------------------------
// What a caller is told.

const ALL_ERRORS: [ExchangeError; 22] = [
    ExchangeError::Revoked,
    ExchangeError::WrongTree,
    ExchangeError::LineageMismatch,
    ExchangeError::JtiReused,
    ExchangeError::TreeEnded,
    ExchangeError::TreeSuspended,
    ExchangeError::ParentExpired,
    ExchangeError::ParentOutOfBounds,
    ExchangeError::ParentAudienceRemoved,
    ExchangeError::CallBudgetExhausted,
    ExchangeError::CallerNotRegistered,
    ExchangeError::NotAudience,
    ExchangeError::AgentProofRequired,
    ExchangeError::NoKeyToBind,
    ExchangeError::InvalidTarget,
    ExchangeError::MalformedScope,
    ExchangeError::ScopeTooWide,
    ExchangeError::ApprovalRequired,
    ExchangeError::HopBudgetExhausted,
    ExchangeError::ChainTooDeep,
    ExchangeError::TokenTooLong,
    ExchangeError::MalformedLifetime,
];

#[test]
fn every_refusal_maps_to_one_reason_and_one_oauth_code() {
    use ExchangeError as E;
    let expected = |e: ExchangeError| -> (Reason, &'static str) {
        match e {
            E::Revoked => (Reason::Revoked, "invalid_request"),
            E::WrongTree => (Reason::InvalidToken, "invalid_request"),
            E::LineageMismatch => (Reason::InvalidToken, "invalid_request"),
            E::JtiReused => (Reason::PolicyError, "invalid_request"),
            E::TreeEnded => (Reason::TreeExpired, "invalid_request"),
            E::TreeSuspended => (Reason::TreeSuspended, "invalid_request"),
            E::ParentExpired => (Reason::InvalidToken, "invalid_request"),
            E::ParentOutOfBounds => (Reason::InvalidToken, "invalid_request"),
            E::ParentAudienceRemoved => (Reason::InvalidToken, "invalid_request"),
            E::CallBudgetExhausted => (Reason::CallBudgetExhausted, "invalid_request"),
            E::CallerNotRegistered => (Reason::Unauthenticated, "invalid_client"),
            E::NotAudience => (Reason::InvalidToken, "invalid_request"),
            E::AgentProofRequired => (Reason::ProofRequired, "invalid_request"),
            E::NoKeyToBind => (Reason::ProofRequired, "invalid_request"),
            E::InvalidTarget => (Reason::InvalidTarget, "invalid_target"),
            E::MalformedScope => (Reason::MalformedRequest, "invalid_scope"),
            E::ScopeTooWide => (Reason::InsufficientScope, "invalid_scope"),
            E::ApprovalRequired => (Reason::ApprovalRequired, "invalid_scope"),
            E::HopBudgetExhausted => (Reason::HopBudgetExhausted, "invalid_target"),
            E::ChainTooDeep => (Reason::PolicyDenied, "invalid_request"),
            E::TokenTooLong => (Reason::PolicyDenied, "invalid_request"),
            E::MalformedLifetime => (Reason::MalformedRequest, "invalid_request"),
        }
    };
    for error in ALL_ERRORS {
        assert_eq!(
            (error.reason(), error.oauth_error()),
            expected(error),
            "{error:?}"
        );
    }
}

#[test]
fn a_refusal_is_never_an_outage_and_carries_only_its_reason() {
    for error in ALL_ERRORS {
        let kind = error.reason().kind();
        assert!(
            !matches!(kind, ReasonKind::Outage | ReasonKind::OutcomeUnknown),
            "{error:?} must not read as an outage"
        );
        let refusal = error.refusal(Stage::VerifyTokens);
        assert_eq!(refusal, Refusal::new(error.reason(), Stage::VerifyTokens));
        assert_eq!(refusal.trace_id, None);
        assert_eq!(refusal.operation_id, None);
    }
}

// ---------------------------------------------------------------------------
// Authority only narrows.

const NAMES: [&str; 6] = ["a:read", "a:write", "a:list", "b:read", "b:write", "c:run"];

/// The scope made of the names whose bit is set in `mask`, or `None` for no
/// names.
/// The text of a token's `act` member as the encoder writes it, which is just
/// before `cnf`. A SPIFFE ID and a scope cannot hold a quote, so the first
/// `,"act":` is the member.
fn act_member(claims: &DelegationClaims) -> Option<String> {
    let payload = String::from_utf8(claims.to_json().unwrap()).unwrap();
    let start = payload.find(r#","act":"#)? + r#","act":"#.len();
    let end = payload.find(r#","cnf":"#).unwrap();
    Some(payload[start..end].to_owned())
}

fn subset(mask: u8) -> Option<Scope> {
    let names: Vec<ScopeName> = NAMES
        .iter()
        .enumerate()
        .filter(|(i, _)| mask & (1 << i) != 0)
        .map(|(_, n)| ScopeName::parse(n).unwrap())
        .collect();
    Scope::from_names(names).ok()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// The oracle: a mint succeeds exactly when the scope asked for is within
    /// the tree's ceiling, the policy maximum and the scope the nearest
    /// earlier token of the lineage held at the requested audience: the
    /// parent's, at its own audience, or an earlier token's, when the lineage
    /// reached the other audience before. Never more, and never less.
    #[test]
    fn a_mint_succeeds_exactly_when_the_scope_is_within_every_bound(
        ceiling in 1u8..64,
        policy in 1u8..64,
        held in 1u8..64,
        asked in 1u8..64,
        same_audience in any::<bool>(),
        earlier in proptest::option::of(1u8..64),
    ) {
        let (ceiling, policy, held, asked) =
            (subset(ceiling).unwrap(), subset(policy).unwrap(), subset(held).unwrap(), subset(asked).unwrap());
        let here = uri("https://here.tools.corp.example/mcp");
        let there = uri("https://there.tools.corp.example/mcp");
        let requested = if same_audience { &here } else { &there };
        let mut world = World::with_spec(|spec| {
            spec.targets.insert(here.clone(), subset(63).unwrap());
            spec.targets.insert(requested.clone(), ceiling.clone());
        });
        let workload = world.workload(ERP).clone();
        let target = |resource: &ResourceUri| Target {
            resource: resource.clone(),
            kind: CalleeKind::ToolServer,
            policy_max: policy.clone(),
            destructive: BTreeSet::new(),
            high_assurance: false,
            external_sink: false,
        };
        world.registry.insert(here.clone(), (workload.clone(), target(&here)));
        world.registry.insert(there.clone(), (workload, target(&there)));

        let mut parent = world.root();
        parent.aud = here.clone();
        parent.scope = held.clone();
        // One exchange in, so the lineage may name a second audience.
        parent.act = Some(ActorChain::new(world.workload(COORDINATOR).spiffe.clone()));
        let earlier = earlier.map(|mask| subset(mask).unwrap());
        let mut entries = vec![(here.clone(), held.clone())];
        entries.extend(earlier.clone().map(|scope| (there.clone(), scope)));
        let lineage = Lineage::new(parent.jti.clone(), entries).unwrap();
        let caller = world.caller(here.as_str(), ActorProof::AgentProven);
        let request = ask(requested.as_str(), &asked.to_claim());
        let result = world.run_in(&caller, &parent, &lineage, &request, NOW);

        let held_there = if same_audience { Some(&held) } else { earlier.as_ref() };
        let allowed = asked.is_within(&ceiling)
            && asked.is_within(&policy)
            && held_there.is_none_or(|held| asked.is_within(held));
        match result {
            Ok(minted) => {
                prop_assert!(allowed);
                prop_assert_eq!(&minted.claims.scope, &asked);
            }
            Err(error) => {
                prop_assert!(!allowed);
                prop_assert_eq!(error, ExchangeError::ScopeTooWide);
            }
        }
    }

    /// Along any chain of exchanges, whatever is asked for, no token holds
    /// more than the tree allows, outlives the tree, gains a hop, or changes
    /// whose work it is.
    #[test]
    fn authority_only_narrows_along_any_chain(
        steps in proptest::collection::vec(
            (0usize..7, any::<u8>(), any::<bool>(), 0u64..120, any::<bool>(), 0u64..30),
            1..12,
        ),
        untrusted_content in any::<bool>(),
        sensitive_data in any::<bool>(),
        hop_budget in 2u8..=3,
    ) {
        // The agents may be given two names, so that a token for an agent can
        // ask for more than an earlier one held there.
        let agents = "agent:invoke agent:admin";
        let mut world = World::with_spec(|spec| {
            spec.lifetime = Some(secs(1800));
            spec.hop_budget = Some(hop_budget);
            for agent in [COORDINATOR, RECONCILER] {
                spec.targets.insert(uri(agent), scope(agents));
            }
        });
        for agent in [COORDINATOR, RECONCILER] {
            world.registry.get_mut(&uri(agent)).unwrap().1.policy_max = scope(agents);
        }
        world.taint = TaintView::Known(TaintFlags { untrusted_content, sensitive_data });
        let root = world.root();
        let mut parent = root.clone();
        let mut lineage = Lineage::root(&root).unwrap();
        let mut history = vec![root.clone()];
        let mut now = NOW;

        for (pick, mask, widen, lifetime, proven, wait) in steps {
            now = now.plus(secs(wait));
            let resource = ROWS[pick].0;
            let target = world.target(resource).clone();
            let ceiling = world.tree.ceiling(&uri(resource)).unwrap().clone();
            let mut names: Vec<String> = ceiling
                .names()
                .enumerate()
                .filter(|(i, _)| mask & (1 << (i % 8)) != 0)
                .map(|(_, n)| n.as_str().to_owned())
                .collect();
            if widen || names.is_empty() {
                names.push("x:widen".to_owned());
            }
            let request = ExchangeRequest {
                resources: vec![resource.to_owned()],
                scope: Some(names.join(" ")),
                lifetime: Some(secs(lifetime)),
            };
            let proof = if proven { ActorProof::AgentProven } else { ActorProof::EndpointVouched };
            let caller_resource = parent.aud.as_str().to_owned();
            let caller = world.caller(&caller_resource, proof);

            let Ok(minted) = world.run_in(&caller, &parent, &lineage, &request, now) else {
                continue;
            };
            let child = &minted.claims;
            prop_assert!(!names.iter().any(|n| n == "x:widen"));
            prop_assert!(child.scope.is_within(&ceiling));
            prop_assert!(child.scope.is_within(&target.policy_max));
            prop_assert!(!child.scope.contains_any(&target.destructive));
            // Rules 9 and 12 along the lineage: at its own audience, no token
            // holds more than any earlier token of its lineage held there.
            for earlier in history.iter().filter(|earlier| earlier.aud == child.aud) {
                prop_assert!(child.scope.is_within(&earlier.scope));
            }
            // The child's record is, for each audience, the scope of the
            // nearest token there, worked out here from the tokens themselves.
            let mut nearest = BTreeMap::new();
            for token in history.iter().chain([child]) {
                nearest.insert(token.aud.clone(), token.scope.clone());
            }
            let recorded: BTreeMap<ResourceUri, Scope> = minted
                .lineage
                .entries()
                .map(|(aud, scope)| (aud.clone(), scope.clone()))
                .collect();
            prop_assert_eq!(recorded, nearest);
            prop_assert_eq!(minted.lineage.jti(), &child.jti);
            prop_assert!(!(target.external_sink && world.taint.effective().is_exfiltration_risk()));
            let spent = u8::from(target.kind.spends_hop());
            prop_assert_eq!(child.hops_left + spent, parent.hops_left);
            prop_assert!(child.exp > child.iat);
            prop_assert!(child.exp - child.iat <= i64::try_from(TOKEN_MAX_TTL.as_secs()).unwrap());
            prop_assert!(UnixMillis::from_secs(child.exp) <= world.tree.ends_at());
            prop_assert_eq!(&child.sub, &root.sub);
            prop_assert_eq!(&child.txn, &root.txn);
            let chain = child.act.as_ref().unwrap();
            prop_assert_eq!(chain.current(), &caller.spiffe_id);
            let before: Vec<&SpiffeId> = parent.act.iter().flat_map(ActorChain::actors).collect();
            prop_assert_eq!(chain.earlier().iter().collect::<Vec<_>>(), before);
            // On the wire, the parent's `act` is the child's nested `act`,
            // byte for byte.
            let current = caller.spiffe_id.as_str();
            let expected = match act_member(&parent) {
                Some(earlier) => format!(r#"{{"sub":"{current}","act":{earlier}}}"#),
                None => format!(r#"{{"sub":"{current}"}}"#),
            };
            prop_assert_eq!(act_member(child), Some(expected));
            prop_assert_eq!(Some(child.cnf), caller.key);
            prop_assert_eq!(child.approval, None);
            prop_assert_eq!(minted.tree.calls_made(), world.tree.calls_made() + 1);

            history.push(minted.claims.clone());
            parent = minted.claims;
            lineage = minted.lineage;
            world.tree = minted.tree;
        }
    }
}

// ---------------------------------------------------------------------------
// The edges of the lineage record and of the token length.

/// Tool servers spend no hop, so a chain of them reaches `MAX_ACTOR_DEPTH`
/// with a new audience at every exchange. Each record the mint returns is
/// stored and read back as the Token Service reads it, and the last one holds
/// `MAX_LINEAGE_AUDIENCES` entries.
#[test]
fn the_deepest_lineage_is_stored_and_read_back_whole() {
    let tools: Vec<String> = (0..MAX_ACTOR_DEPTH)
        .map(|i| format!("https://tool-{i}.tools.corp.example/mcp"))
        .collect();
    let mut world = World::with_spec(|spec| {
        spec.lifetime = Some(secs(8 * 3600));
        for tool in &tools {
            spec.targets
                .insert(uri(tool), scope("ledger:read ledger:write"));
        }
    });
    for (i, tool) in tools.iter().enumerate() {
        let sa = format!("tool-{i}");
        let workload = Workload {
            spiffe: spiffe("tools", &sa),
            entry: BackendName::parse(&sa).unwrap(),
            pod: PodUid::parse(&format!("{sa}-7d9f")).unwrap(),
            key: Confirmation::SvidThumbprint(Sha256Digest::from_bytes(
                [100 + u8::try_from(i).unwrap(); 32],
            )),
        };
        let target = Target {
            resource: uri(tool),
            kind: CalleeKind::ToolServer,
            policy_max: scope("ledger:read ledger:write"),
            destructive: BTreeSet::new(),
            high_assurance: false,
            external_sink: false,
        };
        world.registry.insert(uri(tool), (workload, target));
    }

    let coordinator = world.caller(COORDINATOR, ActorProof::EndpointVouched);
    let mut token = world
        .run(
            &coordinator,
            &world.root(),
            &ask(&tools[0], "ledger:read"),
            NOW,
        )
        .unwrap();
    world.tree = token.tree.clone();
    for i in 1..MAX_ACTOR_DEPTH {
        let caller = world.caller(&tools[i - 1], ActorProof::AgentProven);
        let request = ask(&tools[i], "ledger:read ledger:write");
        token = world.run_from(&caller, &token, &request, NOW).unwrap();
        world.tree = token.tree.clone();
        let stored: Vec<_> = token
            .lineage
            .entries()
            .map(|(audience, scope)| (audience.clone(), scope.clone()))
            .collect();
        let read_back = Lineage::new(token.claims.jti.clone(), stored).unwrap();
        assert_eq!(read_back, token.lineage, "depth {}", i + 1);
    }
    assert_eq!(token.claims.act.as_ref().unwrap().depth(), MAX_ACTOR_DEPTH);
    assert_eq!(token.lineage.len(), MAX_ACTOR_DEPTH + 1);

    // From the end of the chain, the first audience again: wider is a scope
    // refusal, and the same scope runs into the chain's own limit.
    let last = world.caller(&tools[MAX_ACTOR_DEPTH - 1], ActorProof::AgentProven);
    assert_eq!(
        refused(world.run_from(
            &last,
            &token,
            &ask(&tools[0], "ledger:read ledger:write"),
            NOW
        )),
        ExchangeError::ScopeTooWide
    );
    assert_eq!(
        refused(world.run_from(&last, &token, &ask(&tools[0], "ledger:read"), NOW)),
        ExchangeError::ChainTooDeep
    );
}

/// `exchange` checks the length of the token before it charges the call, and
/// `sign` checks it again. They must stop at the same byte: a check that is
/// one byte looser mints claims that `sign` then refuses, after the charge,
/// and one that is one byte stricter refuses a token every reader accepts.
/// The chain is the one of `a_token_too_long_for_any_reader_is_never_minted`,
/// and the resource's path grows a byte at a time.
#[test]
fn exchange_and_sign_stop_at_the_same_byte() {
    let long = |i: usize| {
        let head = format!("spiffe://prod.corp.example/ns/agents/sa/a{i}-");
        SpiffeId::parse(&format!("{head}{}", "x".repeat(588 - head.len()))).unwrap()
    };
    let far = |n: usize| {
        uri(&format!(
            "https://erp-billing.tools.corp.example/{}",
            "p".repeat(n)
        ))
    };
    let mut last_mint: Option<(usize, DelegationClaims)> = None;
    let mut first_refusal = None;
    for n in 1..=1961 {
        let world = World::with_spec(|spec| {
            spec.targets.insert(far(n), scope("ledger:read"));
        });
        let mut parent = world.root();
        parent.aud = uri(RECONCILER);
        parent.act = ActorChain::from_actors((1..MAX_ACTOR_DEPTH).map(long).collect());
        parent.hops_left = 1;
        let lineage = own_record(&parent);
        let parent = verified(&parent);
        let mut caller = world.caller(RECONCILER, ActorProof::AgentProven);
        caller.spiffe_id = long(0);
        let target = Target {
            resource: far(n),
            kind: CalleeKind::ToolServer,
            policy_max: scope("ledger:read"),
            destructive: BTreeSet::new(),
            high_assurance: false,
            external_sink: false,
        };
        let ctx = ExchangeContext {
            operation: None,
            issuer: &world.issuer,
            jti: &world.jti,
            caller: &caller,
            audience_identity: Some(&caller.spiffe_id),
            target: Some(&target),
            tree: &world.tree,
            lineage: &lineage,
            taint: world.taint,
            revoked: false,
            approval: None,
        };
        match exchange(&parent, &ask(far(n).as_str(), "ledger:read"), &ctx, NOW) {
            Ok(minted) => {
                assert!(first_refusal.is_none(), "a mint after a refusal, at {n}");
                let token = sign(&minted.claims, &world.issuer, signing_key()).unwrap();
                assert!(token.len() <= MAX_TOKEN_LEN, "{n}");
                last_mint = Some((n, minted.claims));
            }
            Err(ExchangeError::TokenTooLong) => {
                first_refusal.get_or_insert(n);
                // The claims of the last mint, toward this longer resource.
                let (_, mut claims) = last_mint.clone().unwrap();
                claims.aud = far(n);
                assert_eq!(
                    sign(&claims, &world.issuer, signing_key()),
                    Err(SigningError::OutOfBounds),
                    "exchange refused a path of {n} bytes, and sign signs it"
                );
            }
            Err(other) => panic!("a path of {n} bytes: {other:?}"),
        }
    }
    // The last mint is at the limit, to the byte.
    let (_, claims) = last_mint.unwrap();
    let token = sign(&claims, &uri(ISSUER), signing_key()).unwrap();
    assert!(token.len() == MAX_TOKEN_LEN || token.len() == MAX_TOKEN_LEN - 1);
    assert!(first_refusal.is_some());
}
