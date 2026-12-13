//! The Token Service's mint transaction (`tatarus_token::mint`): the rules
//! decide, the tree's record is charged on the condition that no other
//! exchange changed it since the read, the child's lineage record is kept
//! under a `jti` no other record holds, the mint log records the mint, and
//! only then does the token leave.
//!
//! The store here is the reference the Token Service's database must match: a
//! tree record with a version, lineage records kept under their `jti` and
//! never replaced, and a mint log. It sits behind a lock, so threads can race
//! on one tree as replicas do.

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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Barrier, Mutex, OnceLock};
use std::time::Duration;

use tatarus_core::{
    BackendName, Jti, KeyId, OperationId, PodUid, Reason, ReasonKind, Refusal, ResourceUri,
    Sha256Digest, SpiffeId, Stage, Subject, TaintFlags, TaintView, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::{PublicKey, SignError, SignatureAlgorithm, Signer, SigningKey};
use tatarus_token::{
    ActorProof, CalleeKind, Caller, Commit, Committed, Confirmation, DelegationClaims,
    ExchangeError, ExchangeRequest, Intent, IntentField, Issued, IssuerKeys, Lineage, MAX_ATTEMPTS,
    MintEntry, MintError, MintInputs, MintPorts, Scope, SigningError, Snapshot, Step, Stored,
    Target, TotalKey, TotalsRead, TreeRecord, TreeSpec, Unavailable, VerifiedToken, Version,
    WorkingKey, mint, sign, verify,
};

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const ISSUER: &str = "https://tokens.tatarusgate.example";
const COORDINATOR: &str = "https://finops-coordinator.agents.corp.example/a2a";
const RECONCILER: &str = "https://reconciliation.agents.corp.example/a2a";
const ERP: &str = "https://erp-billing.tools.corp.example/mcp";

fn uri(s: &str) -> ResourceUri {
    ResourceUri::parse(s).unwrap()
}

fn scope(s: &str) -> Scope {
    Scope::parse(s).unwrap()
}

fn user() -> Subject {
    Subject::User(UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap())
}

fn txn() -> Txn {
    Txn::parse("del-99481a0c-3e12-4b77-88c1-0029a8f71c44").unwrap()
}

/// The `n`th identifier the store's source hands out.
fn jti(n: u64) -> Jti {
    Jti::parse(&format!("{n:08x}-7c3d-4f18-9a2e-5d4c3b2a1f00")).unwrap()
}

/// The Token Service's signing key for these tests, made once.
fn signing_key() -> &'static SigningKey {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    KEY.get_or_init(|| SigningKey::generate(SignatureAlgorithm::Es256).unwrap())
}

fn working_key() -> WorkingKey<'static> {
    WorkingKey::uncertified(signing_key()).unwrap()
}

/// The keys a reader pins for the issuer: the test key, with no certificate.
fn pinned() -> IssuerKeys {
    let key = signing_key();
    IssuerKeys::uncertified(uri(ISSUER), [(key.key_id(), key.public_key())]).unwrap()
}

/// One mint log entry as the store keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Logged {
    claims: DelegationClaims,
    key_id: KeyId,
    at: UnixMillis,
}

/// What the Token Service's database and its mint log hold.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Store {
    /// The tree's record and its version.
    tree: Option<(TreeRecord, u64)>,
    /// The lineage records, under the `jti` of the token each is for.
    lineages: HashMap<Jti, Lineage>,
    /// The mint log, in order.
    log: Vec<Logged>,
}

impl Store {
    fn calls_made(&self) -> u32 {
        self.tree.as_ref().map_or(0, |(tree, _)| tree.calls_made())
    }
}

/// Another exchange of the same tree, which commits just before a commit of
/// the mint under test.
type Rival<'w> = Box<dyn FnOnce() + 'w>;

/// One mint's access to the store, with the faults a test injects.
struct Ports<'w> {
    store: &'w Mutex<Store>,
    jtis: &'w AtomicU64,
    /// The step whose dependency does not answer.
    down: Option<Step>,
    /// Exchanges that win the race, one before each commit, in order.
    rivals: Vec<Rival<'w>>,
    /// An identifier handed out in place of a fresh one.
    repeat: Option<Jti>,
    /// Whether to yield between the read and the commit, so that threads
    /// interleave there.
    yield_between: bool,
    intent_reads: u32,
    reads: u32,
    drawn: u32,
    commits: u32,
}

impl MintPorts for Ports<'_> {
    // No call here is under a cumulative limit, so the mint never asks for a
    // dispatch intent; `running_totals.rs` tests the calls that are.
    fn read_intent(&mut self, _operation: &OperationId) -> Result<Option<Intent>, Unavailable> {
        self.intent_reads += 1;
        Ok(None)
    }

    fn read(&mut self, txn: &Txn, parent: &Jti) -> Result<Stored, Unavailable> {
        if self.down == Some(Step::Read) {
            return Err(Unavailable);
        }
        self.reads += 1;
        let store = self.store.lock().unwrap();
        let Some((tree, version)) = store.tree.as_ref().filter(|(tree, _)| tree.txn() == txn)
        else {
            return Ok(Stored::NoTree);
        };
        let Some(lineage) = store.lineages.get(parent) else {
            return Ok(Stored::NoLineage);
        };
        Ok(Stored::Found(Snapshot {
            tree: tree.clone(),
            version: Version(*version),
            lineage: lineage.clone(),
        }))
    }

    fn read_totals(
        &mut self,
        _keys: &[TotalKey],
        _since: UnixMillis,
    ) -> Result<TotalsRead, Unavailable> {
        // These calls are under no cumulative limit (tests/running_totals.rs
        // has those), so the mint never reads a running total for them.
        panic!("a call under no limit read a running total");
    }

    fn fresh_jti(&mut self) -> Result<Jti, Unavailable> {
        if self.down == Some(Step::Jti) {
            return Err(Unavailable);
        }
        self.drawn += 1;
        if self.yield_between {
            std::thread::yield_now();
        }
        Ok(self
            .repeat
            .clone()
            .unwrap_or_else(|| jti(self.jtis.fetch_add(1, Ordering::Relaxed))))
    }

    fn commit(&mut self, commit: &Commit<'_>) -> Result<Committed, Unavailable> {
        if self.down == Some(Step::Commit) {
            return Err(Unavailable);
        }
        self.commits += 1;
        if !self.rivals.is_empty() {
            let rival = self.rivals.remove(0);
            rival();
        }
        let mut store = self.store.lock().unwrap();
        let version = store
            .tree
            .as_ref()
            .filter(|(tree, _)| tree.txn() == commit.txn)
            .map(|(_, version)| *version);
        if version != Some(commit.read.0) {
            return Ok(Committed::Conflict);
        }
        if store.lineages.contains_key(commit.lineage.jti()) {
            return Ok(Committed::JtiTaken);
        }
        assert!(commit.reserve.is_none(), "a call under no limit reserved");
        store.tree = Some((commit.tree.clone(), commit.read.0 + 1));
        store
            .lineages
            .insert(commit.lineage.jti().clone(), commit.lineage.clone());
        Ok(Committed::Stored)
    }

    fn record(&mut self, entry: &MintEntry<'_>) -> Result<(), Unavailable> {
        if self.down == Some(Step::Record) {
            return Err(Unavailable);
        }
        self.store.lock().unwrap().log.push(Logged {
            claims: entry.claims.clone(),
            key_id: entry.key_id.clone(),
            at: entry.at,
        });
        Ok(())
    }
}

/// One Registry row: resource, namespace, service account (also the entry's
/// name), kind and policy maximum.
type Row = (
    &'static str,
    &'static str,
    &'static str,
    CalleeKind,
    &'static str,
);

const ROWS: [Row; 3] = [
    (
        COORDINATOR,
        "agents",
        "finops-coordinator",
        CalleeKind::Agent,
        "agent:invoke",
    ),
    (
        RECONCILER,
        "agents",
        "reconciliation-agent",
        CalleeKind::Agent,
        "agent:invoke",
    ),
    (
        ERP,
        "tools",
        "erp-billing",
        CalleeKind::ToolServer,
        "ledger:read ledger:write",
    ),
];

/// The Token Service with one tree open: Alice's, whose root token the
/// coordinator holds.
struct World {
    issuer: ResourceUri,
    registry: BTreeMap<ResourceUri, (Caller, Target)>,
    root: DelegationClaims,
    parent: VerifiedToken,
    store: Mutex<Store>,
    jtis: AtomicU64,
}

impl World {
    fn new() -> Self {
        Self::with_budget(None)
    }

    fn with_budget(call_budget: Option<u32>) -> Self {
        Self::build(call_budget, &[])
    }

    /// A world whose Registry marks `destructive` at the ERP tool.
    fn with_destructive_at_erp(destructive: &[&str]) -> Self {
        Self::build(None, destructive)
    }

    fn build(call_budget: Option<u32>, destructive_at_erp: &[&str]) -> Self {
        let mut registry = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for (i, (resource, ns, sa, kind, max)) in ROWS.into_iter().enumerate() {
            let byte = u8::try_from(i).unwrap() + 1;
            let caller = Caller {
                spiffe_id: SpiffeId::parse(&format!("spiffe://prod.corp.example/ns/{ns}/sa/{sa}"))
                    .unwrap(),
                entry: Some(BackendName::parse(sa).unwrap()),
                pod_uid: PodUid::parse(&format!("{sa}-7d9f")).unwrap(),
                key: Some(Confirmation::SvidThumbprint(Sha256Digest::from_bytes(
                    [byte; 32],
                ))),
                proof: ActorProof::AgentProven,
            };
            let destructive = if resource == ERP {
                destructive_at_erp
                    .iter()
                    .flat_map(|names| scope(names).names().cloned().collect::<Vec<_>>())
                    .collect()
            } else {
                BTreeSet::new()
            };
            let target = Target {
                resource: uri(resource),
                kind,
                policy_max: scope(max),
                destructive,
                high_assurance: false,
                external_sink: false,
            };
            targets.insert(uri(resource), scope(max));
            registry.insert(uri(resource), (caller, target));
        }
        let spec = TreeSpec {
            txn: txn(),
            sub: user(),
            session_ends_at: Some(NOW.plus(Duration::from_secs(8 * 3600))),
            lifetime: None,
            targets,
            hop_budget: None,
            call_budget,
        };
        let tree = TreeRecord::open(spec, NOW).unwrap();
        let root = DelegationClaims {
            operation: None,
            iss: uri(ISSUER),
            sub: user(),
            client_id: BackendName::parse("edge-gateway").unwrap(),
            aud: uri(COORDINATOR),
            iat: NOW.as_secs(),
            exp: NOW.as_secs() + 60,
            jti: Jti::parse("5a0c9e14-2b7f-4d63-8e1a-3f6b2c9d8e70").unwrap(),
            txn: txn(),
            scope: scope("agent:invoke"),
            hops_left: tree.hop_budget(),
            pod_uid: PodUid::parse("edge-gateway-4c2a").unwrap(),
            cnf: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([0xE0; 32])),
            act: None,
            approval: None,
        };
        let token = sign(&root, &uri(ISSUER), &working_key()).unwrap();
        let parent = verify(&token, &pinned(), NOW).unwrap();
        let store = Store {
            tree: Some((tree, 0)),
            lineages: HashMap::from([(root.jti.clone(), Lineage::root(&root).unwrap())]),
            log: Vec::new(),
        };
        Self {
            issuer: uri(ISSUER),
            registry,
            root,
            parent,
            store: Mutex::new(store),
            jtis: AtomicU64::new(0x0b6e_2a51),
        }
    }

    fn ports(&self) -> Ports<'_> {
        Ports {
            store: &self.store,
            jtis: &self.jtis,
            down: None,
            rivals: Vec::new(),
            repeat: None,
            yield_between: false,
            intent_reads: 0,
            reads: 0,
            drawn: 0,
            commits: 0,
        }
    }

    fn caller(&self, resource: &str) -> Caller {
        self.registry[&uri(resource)].0.clone()
    }

    fn state(&self) -> Store {
        self.store.lock().unwrap().clone()
    }

    /// One mint from `parent` by `caller`, toward `resource` with `scope`.
    #[allow(clippy::too_many_arguments)]
    fn mint(
        &self,
        parent: &VerifiedToken,
        caller: &Caller,
        resource: &str,
        scope: &str,
        key: &WorkingKey<'_>,
        ports: &mut Ports<'_>,
        now: UnixMillis,
    ) -> Result<Issued, MintError> {
        self.mint_under(parent, caller, resource, scope, None, key, ports, now)
    }

    /// One mint from `parent` by `caller`, toward `resource` with `scope`,
    /// carrying `approval` as the Token Service verified it.
    #[allow(clippy::too_many_arguments)]
    fn mint_under(
        &self,
        parent: &VerifiedToken,
        caller: &Caller,
        resource: &str,
        scope: &str,
        approval: Option<Sha256Digest>,
        key: &WorkingKey<'_>,
        ports: &mut Ports<'_>,
        now: UnixMillis,
    ) -> Result<Issued, MintError> {
        let request = ExchangeRequest {
            resources: vec![resource.to_owned()],
            scope: Some(scope.to_owned()),
            lifetime: None,
        };
        let inputs = MintInputs {
            operation: None,
            issuer: &self.issuer,
            caller,
            audience_identity: self
                .registry
                .get(&parent.claims().aud)
                .map(|(caller, _)| &caller.spiffe_id),
            target: self.registry.get(&uri(resource)).map(|(_, target)| target),
            taint: TaintView::Known(TaintFlags::CLEAN),
            revoked: false,
            approval,
            limits: &[],
            spend: None,
        };
        mint(parent, &request, &inputs, key, ports, now)
    }

    /// The coordinator delegating to the reconciler, as the specification's
    /// example begins.
    fn delegate(&self, ports: &mut Ports<'_>) -> Result<Issued, MintError> {
        let coordinator = self.caller(COORDINATOR);
        let key = working_key();
        self.mint(
            &self.parent,
            &coordinator,
            RECONCILER,
            "agent:invoke",
            &key,
            ports,
            NOW,
        )
    }

    /// Another exchange of the tree: a sibling delegation from the same
    /// root, which wins the race it is put in.
    fn rival(&self) -> Rival<'_> {
        Box::new(|| {
            self.delegate(&mut self.ports()).unwrap();
        })
    }
}

/// A signer whose key manager does not answer.
struct Down(&'static SigningKey);

impl Signer for Down {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }

    fn key_id(&self) -> KeyId {
        self.0.key_id()
    }

    fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }

    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, SignError> {
        Err(SignError::Unavailable)
    }
}

// ---------------------------------------------------------------------------
// A mint that every rule allows.

#[test]
fn a_mint_charges_the_tree_and_records_itself_before_its_token_leaves() {
    let world = World::new();
    let mut ports = world.ports();
    let issued = world.delegate(&mut ports).unwrap();
    assert_eq!(issued.attempts, 1);
    assert_eq!((ports.reads, ports.drawn, ports.commits), (1, 1, 1));
    // A call under no cumulative limit reads no dispatch intent.
    assert_eq!(ports.intent_reads, 0);

    // The token carries the claims the rules allowed, and a reader accepts it.
    let child = verify(&issued.token, &pinned(), NOW).unwrap();
    assert_eq!(child.claims(), &issued.claims);
    assert_eq!(issued.claims.aud, uri(RECONCILER));
    assert_eq!(issued.claims.jti, jti(0x0b6e_2a51));

    // The tree is charged once. The child's lineage is kept under its own
    // `jti`, the parent's is unchanged, and the mint log holds the mint.
    let store = world.state();
    assert_eq!(store.tree.as_ref().unwrap().1, 1);
    assert_eq!(store.calls_made(), 1);
    let record = &store.lineages[&issued.claims.jti];
    assert_eq!(record.jti(), &issued.claims.jti);
    assert_eq!(
        record.scope_at(&uri(RECONCILER)),
        Some(&scope("agent:invoke"))
    );
    assert_eq!(
        record.scope_at(&uri(COORDINATOR)),
        Some(&scope("agent:invoke"))
    );
    assert_eq!(
        store.lineages[&world.root.jti],
        Lineage::root(&world.root).unwrap()
    );
    assert_eq!(
        store.log,
        vec![Logged {
            claims: issued.claims.clone(),
            key_id: signing_key().key_id(),
            at: NOW,
        }]
    );

    // The token is a credential, so `{:?}` never shows it.
    let debug = format!("{issued:?}");
    assert!(!debug.contains(&issued.token));
    assert!(debug.contains("<redacted>"));

    // The record kept for the child is the one its own exchange reads.
    let reconciler = world.caller(RECONCILER);
    let mut ports = world.ports();
    let next = world
        .mint(
            &child,
            &reconciler,
            ERP,
            "ledger:read",
            &working_key(),
            &mut ports,
            NOW,
        )
        .unwrap();
    let store = world.state();
    assert_eq!(store.calls_made(), 2);
    assert_eq!(store.log.len(), 2);
    let record = &store.lineages[&next.claims.jti];
    assert_eq!(record.len(), 3);
    assert_eq!(record.scope_at(&uri(ERP)), Some(&scope("ledger:read")));
}

#[test]
fn a_mint_under_an_approval_carries_it_through_the_token_and_the_mint_log() {
    let world = World::with_destructive_at_erp(&["ledger:write"]);
    let mut ports = world.ports();
    let child = world.delegate(&mut ports).unwrap();
    let child = verify(&child.token, &pinned(), NOW).unwrap();
    let reconciler = world.caller(RECONCILER);
    let before = world.state();

    // The destructive scope goes to no token that carries no approval, and
    // the refusal writes nothing.
    let mut ports = world.ports();
    let error = world
        .mint(
            &child,
            &reconciler,
            ERP,
            "ledger:write",
            &working_key(),
            &mut ports,
            NOW,
        )
        .unwrap_err();
    assert_eq!(error, MintError::Refused(ExchangeError::ApprovalRequired));
    assert_eq!(ports.commits, 0);
    assert_eq!(world.state(), before);

    // With the approval the Token Service verified, the same mint is issued,
    // and the signed token and the mint log both carry its digest: a reader
    // and an auditor see the approval the service minted under.
    let h = Sha256Digest::from_bytes([0xA9; 32]);
    let mut ports = world.ports();
    let issued = world
        .mint_under(
            &child,
            &reconciler,
            ERP,
            "ledger:write",
            Some(h),
            &working_key(),
            &mut ports,
            NOW,
        )
        .unwrap();
    assert_eq!(ports.commits, 1);
    assert_eq!(issued.claims.approval, Some(h));
    assert_eq!(issued.claims.scope, scope("ledger:write"));
    let token = verify(&issued.token, &pinned(), NOW).unwrap();
    assert_eq!(token.claims().approval, Some(h));
    let store = world.state();
    assert_eq!(store.calls_made(), 2);
    assert_eq!(
        store.log.last(),
        Some(&Logged {
            claims: issued.claims.clone(),
            key_id: signing_key().key_id(),
            at: NOW,
        })
    );
    assert_eq!(store.log.last().unwrap().claims.approval, Some(h));

    // The approval lifts rule 11 and no other: a scope outside the parent's
    // is still refused with it, and nothing is written.
    let before = world.state();
    let mut ports = world.ports();
    let error = world
        .mint_under(
            &child,
            &reconciler,
            ERP,
            "ledger:write ledger:admin",
            Some(h),
            &working_key(),
            &mut ports,
            NOW,
        )
        .unwrap_err();
    assert_eq!(error, MintError::Refused(ExchangeError::ScopeTooWide));
    assert_eq!(ports.commits, 0);
    assert_eq!(world.state(), before);
}

// ---------------------------------------------------------------------------
// A mint that is refused, or that cannot finish, releases no token.

#[test]
fn a_refused_mint_writes_nothing() {
    let world = World::new();
    let before = world.state();
    let mut ports = world.ports();
    let coordinator = world.caller(COORDINATOR);
    let error = world
        .mint(
            &world.parent,
            &coordinator,
            RECONCILER,
            "agent:invoke agent:admin",
            &working_key(),
            &mut ports,
            NOW,
        )
        .unwrap_err();
    assert_eq!(error, MintError::Refused(ExchangeError::ScopeTooWide));
    assert_eq!(error.reason(), Reason::InsufficientScope);
    assert!(!error.is_outage());
    assert_eq!(ports.commits, 0);
    assert_eq!(world.state(), before);
}

#[test]
fn a_caller_that_may_not_exchange_the_parent_causes_no_read() {
    let world = World::new();
    let before = world.state();
    let mut unregistered = world.caller(COORDINATOR);
    unregistered.entry = None;
    let exp = UnixMillis::from_secs(world.root.exp);
    let cases = [
        (unregistered, NOW, ExchangeError::CallerNotRegistered),
        (world.caller(RECONCILER), NOW, ExchangeError::NotAudience),
        (world.caller(COORDINATOR), exp, ExchangeError::ParentExpired),
        // A parent in its last second is refused as an expired one is: a
        // child expires no later than its parent, so nothing useful could be
        // minted, and the tree is not read, let alone charged.
        (
            world.caller(COORDINATOR),
            exp.minus(Duration::from_millis(1)),
            ExchangeError::ParentExpired,
        ),
        (
            world.caller(COORDINATOR),
            exp.minus(Duration::from_millis(999)),
            ExchangeError::ParentExpired,
        ),
    ];
    for (caller, now, expected) in cases {
        // The store's health changes nothing: the answer is the decision.
        for down in [None, Some(Step::Read)] {
            let mut ports = world.ports();
            ports.down = down;
            let error = world
                .mint(
                    &world.parent,
                    &caller,
                    RECONCILER,
                    "agent:invoke",
                    &working_key(),
                    &mut ports,
                    now,
                )
                .unwrap_err();
            assert_eq!(error, MintError::Refused(expected));
            assert!(!error.is_outage());
            assert_eq!((ports.reads, ports.drawn, ports.commits), (0, 0, 0));
        }
    }
    assert_eq!(world.state(), before);
}

#[test]
fn a_lost_record_is_an_outage_and_never_a_new_lineage() {
    // No record of the tree.
    let world = World::new();
    world.store.lock().unwrap().tree = None;
    let mut ports = world.ports();
    let error = world.delegate(&mut ports).unwrap_err();
    assert_eq!(error, MintError::TreeMissing);
    assert_eq!(error.reason(), Reason::DependencyUnavailable);
    assert!(error.is_outage());
    assert_eq!(ports.commits, 0);

    // The tree's record and no lineage record for the parent.
    let world = World::new();
    world.store.lock().unwrap().lineages.clear();
    let before = world.state();
    let mut ports = world.ports();
    let error = world.delegate(&mut ports).unwrap_err();
    assert_eq!(error, MintError::LineageMissing);
    assert_eq!(error.reason(), Reason::DependencyUnavailable);
    assert!(error.is_outage());
    assert_eq!(ports.commits, 0);
    assert_eq!(world.state(), before);
}

#[test]
fn a_dependency_that_cannot_answer_is_an_outage_and_no_token_leaves() {
    let cases = [
        (Step::Read, Reason::DependencyUnavailable, 0),
        (Step::Jti, Reason::DependencyUnavailable, 0),
        (Step::Commit, Reason::RecordUnavailable, 0),
        // The mint log fails after the commit: the call stays charged and no
        // token leaves, which fails closed.
        (Step::Record, Reason::RecordUnavailable, 1),
    ];
    for (step, reason, charged) in cases {
        let world = World::new();
        let mut ports = world.ports();
        ports.down = Some(step);
        let error = world.delegate(&mut ports).unwrap_err();
        assert_eq!(error, MintError::Unavailable(step));
        assert_eq!(error.reason(), reason);
        assert!(error.is_outage());
        let store = world.state();
        assert_eq!(store.calls_made(), charged, "{step:?}");
        assert!(store.log.is_empty(), "{step:?}");
    }
}

#[test]
fn a_key_that_cannot_sign_charges_nothing() {
    let world = World::new();
    let before = world.state();
    let down = Down(signing_key());
    let key = WorkingKey::uncertified(&down).unwrap();
    let coordinator = world.caller(COORDINATOR);
    let mut ports = world.ports();
    let error = world
        .mint(
            &world.parent,
            &coordinator,
            RECONCILER,
            "agent:invoke",
            &key,
            &mut ports,
            NOW,
        )
        .unwrap_err();
    assert_eq!(error, MintError::KeyUnavailable(SigningError::Signer));
    assert_eq!(error.reason(), Reason::DependencyUnavailable);
    assert!(error.is_outage());
    assert_eq!(ports.commits, 0);
    assert_eq!(world.state(), before);
}

// ---------------------------------------------------------------------------
// Two exchanges of one tree.

#[test]
fn a_mint_that_loses_the_race_decides_again_on_what_the_winner_left() {
    // Two calls left: the rival takes one, and the second attempt the other.
    let world = World::with_budget(Some(2));
    let mut ports = world.ports();
    ports.rivals.push(world.rival());
    let issued = world.delegate(&mut ports).unwrap();
    assert_eq!(issued.attempts, 2);
    assert_eq!((ports.reads, ports.drawn, ports.commits), (2, 2, 2));
    let store = world.state();
    assert_eq!(store.calls_made(), 2);
    assert_eq!(store.log.len(), 2);
    assert_eq!(store.log[1].claims, issued.claims);
    assert_ne!(store.log[0].claims.jti, issued.claims.jti);

    // One call left: the rival spends it, and the second attempt is refused
    // on what the rival left. Had the commit not been conditional on the
    // version read, both would have been issued.
    let world = World::with_budget(Some(1));
    let mut ports = world.ports();
    ports.rivals.push(world.rival());
    let error = world.delegate(&mut ports).unwrap_err();
    assert_eq!(
        error,
        MintError::Refused(ExchangeError::CallBudgetExhausted)
    );
    let store = world.state();
    assert_eq!(store.calls_made(), 1);
    assert_eq!(store.log.len(), 1);
    assert_eq!(store.lineages.len(), 2);
}

#[test]
fn a_mint_that_loses_every_race_is_an_outage_and_charges_nothing() {
    let world = World::new();
    let mut ports = world.ports();
    for _ in 0..MAX_ATTEMPTS {
        ports.rivals.push(world.rival());
    }
    let error = world.delegate(&mut ports).unwrap_err();
    assert_eq!(error, MintError::Contended);
    assert_eq!(error.reason(), Reason::RecordUnavailable);
    assert!(error.is_outage());
    assert_eq!((ports.reads, ports.commits), (MAX_ATTEMPTS, MAX_ATTEMPTS));
    // The rivals' mints are charged and logged. This one is in neither.
    let store = world.state();
    assert_eq!(store.calls_made(), MAX_ATTEMPTS);
    assert_eq!(store.log.len(), 3);
}

#[test]
fn a_jti_already_kept_is_never_given_to_another_token() {
    let world = World::new();
    let first = world.delegate(&mut world.ports()).unwrap();
    let before = world.state();

    // The source of identifiers repeats an earlier token's `jti`: nothing is
    // stored, and that token's record is still its own.
    let mut ports = world.ports();
    ports.repeat = Some(first.claims.jti.clone());
    let error = world.delegate(&mut ports).unwrap_err();
    assert_eq!(error, MintError::JtiTaken);
    assert_eq!(error.reason(), Reason::RecordUnavailable);
    assert!(error.is_outage());
    assert_eq!(ports.commits, 1);
    assert_eq!(world.state(), before);

    // It repeats the parent's: the rules refuse it before anything is
    // written.
    let mut ports = world.ports();
    ports.repeat = Some(world.root.jti.clone());
    let error = world.delegate(&mut ports).unwrap_err();
    assert_eq!(error, MintError::Refused(ExchangeError::JtiReused));
    assert_eq!(error.reason(), Reason::PolicyError);
    assert_eq!(ports.commits, 0);
    assert_eq!(world.state(), before);
}

#[test]
fn concurrent_mints_never_spend_one_call_twice() {
    const BUDGET: u32 = 24;
    const THREADS: usize = 8;
    let world = World::with_budget(Some(BUDGET));
    let barrier = Barrier::new(THREADS);
    let issued: Vec<Issued> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    barrier.wait();
                    loop {
                        let mut ports = world.ports();
                        ports.yield_between = true;
                        match world.delegate(&mut ports) {
                            Ok(issued) => mine.push(issued),
                            Err(MintError::Contended) => {}
                            Err(MintError::Refused(ExchangeError::CallBudgetExhausted)) => {
                                break mine;
                            }
                            Err(other) => panic!("{other:?}"),
                        }
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect()
    });

    // Every call in the budget was issued once, and no more.
    assert_eq!(issued.len(), usize::try_from(BUDGET).unwrap());
    let store = world.state();
    assert_eq!(store.calls_made(), BUDGET);
    assert_eq!(store.log.len(), issued.len());
    let jtis: HashSet<_> = issued.iter().map(|i| i.claims.jti.clone()).collect();
    assert_eq!(jtis.len(), issued.len());
    for token in &issued {
        let read = verify(&token.token, &pinned(), NOW).unwrap();
        assert_eq!(read.claims(), &token.claims);
        assert!(store.log.iter().any(|entry| entry.claims == token.claims));
        assert!(store.lineages.contains_key(&token.claims.jti));
    }
}

// ---------------------------------------------------------------------------
// What the caller is told.

#[test]
fn a_caller_is_told_only_the_reason_and_an_outage_never_looks_final() {
    let cases = [
        (
            MintError::Refused(ExchangeError::ScopeTooWide),
            Reason::InsufficientScope,
        ),
        (
            MintError::Refused(ExchangeError::JtiReused),
            Reason::PolicyError,
        ),
        (
            MintError::Unavailable(Step::Intent),
            Reason::DependencyUnavailable,
        ),
        (MintError::NoIntent, Reason::PolicyError),
        (
            MintError::IntentMismatch(IntentField::Request),
            Reason::PolicyError,
        ),
        (
            MintError::Unavailable(Step::Read),
            Reason::DependencyUnavailable,
        ),
        (
            MintError::Unavailable(Step::Jti),
            Reason::DependencyUnavailable,
        ),
        (
            MintError::Unavailable(Step::Commit),
            Reason::RecordUnavailable,
        ),
        (
            MintError::Unavailable(Step::Record),
            Reason::RecordUnavailable,
        ),
        (MintError::TreeMissing, Reason::DependencyUnavailable),
        (MintError::LineageMissing, Reason::DependencyUnavailable),
        (MintError::Contended, Reason::RecordUnavailable),
        (MintError::JtiTaken, Reason::RecordUnavailable),
        (
            MintError::KeyUnavailable(SigningError::Signer),
            Reason::DependencyUnavailable,
        ),
        (
            MintError::KeyUnavailable(SigningError::KeyNotInForce),
            Reason::DependencyUnavailable,
        ),
        (
            MintError::Unsignable(SigningError::OutOfBounds),
            Reason::PolicyError,
        ),
        (
            MintError::Unsignable(SigningError::Encoding),
            Reason::PolicyError,
        ),
    ];
    for (error, reason) in cases {
        assert_eq!(error.reason(), reason, "{error:?}");
        assert_eq!(error.is_outage(), reason.kind() == ReasonKind::Outage);
        let refusal = error.refusal(Stage::VerifyTokens);
        assert_eq!(refusal, Refusal::new(reason, Stage::VerifyTokens));
        if error.is_outage() {
            assert_eq!(refusal.http_status(), 503, "{error:?}");
            assert!(refusal.retry_after_secs.is_some(), "{error:?}");
        } else {
            assert!(refusal.retry_after_secs.is_none(), "{error:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// A replica whose certificate does not cover its tokens.

#[cfg(unix)]
mod certified {
    use tatarus_core::{KeyCustody, TrustDomain};
    use tatarus_crypto::{AccessPolicy, KeyManager, RootKeyClass, SoftwareKeyStore, sha256};
    use tatarus_trust::{
        CertificateRequest, TrustRoot, TrustRoots, TrustRootsDocument, WorkingKeyClass,
        issue_key_certificate, verify_key_certificate,
    };

    use super::*;

    fn workload(sa: &str) -> SpiffeId {
        SpiffeId::parse(&format!(
            "spiffe://prod.corp.example/ns/tatarus-system/sa/{sa}"
        ))
        .unwrap()
    }

    /// A key whose certificate ends thirty seconds after [`NOW`], so the
    /// sixty-second token every mint asks for does not fit inside it
    /// (specification, *When the key manager is unavailable*).
    #[test]
    fn a_key_whose_certificate_ends_before_the_token_charges_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let policy = AccessPolicy {
            issuer: workload("token-service"),
            revocation: workload("revocation"),
            freshness: workload("freshness"),
            enrolment: workload("enrolment"),
            ledger_checkpoint: workload("ledger"),
            agent_card: workload("registry"),
            argument_hash: workload("gateway-hash"),
            session_seal: workload("gateway-session"),
            approval_code: workload("approvals"),
            subject_map: workload("subject-map"),
        };
        let kms = SoftwareKeyStore::create(&dir.path().join("keys"), policy).unwrap();
        let day = Duration::from_secs(24 * 60 * 60);
        let root = |class| TrustRoot {
            class,
            key: kms.root_public_key(class).unwrap(),
            not_before: NOW.minus(day),
            not_after: NOW.plus(day),
        };
        let document = TrustRootsDocument::new(
            TrustDomain::parse("prod.corp.example").unwrap(),
            1,
            KeyCustody::Evaluation,
            vec![root(RootKeyClass::Issuer), root(RootKeyClass::Revocation)],
            Vec::new(),
        );
        let bytes = document.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();

        let not_before = NOW.minus(Duration::from_secs(60 * 60));
        let request = CertificateRequest {
            class: WorkingKeyClass::TokenSigning,
            key: signing_key().public_key(),
            subject: workload("token-service"),
            pod_uid: None,
            issued_at: not_before,
            not_before,
            not_after: NOW.plus(Duration::from_secs(30)),
        };
        let envelope = issue_key_certificate(
            &kms,
            RootKeyClass::Issuer,
            &workload("token-service"),
            request,
        )
        .unwrap();
        let certificate =
            verify_key_certificate(&envelope, &roots, WorkingKeyClass::TokenSigning, not_before)
                .unwrap();
        let key =
            WorkingKey::certified(signing_key(), &certificate, &workload("token-service")).unwrap();

        let world = World::new();
        let before = world.state();
        let coordinator = world.caller(COORDINATOR);
        let mut ports = world.ports();
        let error = world
            .mint(
                &world.parent,
                &coordinator,
                RECONCILER,
                "agent:invoke",
                &key,
                &mut ports,
                NOW,
            )
            .unwrap_err();
        assert_eq!(
            error,
            MintError::KeyUnavailable(SigningError::KeyNotInForce)
        );
        assert_eq!(error.reason(), Reason::DependencyUnavailable);
        assert_eq!(ports.commits, 0);
        assert_eq!(world.state(), before);
    }
}
