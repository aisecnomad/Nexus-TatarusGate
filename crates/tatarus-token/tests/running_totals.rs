//! Cumulative limits in the Token Service's mint transaction: a call is
//! reserved against the running total of every limit it is under, in the same
//! commit as the tree's record, and refused if it would take one over its
//! ceiling (specification, *High-impact actions*, "Limits are cumulative";
//! gate 7).
//!
//! The store here is the reference the Token Service's database must match:
//! tree records and running totals with versions, lineage records, the
//! reservations kept under each total, and a mint log. It sits behind a lock,
//! so threads can race through different trees, as calls through two nodes
//! do. Beside it is the Receipt WAL as the Token Service reads it: the
//! dispatch intent the Engine wrote for each operation before the mint.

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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Barrier, Mutex, OnceLock};
use std::time::Duration;

use proptest::prelude::*;
use tatarus_canon::{Limits, parse, to_canonical_bytes};
use tatarus_core::{
    BackendName, Jti, KeyId, Namespace, OperationId, Outcome, PodUid, Reason, ReasonKind,
    ResourceUri, Sha256Digest, SpiffeId, Subject, TaintFlags, TaintView, ToolName, Txn, UnixMillis,
    UserHandle,
};
use tatarus_crypto::{PublicKey, SignError, SignatureAlgorithm, Signer, SigningKey, sha256};
use tatarus_token::{
    ActorProof, CalleeKind, Caller, Commit, Committed, Confirmation, Counter, DelegationClaims,
    ExchangeRequest, Holder, Intent, IntentField, Issued, IssuerKeys, Limit, LimitError, LimitId,
    Lineage, MAX_LIMIT_ID_LEN, MAX_LIMITS, MintEntry, MintError, MintInputs, MintPorts,
    OperationEnvelope, Reservation, Scope, Snapshot, Spend, Standing, Step, Stored, Target,
    ToolLimit, Total, TotalKey, TotalsRead, TreeRecord, TreeSpec, Unavailable, VerifiedToken,
    Version, WorkingKey, mint, sign, verify,
};

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const ISSUER: &str = "https://tokens.tatarusgate.example";
const COORDINATOR: &str = "https://finops-coordinator.agents.corp.example/a2a";
const RECONCILER: &str = "https://reconciliation.agents.corp.example/a2a";
const ERP: &str = "https://erp-billing.tools.corp.example/mcp";

/// The trees open in every world: two of Alice's, as two sessions on two
/// nodes would hold, and one of Bob's.
const ALICE_1: &str = "del-a1a1a1a1-3e12-4b77-88c1-0029a8f71c44";
const ALICE_2: &str = "del-a2a2a2a2-3e12-4b77-88c1-0029a8f71c44";
const BOB_1: &str = "del-b1b1b1b1-3e12-4b77-88c1-0029a8f71c44";
const TREES: [(&str, &str); 3] = [
    (ALICE_1, "usr_7c1f3a9e5b2d4f08"),
    (ALICE_2, "usr_7c1f3a9e5b2d4f08"),
    (BOB_1, "usr_2b8e6d4c1a9f0e37"),
];

fn uri(s: &str) -> ResourceUri {
    ResourceUri::parse(s).unwrap()
}

fn scope(s: &str) -> Scope {
    Scope::parse(s).unwrap()
}

fn subject(handle: &str) -> Subject {
    Subject::User(UserHandle::parse(handle).unwrap())
}

fn alice() -> Subject {
    subject(TREES[0].1)
}

fn bob() -> Subject {
    subject(TREES[2].1)
}

fn txn(id: &str) -> Txn {
    Txn::parse(id).unwrap()
}

fn jti(n: u64) -> Jti {
    Jti::parse(&format!("{n:08x}-7c3d-4f18-9a2e-5d4c3b2a1f00")).unwrap()
}

fn op(n: u8) -> OperationId {
    OperationId::from_random([n; 16])
}

fn at(millis_after_now: i64) -> UnixMillis {
    UnixMillis(NOW.0 + millis_after_now)
}

fn signing_key() -> &'static SigningKey {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    KEY.get_or_init(|| SigningKey::generate(SignatureAlgorithm::Es256).unwrap())
}

fn working_key() -> WorkingKey<'static> {
    WorkingKey::uncertified(signing_key()).unwrap()
}

fn pinned() -> IssuerKeys {
    let key = signing_key();
    IssuerKeys::uncertified(uri(ISSUER), [(key.key_id(), key.public_key())]).unwrap()
}

/// A limit named `name` on `counter`, with a window in seconds.
fn limit(name: &str, counter: Counter, ceiling: u64, window_secs: u64) -> Limit {
    Limit::new(
        LimitId::parse(name).unwrap(),
        counter,
        ceiling,
        Duration::from_secs(window_secs),
    )
    .unwrap()
}

/// A per-user limit on payments: 1,000 over 30 seconds.
fn per_user() -> Limit {
    limit("acme/erp-billing/pay", Counter::User, 1_000, 30)
}

fn key(limit: &Limit, holder: Holder) -> TotalKey {
    TotalKey {
        limit: limit.id().clone(),
        holder,
    }
}

fn coordinator_name() -> BackendName {
    BackendName::parse("finops-coordinator").unwrap()
}

fn reconciler_name() -> BackendName {
    BackendName::parse("reconciliation-agent").unwrap()
}

/// 2^53 - 1, the largest integer every JSON reader holds exactly.
const MAX_SAFE: u64 = 9_007_199_254_740_991;

/// The canonical bytes of a `tools/call` request that pays `amount`. A larger
/// amount, which only the tests of the mint's own sums use, is written as a
/// string: no reader would take it for an amount, and here it only names the
/// request.
fn payment(amount: u64) -> Vec<u8> {
    if amount <= MAX_SAFE {
        request(&format!(r#"{{"amount_minor":{amount},"currency":"EUR"}}"#))
    } else {
        request(&format!(
            r#"{{"amount_minor":"{amount}","currency":"EUR"}}"#
        ))
    }
}

/// The canonical bytes of a `tools/call` request of `pay` with `arguments`.
fn request(arguments: &str) -> Vec<u8> {
    let text = format!(
        r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"pay","arguments":{arguments}}}}}"#
    );
    to_canonical_bytes(&parse(text.as_bytes(), &Limits::DEFAULT).unwrap())
}

/// A reservation as the store keeps it, with the totals it is under.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    keys: Vec<TotalKey>,
    reservation: Reservation,
}

/// What a mint log entry says a call reserved: its operation, its amount
/// and the digest of the request the amount was read from.
type Reserved = (OperationId, u64, Sha256Digest);

/// What the Token Service's database and its mint log hold.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Store {
    trees: HashMap<Txn, (TreeRecord, u64)>,
    lineages: HashMap<Jti, Lineage>,
    /// The version of each running total that has been written.
    versions: HashMap<TotalKey, u64>,
    /// The reservations, under the operation each is for.
    held: BTreeMap<OperationId, Held>,
    /// The mint log: the claims, and what was reserved.
    log: Vec<(DelegationClaims, Option<Reserved>)>,
    /// Whether the store serves the running totals.
    serving: bool,
}

impl Store {
    fn total(&self, key: &TotalKey) -> Total {
        Total {
            key: key.clone(),
            version: Version(self.versions.get(key).copied().unwrap_or(0)),
            reservations: self
                .held
                .values()
                .filter(|held| held.keys.contains(key))
                .map(|held| held.reservation.clone())
                .collect(),
        }
    }

    /// Closes the call of `operation` with `outcome`, as the store does when
    /// the dispatch intent's outcome is recorded.
    fn settle(&mut self, operation: &OperationId, outcome: Outcome) -> Option<()> {
        let held = self.held.get_mut(operation)?;
        held.reservation.standing = held.reservation.standing.after(outcome)?;
        Some(())
    }

    /// The running total under `key` at `now`, worked out independently of
    /// the crate: every reservation that is not released and was made less
    /// than `window` before `now`, or after it.
    fn counted(&self, key: &TotalKey, window: Duration, now: UnixMillis) -> u128 {
        let window = i64::try_from(window.as_millis()).unwrap();
        self.held
            .values()
            .filter(|held| held.keys.contains(key))
            .map(|held| &held.reservation)
            .filter(|r| r.standing != Standing::Released && now.0 - r.at.0 < window)
            .map(|r| u128::from(r.amount))
            .sum()
    }

    fn calls_made(&self, tree: &str) -> u32 {
        self.trees[&txn(tree)].0.calls_made()
    }
}

/// How the store answers a read of running totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// One total for each key, in the order asked.
    AsAsked,
    /// One total for each key, in another order.
    Reordered,
    /// A total missing.
    Short,
    /// A total no key asked for.
    Long,
    /// One key answered twice and another not at all.
    Twice,
}

/// Another mint, which commits just before a commit of the mint under test.
type Rival<'w> = Box<dyn FnOnce() + 'w>;

/// The Receipt WAL as the Token Service reads it: every verified, durable
/// dispatch intent, under the operation the index files it under. An
/// operation has one intent; the reader gives none for an operation with
/// two different ones.
type Wal = HashMap<OperationId, Vec<Intent>>;

/// One mint's access to the store, with the faults a test injects.
struct Ports<'w> {
    store: &'w Mutex<Store>,
    wal: &'w Mutex<Wal>,
    jtis: &'w AtomicU64,
    down: Option<Step>,
    rivals: Vec<Rival<'w>>,
    /// Leave out what the read may leave out: released reservations and
    /// those made before `since`.
    prune: bool,
    /// Answer in a way that does not match the keys asked for.
    answer: Answer,
    yield_between: bool,
    intent_reads: u32,
    reads: u32,
    totals_reads: u32,
    commits: u32,
}

impl MintPorts for Ports<'_> {
    fn read_intent(&mut self, operation: &OperationId) -> Result<Option<Intent>, Unavailable> {
        if self.down == Some(Step::Intent) {
            return Err(Unavailable);
        }
        self.intent_reads += 1;
        Ok(
            match self.wal.lock().unwrap().get(operation).map(Vec::as_slice) {
                Some([intent]) => Some(intent.clone()),
                _ => None,
            },
        )
    }

    fn read(&mut self, txn: &Txn, parent: &Jti) -> Result<Stored, Unavailable> {
        if self.down == Some(Step::Read) {
            return Err(Unavailable);
        }
        self.reads += 1;
        let store = self.store.lock().unwrap();
        let Some((tree, version)) = store.trees.get(txn) else {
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
        keys: &[TotalKey],
        since: UnixMillis,
    ) -> Result<TotalsRead, Unavailable> {
        if self.down == Some(Step::Totals) {
            return Err(Unavailable);
        }
        self.totals_reads += 1;
        let store = self.store.lock().unwrap();
        if !store.serving {
            return Ok(TotalsRead::NotServing);
        }
        let mut totals: Vec<Total> = keys.iter().map(|key| store.total(key)).collect();
        if self.prune {
            for total in &mut totals {
                total
                    .reservations
                    .retain(|r| r.standing != Standing::Released && r.at >= since);
            }
        }
        match self.answer {
            Answer::AsAsked => {}
            Answer::Reordered => totals.reverse(),
            Answer::Short => {
                totals.pop();
            }
            Answer::Long => totals.push(Total {
                key: TotalKey {
                    limit: LimitId::parse("acme/other").unwrap(),
                    holder: Holder::Overall,
                },
                version: Version(0),
                reservations: Vec::new(),
            }),
            Answer::Twice => {
                let first = totals[0].clone();
                totals.pop();
                totals.push(first);
            }
        }
        Ok(TotalsRead::Serving(totals))
    }

    fn fresh_jti(&mut self) -> Result<Jti, Unavailable> {
        if self.down == Some(Step::Jti) {
            return Err(Unavailable);
        }
        if self.yield_between {
            std::thread::yield_now();
        }
        Ok(jti(self.jtis.fetch_add(1, Ordering::Relaxed)))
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
        let version = store.trees.get(commit.txn).map(|(_, version)| *version);
        if version != Some(commit.read.0) {
            return Ok(Committed::Conflict);
        }
        if let Some(reserve) = &commit.reserve {
            for (key, read) in reserve.totals {
                if store.versions.get(key).copied().unwrap_or(0) != read.0 {
                    return Ok(Committed::Conflict);
                }
            }
        }
        if store.lineages.contains_key(commit.lineage.jti()) {
            return Ok(Committed::JtiTaken);
        }
        if let Some(reserve) = &commit.reserve
            && store.held.contains_key(reserve.operation)
        {
            return Ok(Committed::OperationTaken);
        }
        store
            .trees
            .insert(commit.txn.clone(), (commit.tree.clone(), commit.read.0 + 1));
        store
            .lineages
            .insert(commit.lineage.jti().clone(), commit.lineage.clone());
        if let Some(reserve) = &commit.reserve {
            let keys: Vec<TotalKey> = reserve.totals.iter().map(|(key, _)| key.clone()).collect();
            let unique: BTreeSet<&TotalKey> = keys.iter().collect();
            assert_eq!(
                unique.len(),
                keys.len(),
                "a total named twice in one commit"
            );
            for key in &keys {
                *store.versions.entry(key.clone()).or_insert(0) += 1;
            }
            store.held.insert(
                reserve.operation.clone(),
                Held {
                    keys,
                    reservation: Reservation {
                        operation: reserve.operation.clone(),
                        amount: reserve.amount,
                        at: reserve.at,
                        standing: Standing::Reserved,
                    },
                },
            );
        }
        Ok(Committed::Stored)
    }

    fn record(&mut self, entry: &MintEntry<'_>) -> Result<(), Unavailable> {
        if self.down == Some(Step::Record) {
            return Err(Unavailable);
        }
        self.store.lock().unwrap().log.push((
            entry.claims.clone(),
            entry
                .spend
                .map(|spend| (spend.operation.clone(), spend.amount, spend.request)),
        ));
        Ok(())
    }
}

/// Which agent makes the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Agent {
    /// Holds each tree's root token.
    Coordinator,
    /// Holds a token the coordinator delegated to it in each tree.
    Reconciler,
}

struct Tree {
    root: VerifiedToken,
    delegated: VerifiedToken,
}

/// The Token Service with three trees open, in each of which the coordinator
/// has delegated to the reconciler. Every call here is a payment through the
/// ERP tool.
struct World {
    issuer: ResourceUri,
    registry: BTreeMap<ResourceUri, (Caller, Target)>,
    trees: HashMap<&'static str, Tree>,
    store: Mutex<Store>,
    wal: Mutex<Wal>,
    jtis: AtomicU64,
}

impl World {
    fn new() -> Self {
        let rows = [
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
        let mut registry = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for (i, (resource, ns, sa, kind, max)) in rows.into_iter().enumerate() {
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
            let target = Target {
                resource: uri(resource),
                kind,
                policy_max: scope(max),
                destructive: BTreeSet::new(),
                high_assurance: false,
                external_sink: false,
            };
            targets.insert(uri(resource), scope(max));
            registry.insert(uri(resource), (caller, target));
        }
        let mut store = Store {
            trees: HashMap::new(),
            lineages: HashMap::new(),
            versions: HashMap::new(),
            held: BTreeMap::new(),
            log: Vec::new(),
            serving: true,
        };
        let mut roots = Vec::new();
        for (n, (id, handle)) in TREES.into_iter().enumerate() {
            let spec = TreeSpec {
                txn: txn(id),
                sub: subject(handle),
                session_ends_at: Some(NOW.plus(Duration::from_secs(8 * 3600))),
                lifetime: None,
                targets: targets.clone(),
                hop_budget: None,
                call_budget: None,
            };
            let tree = TreeRecord::open(spec, NOW).unwrap();
            let root = DelegationClaims {
                operation: None,
                iss: uri(ISSUER),
                sub: subject(handle),
                client_id: BackendName::parse("edge-gateway").unwrap(),
                aud: uri(COORDINATOR),
                iat: NOW.as_secs(),
                exp: NOW.as_secs() + 60,
                jti: Jti::parse(&format!("5a0c9e1{n}-2b7f-4d63-8e1a-3f6b2c9d8e70")).unwrap(),
                txn: txn(id),
                scope: scope("agent:invoke"),
                hops_left: tree.hop_budget(),
                pod_uid: PodUid::parse("edge-gateway-4c2a").unwrap(),
                cnf: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([0xE0; 32])),
                act: None,
                approval: None,
            };
            store
                .lineages
                .insert(root.jti.clone(), Lineage::root(&root).unwrap());
            store.trees.insert(txn(id), (tree, 0));
            let token = sign(&root, &uri(ISSUER), &working_key()).unwrap();
            roots.push((id, verify(&token, &pinned(), NOW).unwrap()));
        }
        let mut world = Self {
            issuer: uri(ISSUER),
            registry,
            trees: HashMap::new(),
            store: Mutex::new(store),
            wal: Mutex::new(HashMap::new()),
            jtis: AtomicU64::new(0x0b6e_2a51),
        };
        // The coordinator delegates to the reconciler in each tree. That call
        // is under no limit.
        for (id, root) in roots {
            let coordinator = world.caller(COORDINATOR);
            let issued = world
                .exchange(
                    &root,
                    &coordinator,
                    RECONCILER,
                    "agent:invoke",
                    &[],
                    None,
                    NOW,
                )
                .unwrap();
            let delegated = verify(&issued.token, &pinned(), NOW).unwrap();
            world.trees.insert(id, Tree { root, delegated });
        }
        world
    }

    fn ports(&self) -> Ports<'_> {
        Ports {
            store: &self.store,
            wal: &self.wal,
            jtis: &self.jtis,
            down: None,
            rivals: Vec::new(),
            prune: false,
            answer: Answer::AsAsked,
            yield_between: false,
            intent_reads: 0,
            reads: 0,
            totals_reads: 0,
            commits: 0,
        }
    }

    fn caller(&self, resource: &str) -> Caller {
        self.registry[&uri(resource)].0.clone()
    }

    fn state(&self) -> Store {
        self.store.lock().unwrap().clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn exchange(
        &self,
        parent: &VerifiedToken,
        caller: &Caller,
        resource: &str,
        scope: &str,
        limits: &[Limit],
        spend: Option<Spend<'_>>,
        now: UnixMillis,
    ) -> Result<Issued, MintError> {
        self.exchange_with(
            parent,
            caller,
            resource,
            scope,
            limits,
            spend,
            &mut self.ports(),
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn exchange_with(
        &self,
        parent: &VerifiedToken,
        caller: &Caller,
        resource: &str,
        scope: &str,
        limits: &[Limit],
        spend: Option<Spend<'_>>,
        ports: &mut Ports<'_>,
        now: UnixMillis,
    ) -> Result<Issued, MintError> {
        self.exchange_under(
            parent, caller, resource, scope, limits, spend, None, ports, now,
        )
    }

    /// `exchange_with`, carrying `approval` as the Token Service verified it.
    #[allow(clippy::too_many_arguments)]
    fn exchange_under(
        &self,
        parent: &VerifiedToken,
        caller: &Caller,
        resource: &str,
        scope: &str,
        limits: &[Limit],
        spend: Option<Spend<'_>>,
        approval: Option<Sha256Digest>,
        ports: &mut Ports<'_>,
        now: UnixMillis,
    ) -> Result<Issued, MintError> {
        self.exchange_for(
            parent, caller, resource, scope, limits, spend, approval, None, ports, now,
        )
    }

    /// `exchange_under`, with the operation envelope the Token Service bound
    /// the token to, if any.
    #[allow(clippy::too_many_arguments)]
    fn exchange_for(
        &self,
        parent: &VerifiedToken,
        caller: &Caller,
        resource: &str,
        scope: &str,
        limits: &[Limit],
        spend: Option<Spend<'_>>,
        approval: Option<Sha256Digest>,
        operation: Option<&OperationEnvelope>,
        ports: &mut Ports<'_>,
        now: UnixMillis,
    ) -> Result<Issued, MintError> {
        let request = ExchangeRequest {
            resources: vec![resource.to_owned()],
            scope: Some(scope.to_owned()),
            lifetime: None,
        };
        let inputs = MintInputs {
            operation,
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
            limits,
            spend,
        };
        mint(parent, &request, &inputs, &working_key(), ports, now)
    }

    /// The parent token and the caller of a call by `agent` in `tree`.
    fn party(&self, tree: &str, agent: Agent) -> (&VerifiedToken, Caller) {
        let tree = &self.trees[tree];
        match agent {
            Agent::Coordinator => (&tree.root, self.caller(COORDINATOR)),
            Agent::Reconciler => (&tree.delegated, self.caller(RECONCILER)),
        }
    }

    /// The dispatch intent a correct Engine writes for `operation` before it
    /// asks for the token: a call through the ERP tool by `agent` in `tree`,
    /// whose canonical request is `request`.
    fn intent(
        &self,
        tree: &str,
        agent: Agent,
        operation: &OperationId,
        request: &[u8],
        now: UnixMillis,
    ) -> Intent {
        let (parent, caller) = self.party(tree, agent);
        Intent {
            operation: operation.clone(),
            txn: parent.claims().txn.clone(),
            sub: parent.claims().sub.clone(),
            actor: caller.spiffe_id,
            target: uri(ERP),
            request: sha256(request),
            high_impact: true,
            approval: None,
            call_deadline: now.plus(Duration::from_secs(30)),
        }
    }

    /// Writes `intent` to the Receipt WAL, durably. Writing the same intent
    /// twice keeps one.
    fn write(&self, intent: Intent) {
        let mut wal = self.wal.lock().unwrap();
        let written = wal.entry(intent.operation.clone()).or_default();
        if !written.contains(&intent) {
            written.push(intent);
        }
    }

    /// A call through the ERP tool by `agent` in `tree` that spends `spend`
    /// under `limits`.
    #[allow(clippy::too_many_arguments)]
    fn spend_with(
        &self,
        tree: &str,
        agent: Agent,
        limits: &[Limit],
        spend: Spend<'_>,
        ports: &mut Ports<'_>,
        now: UnixMillis,
    ) -> Result<Issued, MintError> {
        let (parent, caller) = self.party(tree, agent);
        self.exchange_with(
            parent,
            &caller,
            ERP,
            "ledger:write",
            limits,
            Some(spend),
            ports,
            now,
        )
    }

    /// A payment of `amount` through the ERP tool, by `agent` in `tree`, for
    /// `operation`, under `limits`, after the Engine has written its intent.
    #[allow(clippy::too_many_arguments)]
    fn pay_with(
        &self,
        tree: &str,
        agent: Agent,
        limits: &[Limit],
        operation: &OperationId,
        amount: u64,
        ports: &mut Ports<'_>,
        now: UnixMillis,
    ) -> Result<Issued, MintError> {
        let request = payment(amount);
        self.write(self.intent(tree, agent, operation, &request, now));
        let spend = Spend {
            operation,
            amount,
            request: sha256(&request),
        };
        self.spend_with(tree, agent, limits, spend, ports, now)
    }

    fn pay(
        &self,
        tree: &str,
        agent: Agent,
        limits: &[Limit],
        operation: &OperationId,
        amount: u64,
        now: UnixMillis,
    ) -> Result<Issued, MintError> {
        self.pay_with(
            tree,
            agent,
            limits,
            operation,
            amount,
            &mut self.ports(),
            now,
        )
    }

    /// A payment by `rival` that wins the race it is put in.
    fn rival<'w>(
        &'w self,
        tree: &'static str,
        limits: &'w [Limit],
        operation: OperationId,
        amount: u64,
    ) -> Rival<'w> {
        Box::new(move || {
            self.pay(tree, Agent::Coordinator, limits, &operation, amount, NOW)
                .unwrap();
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

/// Asserts that `result` is a refusal for being over a limit of `counter`,
/// which the caller is told as a throttle.
fn over(result: Result<Issued, MintError>, counter: Counter) {
    let error = result.unwrap_err();
    assert_eq!(error, MintError::OverLimit(counter));
    assert_eq!(error.reason(), Reason::BudgetExhausted);
    assert_eq!(error.reason().kind(), ReasonKind::Throttled);
    assert!(!error.is_outage());
}

// ---------------------------------------------------------------------------
// A call under limits that fits.

#[test]
fn a_call_reserves_what_it_spends_under_every_running_total_before_its_token_leaves() {
    let world = World::new();
    let limits = [
        per_user(),
        limit("acme/erp-billing/pay", Counter::Agent, 1_000, 30),
        limit("acme/payments", Counter::Overall, 5_000, 30),
    ];
    let before = world.state();
    let mut ports = world.ports();
    let issued = world
        .pay_with(
            ALICE_1,
            Agent::Coordinator,
            &limits,
            &op(1),
            600,
            &mut ports,
            NOW,
        )
        .unwrap();
    assert_eq!(issued.attempts, 1);
    assert_eq!((ports.reads, ports.totals_reads, ports.commits), (1, 1, 1));
    assert!(verify(&issued.token, &pinned(), NOW).is_ok());

    // One reservation, under the three totals the limits keep for the call,
    // each now at its next version.
    let store = world.state();
    let keys = vec![
        key(&limits[0], Holder::User(alice())),
        key(&limits[1], Holder::Agent(coordinator_name())),
        key(&limits[2], Holder::Overall),
    ];
    assert_eq!(
        store.held,
        BTreeMap::from([(
            op(1),
            Held {
                keys: keys.clone(),
                reservation: Reservation {
                    operation: op(1),
                    amount: 600,
                    at: NOW,
                    standing: Standing::Reserved,
                },
            },
        )])
    );
    for key in &keys {
        assert_eq!(store.versions[key], 1);
    }

    // The same commit charged the tree, and the mint log names what was
    // reserved.
    assert_eq!(store.calls_made(ALICE_1), before.calls_made(ALICE_1) + 1);
    assert_eq!(
        store.log.last(),
        Some(&(
            issued.claims.clone(),
            Some((op(1), 600, sha256(&payment(600))))
        ))
    );

    // The running total an approver's page shows.
    assert_eq!(
        limits[0].running_total(&store.total(&keys[0]), NOW),
        Some(600)
    );
}

#[test]
fn each_of_the_three_counters_stops_the_call_that_would_take_it_over_its_ceiling() {
    use Agent::{Coordinator, Reconciler};

    // Per user: Alice's total spans her agents and her trees; Bob's is his
    // own.
    let world = World::new();
    let limits = [per_user()];
    world
        .pay(ALICE_1, Coordinator, &limits, &op(1), 600, NOW)
        .unwrap();
    let before = world.state();
    over(
        world.pay(ALICE_2, Reconciler, &limits, &op(2), 600, NOW),
        Counter::User,
    );
    assert_eq!(world.state(), before, "a refused call writes nothing");
    world
        .pay(BOB_1, Coordinator, &limits, &op(3), 600, NOW)
        .unwrap();

    // Per agent: the coordinator's total spans the users it pays for; the
    // reconciler's is its own.
    let world = World::new();
    let limits = [limit("acme/erp-billing/pay", Counter::Agent, 1_000, 30)];
    world
        .pay(ALICE_1, Coordinator, &limits, &op(1), 600, NOW)
        .unwrap();
    let before = world.state();
    over(
        world.pay(BOB_1, Coordinator, &limits, &op(2), 600, NOW),
        Counter::Agent,
    );
    assert_eq!(world.state(), before);
    world
        .pay(ALICE_2, Reconciler, &limits, &op(3), 600, NOW)
        .unwrap();

    // Overall: every call under the limit, whoever makes it. A call that
    // brings the total exactly to the ceiling fits.
    let world = World::new();
    let limits = [limit("acme/payments", Counter::Overall, 1_000, 30)];
    world
        .pay(ALICE_1, Coordinator, &limits, &op(1), 600, NOW)
        .unwrap();
    let before = world.state();
    over(
        world.pay(BOB_1, Reconciler, &limits, &op(2), 600, NOW),
        Counter::Overall,
    );
    assert_eq!(world.state(), before);
    world
        .pay(BOB_1, Reconciler, &limits, &op(3), 400, NOW)
        .unwrap();
    over(
        world.pay(ALICE_2, Coordinator, &limits, &op(4), 1, NOW),
        Counter::Overall,
    );
}

#[test]
fn a_ceiling_of_zero_refuses_every_call_under_it() {
    let world = World::new();
    let limits = [limit("acme/frozen", Counter::User, 0, 30)];
    over(
        world.pay(ALICE_1, Agent::Coordinator, &limits, &op(1), 1, NOW),
        Counter::User,
    );
    assert!(world.state().held.is_empty());
}

// ---------------------------------------------------------------------------
// What counts, and for how long.

#[test]
fn the_running_total_slides_with_the_window() {
    let world = World::new();
    let limits = [per_user()];
    world
        .pay(ALICE_1, Agent::Coordinator, &limits, &op(1), 600, NOW)
        .unwrap();

    // Just inside the 30 seconds the first payment still counts; at 30
    // seconds it no longer does.
    over(
        world.pay(
            ALICE_2,
            Agent::Coordinator,
            &limits,
            &op(2),
            600,
            at(29_999),
        ),
        Counter::User,
    );
    world
        .pay(
            ALICE_2,
            Agent::Coordinator,
            &limits,
            &op(3),
            600,
            at(30_000),
        )
        .unwrap();
    let store = world.state();
    let alice = key(&limits[0], Holder::User(alice()));
    assert_eq!(
        limits[0].running_total(&store.total(&alice), at(30_000)),
        Some(600)
    );
    assert_eq!(
        limits[0].running_total(&store.total(&alice), at(29_999)),
        Some(1_200)
    );
}

#[test]
fn a_reservation_stamped_after_the_check_still_counts() {
    // A clock set back makes a later check see an earlier reservation in its
    // future. It counts.
    let world = World::new();
    let limits = [per_user()];
    world
        .pay(
            ALICE_1,
            Agent::Coordinator,
            &limits,
            &op(1),
            600,
            at(20_000),
        )
        .unwrap();
    over(
        world.pay(
            ALICE_2,
            Agent::Coordinator,
            &limits,
            &op(2),
            600,
            at(10_000),
        ),
        Counter::User,
    );
}

#[test]
fn a_store_that_leaves_out_what_it_may_still_gives_the_whole_total() {
    // The read names the earliest time any of the limits reaches back to.
    // A store that drops every reservation made before it still returns
    // the one the longer window counts.
    let world = World::new();
    let limits = [
        per_user(),
        limit("acme/erp-billing/pay", Counter::Agent, 1_000, 10),
    ];
    world
        .pay(ALICE_1, Agent::Coordinator, &limits, &op(1), 600, NOW)
        .unwrap();
    let mut ports = world.ports();
    ports.prune = true;
    let result = world.pay_with(
        ALICE_2,
        Agent::Reconciler,
        &limits,
        &op(2),
        600,
        &mut ports,
        at(20_000),
    );
    over(result, Counter::User);
}

#[test]
fn a_reservation_counts_until_its_calls_outcome_releases_it() {
    let cases = [
        (Outcome::Committed, false),
        (Outcome::Unknown, false),
        (Outcome::Rejected, true),
        (Outcome::NotSent, true),
    ];
    for prune in [false, true] {
        for (outcome, released) in cases {
            let world = World::new();
            let limits = [per_user()];
            world
                .pay(ALICE_1, Agent::Coordinator, &limits, &op(1), 600, NOW)
                .unwrap();
            world.store.lock().unwrap().settle(&op(1), outcome).unwrap();
            let mut ports = world.ports();
            ports.prune = prune;
            let result = world.pay_with(
                ALICE_2,
                Agent::Coordinator,
                &limits,
                &op(2),
                600,
                &mut ports,
                NOW,
            );
            if released {
                assert!(result.is_ok(), "{outcome:?}: {result:?}");
            } else {
                over(result, Counter::User);
            }
        }
    }
}

#[test]
fn an_outcome_that_contradicts_the_record_changes_nothing() {
    use Outcome::{Committed, NotSent, Rejected, Unknown};
    let expected = [
        (
            Standing::Reserved,
            [
                Some(Standing::Committed),
                Some(Standing::Released),
                Some(Standing::Released),
                Some(Standing::Unknown),
            ],
        ),
        (
            Standing::Unknown,
            [
                Some(Standing::Committed),
                Some(Standing::Released),
                None,
                Some(Standing::Unknown),
            ],
        ),
        (
            Standing::Committed,
            [Some(Standing::Committed), None, None, None],
        ),
        (
            Standing::Released,
            [
                None,
                Some(Standing::Released),
                Some(Standing::Released),
                None,
            ],
        ),
    ];
    for (standing, after) in expected {
        assert_eq!(
            [Committed, Rejected, NotSent, Unknown].map(|outcome| standing.after(outcome)),
            after,
            "{standing:?}"
        );
    }
    assert_eq!(
        [
            Standing::Reserved,
            Standing::Unknown,
            Standing::Committed,
            Standing::Released
        ]
        .map(Standing::counts),
        [true, true, true, false]
    );
}

// ---------------------------------------------------------------------------
// Two calls that each fit alone and not together.

#[test]
fn a_call_that_loses_the_race_through_another_tree_decides_again_on_what_the_winner_left() {
    // Alice pays 600 in one tree while another 600 commits in her other
    // tree between this mint's read and its commit. The two trees' records
    // do not conflict; her running total does, so the mint reads again and
    // is refused.
    let world = World::new();
    let limits = [per_user()];
    let mut ports = world.ports();
    ports.rivals.push(world.rival(ALICE_2, &limits, op(2), 600));
    let result = world.pay_with(
        ALICE_1,
        Agent::Coordinator,
        &limits,
        &op(1),
        600,
        &mut ports,
        NOW,
    );
    over(result, Counter::User);
    assert_eq!((ports.reads, ports.totals_reads, ports.commits), (2, 2, 1));

    let store = world.state();
    assert_eq!(store.held.keys().collect::<Vec<_>>(), vec![&op(2)]);
    let alice = key(&limits[0], Holder::User(alice()));
    assert_eq!(store.counted(&alice, limits[0].window(), NOW), 600);
    assert_eq!(store.calls_made(ALICE_1), 1, "only the delegation");
}

#[test]
fn concurrent_calls_through_two_trees_never_both_mint_past_the_ceiling() {
    // The specification's case: a limit of 1,000 and two concurrent calls of
    // 600 through two nodes. Exactly one mints.
    for round in 0..64 {
        let world = World::new();
        let limits = [per_user()];
        let barrier = Barrier::new(2);
        let results: Vec<Result<Issued, MintError>> = std::thread::scope(|s| {
            let handles: Vec<_> = [(ALICE_1, 1), (ALICE_2, 2)]
                .into_iter()
                .map(|(tree, n)| {
                    let (world, limits, barrier) = (&world, &limits, &barrier);
                    s.spawn(move || {
                        let mut ports = world.ports();
                        ports.yield_between = true;
                        barrier.wait();
                        world.pay_with(
                            tree,
                            Agent::Coordinator,
                            limits,
                            &op(n),
                            600,
                            &mut ports,
                            NOW,
                        )
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let minted = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(minted, 1, "round {round}: {results:?}");
        for result in results {
            if let Err(error) = result {
                assert_eq!(error, MintError::OverLimit(Counter::User), "round {round}");
            }
        }
        let alice = key(&limits[0], Holder::User(alice()));
        assert_eq!(world.state().counted(&alice, limits[0].window(), NOW), 600);
    }
}

#[test]
fn many_concurrent_calls_never_take_a_total_over_its_ceiling() {
    let world = World::new();
    let limits = [per_user()];
    let barrier = Barrier::new(8);
    let results: Vec<Result<Issued, MintError>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8_u8)
            .map(|n| {
                let tree = if n % 2 == 0 { ALICE_1 } else { ALICE_2 };
                let (world, limits, barrier) = (&world, &limits, &barrier);
                s.spawn(move || {
                    let mut ports = world.ports();
                    ports.yield_between = true;
                    barrier.wait();
                    world.pay_with(
                        tree,
                        Agent::Coordinator,
                        limits,
                        &op(n),
                        300,
                        &mut ports,
                        NOW,
                    )
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let minted = results.iter().filter(|r| r.is_ok()).count();
    assert!((1..=3).contains(&minted), "{results:?}");
    for error in results.iter().filter_map(|r| r.as_ref().err()) {
        assert!(
            matches!(
                error,
                MintError::OverLimit(Counter::User) | MintError::Contended
            ),
            "{error:?}"
        );
    }
    let store = world.state();
    let alice = key(&limits[0], Holder::User(alice()));
    assert_eq!(
        store.counted(&alice, limits[0].window(), NOW),
        300 * minted as u128
    );
    assert_eq!(store.held.len(), minted);
}

// ---------------------------------------------------------------------------
// A call that is refused, or cannot finish, reserves nothing.

#[test]
fn a_failure_after_the_check_and_before_the_commit_reserves_nothing() {
    let limits = [per_user()];

    // The key manager does not answer once the totals have been read.
    let world = World::new();
    let before = world.state();
    let down = Down(signing_key());
    let key = WorkingKey::uncertified(&down).unwrap();
    let tree = &world.trees[ALICE_1];
    let mut ports = world.ports();
    let request = ExchangeRequest {
        resources: vec![ERP.to_owned()],
        scope: Some("ledger:write".to_owned()),
        lifetime: None,
    };
    let coordinator = world.caller(COORDINATOR);
    world.write(world.intent(ALICE_1, Agent::Coordinator, &op(1), &payment(600), NOW));
    let inputs = MintInputs {
        operation: None,
        issuer: &world.issuer,
        caller: &coordinator,
        audience_identity: Some(&coordinator.spiffe_id),
        target: Some(&world.registry[&uri(ERP)].1),
        taint: TaintView::Known(TaintFlags::CLEAN),
        revoked: false,
        approval: None,
        limits: &limits,
        spend: Some(Spend {
            operation: &op(1),
            amount: 600,
            request: sha256(&payment(600)),
        }),
    };
    let error = mint(&tree.root, &request, &inputs, &key, &mut ports, NOW).unwrap_err();
    assert!(matches!(error, MintError::KeyUnavailable(_)), "{error:?}");
    assert_eq!(ports.totals_reads, 1);
    assert_eq!(ports.commits, 0);
    assert_eq!(world.state(), before);

    // The commit does not answer. This store stored nothing; a real one may
    // have stored all of it, and the reservation then counts until the
    // dispatch intent is closed as not sent.
    let world = World::new();
    let before = world.state();
    let mut ports = world.ports();
    ports.down = Some(Step::Commit);
    let result = world.pay_with(
        ALICE_1,
        Agent::Coordinator,
        &limits,
        &op(1),
        600,
        &mut ports,
        NOW,
    );
    assert_eq!(result.unwrap_err(), MintError::Unavailable(Step::Commit));
    assert_eq!(world.state(), before);

    // Every attempt loses its race: nothing of this call is reserved.
    let world = World::new();
    let big = [limit("acme/erp-billing/pay", Counter::User, 1_000_000, 30)];
    let mut ports = world.ports();
    for n in 0..3 {
        ports.rivals.push(world.rival(ALICE_2, &big, op(10 + n), 1));
    }
    let result = world.pay_with(
        ALICE_1,
        Agent::Coordinator,
        &big,
        &op(1),
        600,
        &mut ports,
        NOW,
    );
    assert_eq!(result.unwrap_err(), MintError::Contended);
    let store = world.state();
    assert!(!store.held.contains_key(&op(1)));
    assert_eq!(store.held.len(), 3);

    // The mint log does not answer after the commit: the reservation is
    // made and no token leaves. It counts until the call is closed as not
    // sent, which fails closed.
    let world = World::new();
    let mut ports = world.ports();
    ports.down = Some(Step::Record);
    let result = world.pay_with(
        ALICE_1,
        Agent::Coordinator,
        &limits,
        &op(1),
        600,
        &mut ports,
        NOW,
    );
    assert_eq!(result.unwrap_err(), MintError::Unavailable(Step::Record));
    over(
        world.pay(ALICE_2, Agent::Coordinator, &limits, &op(2), 600, NOW),
        Counter::User,
    );
    world
        .store
        .lock()
        .unwrap()
        .settle(&op(1), Outcome::NotSent)
        .unwrap();
    world
        .pay(ALICE_2, Agent::Coordinator, &limits, &op(3), 600, NOW)
        .unwrap();
}

#[test]
fn a_call_that_cannot_be_reserved_is_refused_before_any_read() {
    let world = World::new();
    let before = world.state();
    let tree = &world.trees[ALICE_1];
    let coordinator = world.caller(COORDINATOR);
    let limits = [per_user()];
    let operation = op(1);
    let many: Vec<Limit> = (0..=MAX_LIMITS)
        .map(|n| limit(&format!("acme/limit-{n}"), Counter::User, 1_000, 30))
        .collect();
    let cases: [(&[Limit], Option<Spend<'_>>); 3] = [
        // No amount for a call under a limit.
        (&limits, None),
        // An amount of nothing, which is how an unreadable one would look.
        (
            &limits,
            Some(Spend {
                operation: &operation,
                amount: 0,
                request: sha256(&payment(0)),
            }),
        ),
        // More limits than one call may be under.
        (
            &many,
            Some(Spend {
                operation: &operation,
                amount: 1,
                request: sha256(&payment(1)),
            }),
        ),
    ];
    for (limits, spend) in cases {
        let mut ports = world.ports();
        let result = world.exchange_with(
            &tree.root,
            &coordinator,
            ERP,
            "ledger:write",
            limits,
            spend,
            &mut ports,
            NOW,
        );
        let error = result.unwrap_err();
        assert_eq!(error, MintError::Unreservable);
        assert_eq!(error.reason(), Reason::PolicyError);
        assert_eq!(
            (
                ports.intent_reads,
                ports.reads,
                ports.totals_reads,
                ports.commits
            ),
            (0, 0, 0, 0)
        );
    }
    assert_eq!(world.state(), before);

    // As many limits as one call may be under is fine.
    let most = &many[..MAX_LIMITS];
    world
        .pay(ALICE_1, Agent::Coordinator, most, &operation, 1, NOW)
        .unwrap();
}

#[test]
fn an_operation_reserves_once() {
    let world = World::new();
    let limits = [per_user()];
    world
        .pay(ALICE_1, Agent::Coordinator, &limits, &op(1), 400, NOW)
        .unwrap();
    // The same call again, under the same operation and against the same
    // intent, fits under the ceiling and is still refused.
    let before = world.state();
    let error = world
        .pay(ALICE_1, Agent::Coordinator, &limits, &op(1), 400, NOW)
        .unwrap_err();
    assert_eq!(error, MintError::OperationReused);
    assert_eq!(error.reason(), Reason::PolicyError);
    assert_eq!(world.state(), before);
}

#[test]
fn a_store_that_cannot_answer_for_its_totals_reserves_nothing() {
    let limits = [
        per_user(),
        limit("acme/erp-billing/pay", Counter::Agent, 1_000, 30),
    ];
    let faults = [
        ("not serving", None, Answer::AsAsked),
        ("down", Some(Step::Totals), Answer::AsAsked),
        ("short", None, Answer::Short),
        ("long", None, Answer::Long),
        ("twice", None, Answer::Twice),
    ];
    for (fault, down, answer) in faults {
        // Alice has spent 900 already, so a call of 600 would be over her
        // limit. An answer that is not one is still an outage, never that
        // refusal.
        let world = World::new();
        world
            .pay(ALICE_2, Agent::Coordinator, &limits, &op(9), 900, NOW)
            .unwrap();
        world.store.lock().unwrap().serving = fault != "not serving";
        let before = world.state();
        let mut ports = world.ports();
        ports.down = down;
        ports.answer = answer;
        let result = world.pay_with(
            ALICE_1,
            Agent::Coordinator,
            &limits,
            &op(1),
            600,
            &mut ports,
            NOW,
        );
        let error = result.unwrap_err();
        let expected = if fault == "not serving" {
            MintError::TotalsNotServing
        } else {
            MintError::Unavailable(Step::Totals)
        };
        assert_eq!(error, expected, "{fault}");
        assert_eq!(error.reason(), Reason::DependencyUnavailable, "{fault}");
        assert!(error.is_outage(), "{fault}");
        assert_eq!(ports.commits, 0, "{fault}");
        assert_eq!(world.state(), before, "{fault}");
    }
}

#[test]
fn each_total_is_matched_to_its_limit_by_key_and_not_by_place() {
    // Bob has spent 900 through the reconciler; the coordinator has spent
    // nothing. Read in the other order, Bob's total must still meet the
    // per-user limit, not the per-agent one.
    let limits = [
        per_user(),
        limit("acme/erp-billing/pay", Counter::Agent, 1_000, 30),
    ];
    let world = World::new();
    world
        .pay(BOB_1, Agent::Reconciler, &limits, &op(1), 900, NOW)
        .unwrap();
    let mut ports = world.ports();
    ports.answer = Answer::Reordered;
    let result = world.pay_with(
        BOB_1,
        Agent::Coordinator,
        &limits,
        &op(2),
        200,
        &mut ports,
        NOW,
    );
    over(result, Counter::User);
    let mut ports = world.ports();
    ports.answer = Answer::Reordered;
    world
        .pay_with(
            BOB_1,
            Agent::Coordinator,
            &limits,
            &op(3),
            100,
            &mut ports,
            NOW,
        )
        .unwrap();
}

#[test]
fn limits_with_one_name_and_counter_share_one_total_and_the_lowest_ceiling_binds() {
    let world = World::new();
    let limits = [
        per_user(),
        limit("acme/erp-billing/pay", Counter::User, 500, 30),
    ];
    over(
        world.pay(ALICE_1, Agent::Coordinator, &limits, &op(1), 600, NOW),
        Counter::User,
    );
    world
        .pay(ALICE_1, Agent::Coordinator, &limits, &op(2), 400, NOW)
        .unwrap();
    let store = world.state();
    assert_eq!(
        store.held[&op(2)].keys,
        vec![key(&limits[0], Holder::User(alice()))]
    );
}

#[test]
fn a_sum_that_does_not_fit_is_over_any_ceiling() {
    let limits = [limit("acme/erp-billing/pay", Counter::User, u64::MAX, 30)];

    // The call's own amount does not fit on top of the total.
    let world = World::new();
    world
        .pay(
            ALICE_1,
            Agent::Coordinator,
            &limits,
            &op(1),
            u64::MAX - 10,
            NOW,
        )
        .unwrap();
    over(
        world.pay(ALICE_2, Agent::Coordinator, &limits, &op(2), 100, NOW),
        Counter::User,
    );
    world
        .pay(ALICE_2, Agent::Coordinator, &limits, &op(3), 10, NOW)
        .unwrap();

    // The reservations already kept do not fit together, as in a store
    // that was rebuilt wrongly.
    let world = World::new();
    let alice = key(&limits[0], Holder::User(alice()));
    {
        let mut store = world.store.lock().unwrap();
        for n in 1..=2 {
            store.held.insert(
                op(n),
                Held {
                    keys: vec![alice.clone()],
                    reservation: Reservation {
                        operation: op(n),
                        amount: u64::MAX / 2 + 1,
                        at: NOW,
                        standing: Standing::Committed,
                    },
                },
            );
        }
    }
    assert_eq!(
        limits[0].running_total(&world.state().total(&alice), NOW),
        None
    );
    over(
        world.pay(ALICE_1, Agent::Coordinator, &limits, &op(3), 1, NOW),
        Counter::User,
    );
}

#[test]
fn a_limit_needs_a_name_and_a_window() {
    let too_long = "a".repeat(MAX_LIMIT_ID_LEN + 1);
    for bad in ["", "acme payments", "acme/\u{e9}", &too_long] {
        assert_eq!(LimitId::parse(bad), Err(LimitError::InvalidId), "{bad:?}");
    }
    assert_eq!(
        LimitId::parse(&"a".repeat(MAX_LIMIT_ID_LEN))
            .unwrap()
            .as_str()
            .len(),
        MAX_LIMIT_ID_LEN
    );
    assert_eq!(
        Limit::new(
            LimitId::parse("acme/pay").unwrap(),
            Counter::User,
            1_000,
            Duration::ZERO
        ),
        Err(LimitError::EmptyWindow)
    );
    let one = Limit::new(
        LimitId::parse("acme/pay").unwrap(),
        Counter::Agent,
        7,
        Duration::from_millis(1),
    )
    .unwrap();
    assert_eq!(
        (
            one.id().as_str(),
            one.counter(),
            one.ceiling(),
            one.window()
        ),
        ("acme/pay", Counter::Agent, 7, Duration::from_millis(1))
    );
}

// ---------------------------------------------------------------------------
// The call's dispatch intent.

/// Asserts that `error` refuses a call because of its intent: told
/// `policy_error`, never an outage.
fn refused_for_its_intent(error: MintError, expected: MintError) {
    assert_eq!(error, expected);
    assert_eq!(error.reason(), Reason::PolicyError);
    assert!(!error.is_outage());
}

#[test]
fn a_call_under_limits_is_minted_only_against_a_durable_dispatch_intent() {
    let world = World::new();
    let before = world.state();
    let limits = [per_user()];
    let operation = op(1);
    let bytes = payment(600);
    let spend = Spend {
        operation: &operation,
        amount: 600,
        request: sha256(&bytes),
    };

    // The Engine wrote no intent, so the call may not be sent: it gets no
    // token, and nothing else is read.
    let mut ports = world.ports();
    let error = world
        .spend_with(ALICE_1, Agent::Coordinator, &limits, spend, &mut ports, NOW)
        .unwrap_err();
    refused_for_its_intent(error, MintError::NoIntent);
    assert_eq!(
        (
            ports.intent_reads,
            ports.reads,
            ports.totals_reads,
            ports.commits
        ),
        (1, 0, 0, 0)
    );
    assert_eq!(world.state(), before);

    // Once it is written, the same call is minted, and the mint log names
    // the request it reserved for.
    world.write(world.intent(ALICE_1, Agent::Coordinator, &operation, &bytes, NOW));
    let mut ports = world.ports();
    let issued = world
        .spend_with(ALICE_1, Agent::Coordinator, &limits, spend, &mut ports, NOW)
        .unwrap();
    assert_eq!(ports.intent_reads, 1);
    assert_eq!(
        world.state().log.last(),
        Some(&(
            issued.claims,
            Some((operation.clone(), 600, sha256(&bytes)))
        ))
    );
}

#[test]
fn an_intent_for_another_call_is_refused_before_any_other_read() {
    let world = World::new();
    let before = world.state();
    let limits = [per_user()];
    let operation = op(1);
    let bytes = payment(600);
    let spend = Spend {
        operation: &operation,
        amount: 600,
        request: sha256(&bytes),
    };
    let written = world.intent(ALICE_1, Agent::Coordinator, &operation, &bytes, NOW);
    let usd = request(r#"{"amount_minor":600,"currency":"USD"}"#);
    let cases = [
        (
            Intent {
                txn: txn(ALICE_2),
                ..written.clone()
            },
            IntentField::Txn,
        ),
        (
            Intent {
                sub: bob(),
                ..written.clone()
            },
            IntentField::Sub,
        ),
        (
            Intent {
                actor: world.caller(RECONCILER).spiffe_id,
                ..written.clone()
            },
            IntentField::Actor,
        ),
        (
            Intent {
                target: uri(COORDINATOR),
                ..written.clone()
            },
            IntentField::Target,
        ),
        // Another request for the same amount.
        (
            Intent {
                request: sha256(&usd),
                ..written.clone()
            },
            IntentField::Request,
        ),
        // An approval the mint did not verify.
        (
            Intent {
                approval: Some(sha256(b"an approval the Token Service never saw")),
                ..written.clone()
            },
            IntentField::Approval,
        ),
        (
            Intent {
                high_impact: false,
                ..written.clone()
            },
            IntentField::HighImpact,
        ),
        // At its deadline a call may no longer be sent.
        (
            Intent {
                call_deadline: NOW,
                ..written.clone()
            },
            IntentField::Deadline,
        ),
        (
            Intent {
                call_deadline: at(-1),
                ..written.clone()
            },
            IntentField::Deadline,
        ),
    ];
    for (intent, field) in cases {
        world.wal.lock().unwrap().clear();
        world.write(intent);
        let mut ports = world.ports();
        let error = world
            .spend_with(ALICE_1, Agent::Coordinator, &limits, spend, &mut ports, NOW)
            .unwrap_err();
        refused_for_its_intent(error, MintError::IntentMismatch(field));
        assert_eq!(
            (ports.reads, ports.totals_reads, ports.commits),
            (0, 0, 0),
            "{field:?}"
        );
        assert_eq!(world.state(), before);
    }

    // A mint for a target the Registry does not hold has no target to
    // compare.
    world.wal.lock().unwrap().clear();
    world.write(written.clone());
    let (parent, caller) = world.party(ALICE_1, Agent::Coordinator);
    let error = world
        .exchange_with(
            parent,
            &caller,
            "https://unregistered.tools.corp.example/mcp",
            "ledger:write",
            &limits,
            Some(spend),
            &mut world.ports(),
            NOW,
        )
        .unwrap_err();
    refused_for_its_intent(error, MintError::IntentMismatch(IntentField::Target));
    assert_eq!(world.state(), before);

    // One millisecond before its deadline, the call is minted.
    world.wal.lock().unwrap().clear();
    world.write(Intent {
        call_deadline: at(1),
        ..written
    });
    world
        .spend_with(
            ALICE_1,
            Agent::Coordinator,
            &limits,
            spend,
            &mut world.ports(),
            NOW,
        )
        .unwrap();
}

/// The envelope the Token Service binds a token to, for `operation` and the
/// request whose digest is `request`.
fn envelope(operation: &OperationId, request: Sha256Digest) -> OperationEnvelope {
    OperationEnvelope {
        operation_id: operation.clone(),
        request_digest: request,
        intent_digest: sha256(b"attested WAL record"),
        backend: BackendName::parse("erp").unwrap(),
        tool: ToolName::parse("ledger.write").unwrap(),
        tool_pin: sha256(b"definition"),
        registry_version: 24,
        policy_bundle_versions: [(Namespace::parse("platform").unwrap(), 42)].into(),
        expected_preview: None,
    }
}

#[test]
fn the_envelope_a_token_carries_must_be_for_the_operation_and_request_of_its_intent() {
    let world = World::new();
    let limits = [per_user()];
    let operation = op(1);
    let bytes = payment(600);
    world.write(world.intent(ALICE_1, Agent::Coordinator, &operation, &bytes, NOW));
    let spend = Spend {
        operation: &operation,
        amount: 600,
        request: sha256(&bytes),
    };
    let (parent, caller) = world.party(ALICE_1, Agent::Coordinator);
    let issue = |envelope: Option<&OperationEnvelope>| {
        world.exchange_for(
            parent,
            &caller,
            ERP,
            "ledger:write",
            &limits,
            Some(spend),
            None,
            envelope,
            &mut world.ports(),
            NOW,
        )
    };
    let before = world.state();

    // An envelope for another operation: the token would authorize a dispatch
    // its reservation is not for. Refused as the operator's intent mismatch,
    // and nothing is reserved.
    let error = issue(Some(&envelope(&op(2), sha256(&bytes)))).unwrap_err();
    refused_for_its_intent(error, MintError::IntentMismatch(IntentField::Operation));
    assert_eq!(world.state(), before);

    // An envelope for another request than the intent's.
    let error = issue(Some(&envelope(&operation, sha256(b"another request")))).unwrap_err();
    refused_for_its_intent(error, MintError::IntentMismatch(IntentField::Request));
    assert_eq!(world.state(), before);

    // The envelope of the intent's own operation and request is carried.
    let issued = issue(Some(&envelope(&operation, sha256(&bytes)))).unwrap();
    assert_eq!(
        issued.claims.operation.as_ref().map(|e| &e.operation_id),
        Some(&operation)
    );
}

#[test]
fn a_call_under_an_approval_is_minted_only_against_an_intent_written_under_the_same() {
    let world = World::new();
    let limits = [per_user()];
    let operation = op(1);
    let bytes = payment(600);
    let spend = Spend {
        operation: &operation,
        amount: 600,
        request: sha256(&bytes),
    };
    let h = sha256(b"the approval the Token Service verified for this call");
    let written = Intent {
        approval: Some(h),
        ..world.intent(ALICE_1, Agent::Coordinator, &operation, &bytes, NOW)
    };
    let (parent, caller) = world.party(ALICE_1, Agent::Coordinator);

    // The intent names the approval, and the mint carries the same: the call
    // is minted, and the signed token and the mint log both carry `H`.
    world.write(written.clone());
    let mut ports = world.ports();
    let issued = world
        .exchange_under(
            parent,
            &caller,
            ERP,
            "ledger:write",
            &limits,
            Some(spend),
            Some(h),
            &mut ports,
            NOW,
        )
        .unwrap();
    assert_eq!((ports.intent_reads, ports.commits), (1, 1));
    assert_eq!(issued.claims.approval, Some(h));
    let token = verify(&issued.token, &pinned(), NOW).unwrap();
    assert_eq!(token.claims().approval, Some(h));
    let (logged, reserved) = world.state().log.last().cloned().unwrap();
    assert_eq!(logged.approval, Some(h));
    assert_eq!(reserved, Some((operation.clone(), 600, sha256(&bytes))));

    // An intent written under no approval, or under another, is not minted
    // for with this one: the intent and the token would name different
    // approvals. Nothing else is read and nothing is written.
    let operation = op(2);
    let spend = Spend {
        operation: &operation,
        ..spend
    };
    let written = world.intent(ALICE_1, Agent::Coordinator, &operation, &bytes, NOW);
    let before = world.state();
    for intent in [
        written.clone(),
        Intent {
            approval: Some(sha256(b"an approval for another call")),
            ..written.clone()
        },
    ] {
        world.wal.lock().unwrap().clear();
        world.write(intent.clone());
        let mut ports = world.ports();
        let error = world
            .exchange_under(
                parent,
                &caller,
                ERP,
                "ledger:write",
                &limits,
                Some(spend),
                Some(h),
                &mut ports,
                NOW,
            )
            .unwrap_err();
        refused_for_its_intent(error, MintError::IntentMismatch(IntentField::Approval));
        assert_eq!(
            (ports.reads, ports.totals_reads, ports.commits),
            (0, 0, 0),
            "{:?}",
            intent.approval
        );
        assert_eq!(world.state(), before);
    }
}

#[test]
fn a_receipt_wal_that_cannot_answer_is_an_outage_and_never_a_missing_intent() {
    let world = World::new();
    let before = world.state();
    let limits = [per_user()];

    // The Receipt WAL does not answer.
    let mut ports = world.ports();
    ports.down = Some(Step::Intent);
    let error = world
        .pay_with(
            ALICE_1,
            Agent::Coordinator,
            &limits,
            &op(1),
            600,
            &mut ports,
            NOW,
        )
        .unwrap_err();
    assert_eq!(error, MintError::Unavailable(Step::Intent));
    assert_eq!(error.reason(), Reason::DependencyUnavailable);
    assert!(error.is_outage());
    assert_eq!((ports.reads, ports.totals_reads, ports.commits), (0, 0, 0));
    assert_eq!(world.state(), before);

    // It answers with another operation's intent, filed under this one.
    let operation = op(3);
    let bytes = payment(600);
    let misfiled = world.intent(ALICE_1, Agent::Coordinator, &op(2), &bytes, NOW);
    world
        .wal
        .lock()
        .unwrap()
        .insert(operation.clone(), vec![misfiled]);
    let spend = Spend {
        operation: &operation,
        amount: 600,
        request: sha256(&bytes),
    };
    let mut ports = world.ports();
    let error = world
        .spend_with(ALICE_1, Agent::Coordinator, &limits, spend, &mut ports, NOW)
        .unwrap_err();
    assert_eq!(error, MintError::Unavailable(Step::Intent));
    assert!(error.is_outage());
    assert_eq!((ports.reads, ports.totals_reads, ports.commits), (0, 0, 0));
    assert_eq!(world.state(), before);
}

#[test]
fn an_operation_with_two_intents_has_none() {
    let world = World::new();
    let limits = [per_user()];
    world.write(world.intent(ALICE_1, Agent::Coordinator, &op(1), &payment(600), NOW));
    let before = world.state();
    // The same operation for 6, for 600 again, and in another tree: the
    // Receipt WAL then holds more than one intent for it, so it has none.
    for (tree, amount) in [(ALICE_1, 6), (ALICE_1, 600), (ALICE_2, 600)] {
        let error = world
            .pay(tree, Agent::Coordinator, &limits, &op(1), amount, NOW)
            .unwrap_err();
        refused_for_its_intent(error, MintError::NoIntent);
    }
    assert_eq!(world.state(), before);
}

#[test]
fn the_intent_is_read_once_however_many_attempts_the_mint_takes() {
    let world = World::new();
    let big = [limit("acme/erp-billing/pay", Counter::User, 1_000_000, 30)];
    let mut ports = world.ports();
    for n in 0..2 {
        ports.rivals.push(world.rival(ALICE_2, &big, op(10 + n), 1));
    }
    let issued = world
        .pay_with(
            ALICE_1,
            Agent::Coordinator,
            &big,
            &op(1),
            600,
            &mut ports,
            NOW,
        )
        .unwrap();
    assert_eq!(issued.attempts, 3);
    assert_eq!((ports.intent_reads, ports.reads), (1, 3));
}

#[test]
fn the_amount_reserved_is_read_from_the_request_the_intent_names() {
    let namespace = Namespace::parse("acme").unwrap();
    let backend = BackendName::parse("erp-billing").unwrap();
    let tool = ToolName::parse("pay").unwrap();
    let registry = ToolLimit {
        namespace: &namespace,
        backend: &backend,
        tool: &tool,
        argument: "amount_minor",
        ceiling: 1_000,
        window: Duration::from_secs(30),
    };
    let limits = registry.limits().unwrap();
    let world = World::new();
    let before = world.state();
    let operation = op(1);

    // The Engine's intent names a payment of 900. Asked to reserve 9 for
    // that operation, or 900 in another currency, the Token Service mints
    // nothing.
    let named = payment(900);
    world.write(world.intent(ALICE_1, Agent::Coordinator, &operation, &named, NOW));
    for other in [
        payment(9),
        request(r#"{"amount_minor":900,"currency":"USD"}"#),
    ] {
        let spend = registry.spend(&operation, &other).unwrap();
        let mut ports = world.ports();
        let error = world
            .spend_with(ALICE_1, Agent::Coordinator, &limits, spend, &mut ports, NOW)
            .unwrap_err();
        refused_for_its_intent(error, MintError::IntentMismatch(IntentField::Request));
        assert_eq!((ports.reads, ports.totals_reads, ports.commits), (0, 0, 0));
    }
    assert_eq!(world.state(), before);

    // The bytes the intent names reserve what they spend.
    let spend = registry.spend(&operation, &named).unwrap();
    assert_eq!(spend.amount, 900);
    let issued = world
        .spend_with(
            ALICE_1,
            Agent::Coordinator,
            &limits,
            spend,
            &mut world.ports(),
            NOW,
        )
        .unwrap();
    let store = world.state();
    assert_eq!(
        store.log.last(),
        Some(&(
            issued.claims,
            Some((operation.clone(), 900, sha256(&named)))
        ))
    );
    assert_eq!(
        store.counted(
            &key(&limits[0], Holder::User(alice())),
            limits[0].window(),
            NOW
        ),
        900
    );
}

// ---------------------------------------------------------------------------
// The Registry's limit on a tool.

#[test]
fn the_registrys_limit_on_a_tool_reserves_the_amount_in_the_request_under_the_users_and_the_agents_totals()
 {
    use Agent::{Coordinator, Reconciler};

    // The Registry of tenant `acme` limits `pay` to 1,000 over 30 seconds.
    let namespace = Namespace::parse("acme").unwrap();
    let backend = BackendName::parse("erp-billing").unwrap();
    let tool = ToolName::parse("pay").unwrap();
    let registry = ToolLimit {
        namespace: &namespace,
        backend: &backend,
        tool: &tool,
        argument: "amount_minor",
        ceiling: 1_000,
        window: Duration::from_secs(30),
    };
    let limits = registry.limits().unwrap();
    let user = |subject: Subject| key(&limits[0], Holder::User(subject));
    let agent = |name: BackendName| key(&limits[1], Holder::Agent(name));
    let window = limits[0].window();
    let world = World::new();
    // The amount each call spends is read from the canonical bytes of its
    // request, not given by the test, and the Engine's intent names those
    // bytes.
    let pay = |tree: &str, by: Agent, operation: &OperationId, amount: &str| {
        let bytes = request(&format!(r#"{{"amount_minor":{amount},"currency":"EUR"}}"#));
        world.write(world.intent(tree, by, operation, &bytes, NOW));
        let spend = registry.spend(operation, &bytes).unwrap();
        world.spend_with(tree, by, &limits, spend, &mut world.ports(), NOW)
    };

    // Alice pays 600 through the coordinator: it counts under her total and
    // the coordinator's.
    pay(ALICE_1, Coordinator, &op(1), "6e2").unwrap();
    let state = world.state();
    assert_eq!(state.counted(&user(alice()), window, NOW), 600);
    assert_eq!(state.counted(&agent(coordinator_name()), window, NOW), 600);

    // Bob's 600 through the coordinator fits his total but not the
    // coordinator's, and Alice's through the reconciler fits the
    // reconciler's but not hers.
    let before = world.state();
    over(pay(BOB_1, Coordinator, &op(2), "600"), Counter::Agent);
    over(pay(ALICE_2, Reconciler, &op(3), "600"), Counter::User);
    assert_eq!(world.state(), before);

    // Bob's 600 through the reconciler fits both.
    pay(BOB_1, Reconciler, &op(4), "600.0").unwrap();
    let state = world.state();
    assert_eq!(state.counted(&user(bob()), window, NOW), 600);
    assert_eq!(state.counted(&agent(reconciler_name()), window, NOW), 600);
    assert_eq!(state.counted(&user(alice()), window, NOW), 600);
}

// ---------------------------------------------------------------------------
// Any sequence of calls and outcomes.

#[derive(Debug, Clone)]
enum Action {
    Pay {
        tree: usize,
        reconciler: bool,
        amount: u64,
        later_ms: u16,
    },
    Settle {
        which: usize,
        outcome: usize,
    },
}

fn action() -> impl Strategy<Value = Action> {
    prop_oneof![
        3 => (0..3_usize, any::<bool>(), 1..700_u64, 0..1_500_u16).prop_map(
            |(tree, reconciler, amount, later_ms)| Action::Pay { tree, reconciler, amount, later_ms }
        ),
        1 => (0..32_usize, 0..4_usize).prop_map(|(which, outcome)| Action::Settle { which, outcome }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Whatever the sequence, the mint admits a call exactly when an
    /// independent sum says it fits under every limit, a refused call writes
    /// nothing, and no running total is ever over its ceiling.
    #[test]
    fn no_sequence_of_calls_takes_a_total_over_its_ceiling(
        actions in proptest::collection::vec(action(), 1..28)
    ) {
        let world = World::new();
        let limits = [
            limit("acme/erp-billing/pay", Counter::User, 1_000, 12),
            limit("acme/erp-billing/pay", Counter::Agent, 1_500, 12),
            limit("acme/payments", Counter::Overall, 2_500, 12),
        ];
        let trees = [ALICE_1, ALICE_2, BOB_1];
        let outcomes = [Outcome::Committed, Outcome::Rejected, Outcome::NotSent, Outcome::Unknown];
        let mut now = NOW;
        let mut made: Vec<OperationId> = Vec::new();
        for (n, action) in actions.into_iter().enumerate() {
            match action {
                Action::Pay { tree, reconciler, amount, later_ms } => {
                    now = UnixMillis(now.0 + i64::from(later_ms));
                    let operation = op(u8::try_from(n).unwrap() + 1);
                    let (agent, agent_name) = if reconciler {
                        (Agent::Reconciler, reconciler_name())
                    } else {
                        (Agent::Coordinator, coordinator_name())
                    };
                    let user = if trees[tree] == BOB_1 { bob() } else { alice() };
                    let before = world.state();
                    let fits = limits.iter().all(|limit| {
                        let holder = match limit.counter() {
                            Counter::User => Holder::User(user.clone()),
                            Counter::Agent => Holder::Agent(agent_name.clone()),
                            Counter::Overall => Holder::Overall,
                        };
                        before.counted(&key(limit, holder), limit.window(), now)
                            + u128::from(amount)
                            <= u128::from(limit.ceiling())
                    });
                    let result = world.pay(trees[tree], agent, &limits, &operation, amount, now);
                    prop_assert_eq!(result.is_ok(), fits, "{:?}", result);
                    if result.is_ok() {
                        made.push(operation);
                    } else {
                        prop_assert!(matches!(result, Err(MintError::OverLimit(_))));
                        prop_assert_eq!(world.state(), before);
                    }
                }
                Action::Settle { which, outcome } => {
                    if let Some(operation) = made.get(which) {
                        let mut store = world.store.lock().unwrap();
                        let standing = store.held[operation].reservation.standing;
                        let settled = store.settle(operation, outcomes[outcome]);
                        prop_assert_eq!(settled.is_some(), standing.after(outcomes[outcome]).is_some());
                    }
                }
            }
            let store = world.state();
            for limit in &limits {
                let holders = match limit.counter() {
                    Counter::User => vec![Holder::User(alice()), Holder::User(bob())],
                    Counter::Agent => vec![
                        Holder::Agent(coordinator_name()),
                        Holder::Agent(reconciler_name()),
                    ],
                    Counter::Overall => vec![Holder::Overall],
                };
                for holder in holders {
                    prop_assert!(
                        store.counted(&key(limit, holder), limit.window(), now)
                            <= u128::from(limit.ceiling())
                    );
                }
            }
        }
    }
}
