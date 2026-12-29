//! Shared scaffolding: a certificate authority for node audit keys, scripted
//! WAL replicas that keep what they acknowledge and log when, and forwards
//! built through the pep's real gate sequence.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_core::{
    ActionClass, ActionClasses, BackendName, Effect, KeyCustody, ManualClock, Namespace,
    OperationId, PodUid, ResourceUri, RouteId, Sha256Digest, SpiffeId, Subject, ToolName, TraceId,
    TrustDomain, Txn, UnixMillis,
};
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
    SignatureAlgorithm, Signer, SigningKey, SoftwareKeyStore,
};
use tatarus_dispatch_record::{DispatchRecorder, IntentFacts, RecorderConfig};
use tatarus_net::Address;
use tatarus_pep::{
    AdmissionAnswer, Allowed, Call, CallTag, Caller, EchoedTag, EngineAnswer, EngineReply, Forward,
    Freshness, OrphanSink, PresentedToken, Reservation, RevocationView, RouteRules, Ruling, Target,
    TargetKind, TokenAnswer, TokenFacts, authenticate,
};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, TrustRoot, TrustRoots,
    TrustRootsDocument, WorkingKeyClass, issue_key_certificate, issue_node_certificate,
};
use tatarus_wal::client::{BoxFuture, ReplicaSpec};
use tatarus_wal::reconcile::VerifiedRecords;
use tatarus_wal::statement::BundleVersions;
use tatarus_wal::store::{Appended, default_log_options};
use tatarus_wal::{
    NodeSigner, ReplicaAck, Replication, StatementKind, StoreError, Transport, TransportError,
    VerifiedRecord, WalAccess, WalClient, WalRecord, WalStore,
};
use tempfile::TempDir;
use tokio::time::Instant;

/// The time every test starts at.
pub const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
pub const HOUR: Duration = Duration::from_secs(60 * 60);
pub const DOMAIN: &str = "dev.example";
pub const TRACE: &str = "0af7651916cd43dd8448eb211c80319c";
pub const PAYLOAD: &[u8] = b"{\"amount\":100,\"to\":\"acct-7\"}";
pub const RESERVATION: Reservation = Reservation(41);

pub fn spiffe(namespace: &str, account: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{namespace}/sa/{account}")).unwrap()
}

/// The enforcement point that writes intents and outcomes.
pub fn engine() -> SpiffeId {
    spiffe("gateway", "engine")
}

pub fn token_service() -> SpiffeId {
    spiffe("tatarus-system", "token-service")
}

/// Which workload may write which kind of statement: what the replicas are
/// configured with, and what a reader holds each record's signer to.
pub fn writers() -> WalAccess {
    WalAccess::new()
        .allow_writer(
            engine(),
            [
                StatementKind::TaskGrant,
                StatementKind::DispatchIntent,
                StatementKind::DispatchOutcome,
            ],
        )
        .allow_writer(
            token_service(),
            [StatementKind::MintRecord, StatementKind::ApprovalUse],
        )
}

/// Sorts verified records as a reader does. Every record in these tests is
/// one its writer may write.
pub fn sort(records: impl IntoIterator<Item = VerifiedRecord>) -> VerifiedRecords {
    let (sorted, refused) = VerifiedRecords::from_verified(records, &writers());
    assert!(refused.is_empty(), "a writer has no grant: {refused:?}");
    sorted
}

// ---- The authority ------------------------------------------------------------

/// A key manager that holds the same keys as a software store and reports
/// hardware custody. Only tests can build one.
struct HardwareManager<'a>(&'a SoftwareKeyStore);

impl KeyManager for HardwareManager<'_> {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Hardware
    }
    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        self.0.root_public_key(class)
    }
    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        self.0.sign_with_root(class, caller, message)
    }
    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        self.0.derive(master, caller, info)
    }
}

fn access_policy() -> AccessPolicy {
    let named = |name: &str| spiffe("tatarus-system", name);
    AccessPolicy {
        issuer: named("issuer"),
        revocation: named("revocation"),
        freshness: named("freshness"),
        enrolment: named("enrolment"),
        ledger_checkpoint: named("ledger"),
        agent_card: named("registry"),
        argument_hash: named("gateway-hash"),
        session_seal: named("gateway-session"),
        approval_code: named("approvals"),
        subject_map: named("subject-map"),
    }
}

pub struct Pki {
    _dir: TempDir,
    pub roots: Arc<TrustRoots>,
    enrolment_key: SigningKey,
    enrolment_cert: tatarus_crypto::dsse::Envelope,
}

pub struct Node {
    pub key: Arc<SigningKey>,
    pub chain: NodeChain,
}

impl Pki {
    pub fn new(custody: KeyCustody) -> Self {
        let dir = TempDir::new().unwrap();
        let policy = access_policy();
        let store = SoftwareKeyStore::create(&dir.path().join("keys"), policy.clone()).unwrap();
        let hardware = HardwareManager(&store);
        let manager: &dyn KeyManager = match custody {
            KeyCustody::Hardware => &hardware,
            _ => &store,
        };
        let day = Duration::from_secs(24 * 60 * 60);
        let roots: Vec<TrustRoot> = [
            RootKeyClass::Issuer,
            RootKeyClass::Revocation,
            RootKeyClass::Freshness,
            RootKeyClass::Enrolment,
        ]
        .into_iter()
        .map(|class| TrustRoot {
            class,
            key: manager.root_public_key(class).unwrap(),
            not_before: NOW.minus(day),
            not_after: NOW.plus(day.saturating_mul(100)),
        })
        .collect();
        let domain = TrustDomain::parse(DOMAIN).unwrap();
        let document = TrustRootsDocument::new(domain, 1, custody, roots, Vec::new());
        let bytes = document.to_canonical_bytes().unwrap();
        let roots = Arc::new(TrustRoots::load(&bytes, &tatarus_crypto::sha256(&bytes)).unwrap());
        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_cert = issue_key_certificate(
            manager,
            RootKeyClass::Enrolment,
            &policy.enrolment,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: spiffe("tatarus-system", "enrolment"),
                pod_uid: None,
                issued_at: NOW.minus(HOUR.saturating_mul(2)),
                not_before: NOW.minus(HOUR.saturating_mul(2)),
                not_after: NOW.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        Self {
            _dir: dir,
            roots,
            enrolment_key,
            enrolment_cert,
        }
    }

    pub fn node(&self, subject: &SpiffeId) -> Node {
        self.node_with_window(subject, NOW.minus(HOUR), NOW.plus(HOUR.saturating_mul(9)))
    }

    /// A node audit key whose certificate names no pod.
    pub fn node_with_window(
        &self,
        subject: &SpiffeId,
        not_before: UnixMillis,
        not_after: UnixMillis,
    ) -> Node {
        self.certify(subject, None, not_before, not_after)
    }

    /// A node audit key certified for the pod `pod`.
    pub fn node_for_pod(
        &self,
        subject: &SpiffeId,
        pod: &PodUid,
        not_before: UnixMillis,
        not_after: UnixMillis,
    ) -> Node {
        self.certify(subject, Some(pod.clone()), not_before, not_after)
    }

    fn certify(
        &self,
        subject: &SpiffeId,
        pod_uid: Option<PodUid>,
        not_before: UnixMillis,
        not_after: UnixMillis,
    ) -> Node {
        let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
        let chain = issue_node_certificate(
            &self.enrolment_key,
            &self.enrolment_cert,
            NodeCertificateRequest {
                key: key.public_key(),
                subject: subject.clone(),
                pod_uid,
                issued_at: not_before,
                not_before,
                not_after,
            },
        )
        .unwrap();
        Node { key, chain }
    }

    pub fn signer(&self, node: &Node) -> NodeSigner {
        let key: Arc<dyn Signer> = node.key.clone();
        NodeSigner::new(
            key,
            KeyCustody::Hardware,
            node.chain.clone(),
            &self.roots,
            NOW,
        )
        .unwrap()
    }

    pub fn signer_at(&self, node: &Node, at: UnixMillis) -> NodeSigner {
        let key: Arc<dyn Signer> = node.key.clone();
        NodeSigner::new(
            key,
            KeyCustody::Hardware,
            node.chain.clone(),
            &self.roots,
            at,
        )
        .unwrap()
    }
}

// ---- Scripted replicas ----------------------------------------------------------

/// What a scripted replica does with the next record it is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Ack,
    Refuse,
    Silent,
}

/// Something that happened, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Replica `replica` acknowledged the record with `digest`.
    Acked {
        replica: usize,
        digest: Sha256Digest,
    },
    /// The test sent the payload to the backend.
    PayloadSent(Vec<u8>),
}

pub struct Replicas {
    identities: Vec<SpiffeId>,
    modes: Mutex<Vec<Mode>>,
    /// Records each replica holds, by digest: a replica holds a digest once.
    held: Mutex<Vec<BTreeMap<Sha256Digest, WalRecord>>>,
    pub timeline: Arc<Mutex<Vec<Event>>>,
    sent: Mutex<Vec<Sha256Digest>>,
}

impl Replicas {
    pub fn new(modes: Vec<Mode>) -> Arc<Self> {
        let count = modes.len();
        Arc::new(Self {
            identities: (0..count).map(replica_id).collect(),
            modes: Mutex::new(modes),
            held: Mutex::new(vec![BTreeMap::new(); count]),
            timeline: Arc::new(Mutex::new(Vec::new())),
            sent: Mutex::new(Vec::new()),
        })
    }

    pub fn set_all(&self, mode: Mode) {
        for slot in self.modes.lock().unwrap().iter_mut() {
            *slot = mode;
        }
    }

    pub fn set(&self, modes: &[Mode]) {
        self.modes.lock().unwrap().copy_from_slice(modes);
    }

    /// How many appends any replica was asked for.
    pub fn appends_attempted(&self) -> usize {
        self.sent.lock().unwrap().len()
    }

    /// Distinct records offered to any replica, including refused appends.
    pub fn attempted_digests(&self) -> BTreeSet<Sha256Digest> {
        self.sent.lock().unwrap().iter().copied().collect()
    }

    /// How many replicas hold `digest`.
    pub fn holders(&self, digest: &Sha256Digest) -> usize {
        self.held
            .lock()
            .unwrap()
            .iter()
            .filter(|held| held.contains_key(digest))
            .count()
    }

    /// Every record any replica holds, once, verified under `roots`.
    pub fn verified(&self, roots: &TrustRoots) -> Vec<VerifiedRecord> {
        let mut all: BTreeMap<Sha256Digest, WalRecord> = BTreeMap::new();
        for held in self.held.lock().unwrap().iter() {
            for (digest, record) in held {
                all.insert(*digest, record.clone());
            }
        }
        all.into_values()
            .map(|record| {
                let chain = record.chain().unwrap().clone();
                record.verify_with_chain(&chain, roots, NOW).unwrap()
            })
            .collect()
    }

    pub fn sorted(&self, roots: &TrustRoots) -> VerifiedRecords {
        sort(self.verified(roots))
    }

    /// What a replica's own store answers for each record the first replica
    /// acknowledged, in the order it acknowledged them.
    ///
    /// The scripted replicas hold whatever they are sent. A real store
    /// holds an operation to one instance of its writer, so this is the
    /// check that a record a recorder signed is one a replica keeps.
    pub async fn stored_by_a_real_replica(
        &self,
        roots: &TrustRoots,
    ) -> Vec<Result<Appended, StoreError>> {
        let acknowledged: Vec<WalRecord> = {
            let held = self.held.lock().unwrap();
            self.timeline
                .lock()
                .unwrap()
                .iter()
                .filter_map(|event| match event {
                    Event::Acked { replica: 0, digest } => held[0].get(digest).cloned(),
                    Event::Acked { .. } | Event::PayloadSent(_) => None,
                })
                .collect()
        };
        let dir = TempDir::new().unwrap();
        let (store, _) = WalStore::open(&dir.path().join("wal"), default_log_options()).unwrap();
        let mut answers = Vec::new();
        for record in acknowledged {
            let chain = record.chain().unwrap().clone();
            let verified = record.verify_with_chain(&chain, roots, NOW).unwrap();
            answers.push(store.append(&verified).await);
        }
        answers
    }

    pub fn client(self: &Arc<Self>, quorum: usize, deadline: Duration) -> WalClient {
        let specs: Vec<ReplicaSpec> = (0..self.identities.len()).map(spec).collect();
        WalClient::with_deadline(
            Replication::quorum(specs, quorum).unwrap(),
            self.clone(),
            deadline,
        )
    }
}

fn replica_id(n: usize) -> SpiffeId {
    spiffe("wal", &format!("replica-{n}"))
}

fn spec(n: usize) -> ReplicaSpec {
    ReplicaSpec {
        address: Address::new(
            "127.0.0.1",
            7000_u16.saturating_add(u16::try_from(n).unwrap()),
        )
        .unwrap(),
        identity: replica_id(n),
    }
}

impl Transport for Replicas {
    fn append<'a>(
        &'a self,
        replica: &'a ReplicaSpec,
        record: &'a WalRecord,
        _deadline: Instant,
    ) -> BoxFuture<'a, Result<ReplicaAck, TransportError>> {
        Box::pin(async move {
            self.sent.lock().unwrap().push(record.digest());
            let slot = self
                .identities
                .iter()
                .position(|id| *id == replica.identity)
                .unwrap();
            let mode = self.modes.lock().unwrap()[slot];
            match mode {
                Mode::Ack => {
                    let digest = record.digest();
                    self.held.lock().unwrap()[slot].insert(digest, record.clone());
                    self.timeline.lock().unwrap().push(Event::Acked {
                        replica: slot,
                        digest,
                    });
                    Ok(ReplicaAck {
                        replica: replica_id(slot),
                        digest,
                        position: 1,
                        access_version: 1,
                        access_digest: tatarus_core::Sha256Digest::from_bytes([9; 32]),
                    })
                }
                Mode::Refuse => Err(TransportError::Refused(
                    tatarus_core::Reason::RecordUnavailable,
                )),
                Mode::Silent => {
                    std::future::pending::<()>().await;
                    Err(TransportError::Deadline)
                }
            }
        })
    }
}

// ---- The recorder ---------------------------------------------------------------

pub const GENEROUS: Duration = Duration::from_secs(2);

pub struct Rig {
    pub pki: Pki,
    pub node: Node,
    pub replicas: Arc<Replicas>,
    pub recorder: DispatchRecorder,
    pub clock: Arc<ManualClock>,
}

pub fn rig_with(
    custody: KeyCustody,
    modes: Vec<Mode>,
    deadline: Duration,
    config: RecorderConfig,
) -> Rig {
    let pki = Pki::new(custody);
    let node = pki.node(&engine());
    let replicas = Replicas::new(modes);
    let clock = Arc::new(ManualClock::new(NOW));
    let recorder = DispatchRecorder::new(
        replicas.client(2, deadline),
        pki.signer(&node),
        clock.clone(),
        config,
    );
    Rig {
        pki,
        node,
        replicas,
        recorder,
        clock,
    }
}

/// Three replicas that acknowledge, a quorum of two, hardware custody.
pub fn rig() -> Rig {
    rig_with(
        KeyCustody::Hardware,
        vec![Mode::Ack; 3],
        GENEROUS,
        RecorderConfig::default(),
    )
}

// ---- Calls and forwards -----------------------------------------------------------

pub fn trace() -> TraceId {
    TraceId::parse(TRACE).unwrap()
}

pub fn txn() -> Txn {
    Txn::parse("del-123e4567-e89b-42d3-a456-426614174000").unwrap()
}

pub fn subject() -> Subject {
    Subject::parse("usr_0123456789abcdef").unwrap()
}

pub fn operation() -> OperationId {
    OperationId::parse("op-123e4567-e89b-42d3-a456-426614174001").unwrap()
}

/// A tool in every high-impact class that deletes things.
pub fn dangerous_tool() -> Target {
    Target {
        audience: Some(facts().target),
        kind: TargetKind::Tool,
        classes: ActionClasses::most_dangerous(),
        effect: Effect::Destructive,
    }
}

/// A read-only tool outside every high-impact class.
pub fn harmless_tool() -> Target {
    Target {
        audience: Some(facts().target),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        effect: Effect::ReadOnly,
    }
}

pub fn call(target: Target) -> Call<'static> {
    Call {
        trace_id: trace(),
        route: RouteId::parse("tools").unwrap(),
        caller: Some(Caller::Workload {
            id: SpiffeId::parse("spiffe://dev.example/ns/agents/sa/assistant").unwrap(),
            instance: None,
        }),
        token: Some(PresentedToken::new("delegation-token.for-tests")),
        target,
    }
}

fn fresh() -> Result<RevocationView, tatarus_pep::PortFailure> {
    Ok(RevocationView {
        listed: false,
        freshness: Freshness::Fresh,
        tree_predates_heartbeat: true,
    })
}

fn echo(tag: CallTag) -> EchoedTag {
    EchoedTag::from_wire(tag.wire())
}

/// A forward for `target`, through every gate, optionally watched by `sink`.
pub fn forward(call: &Call<'_>, target: Target, sink: Option<OrphanSink>) -> Forward {
    forward_with_op(call, target, operation(), sink)
}

/// A forward for `target` under an explicit `op_id`.
pub fn forward_with_op(
    call: &Call<'_>,
    target: Target,
    op_id: OperationId,
    sink: Option<OrphanSink>,
) -> Forward {
    let reserved = authenticate(call)
        .unwrap()
        .token(Some(Ok(TokenAnswer::Valid(TokenFacts::new(
            txn(),
            subject(),
        )))))
        .unwrap()
        .revocation(fresh())
        .unwrap()
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap();
    let reserved = match sink {
        Some(sink) => reserved.watched(sink),
        None => reserved,
    };
    let admitted = reserved.route_rules(Ok(RouteRules::Pass)).unwrap();
    let reply = Ok(EngineReply {
        tag: echo(admitted.tag()),
        answer: EngineAnswer::Allow(Allowed {
            request_digest: tatarus_crypto::sha256(PAYLOAD),
            policy_version: facts().policy_bundle_versions.digest().unwrap(),
            registry_version: facts().registry_version,
            operation: op_id,
            target,
            payload: PAYLOAD.to_vec(),
        }),
    });
    match admitted.engine(reply) {
        Ruling::Allow(cleared) => cleared.revocation(fresh()).unwrap(),
        other @ (Ruling::Refuse(_) | Ruling::Pause(_)) => panic!("not allowed: {other:?}"),
    }
}

pub fn digest(n: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([n; 32])
}

/// The Engine's facts for the call, with a deadline one minute out.
pub fn facts() -> IntentFacts {
    let platform = Namespace::parse("platform").unwrap();
    IntentFacts {
        txn: txn(),
        sub: subject(),
        actor: spiffe("agents", "assistant"),
        backend: BackendName::parse("payments").unwrap(),
        tool: ToolName::parse("pay.create").unwrap(),
        target: ResourceUri::parse("https://payments.example/v1/pay").unwrap(),
        idempotency_key_digest: Some(digest(9)),
        tool_pin: digest(50),
        registry_version: 3,
        task_grant: None,
        policy_bundle_versions: BundleVersions::new(std::iter::once((platform, 4)).collect())
            .unwrap(),
        revocation_seq: 12,
        call_deadline: NOW.plus(Duration::from_secs(60)),
        approval_h: Some(digest(200)),
    }
}

/// A low-impact call without independently issued authority.
pub fn unapproved() -> IntentFacts {
    IntentFacts {
        approval_h: None,
        ..facts()
    }
}

/// A sink that keeps what it is told.
pub fn sink() -> (OrphanSink, Arc<Mutex<Vec<tatarus_pep::Orphan>>>) {
    let told = Arc::new(Mutex::new(Vec::new()));
    let sink: OrphanSink = {
        let told = Arc::clone(&told);
        Arc::new(move |orphan| {
            told.lock().unwrap().push(orphan);
            Ok(())
        })
    };
    (sink, told)
}
