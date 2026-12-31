//! Scaffolding: a certificate authority for node audit keys and scripted WAL
//! replicas that keep what they acknowledge and log when. It is the
//! authority and the replicas of `tatarus-dispatch-record`'s and
//! `tatarus-extproc`'s tests, copied; `envoy` adds the server, a scripted
//! gateway and a gRPC client that stands in for Envoy.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

pub mod deployment;
pub mod envoy;
pub mod floor_cases;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_core::{KeyCustody, PodUid, Sha256Digest, SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
    SignatureAlgorithm, Signer, SigningKey, SoftwareKeyStore,
};
use tatarus_net::Address;
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, TrustRoot, TrustRoots,
    TrustRootsDocument, WorkingKeyClass, issue_key_certificate, issue_node_certificate,
};
use tatarus_wal::client::{BoxFuture, ReplicaSpec};
use tatarus_wal::reconcile::VerifiedRecords;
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
    now: UnixMillis,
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
        Self::new_at(custody, NOW)
    }

    pub fn new_at(custody: KeyCustody, now: UnixMillis) -> Self {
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
            not_before: now.minus(day),
            not_after: now.plus(day.saturating_mul(100)),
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
                issued_at: now.minus(HOUR.saturating_mul(2)),
                not_before: now.minus(HOUR.saturating_mul(2)),
                not_after: now.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        Self {
            _dir: dir,
            now,
            roots,
            enrolment_key,
            enrolment_cert,
        }
    }

    pub fn node(&self, subject: &SpiffeId) -> Node {
        self.node_with_window(
            subject,
            self.now.minus(HOUR),
            self.now.plus(HOUR.saturating_mul(9)),
        )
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

    /// A chain that certifies `key`, a key held elsewhere, as the audit key
    /// of `subject`.
    pub fn chain_for(&self, subject: &SpiffeId, key: PublicKey) -> NodeChain {
        self.chain_for_pod(subject, None, key)
    }

    /// A chain that certifies `key` as the audit key of `subject` in `pod`,
    /// or in no pod in particular.
    pub fn chain_for_pod(
        &self,
        subject: &SpiffeId,
        pod: Option<&PodUid>,
        key: PublicKey,
    ) -> NodeChain {
        issue_node_certificate(
            &self.enrolment_key,
            &self.enrolment_cert,
            NodeCertificateRequest {
                key,
                subject: subject.clone(),
                pod_uid: pod.cloned(),
                issued_at: self.now.minus(HOUR),
                not_before: self.now.minus(HOUR),
                not_after: self.now.plus(HOUR.saturating_mul(9)),
            },
        )
        .unwrap()
    }

    pub fn signer(&self, node: &Node) -> NodeSigner {
        let key: Arc<dyn Signer> = node.key.clone();
        NodeSigner::new(
            key,
            KeyCustody::Hardware,
            node.chain.clone(),
            &self.roots,
            self.now,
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
    /// Acknowledges after this long.
    Slow(Duration),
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
    now: UnixMillis,
    identities: Vec<SpiffeId>,
    modes: Mutex<Vec<Mode>>,
    /// Records each replica holds, by digest: a replica holds a digest once.
    held: Mutex<Vec<BTreeMap<Sha256Digest, WalRecord>>>,
    pub timeline: Arc<Mutex<Vec<Event>>>,
    sent: Mutex<usize>,
    disk: std::sync::OnceLock<DiskReplicas>,
    refused_kind: std::sync::OnceLock<StatementKind>,
    refused_outcomes: Mutex<Vec<BTreeSet<Sha256Digest>>>,
}

// The exchange pilot uses the real store and its sync-before-acknowledge
// rule. Transport failure injection stays outside the persistence boundary.
pub(super) struct DiskReplicas {
    now: UnixMillis,
    roots: Arc<TrustRoots>,
    stores: Vec<Arc<tokio::sync::Mutex<Option<WalStore>>>>,
    dir: TempDir,
}

impl DiskReplicas {
    fn open(dir: &TempDir, slot: usize) -> Result<WalStore, StoreError> {
        let (store, report) =
            WalStore::open(&dir.path().join(slot.to_string()), default_log_options())?;
        assert_eq!(report.repeated_entries, 0);
        assert_eq!(report.conflicting_entries, 0);
        Ok(store)
    }

    pub(super) async fn reopen(dir: &TempDir, slot: usize) -> WalStore {
        // A surviving file description (including one briefly inherited by a
        // concurrently starting child before exec) still owns the writer lock.
        // Reopen only after the kernel releases it. All other errors are final.
        tokio::time::timeout(envoy::GENEROUS, async {
            loop {
                match Self::open(dir, slot) {
                    Err(StoreError::Log(tatarus_wal::LogError::InUse)) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    result => return result.unwrap(),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("replica {slot} still holds its writer lock after shutdown"))
    }

    async fn append(&self, slot: usize, verified: VerifiedRecord) -> u64 {
        let guard = self.stores[slot].clone().lock_owned().await;
        // WalStore completes an in-flight append even after cancellation.
        // Keep the slot guard until that work finishes, including when the
        // quorum client stops waiting for this replica.
        tokio::spawn(async move {
            guard
                .as_ref()
                .unwrap()
                .append(&verified)
                .await
                .unwrap()
                .position
        })
        .await
        .unwrap()
    }
    fn verify(&self, record: &WalRecord) -> VerifiedRecord {
        let verified = record
            .verify_with_chain(record.chain().unwrap(), &self.roots, self.now)
            .unwrap();
        assert!(writers().may_write(verified.subject(), verified.statement()));
        verified
    }
}

impl Replicas {
    pub fn persist(&self, roots: &Arc<TrustRoots>) {
        self.disk.get_or_init(|| {
            assert_eq!(self.appends_attempted(), 0);
            let dir = TempDir::new().unwrap();
            let stores = (0..self.identities.len())
                .map(|i| {
                    Arc::new(tokio::sync::Mutex::new(Some(
                        DiskReplicas::open(&dir, i).unwrap(),
                    )))
                })
                .collect();
            DiskReplicas {
                now: self.now,
                roots: roots.clone(),
                stores,
                dir,
            }
        });
    }

    pub fn refuse_mints(&self) {
        self.refused_kind.set(StatementKind::MintRecord).unwrap();
    }

    pub fn refuse_intents(&self) {
        self.refused_kind
            .set(StatementKind::DispatchIntent)
            .unwrap();
    }

    /// Close each writer before reconstructing its index. Read from the
    /// reopened logs only, without consulting the transport's in-memory map.
    pub async fn recovered(&self) -> Vec<VerifiedRecords> {
        let disk = self.disk.get().unwrap();
        let mut recovered = Vec::new();
        for (slot, mutex) in disk.stores.iter().enumerate() {
            let mut guard = mutex.lock().await;
            drop(guard.take());
            let store = DiskReplicas::reopen(&disk.dir, slot).await;
            let mut records = Vec::new();
            for position in 1..=store.last_position() {
                let stored = store.get(position).await.unwrap().unwrap();
                records.push(disk.verify(&stored.record));
            }
            recovered.push(sort(records));
            *guard = Some(store);
        }
        recovered
    }

    pub fn new(modes: Vec<Mode>) -> Arc<Self> {
        Self::new_at(modes, NOW)
    }

    pub fn new_at(modes: Vec<Mode>, now: UnixMillis) -> Arc<Self> {
        let count = modes.len();
        Arc::new(Self {
            now,
            identities: (0..count).map(replica_id).collect(),
            modes: Mutex::new(modes),
            held: Mutex::new(vec![BTreeMap::new(); count]),
            timeline: Arc::new(Mutex::new(Vec::new())),
            sent: Mutex::new(0),
            disk: std::sync::OnceLock::new(),
            refused_kind: std::sync::OnceLock::new(),
            refused_outcomes: Mutex::new(vec![BTreeSet::new(); count]),
        })
    }

    // The client returns at quorum and detaches the remaining replica calls.
    // Wait for every healthy disk to acknowledge before changing the fixture's
    // failure mode or releasing the stores for a restart.
    async fn wait_for_disk_acks(&self) {
        assert!(
            envoy::eventually(|| {
                let held = self.held.lock().unwrap();
                held.first().is_some_and(|first| {
                    !first.is_empty() && held.iter().all(|slot| slot.keys().eq(first.keys()))
                })
            })
            .await,
            "a healthy disk replica did not finish its append"
        );
    }

    pub async fn begin_disk_outage(&self) -> usize {
        self.wait_for_disk_acks().await;
        self.set_all(Mode::Refuse);
        self.appends_attempted()
    }

    pub async fn end_disk_outage_after_one_request(&self, before: usize) {
        // Every replica must have sampled Refuse before a late task can see Ack.
        let expected = before.saturating_add(self.identities.len());
        assert!(envoy::eventually(|| self.appends_attempted() == expected).await);
        self.set_all(Mode::Ack);
    }

    /// Check each acknowledged digest on its own replica and on a quorum
    /// after reopening the signed logs. Stop all writers before this call.
    pub async fn verify_recovery(&self, quorum: usize) {
        self.wait_for_disk_acks().await;
        let recovered = self.recovered().await;
        let indexes: Vec<_> = recovered
            .iter()
            .map(|records| {
                records
                    .intents
                    .iter()
                    .map(|r| r.digest())
                    .chain(records.task_grants.iter().map(|r| r.digest()))
                    .chain(records.approval_uses.iter().map(|r| r.digest()))
                    .chain(records.mints.iter().map(|r| r.digest()))
                    .chain(records.outcomes.iter().map(|r| r.digest()))
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .collect();
        let held = self.held.lock().unwrap();
        assert_eq!(indexes.len(), held.len());
        for (slot, records) in held.iter().enumerate() {
            for digest in records.keys() {
                assert!(indexes[slot].contains(digest));
                assert!(indexes.iter().filter(|s| s.contains(digest)).count() >= quorum);
            }
        }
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
        *self.sent.lock().unwrap()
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

    /// Wait until each unavailable replica has seen the signed outcome.
    /// Repeated attempts must carry the same digest on every replica.
    pub async fn refused_outcome(&self) -> Sha256Digest {
        assert!(
            envoy::eventually(|| {
                self.refused_outcomes
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|seen| !seen.is_empty())
            })
            .await
        );
        let seen = self.refused_outcomes.lock().unwrap();
        let mut digests = seen.iter().flatten();
        let first = *digests.next().unwrap();
        assert!(digests.all(|digest| *digest == first));
        first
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
                record.verify_with_chain(&chain, roots, self.now).unwrap()
            })
            .collect()
    }

    /// A test feed of the exact records acknowledged by a majority.
    pub fn quorum_page(&self, after: u64) -> tatarus_wal::wire::ReadResponse {
        use tatarus_wal::wire::{ReadResponse, WireRecord};
        let held = self.held.lock().unwrap();
        let mut counts = BTreeMap::new();
        let mut records = Vec::new();
        let mut position = 0u64;
        for event in self.timeline.lock().unwrap().iter() {
            if let Event::Acked { replica, digest } = event {
                let count = counts
                    .entry(*digest)
                    .or_insert_with(std::collections::BTreeSet::new);
                if !count.insert(*replica) || count.len() != (held.len() / 2).saturating_add(1) {
                    continue;
                }
                position = position.saturating_add(1);
                if position > after {
                    let record = &held[*replica][digest];
                    records.push(WireRecord {
                        position,
                        envelope: record.envelope().clone(),
                        node_chain: record.chain().unwrap().as_ref().clone(),
                    });
                }
            }
        }
        ReadResponse {
            records,
            next_after: position,
            last_position: position,
        }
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
            let verified = record.verify_with_chain(&chain, roots, self.now).unwrap();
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
            let slot = self
                .identities
                .iter()
                .position(|id| *id == replica.identity)
                .unwrap();
            let mode = self.modes.lock().unwrap()[slot];
            {
                let mut sent = self.sent.lock().unwrap();
                *sent = sent.saturating_add(1);
            }
            if let Mode::Slow(delay) = mode {
                tokio::time::sleep(delay).await;
            }
            match mode {
                Mode::Ack | Mode::Slow(_) => {
                    if self.refused_kind.get() == Some(&record.kind()) {
                        return Err(TransportError::Refused(
                            tatarus_core::Reason::RecordUnavailable,
                        ));
                    }
                    let position = if let Some(disk) = self.disk.get() {
                        disk.append(slot, disk.verify(record)).await
                    } else {
                        1
                    };
                    let digest = record.digest();
                    self.held.lock().unwrap()[slot].insert(digest, record.clone());
                    self.timeline.lock().unwrap().push(Event::Acked {
                        replica: slot,
                        digest,
                    });
                    Ok(ReplicaAck {
                        replica: replica_id(slot),
                        digest,
                        position,
                        access_version: 1,
                        access_digest: tatarus_core::Sha256Digest::from_bytes([9; 32]),
                    })
                }
                Mode::Refuse => {
                    if record.kind() == StatementKind::DispatchOutcome {
                        self.refused_outcomes.lock().unwrap()[slot].insert(record.digest());
                    }
                    Err(TransportError::Refused(
                        tatarus_core::Reason::RecordUnavailable,
                    ))
                }
                Mode::Silent => {
                    std::future::pending::<()>().await;
                    Err(TransportError::Deadline)
                }
            }
        })
    }
}
