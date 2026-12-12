//! What a spool needs around it, made for a test: an Audit Ledger in the same
//! process behind the [`LedgerLink`] trait, with its trust roots, key manager
//! and enrolment, a node with an enrolled audit key, a clock that moves only
//! when told to, and a collector for the spool's alerts.
//!
//! The link can be taken down and brought back, made to drop a batch half
//! way, or told to refuse everything, so that the tests can show what the
//! spool does when the ledger is unreachable, when a delivery is cut off, and
//! when the ledger says no.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use tatarus_audit_ledger::{
    AuditLedger, EnrolledNodeAuditKey, LedgerError, NodeInstanceId, ReceiptBody, ReceiptDecision,
    VerifiedSvidAttestation, enrol_node_audit_key, sign_enrolment_request,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, Clock, EnforcementMode, KeyCustody, KeyId, ManualClock, PodUid, SpiffeId, Subject,
    ToolName, TraceId, TrustDomain, Txn, UnixMillis,
};
use tatarus_crypto::aead::SealingKey;
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::sig::SignError;
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
    SignatureAlgorithm, Signer, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_receipt_spool::{
    LedgerLink, LinkError, NoObserver, Position, Spool, SpoolAlert, SpoolConfig, SpoolObserver,
    Spooled,
};
use tatarus_trust::{
    CertificateRequest, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument,
    WorkingKeyClass, issue_key_certificate,
};
use tempfile::TempDir;

/// When every test starts.
pub(crate) const T0: UnixMillis = UnixMillis(1_800_000_000_000);
pub(crate) const DOMAIN: &str = "prod.tatarus.internal";
/// How long a test waits for the spool's threads before it gives up.
pub(crate) const PATIENCE: Duration = Duration::from_secs(20);

pub(crate) fn spiffe(sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/{sa}")).unwrap()
}

pub(crate) fn pod_uid() -> PodUid {
    PodUid::parse("pod-00000000-0000-4000-8000-000000000001").unwrap()
}

/// The sealing key a node keeps for its spool.
pub(crate) fn spool_key(byte: u8) -> SealingKey {
    SealingKey::new(&Secret::new(&[byte; 32])).unwrap()
}

/// A key manager with hardware custody, as the ledger's tests have it.
pub(crate) struct HsmKeyManager {
    _dir: TempDir,
    inner: SoftwareKeyStore,
    pub(crate) policy: AccessPolicy,
}

impl HsmKeyManager {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let policy = AccessPolicy {
            issuer: spiffe("token-service"),
            revocation: spiffe("revocation"),
            freshness: spiffe("freshness"),
            enrolment: spiffe("enrolment"),
            ledger_checkpoint: spiffe("audit-ledger"),
            agent_card: spiffe("registry"),
            argument_hash: spiffe("gateway-hash"),
            session_seal: spiffe("gateway-session"),
            approval_code: spiffe("approval-verifier"),
            subject_map: spiffe("token-service"),
        };
        let inner = SoftwareKeyStore::create(&dir.path().join("km"), policy.clone()).unwrap();
        Self {
            _dir: dir,
            inner,
            policy,
        }
    }
}

impl KeyManager for HsmKeyManager {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Hardware
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        self.inner.root_public_key(class)
    }

    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        self.inner.sign_with_root(class, caller, message)
    }

    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        self.inner.derive(master, caller, info)
    }
}

/// The trust domain: roots, the enrolment signer and its certificate.
pub(crate) struct World {
    pub(crate) km: HsmKeyManager,
    pub(crate) roots: TrustRoots,
    enrolment_signing_key: SigningKey,
    enrolment_cert: Envelope,
    pub(crate) ledger_id: SpiffeId,
}

impl World {
    fn new() -> Self {
        let km = HsmKeyManager::new();
        let days_100 = Duration::from_secs(100 * 24 * 60 * 60);
        let root_entries: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: km.root_public_key(class).unwrap(),
                not_before: T0,
                not_after: T0.plus(days_100),
            })
            .collect();
        let doc = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            custody: KeyCustody::Hardware,
            roots: root_entries,
            signers: Vec::new(),
        };
        let bytes = canonical_bytes_of(&doc).unwrap();
        let roots = TrustRoots::load(&bytes, &sha256(&bytes)).unwrap();

        let enrolment_signing_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_caller = km.policy.enrolment.clone();
        let enrolment_cert = issue_key_certificate(
            &km,
            RootKeyClass::Enrolment,
            &enrolment_caller,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_signing_key.public_key(),
                subject: enrolment_caller.clone(),
                pod_uid: None,
                issued_at: T0,
                not_before: T0,
                not_after: T0.plus(Duration::from_secs(12 * 60 * 60)),
            },
        )
        .unwrap();
        let ledger_id = km.policy.ledger_checkpoint.clone();
        Self {
            km,
            roots,
            enrolment_signing_key,
            enrolment_cert,
            ledger_id,
        }
    }

    /// Enrols a fresh Ed25519 audit key for the replica `(sa_name, pod)` at
    /// `at`, valid for seven days.
    pub(crate) fn enrol(
        &self,
        sa_name: &str,
        pod: Option<PodUid>,
        at: UnixMillis,
    ) -> (SigningKey, EnrolledNodeAuditKey) {
        let node_id = spiffe(sa_name);
        let svid_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let audit_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let req = sign_enrolment_request(
            node_id.clone(),
            pod.clone(),
            &svid_key,
            &audit_key,
            at,
            at.plus(Duration::from_secs(7 * 24 * 60 * 60)),
        )
        .unwrap();
        let svid = VerifiedSvidAttestation {
            spiffe_id: node_id,
            svid_public_key: svid_key.public_key(),
            svid_not_before: at,
            svid_not_after: at.plus(Duration::from_secs(60 * 60)),
            pod_uid: pod,
        };
        let enrolled = enrol_node_audit_key(
            &req,
            Some(&svid),
            &self.enrolment_signing_key,
            &self.enrolment_cert,
            &self.roots,
            at,
        )
        .unwrap();
        (audit_key, enrolled)
    }
}

/// The ledger, its trust domain and the faults a test can inject, shared by
/// the test and the links it hands to spools.
pub(crate) struct Ledger {
    pub(crate) world: World,
    pub(crate) ledger: Mutex<AuditLedger>,
    pub(crate) clock: Arc<ManualClock>,
    /// The ledger cannot be reached.
    down: AtomicBool,
    /// Refuse every entry with this reason.
    refuse: Mutex<Option<String>>,
    /// Take this many more entries, then report the ledger unreachable once.
    cut_after: AtomicU64,
    /// Calls to each method of the link.
    pub(crate) positions: AtomicU64,
    pub(crate) deliveries: AtomicU64,
    pub(crate) closes: AtomicU64,
}

impl Ledger {
    /// A ledger at `T0` with nothing enrolled.
    pub(crate) fn new() -> Arc<Self> {
        let world = World::new();
        let ledger = AuditLedger::new(world.ledger_id.clone());
        Arc::new(Self {
            world,
            ledger: Mutex::new(ledger),
            clock: Arc::new(ManualClock::new(T0)),
            down: AtomicBool::new(false),
            refuse: Mutex::new(None),
            cut_after: AtomicU64::new(u64::MAX),
            positions: AtomicU64::new(0),
            deliveries: AtomicU64::new(0),
            closes: AtomicU64::new(0),
        })
    }

    pub(crate) fn now(&self) -> UnixMillis {
        self.clock.now()
    }

    /// Enrols a new audit key for the replica and registers it with the
    /// ledger, as a first enrolment or as a rotation.
    pub(crate) fn enrol(&self, sa_name: &str, pod: Option<PodUid>, at: UnixMillis) -> SigningKey {
        let (audit_key, enrolled) = self.world.enrol(sa_name, pod, at);
        self.ledger
            .lock()
            .unwrap()
            .register_node_chain(enrolled.chain, &self.world.roots, at)
            .unwrap();
        audit_key
    }

    pub(crate) fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    pub(crate) fn refuse_with(&self, reason: Option<&str>) {
        *self.refuse.lock().unwrap() = reason.map(str::to_owned);
    }

    /// The next delivery takes `entries` entries and then fails as if the
    /// ledger had gone away.
    pub(crate) fn cut_next_delivery_after(&self, entries: u64) {
        self.cut_after.store(entries, Ordering::SeqCst);
    }

    /// A link for `stream`.
    pub(crate) fn link(self: &Arc<Self>, stream: &NodeInstanceId) -> Box<dyn LedgerLink> {
        Box::new(Link {
            ledger: Arc::clone(self),
            stream: stream.clone(),
        })
    }

    pub(crate) fn chain_len(&self, stream: &NodeInstanceId) -> u64 {
        self.ledger.lock().unwrap().chain_len_for_instance(stream)
    }

    pub(crate) fn checkpoints(&self, stream: &NodeInstanceId) -> u64 {
        let ledger = self.ledger.lock().unwrap();
        let stored = ledger.checkpoints_for_instance(stream).len();
        let quarantined = ledger.quarantined_checkpoints_for_instance(stream).len();
        u64::try_from(stored.saturating_add(quarantined)).unwrap()
    }

    pub(crate) fn open_gaps(&self, stream: &NodeInstanceId) -> usize {
        self.ledger
            .lock()
            .unwrap()
            .gaps_for_instance(stream)
            .iter()
            .filter(|gap| matches!(gap.status, tatarus_audit_ledger::GapStatus::Open))
            .count()
    }

    /// The ledger notices that the node's connection ended without a flush.
    pub(crate) fn mark_disconnected(&self, stream: &NodeInstanceId) {
        let now = self.now();
        self.ledger
            .lock()
            .unwrap()
            .mark_unflushed_disconnect_instance(stream, now)
            .unwrap();
    }

    fn position_of(&self, stream: &NodeInstanceId) -> Position {
        Position {
            receipts: self.chain_len(stream),
            checkpoints: self.checkpoints(stream),
        }
    }

    fn take(&self, stream: &NodeInstanceId, entry: &Spooled) -> Result<(), LedgerError> {
        let now = self.now();
        let roots = &self.world.roots;
        let mut ledger = self.ledger.lock().unwrap();
        match entry {
            Spooled::Receipt(receipt) => match ledger.append_receipt(receipt, roots, now) {
                Ok(_) => Ok(()),
                // The ledger recorded a gap after the node went away without a
                // flush: the receipt closes it, as a receipt read from the
                // spool would (`OBS-067`).
                Err(LedgerError::OpenGapBlocksLiveAppend(_)) => ledger
                    .recover_spool_gap_instance(stream, std::slice::from_ref(receipt), roots, now)
                    .map(|_| ()),
                Err(error) => Err(error),
            },
            Spooled::Checkpoint(checkpoint) => ledger
                .submit_checkpoint(checkpoint, roots, &self.world.km, now)
                .map(|_| ()),
        }
    }
}

struct Link {
    ledger: Arc<Ledger>,
    stream: NodeInstanceId,
}

impl LedgerLink for Link {
    fn position(&mut self) -> Result<Position, LinkError> {
        self.ledger.positions.fetch_add(1, Ordering::SeqCst);
        if self.ledger.down.load(Ordering::SeqCst) {
            return Err(LinkError::Unavailable);
        }
        Ok(self.ledger.position_of(&self.stream))
    }

    fn deliver(&mut self, entries: &[Spooled]) -> Result<(), LinkError> {
        self.ledger.deliveries.fetch_add(1, Ordering::SeqCst);
        if self.ledger.down.load(Ordering::SeqCst) {
            return Err(LinkError::Unavailable);
        }
        if let Some(reason) = self.ledger.refuse.lock().unwrap().clone() {
            return Err(LinkError::Refused(reason));
        }
        for entry in entries {
            let left = self.ledger.cut_after.load(Ordering::SeqCst);
            if left == 0 {
                self.ledger.cut_after.store(u64::MAX, Ordering::SeqCst);
                return Err(LinkError::Unavailable);
            }
            if left != u64::MAX {
                self.ledger
                    .cut_after
                    .store(left.saturating_sub(1), Ordering::SeqCst);
            }
            self.ledger
                .take(&self.stream, entry)
                .map_err(|error| LinkError::Refused(error.to_string()))?;
        }
        Ok(())
    }

    fn close_flushed(&mut self) -> Result<(), LinkError> {
        self.ledger.closes.fetch_add(1, Ordering::SeqCst);
        if self.ledger.down.load(Ordering::SeqCst) {
            return Err(LinkError::Unavailable);
        }
        self.ledger
            .ledger
            .lock()
            .unwrap()
            .close_stream_flushed_instance(&self.stream)
            .map_err(|error| LinkError::Refused(error.to_string()))
    }
}

/// Collects every alert.
#[derive(Debug, Default)]
pub(crate) struct Alerts(Mutex<Vec<SpoolAlert>>);

impl Alerts {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn all(&self) -> Vec<SpoolAlert> {
        self.0.lock().unwrap().clone()
    }

    pub(crate) fn count(&self, matches: impl Fn(&SpoolAlert) -> bool) -> usize {
        self.0.lock().unwrap().iter().filter(|a| matches(a)).count()
    }
}

impl SpoolObserver for Alerts {
    fn alert(&self, alert: &SpoolAlert) {
        self.0.lock().unwrap().push(alert.clone());
    }
}

/// What a held signer does when its hold is released.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnRelease {
    /// Sign.
    Sign,
    /// Answer that signing failed.
    Fail,
    /// Panic, as a signer the node supplies may.
    Panic,
}

/// A signer that can be held: every signature waits until it is released.
/// Stands in for a slow disk, since the writer signs and writes in one go.
/// It can also be made to fail, or to panic, once it is released.
pub(crate) struct HeldSigner {
    inner: SigningKey,
    held: Mutex<bool>,
    on_release: Mutex<OnRelease>,
    released: Condvar,
}

impl HeldSigner {
    pub(crate) fn new(inner: SigningKey) -> Arc<Self> {
        Arc::new(Self {
            inner,
            held: Mutex::new(false),
            on_release: Mutex::new(OnRelease::Sign),
            released: Condvar::new(),
        })
    }

    pub(crate) fn hold(&self, hold: bool) {
        *self.held.lock().unwrap() = hold;
        self.released.notify_all();
    }

    /// What the held signatures do when the hold ends.
    pub(crate) fn on_release(&self, what: OnRelease) {
        *self.on_release.lock().unwrap() = what;
    }
}

impl Signer for HeldSigner {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }

    fn key_id(&self) -> KeyId {
        self.inner.key_id()
    }

    fn public_key(&self) -> PublicKey {
        self.inner.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let held = self.held.lock().unwrap();
        drop(self.released.wait_while(held, |held| *held).unwrap());
        let what = *self.on_release.lock().unwrap();
        match what {
            OnRelease::Sign => self.inner.sign(message),
            OnRelease::Fail => Err(SignError::Failed),
            OnRelease::Panic => panic!("the signer panics on purpose"),
        }
    }
}

/// A node replica with its spool directory and its enrolled audit key.
pub(crate) struct Node {
    pub(crate) ledger: Arc<Ledger>,
    pub(crate) stream: NodeInstanceId,
    pub(crate) sa_name: String,
    pub(crate) audit_key: Arc<dyn Signer>,
    pub(crate) directory: PathBuf,
    _tmp: TempDir,
}

impl Node {
    /// Enrols the replica `gateway#pod` at the ledger's current time and
    /// prepares an empty spool directory under a temporary directory.
    pub(crate) fn new(ledger: &Arc<Ledger>) -> Self {
        Self::named(ledger, "gateway", Some(pod_uid()))
    }

    pub(crate) fn named(ledger: &Arc<Ledger>, sa_name: &str, pod: Option<PodUid>) -> Self {
        let audit_key = ledger.enrol(sa_name, pod.clone(), ledger.now());
        let tmp = TempDir::new().unwrap();
        Self {
            ledger: Arc::clone(ledger),
            stream: NodeInstanceId::new(spiffe(sa_name), pod),
            sa_name: sa_name.to_owned(),
            audit_key: Arc::new(audit_key),
            directory: tmp.path().join("spool"),
            _tmp: tmp,
        }
    }

    /// The node restarts with a new audit key, enrolled and registered as a
    /// rotation at the ledger's current time.
    pub(crate) fn rotate_key(&mut self) {
        let audit_key = self.ledger.enrol(
            &self.sa_name,
            self.stream.pod_uid.clone(),
            self.ledger.now(),
        );
        self.audit_key = Arc::new(audit_key);
    }

    pub(crate) fn config(&self, capacity: u64) -> SpoolConfig {
        SpoolConfig::new(self.directory.clone(), self.stream.clone(), capacity)
    }

    /// Opens the spool with the ledger's link, this node's audit key, the
    /// sealing key `spool_key(1)` and no observer.
    pub(crate) fn open(&self, capacity: u64) -> Spool {
        self.open_with(self.config(capacity), spool_key(1), Arc::new(NoObserver))
    }

    pub(crate) fn open_observed(&self, capacity: u64, observer: Arc<Alerts>) -> Spool {
        self.open_with(self.config(capacity), spool_key(1), observer)
    }

    pub(crate) fn open_with(
        &self,
        config: SpoolConfig,
        key: SealingKey,
        observer: Arc<dyn SpoolObserver>,
    ) -> Spool {
        self.try_open_with(config, key, Arc::clone(&self.audit_key), observer)
            .unwrap()
    }

    pub(crate) fn try_open_with(
        &self,
        config: SpoolConfig,
        key: SealingKey,
        signer: Arc<dyn Signer>,
        observer: Arc<dyn SpoolObserver>,
    ) -> Result<Spool, tatarus_receipt_spool::SpoolError> {
        Spool::open(
            config,
            key,
            signer,
            Arc::clone(&self.ledger.clock) as Arc<dyn tatarus_core::Clock>,
            self.ledger.link(&self.stream),
            observer,
        )
    }

    /// A receipt of this replica, dated now. `seq` is only a seed for the
    /// fields that must differ between receipts: the spool numbers them.
    pub(crate) fn receipt(&self, seed: u64) -> ReceiptBody {
        self.receipt_at(seed, self.ledger.now())
    }

    pub(crate) fn receipt_at(&self, seed: u64, timestamp: UnixMillis) -> ReceiptBody {
        receipt_body(&self.stream, seed, timestamp)
    }

    /// The segment files in the spool directory, oldest first.
    pub(crate) fn segments(&self) -> Vec<PathBuf> {
        segments_in(&self.directory)
    }
}

pub(crate) fn segments_in(directory: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "spool"))
        .collect();
    files.sort();
    files
}

/// A receipt body for `stream`. The spool sets `seq`; `seed` makes the
/// trace id and argument hash differ.
pub(crate) fn receipt_body(
    stream: &NodeInstanceId,
    seed: u64,
    timestamp: UnixMillis,
) -> ReceiptBody {
    ReceiptBody {
        schema: "nexus-symbiote/runtime-receipt/v1".to_owned(),
        node_id: stream.node_id.clone(),
        pod_uid: stream.pod_uid.clone(),
        seq: 0,
        timestamp,
        trace_id: TraceId::parse(&format!("01{:030x}", seed.max(1))).unwrap(),
        txn: Txn::from_random([0x11; 16]),
        sub: Subject::parse("usr_0123456789abcdef").unwrap(),
        actor: spiffe("refund-agent"),
        mode: EnforcementMode::Gateway,
        lower_assurance: false,
        backend: Some(BackendName::parse("payments-mcp").unwrap()),
        tool: Some(ToolName::parse("issue_refund").unwrap()),
        tool_pin: Some(sha256(b"pinned-tool-def")),
        arguments_keyed_hash: sha256(format!("keyed-arg-hmac-{seed}").as_bytes()),
        policy_bundle_version: 5,
        deciding_rule: None,
        decision: ReceiptDecision::Allow,
        refusal_reason: None,
        operation_id: None,
        dispatch_outcome: None,
        minted_jti: None,
        partition_mode: false,
    }
}

/// Waits until `done` holds, looking every few milliseconds, for at most
/// [`PATIENCE`]. Panics with `what` if it does not.
pub(crate) fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < PATIENCE,
            "gave up waiting {}s for {what}",
            PATIENCE.as_secs()
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// Records `count` receipts and returns how many were taken.
pub(crate) fn record_many(
    node: &Node,
    recorder: &tatarus_receipt_spool::Recorder,
    count: u64,
) -> u64 {
    (0..count)
        .filter(|seed| recorder.record(node.receipt(*seed)).is_ok())
        .count()
        .try_into()
        .unwrap()
}
