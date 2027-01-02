//! Bounded operator-driven WAL audit with independently retained history pins.
//!
//! The witness directory must be protected independently of the WAL and scan
//! output. A filesystem lock coordinates one filesystem, not multiple hosts.
//! Receipt production, external fencing and durable scheduling remain operator
//! responsibilities. No input may request a historical verification clock.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
use serde::{Deserialize, Serialize, Serializer};
use tatarus_audit_ledger::{
    AuditAlert, AuditAlertKind, AuditLedger, NodeInstanceId, ReceiptEnvelopePayload, SignedReceipt,
    reconcile_replica_union,
};
use tatarus_canon::{Limits, Value, canonical_bytes_of, from_value, parse, parse_as};
use tatarus_core::{
    Clock, Jti, KeyCustody, OperationId, Sha256Digest, SpiffeId, SystemClock, TicketId,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, RootSigner, Secret,
    SignatureAlgorithm, Signer, SigningKey, sha256,
};
use tatarus_net::{Address, Client, IdentityPaths, IdentitySource};
use tatarus_revocation_state::local_file;
use tatarus_trust::{NodeChain, TrustRoots, VersionGuard};
use tatarus_wal::reconcile::{Finding, VerifiedRecords};
use tatarus_wal::wire::HealthReport;
use tatarus_wal::{
    MtlsTransport, ReplicaCheckpoint, ReplicaSpec, Replication, SignedAccess, UnionReader,
};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::audit_capacity::CapacityPlan;

pub(crate) const CONFIG_LIMIT: usize = 64 * 1024;
const REPORT_LIMIT: usize = 16 * 1024 * 1024;

/// The two audit commands must apply the same copy, byte and time ceilings.
/// The byte-volume profile predates retained-memory accounting and has its own
/// stream, event and output bounds. Never silently override a selected profile.
pub(crate) struct ScanBudget {
    pub(crate) scan_copies: u64,
    pub(crate) wal_bytes: u64,
    pub(crate) export_limit: usize,
    report_limit: usize,
    stream: Limits,
    events: usize,
    capacity: Option<CapacityPlan>,
}

impl ScanBudget {
    pub(crate) fn new(
        copies: u64,
        require_free_copies: u64,
        deadline_ms: u64,
        large_scan_max_bytes: Option<u64>,
        capacity_plan: Option<CapacityPlan>,
    ) -> Result<Self> {
        const MAX_WAL_BYTES: u64 = 4_294_967_296;
        ensure!(
            large_scan_max_bytes.is_none() || capacity_plan.is_none(),
            "choose either large_scan_max_bytes or capacity_plan"
        );
        ensure!(
            (1..=750_000).contains(&copies),
            "invalid scan budget or deadline"
        );
        let scan_copies = copies.checked_sub(require_free_copies).with_context(|| {
            format!("required free WAL copies ({require_free_copies}) exceed max_copies ({copies})")
        })?;
        if let Some(bytes) = large_scan_max_bytes {
            ensure!(
                (1..=MAX_WAL_BYTES).contains(&bytes),
                "invalid large scan byte limit"
            );
            ensure!(
                (1..=3_600_000).contains(&deadline_ms),
                "invalid scan budget or deadline"
            );
            let stream_bytes = (bytes / 16).clamp(16 * 1024 * 1024, 256 * 1024 * 1024);
            let stream_tokens = usize::try_from((stream_bytes / 44).clamp(1_000_000, 6_000_000))?;
            let events = usize::try_from((bytes / 28_633).clamp(10_000, 150_000))?;
            let export_limit = usize::try_from(
                bytes
                    .saturating_mul(2)
                    .clamp(16 * 1024 * 1024, 384 * 1024 * 1024),
            )?;
            return Ok(Self {
                scan_copies,
                wal_bytes: bytes,
                export_limit,
                report_limit: REPORT_LIMIT,
                stream: Limits::new(usize::try_from(stream_bytes)?, 32, stream_tokens),
                events,
                capacity: None,
            });
        }

        let capacity = CapacityPlan::resolve(capacity_plan, copies, deadline_ms)
            .context("invalid scan budget or deadline")?;
        Ok(Self {
            scan_copies,
            wal_bytes: if capacity_plan.is_some() {
                MAX_WAL_BYTES
            } else {
                10_000 * 64 * 1024
            },
            export_limit: capacity.output_bytes,
            report_limit: capacity.output_bytes,
            stream: capacity.stream_limits(),
            events: capacity.receipt_events,
            capacity: Some(capacity),
        })
    }

    pub(crate) fn bound_retention<'a>(
        &self,
        reader: UnionReader<'a>,
        reserved: usize,
    ) -> Result<UnionReader<'a>> {
        match self.capacity {
            Some(plan) => Ok(reader.with_retained_byte_budget(plan.remaining(reserved)?)),
            None => Ok(reader),
        }
    }

    pub(crate) fn output_limit(&self, limit: usize, reserved: usize) -> Result<usize> {
        match self.capacity {
            Some(plan) => Ok(limit.min(plan.output_limit(reserved)?)),
            None => Ok(limit),
        }
    }
}

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Strict JSON configuration, owned by the audit account.
    #[arg(long)]
    config: PathBuf,
    /// Require this exact audit SPIFFE ID before opening any mutable state.
    #[arg(long)]
    expected_identity: Option<SpiffeId>,
    /// New private directory for report.json and checkpoint.json; never overwritten.
    /// In `--auto-chain` mode, an existing private parent directory under which a
    /// fresh timestamped scan directory is created.
    #[arg(long)]
    output: PathBuf,
    /// Explicit supervised first scan. Refused if a witness already exists.
    #[arg(
        long,
        conflicts_with_all = ["previous_checkpoint", "expected_checkpoint", "auto_chain"]
    )]
    initialize: bool,
    /// Previous signed checkpoint, retained outside the witness directory.
    #[arg(
        long,
        required_unless_present_any = ["initialize", "auto_chain"],
        requires = "expected_checkpoint",
        conflicts_with = "auto_chain"
    )]
    previous_checkpoint: Option<PathBuf>,
    /// Latest SHA-256 payload pin retained independently; never derived from the envelope.
    #[arg(
        long,
        required_unless_present_any = ["initialize", "auto_chain"],
        requires = "previous_checkpoint",
        conflicts_with = "auto_chain"
    )]
    expected_checkpoint: Option<String>,
    /// Scheduled mode: require a signed checkpoint in `--checkpoint-store`
    /// matching the independent witness pin. Never auto-initializes.
    #[arg(
        long,
        requires = "checkpoint_store",
        conflicts_with_all = ["initialize", "previous_checkpoint", "expected_checkpoint"]
    )]
    auto_chain: bool,
    /// Private 0700 directory outside `witness_dir` retaining signed envelopes
    /// for scheduled reconciliation runs. Seed during supervised `--initialize`.
    #[arg(long, conflicts_with_all = ["previous_checkpoint", "expected_checkpoint"])]
    checkpoint_store: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Identity {
    pub(crate) certificate_chain: PathBuf,
    pub(crate) private_key: PathBuf,
    pub(crate) trust_bundle: PathBuf,
    pub(crate) spiffe_id: SpiffeId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Peer {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) identity: SpiffeId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    identity: Identity,
    trust_roots: PathBuf,
    trust_roots_sha256: Sha256Digest,
    access: PathBuf,
    deployment: String,
    replicas: Vec<Peer>,
    /// Dedicated ES256 PKCS#8 LedgerCheckpoint key, never other root keys.
    checkpoint_key: Option<PathBuf>,
    /// Dedicated hardware checkpoint signer. The PIN never appears in the configuration.
    checkpoint_pkcs11: Option<CheckpointToken>,
    witness_dir: PathBuf,
    receipt_stream: PathBuf,
    max_copies: u64,
    large_scan_max_bytes: Option<u64>,
    #[serde(default)]
    require_free_copies: u64,
    deadline_ms: u64,
    /// Explicit finite plan for larger complete scans.
    #[serde(default)]
    capacity_plan: Option<CapacityPlan>,
    #[serde(default)]
    test_environment_evaluation_custody: bool,
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum ReceiptEvent {
    Register(NodeChain),
    Receipt(SignedReceipt),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    checkpoint: Sha256Digest,
    at: tatarus_core::UnixMillis,
}

/// The lock is held from the independent pin comparison until the durable CAS.
struct WitnessStore {
    dir: PathBuf,
    _lock: File,
    previous: Option<Witness>,
}

pub(crate) fn private_directory(path: &Path) -> Result<()> {
    let path: PathBuf = path.components().collect();
    let meta = fs::symlink_metadata(&path)?;
    ensure!(
        meta.is_dir()
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o077 == 0,
        "directory must be owner-only, owned, and not a symlink"
    );
    Ok(())
}

/// Keep the checked parent open throughout the network scan. A path component
/// can be redirected between checking it and publishing the private evidence.
pub(crate) struct AuditOutput {
    parent: File,
    name: OsString,
}

impl AuditOutput {
    pub(crate) fn new(path: &Path, canonical_parent: &Path) -> Result<Self> {
        let name = path
            .file_name()
            .context("output needs a directory name")?
            .to_owned();
        let parent = File::from(open(
            canonical_parent,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let meta = parent.metadata()?;
        ensure!(
            (meta.uid() == rustix::process::geteuid().as_raw() || meta.uid() == 0)
                && meta.mode() & 0o022 == 0,
            "output parent must be operator-controlled and protected from group and other writes"
        );
        Ok(Self { parent, name })
    }

    pub(crate) fn write_new(&self, files: &[(&str, &[u8])]) -> Result<()> {
        mkdirat(&self.parent, &self.name, Mode::RWXU)
            .context("cannot create the output directory")?;
        let dir = File::from(openat(
            &self.parent,
            &self.name,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let meta = dir.metadata()?;
        ensure!(
            meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0,
            "output directory must be owner-only"
        );
        for &(name, bytes) in files {
            ensure!(
                Path::new(name).file_name() == Some(std::ffi::OsStr::new(name)),
                "invalid artifact name"
            );
            let mut file = File::from(openat(
                &dir,
                name,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )?);
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        dir.sync_all()?;
        self.parent.sync_all()?;
        Ok(())
    }
}

pub(crate) fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let file = local_file::open_trusted_read(path)?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(maximum)?.saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= maximum, "input exceeds its byte limit");
    Ok(bytes)
}

pub(crate) fn json<T: serde::de::DeserializeOwned>(path: &Path, maximum: usize) -> Result<T> {
    Ok(parse_as(
        &read(path, maximum)?,
        &Limits::new(maximum, 32, 1_000_000),
    )?)
}

impl WitnessStore {
    fn open(dir: &Path, expected: Option<Sha256Digest>, initialize: bool) -> Result<Self> {
        private_directory(dir)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(i32::try_from(
                rustix::fs::OFlags::NOFOLLOW.bits() | rustix::fs::OFlags::NONBLOCK.bits(),
            )?)
            .open(dir.join("audit.lock"))?;
        let meta = lock.metadata()?;
        ensure!(
            meta.is_file()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o077 == 0
                && meta.nlink() == 1,
            "unsafe witness lock"
        );
        lock.try_lock()
            .context("another scan holds the independent witness")?;
        let current = dir.join("current.json");
        let previous = match fs::symlink_metadata(&current) {
            Ok(_) => Some(json::<Witness>(&current, 4096)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        ensure!(
            if initialize {
                expected.is_none() && previous.is_none()
            } else {
                expected.is_some() && previous.as_ref().map(|p| p.checkpoint) == expected
            },
            "independent checkpoint differs, is missing, or was already initialized"
        );
        Ok(Self {
            dir: dir.to_path_buf(),
            _lock: lock,
            previous,
        })
    }

    fn advance(&mut self, next: Witness) -> Result<()> {
        let current = self.dir.join("current.json");
        let observed = match fs::symlink_metadata(&current) {
            Ok(_) => Some(json::<Witness>(&current, 4096)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        ensure!(
            observed == self.previous,
            "independent checkpoint changed during the scan"
        );
        ensure!(
            self.previous.as_ref().is_none_or(|p| next.at >= p.at),
            "scan clock moved backwards"
        );
        let pending = self.dir.join("current.pending");
        crate::write_new(&pending, &canonical_bytes_of(&next)?)?;
        fs::rename(&pending, &current)?;
        File::open(&self.dir)?.sync_all()?;
        self.previous = Some(next);
        Ok(())
    }
}

/// Independent retained checkpoint store used by `--auto-chain` (and seeded by
/// `--initialize --checkpoint-store`). Must reside in a separate `0700`
/// directory outside `witness_dir` so neither store can silently rewrite the
/// other's history pin.
struct CheckpointStore {
    dir: PathBuf,
    _lock: File,
}

impl CheckpointStore {
    fn open(dir: &Path, witness_canonical: &Path, initialize: bool) -> Result<Self> {
        ensure!(
            dir.is_absolute(),
            "checkpoint store must be an absolute path"
        );
        private_directory(dir)?;
        let canonical = dir.canonicalize()?;
        ensure!(
            !canonical.starts_with(witness_canonical) && !witness_canonical.starts_with(&canonical),
            "checkpoint store must be separate from the independent witness directory"
        );
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(i32::try_from(
                rustix::fs::OFlags::NOFOLLOW.bits() | rustix::fs::OFlags::NONBLOCK.bits(),
            )?)
            .open(dir.join("store.lock"))?;
        let meta = lock.metadata()?;
        ensure!(
            meta.is_file()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o077 == 0
                && meta.nlink() == 1,
            "unsafe checkpoint store lock"
        );
        lock.try_lock()
            .context("another scan holds the checkpoint store")?;
        let mut retained = false;
        for name in ["latest.json", "staged.json"] {
            match fs::symlink_metadata(dir.join(name)) {
                Ok(meta) => {
                    ensure!(
                        meta.is_file()
                            && meta.uid() == rustix::process::geteuid().as_raw()
                            && meta.mode() & 0o077 == 0
                            && meta.nlink() == 1,
                        "unsafe retained checkpoint"
                    );
                    retained = true;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        ensure!(
            retained != initialize,
            "retained checkpoint missing or already initialized"
        );
        Ok(Self {
            dir: canonical,
            _lock: lock,
        })
    }

    // The witness is the only commit point. Never derive its pin from a
    // candidate envelope. During recovery the staged copy can be published
    // only if it verifies against the independently locked witness.
    fn prior(
        &self,
        pin: Sha256Digest,
        roots: &TrustRoots,
        now: tatarus_core::UnixMillis,
    ) -> Result<ReplicaCheckpoint> {
        let verify = |name: &str| -> Result<ReplicaCheckpoint> {
            Ok(ReplicaCheckpoint::verify(
                &json::<Envelope>(&self.dir.join(name), 128 * 1024)?,
                pin,
                roots,
                now,
            )?)
        };
        if let Ok(prior) = verify("staged.json") {
            self.publish()?;
            return Ok(prior);
        }
        verify("latest.json")
    }

    // Retain the previous generation until the new witness is durable.
    // Rename only complete files, even when replacing an abandoned stage.
    fn stage(&self, bytes: &[u8]) -> Result<()> {
        let nonce = u64::from_be_bytes(tatarus_crypto::random::random_array()?);
        let temporary = self.dir.join(format!("checkpoint-{nonce:016x}.pending"));
        crate::write_new(&temporary, bytes)?;
        fs::rename(temporary, self.dir.join("staged.json"))?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    fn publish(&self) -> Result<()> {
        fs::rename(self.dir.join("staged.json"), self.dir.join("latest.json"))?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointToken {
    module: PathBuf,
    token_label: String,
    pin_file: PathBuf,
}

fn checkpoint_manager(
    custody: KeyCustody,
    file: Option<&Path>,
    token: Option<&CheckpointToken>,
    caller: SpiffeId,
) -> Result<Box<dyn KeyManager>> {
    match (custody, file, token) {
        (KeyCustody::Evaluation, Some(path), None) => Ok(Box::new(key(path, caller)?)),
        (KeyCustody::Hardware, None, Some(settings)) => {
            let manager = tatarus_keymanager_pkcs11::Pkcs11CheckpointKey::open(
                &settings.module,
                &settings.token_label,
                &settings.pin_file,
                caller,
            )
            .context("open the hardware ledger checkpoint key")?;
            ensure!(
                manager.custody() == custody,
                "unexpected checkpoint key custody"
            );
            Ok(Box::new(manager))
        }
        _ => anyhow::bail!("select exactly one checkpoint key matching the pinned root custody"),
    }
}

/// This evaluation-custody manager has only the dedicated checkpoint key.
struct CheckpointKey {
    key: SigningKey,
    caller: SpiffeId,
}

impl KeyManager for CheckpointKey {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Evaluation
    }
    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        if class != RootKeyClass::LedgerCheckpoint {
            return Err(KeyManagerError::AccessDenied);
        }
        Ok(self.key.public_key())
    }
    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        if class != RootKeyClass::LedgerCheckpoint || caller != &self.caller {
            return Err(KeyManagerError::AccessDenied);
        }
        self.key.sign(message).map_err(|_| KeyManagerError::Failed)
    }
    fn derive(
        &self,
        _: DerivationMaster,
        _: &SpiffeId,
        _: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        Err(KeyManagerError::AccessDenied)
    }
}

fn key(path: &Path, caller: SpiffeId) -> Result<CheckpointKey> {
    let file = local_file::open_private_read(path)?;
    ensure!(
        file.metadata()?.nlink() == 1,
        "checkpoint key must have one link"
    );
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(4097).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 4096, "checkpoint key exceeds limit");
    Ok(CheckpointKey {
        key: SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &bytes)?,
        caller,
    })
}

#[derive(Default)]
struct ReceiptCounts {
    operations: BTreeMap<OperationId, usize>,
    tokens: BTreeMap<Jti, usize>,
}

fn count<K: Ord>(counts: &mut BTreeMap<K, usize>, key: K) {
    let value = counts.entry(key).or_default();
    *value = value.saturating_add(1);
}

/// Each reuse finding and its matching alert list all uses of the ticket
/// for each distinct affected operation. The union already deduplicated
/// records by digest. Count references without building the cross product.
fn ticket_references<'a>(
    approvals: impl IntoIterator<Item = (&'a TicketId, &'a OperationId)>,
) -> usize {
    let mut tickets: BTreeMap<_, (usize, BTreeSet<_>)> = BTreeMap::new();
    for (ticket, operation) in approvals {
        let (uses, operations) = tickets.entry(ticket).or_default();
        *uses = uses.saturating_add(1);
        operations.insert(operation);
    }
    tickets
        .values()
        .filter(|(uses, _)| *uses > 1)
        .fold(0usize, |total, (uses, operations)| {
            total.saturating_add(uses.saturating_mul(operations.len()).saturating_mul(2))
        })
}

/// Bound the joins that can materialize quadratic lists of digest references
/// before even the first byte of the report is encoded. Budget receipt
/// mismatches conservatively, before the bridge decides which match.
fn check_join_budget(
    records: &VerifiedRecords,
    receipts: &ReceiptCounts,
    mut references: usize,
    limit: usize,
) -> Result<()> {
    let mut grants = BTreeMap::new();
    for grant in &records.task_grants {
        count(&mut grants, &grant.statement().operation_id);
    }
    for intent in &records.intents {
        let statement = intent.statement();
        let candidates = grants
            .get(&statement.operation_id)
            .copied()
            .unwrap_or_default();
        if statement.task_grant_digest.is_some() && candidates > 1 {
            // Competing grants produce one finding and one alert per intent.
            references = references.saturating_add(candidates.saturating_add(1).saturating_mul(2));
        }
    }
    for operation in records
        .intents
        .iter()
        .map(|r| &r.statement().operation_id)
        .chain(records.outcomes.iter().map(|r| &r.statement().operation_id))
    {
        references = references.saturating_add(
            receipts
                .operations
                .get(operation)
                .copied()
                .unwrap_or_default(),
        );
    }
    for mint in &records.mints {
        references = references.saturating_add(
            receipts
                .tokens
                .get(&mint.statement().jti)
                .copied()
                .unwrap_or_default(),
        );
    }
    // Each referenced SHA-256 digest alone takes 64 hex characters.
    ensure!(
        references <= limit.div_euclid(64),
        "reconciliation joins exceed the report budget"
    );
    Ok(())
}

/// What the payload of a refused event states. It is read before any signature
/// is checked, so the message says that the event claims it.
fn claimed_payload(envelope: &Envelope) -> Option<Value> {
    parse(&envelope.payload, &Limits::DEFAULT).ok()
}

/// The node that `object` states under `name`. Only IDs in their valid form are
/// returned, so a message can show them.
fn claimed_node(object: &Value, name: &str) -> Option<NodeInstanceId> {
    let node_id = from_value::<SpiffeId>(object.get(name)?).ok()?;
    let pod = object.get("pod_uid").and_then(|v| from_value(v).ok());
    Some(NodeInstanceId::new(node_id, pod))
}

/// `position` counts the events of the stream from 1.
fn refused_chain(position: usize, chain: &NodeChain) -> String {
    let claim = claimed_payload(&chain.node_certificate)
        .and_then(|payload| claimed_node(&payload, "subject"))
        .map_or_else(String::new, |node| format!(" claiming {node}"));
    format!("receipt stream event {position} (node chain{claim}) was refused")
}

/// The node and the sequence number are read each on its own, so that one that
/// cannot be read does not hide the other.
fn refused_receipt(position: usize, receipt: &SignedReceipt) -> String {
    let payload = claimed_payload(&receipt.envelope);
    let body = payload.as_ref().and_then(|payload| payload.get("body"));
    let node = body
        .and_then(|body| claimed_node(body, "node_id"))
        .map(|node| node.to_string());
    let sequence = body
        .and_then(|body| body.get("seq")?.as_u64())
        .map(|seq| format!("sequence {seq}"));
    let claims = node.into_iter().chain(sequence).collect::<Vec<_>>();
    let claim = if claims.is_empty() {
        String::new()
    } else {
        format!(" claiming {}", claims.join(", "))
    };
    format!("receipt stream event {position} (receipt{claim}) was refused")
}

/// Reads the stream as one strict JSON array, with the memory reserved for it.
fn receipt_events(path: &Path, budget: &ScanBudget) -> Result<(Vec<Value>, usize)> {
    if let Some(plan) = budget.capacity {
        return plan.receipts(path);
    }
    let events: Vec<Value> = parse_as(&read(path, budget.stream.max_bytes)?, &budget.stream)?;
    ensure!(
        events.len() <= budget.events,
        "receipt stream exceeds event limit"
    );
    Ok((events, 0))
}

fn receipt_ledger(
    path: &Path,
    identity: SpiffeId,
    roots: &TrustRoots,
    now: tatarus_core::UnixMillis,
    budget: &ScanBudget,
) -> Result<(AuditLedger, ReceiptCounts, usize)> {
    // The strict read takes the file as one text, so what it refuses is not
    // traced to an event.
    let (events, reserved) = receipt_events(path, budget)
        .context("the receipt stream was refused as a whole, so no event is named")?;
    // Each event gets its type on its own, so that one that cannot be read is
    // named by its position.
    let events = (1_usize..)
        .zip(events)
        .map(|(position, event)| {
            from_value::<ReceiptEvent>(&event)
                .with_context(|| format!("receipt stream event {position} was refused"))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut ledger = AuditLedger::new(identity);
    let mut counts = ReceiptCounts::default();
    for (position, event) in (1_usize..).zip(events) {
        match event {
            ReceiptEvent::Register(chain) => {
                ledger
                    .register_historical_node_chain(chain.clone(), roots, now)
                    .with_context(|| refused_chain(position, &chain))?;
            }
            ReceiptEvent::Receipt(receipt) => {
                let refused = || refused_receipt(position, &receipt);
                ledger
                    .append_historical_receipt(&receipt, roots, now)
                    .with_context(refused)?;
                // Only count receipts the ledger accepted, using the same signed payload.
                let payload: ReceiptEnvelopePayload =
                    parse_as(&receipt.envelope.payload, &Limits::DEFAULT).with_context(refused)?;
                if let Some(operation) = payload.body.operation_id {
                    count(&mut counts.operations, operation);
                }
                if let Some(token) = payload.body.minted_jti {
                    count(&mut counts.tokens, token);
                }
            }
        }
    }
    Ok((ledger, counts, reserved))
}

/// Refuse oversized reports and listings before canonicalization allocates a full JSON tree.
/// These statements use only strings, flags and integers. Their compact JSON
/// length is independent of member order. The final bytes are checked as well.
pub(crate) struct ByteBudget(pub(crate) usize);

impl std::io::Write for ByteBudget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| std::io::Error::other("output exceeds its byte limit"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Stream the two variable-length arrays from the joined records. The
/// budget pass must not allocate a JSON tree or clone digest lists.
#[derive(Serialize)]
struct ScanReport<'a> {
    schema: &'static str,
    at: tatarus_core::UnixMillis,
    deployment: &'a str,
    profile: &'static str,
    clean: bool,
    health_clean: bool,
    heads: &'a BTreeMap<SpiffeId, HealthReport>,
    unverified: usize,
    #[serde(serialize_with = "write_findings")]
    findings: &'a [Finding],
    #[serde(serialize_with = "write_alerts")]
    alerts: &'a [AuditAlert],
    checkpoint_sha256: Option<Sha256Digest>,
    previous_checkpoint_sha256: Option<Sha256Digest>,
}

fn write_findings<S: Serializer>(items: &[Finding], serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Row<'a> {
        kind: String,
        operation_id: &'a Option<OperationId>,
        records: &'a [Sha256Digest],
    }

    serializer.collect_seq(items.iter().map(|item| Row {
        kind: format!("{:?}", item.kind),
        operation_id: &item.operation_id,
        records: &item.records,
    }))
}

fn write_alerts<S: Serializer>(items: &[AuditAlert], serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Row<'a> {
        kind: AuditAlertKind,
        operation_id: &'a Option<OperationId>,
        jti: &'a Option<Jti>,
        records: &'a [Sha256Digest],
        summary: &'static str,
    }

    serializer.collect_seq(items.iter().map(|item| Row {
        kind: item.kind,
        operation_id: &item.operation_id,
        jti: &item.jti,
        records: &item.wal_record_digests,
        summary: item.summary,
    }))
}

impl ScanReport<'_> {
    fn encode(&self, limit: usize) -> Result<Vec<u8>> {
        serde_json::to_writer(ByteBudget(limit), self)
            .context("reconciliation report exceeds its byte limit")?;
        let encoded = canonical_bytes_of(self)?;
        ensure!(
            encoded.len() <= limit,
            "reconciliation report exceeds its byte limit"
        );
        Ok(encoded)
    }
}

pub(crate) async fn run(args: Args) -> Result<()> {
    run_within(args, 256 * 1024 * 1024).await
}

async fn run_within(args: Args, report_limit: usize) -> Result<()> {
    let config: Config = json(&args.config, CONFIG_LIMIT)?;
    let budget = ScanBudget::new(
        config.max_copies,
        config.require_free_copies,
        config.deadline_ms,
        config.large_scan_max_bytes,
        config.capacity_plan,
    )?;
    ensure!(
        args.expected_identity
            .as_ref()
            .is_none_or(|id| id == &config.identity.spiffe_id),
        "configured audit SPIFFE ID differs from --expected-identity"
    );
    ensure!(args.output.is_absolute(), "output must be an absolute path");
    let witness_path = config.witness_dir.canonicalize()?;
    let checkpoint_store = args
        .checkpoint_store
        .as_deref()
        .map(|dir| CheckpointStore::open(dir, &witness_path, args.initialize))
        .transpose()?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let now = clock.now();
    let run_output = if args.auto_chain {
        private_directory(&args.output)?;
        let out_canonical = args.output.canonicalize()?;
        ensure!(
            !out_canonical.starts_with(&witness_path),
            "scan artifacts must be outside the independent witness directory"
        );
        if let Some(store) = &checkpoint_store {
            let store_canonical = store.dir.canonicalize()?;
            ensure!(
                !out_canonical.starts_with(&store_canonical)
                    && !store_canonical.starts_with(&out_canonical),
                "scan artifacts must be outside the checkpoint store directory"
            );
        }
        let nonce = u64::from_be_bytes(tatarus_crypto::random::random_array()?);
        AuditOutput::new(
            &args.output.join(format!("scan-{}-{nonce:016x}", now.0)),
            &out_canonical,
        )?
    } else {
        let output_parent = args
            .output
            .parent()
            .context("output needs a parent")?
            .canonicalize()?;
        ensure!(
            !output_parent.starts_with(&witness_path),
            "scan artifacts must be outside the independent witness directory"
        );
        if let Some(store) = &checkpoint_store {
            ensure!(
                !output_parent.starts_with(&store.dir),
                "scan artifacts must be outside the checkpoint store directory"
            );
        }
        AuditOutput::new(&args.output, &output_parent)?
    };
    let expected = if args.auto_chain {
        // WitnessStore::open checks this exact pin again under its lock.
        Some(json::<Witness>(&config.witness_dir.join("current.json"), 4096)?.checkpoint)
    } else {
        args.expected_checkpoint
            .as_deref()
            .map(Sha256Digest::from_hex)
            .transpose()?
    };
    let mut witness = WitnessStore::open(&config.witness_dir, expected, args.initialize)?;
    ensure!(
        witness.previous.as_ref().is_none_or(|p| now >= p.at),
        "scan clock moved backwards"
    );
    let roots = TrustRoots::load(
        &read(&config.trust_roots, 1024 * 1024)?,
        &config.trust_roots_sha256,
    )?;
    let profile = tatarus_wal::WalProfile::for_deployment(
        &roots,
        config.test_environment_evaluation_custody,
    )?;
    let access = SignedAccess::load(&read(&config.access, 512 * 1024)?, &roots, now)?;
    let membership: BTreeSet<_> = config.replicas.iter().map(|r| r.identity.clone()).collect();
    ensure!(
        membership == *access.replicas() && membership.len() == config.replicas.len(),
        "configured replicas must equal the complete signed membership"
    );
    let replicas: Vec<_> = config
        .replicas
        .iter()
        .map(|r| {
            Ok(ReplicaSpec {
                address: Address::new(&r.host, r.port)?,
                identity: r.identity.clone(),
            })
        })
        .collect::<Result<_>>()?;
    let replication = match replicas.as_slice() {
        [only] => Replication::single(only.clone()),
        _ => Replication::quorum(
            replicas.clone(),
            replicas.len().saturating_div(2).saturating_add(1),
        )?,
    };
    let versions = VersionGuard::open(&config.witness_dir.join("access-versions.json"))?;
    let first = replicas.first().context("no replicas")?;
    let applied = (access.version(), *access.digest());
    let grants = access.accept_for(&config.deployment, &first.identity, &versions)?;
    let identity = IdentitySource::from_files_pinned(
        IdentityPaths {
            certificate_chain: config.identity.certificate_chain,
            private_key: config.identity.private_key,
            trust_bundle: config.identity.trust_bundle,
        },
        Arc::clone(&clock),
    )?;
    ensure!(
        identity.current().spiffe_id() == &config.identity.spiffe_id
            && grants.may_read(&config.identity.spiffe_id)
            && !grants.is_writer(&config.identity.spiffe_id)
            && !membership.contains(&config.identity.spiffe_id),
        "audit identity is not the enrolled reader"
    );
    let manager = checkpoint_manager(
        roots.custody(),
        config.checkpoint_key.as_deref(),
        config.checkpoint_pkcs11.as_ref(),
        config.identity.spiffe_id.clone(),
    )?;
    let signer = RootSigner::new(
        manager.as_ref(),
        RootKeyClass::LedgerCheckpoint,
        &config.identity.spiffe_id,
    )?;
    let checkpoint_key = signer.public_key();
    let active_at = |at| {
        roots
            .roots_for(RootKeyClass::LedgerCheckpoint, at)
            .any(|r| r.key == checkpoint_key)
    };
    ensure!(
        active_at(now),
        "checkpoint key is not an active pinned ledger root"
    );
    let (ledger, receipts, receipt_reserved) = receipt_ledger(
        &config.receipt_stream,
        config.identity.spiffe_id.clone(),
        &roots,
        now,
        &budget,
    )?;
    let prior = match (&args.previous_checkpoint, expected) {
        (None, Some(pin)) if args.auto_chain => Some(
            checkpoint_store
                .as_ref()
                .context("missing checkpoint store")?
                .prior(pin, &roots, now)?,
        ),
        (Some(path), Some(pin)) => Some(ReplicaCheckpoint::verify(
            &json::<Envelope>(path, 128 * 1024)?,
            pin,
            &roots,
            now,
        )?),
        (None, None) if args.initialize => None,
        _ => anyhow::bail!("previous checkpoint and independent pin are required"),
    };
    let transport = MtlsTransport::new(Client::new(identity));
    let reader = UnionReader::new(replication, &roots, &grants, budget.scan_copies)
        .with_profile(profile)
        .with_byte_limit(budget.wal_bytes)
        .require_access_document(applied.0, applied.1);
    let reader = budget.bound_retention(reader, receipt_reserved)?;
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(config.deadline_ms))
        .context("deadline overflow")?;
    let union = match prior.as_ref() {
        Some(checkpoint) => {
            reader
                .read_after(&transport, now, deadline, checkpoint)
                .await?
        }
        None => reader.read(&transport, now, deadline).await?,
    };
    let reserved = receipt_reserved
        .checked_add(union.retained_bytes())
        .context("audit reservation overflow")?;
    let report_limit = budget.output_limit(report_limit.min(budget.report_limit), reserved)?;
    let records = union.records();
    let references = ticket_references(records.approval_uses.iter().map(|approval| {
        let statement = approval.statement();
        (&statement.ticket_id, &statement.operation_id)
    }));
    check_join_budget(records, &receipts, references, report_limit)?;
    let report = reconcile_replica_union(&ledger, &union, now);
    let health_clean = union
        .heads()
        .values()
        .all(|head| head.dropped_bytes_at_open == 0 && head.conflicts_refused == 0);
    let clean = report.is_clean() && health_clean;
    let checkpoint = if union.unverified().is_empty() {
        let signing = clock.now();
        ensure!(
            signing >= now && active_at(signing),
            "checkpoint root or clock changed during scan"
        );
        let signed = union.sign_checkpoint(&signer)?;
        // Check the actual signature before publishing or advancing either store.
        // The independent prior pin was already checked before the scan.
        let completed = clock.now();
        ensure!(completed >= signing, "clock moved backwards while signing");
        ReplicaCheckpoint::verify(&signed, sha256(&signed.payload), &roots, completed)?;
        Some(signed)
    } else {
        None
    };
    let next_pin = checkpoint.as_ref().map(|c| sha256(&c.payload));
    let encoded = ScanReport {
        schema: "tatarusgate/wal-reconciliation/v1",
        at: now,
        deployment: &config.deployment,
        profile: if profile.is_test_environment() {
            "test-environment"
        } else {
            "production"
        },
        clean,
        health_clean,
        heads: union.heads(),
        unverified: union.unverified().len(),
        findings: &report.wal_findings,
        alerts: &report.alerts,
        checkpoint_sha256: next_pin,
        previous_checkpoint_sha256: expected,
    }
    .encode(report_limit)?;
    // Artifacts become durable before any independent pin advances. An interrupted
    // generation stays available for investigation and is never silently replaced.
    let checkpoint_bytes = checkpoint.as_ref().map(canonical_bytes_of).transpose()?;
    let mut files = vec![("report.json", encoded.as_slice())];
    if let Some(bytes) = checkpoint_bytes.as_deref() {
        files.push(("checkpoint.json", bytes));
    }
    run_output.write_new(&files)?;
    if let Some(pin) = next_pin {
        if let Some(store) = &checkpoint_store {
            store.stage(
                checkpoint_bytes
                    .as_deref()
                    .context("missing signed checkpoint")?,
            )?;
        }
        witness.advance(Witness {
            checkpoint: pin,
            at: now,
        })?;
        if let Some(store) = &checkpoint_store {
            store.publish()?;
        }
    }
    ensure!(
        clean,
        "reconciliation found discrepancies; inspect report.json (no backend action was retried)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt_ledger::tests::{Fixture, fixture, signed_receipt};
    use clap::Parser;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use tatarus_audit_ledger::LedgerError;
    use tatarus_canon::ParseAsError;
    use tatarus_core::UnixMillis;
    use tatarus_crypto::dsse;
    use tatarus_trust::payload_type;

    fn private_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn witness(digest: u8, at: i64) -> Witness {
        Witness {
            checkpoint: sha256(&[digest]),
            at: UnixMillis(at),
        }
    }

    #[test]
    fn extended_scans_require_explicit_bounded_capacity() {
        let standard = ScanBudget::new(10_000, 0, 120_000, None, None).unwrap();
        assert_eq!(standard.scan_copies, 10_000);
        assert_eq!(standard.wal_bytes, 655_360_000);
        assert_eq!(standard.events, 10_000);
        assert_eq!(standard.export_limit, 16 * 1024 * 1024);
        assert!(ScanBudget::new(10_001, 0, 120_000, None, None).is_err());
        assert!(ScanBudget::new(1, 0, 120_001, None, None).is_err());
        assert!(ScanBudget::new(10, 11, 1_000, None, None).is_err());
        assert_eq!(
            ScanBudget::new(10, 10, 1_000, None, None)
                .unwrap()
                .scan_copies,
            0
        );

        let tiny = ScanBudget::new(10_000, 0, 120_000, Some(1), None).unwrap();
        assert_eq!(tiny.wal_bytes, 1);
        assert_eq!(tiny.events, 10_000);
        assert_eq!(tiny.stream.max_bytes, 16 * 1024 * 1024);
        assert_eq!(tiny.export_limit, 16 * 1024 * 1024);

        let bytes = Some(4_294_967_296);
        let large = ScanBudget::new(750_000, 1_000, 3_600_000, bytes, None).unwrap();
        assert_eq!(large.scan_copies, 749_000);
        assert_eq!(large.events, 150_000);
        assert_eq!(large.stream.max_bytes, 256 * 1024 * 1024);
        assert_eq!(large.export_limit, 384 * 1024 * 1024);
        assert!(ScanBudget::new(0, 0, 1, bytes, None).is_err());
        assert!(ScanBudget::new(1, 0, 0, bytes, None).is_err());
        assert!(ScanBudget::new(750_001, 0, 1, bytes, None).is_err());
        assert!(ScanBudget::new(1, 0, 3_600_001, bytes, None).is_err());
        assert!(ScanBudget::new(1, 0, 1, Some(0), None).is_err());
        assert!(ScanBudget::new(1, 0, 1, Some(4_294_967_297), None).is_err());
        let plan = CapacityPlan::resolve(None, 1, 1000).unwrap();
        assert!(ScanBudget::new(1, 0, 1, bytes, Some(plan)).is_err());
        assert!(ScanBudget::new(750_001, 0, 1, None, Some(plan)).is_err());
        let explicit = ScanBudget::new(10_001, 1, 120_001, None, Some(plan)).unwrap();
        assert_eq!(explicit.scan_copies, 10_000);
        assert_eq!(explicit.wal_bytes, 4_294_967_296);
        assert_eq!(explicit.output_limit(1024, 0).unwrap(), 1024);
        assert!(explicit.output_limit(1024, plan.memory_bytes).is_err());
        assert_eq!(standard.stream.max_nodes, 1_000_000);
        // Capacity model only. Five 6 KiB copies per replica and minute
        // include a four-record read plus the revocation entry itself.
        let copies = 43_200 * 5 * 3;
        let campaign = ScanBudget::new(copies, 0, 3_600_000, bytes, None).unwrap();
        assert!(copies.saturating_mul(6144) <= campaign.wal_bytes);
    }

    #[test]
    fn report_budget_includes_every_digest_and_alert_summary() {
        let finding = Finding {
            kind: tatarus_wal::reconcile::FindingKind::UnverifiedRecord,
            operation_id: None,
            records: vec![sha256(b"record")],
        };
        let alert = AuditAlert {
            kind: AuditAlertKind::InvalidRecordSignature,
            operation_id: None,
            jti: None,
            wal_record_digests: finding.records.clone(),
            summary: finding.kind.summary(),
        };
        let findings = vec![finding; 256];
        let alerts = vec![alert; 256];
        let report = ScanReport {
            schema: "tatarusgate/wal-reconciliation/v1",
            at: UnixMillis(1),
            deployment: "bounded",
            profile: "production",
            clean: false,
            health_clean: true,
            heads: &BTreeMap::new(),
            unverified: findings.len(),
            findings: &findings,
            alerts: &alerts,
            checkpoint_sha256: None,
            previous_checkpoint_sha256: None,
        };
        let bytes = canonical_bytes_of(&report).unwrap();
        let short = bytes.len().checked_sub(1).unwrap();
        assert!(report.encode(short).is_err());
        assert_eq!(report.encode(bytes.len()).unwrap(), bytes);
    }

    #[test]
    fn repeated_ticket_references_are_bounded_before_report_allocation() {
        let ticket = TicketId::parse("apr-7d4f9c40-83a0-4f31-8e4d-9a5b3c7d0001").unwrap();
        let first = OperationId::parse("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001").unwrap();
        let second = OperationId::parse("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0002").unwrap();
        assert_eq!(ticket_references([(&ticket, &first)]), 0);
        // Three distinct uses across two operations appear in both findings and alerts.
        let refs = ticket_references([(&ticket, &first), (&ticket, &second), (&ticket, &first)]);
        assert_eq!(refs, 12);
        let records = VerifiedRecords::default();
        let receipts = ReceiptCounts::default();
        assert!(check_join_budget(&records, &receipts, refs, 768).is_ok());
        assert!(check_join_budget(&records, &receipts, refs, 767).is_err());
        assert!(check_join_budget(&records, &receipts, usize::MAX, REPORT_LIMIT).is_err());
    }

    #[test]
    fn audit_output_pins_the_checked_parent_and_refuses_shared_writers_or_reuse() {
        let trusted = private_tempdir();
        let other = private_tempdir();
        let links = private_tempdir();
        let alias = links.path().join("parent");
        symlink(trusted.path(), &alias).unwrap();
        let output = AuditOutput::new(&alias.join("scan"), &alias.canonicalize().unwrap()).unwrap();
        fs::remove_file(&alias).unwrap();
        symlink(other.path(), &alias).unwrap();
        output.write_new(&[("report.json", b"ok")]).unwrap();
        assert_eq!(
            fs::read(trusted.path().join("scan/report.json")).unwrap(),
            b"ok"
        );
        assert!(!other.path().join("scan").exists());
        assert!(output.write_new(&[("report.json", b"new")]).is_err());
        fs::set_permissions(other.path(), fs::Permissions::from_mode(0o770)).unwrap();
        assert!(AuditOutput::new(&alias.join("scan"), &alias.canonicalize().unwrap()).is_err());
    }

    #[test]
    fn command_requires_an_explicit_baseline_or_both_independent_checkpoint_inputs() {
        let base = [
            "tatarusctl",
            "reconcile-wal",
            "--config",
            "/config",
            "--output",
            "/output",
        ];
        assert!(crate::Args::try_parse_from(base).is_err());
        assert!(crate::Args::try_parse_from(base.into_iter().chain(["--initialize"])).is_ok());
        assert!(
            crate::Args::try_parse_from(base.into_iter().chain([
                "--initialize",
                "--previous-checkpoint",
                "/previous"
            ]))
            .is_err()
        );
        assert!(
            crate::Args::try_parse_from(
                base.into_iter()
                    .chain(["--previous-checkpoint", "/previous"])
            )
            .is_err()
        );
        assert!(
            crate::Args::try_parse_from(base.into_iter().chain([
                "--previous-checkpoint",
                "/previous",
                "--expected-checkpoint",
                "pin"
            ]))
            .is_ok()
        );
        assert!(crate::Args::try_parse_from(base.into_iter().chain(["--auto-chain"])).is_err());
        assert!(
            crate::Args::try_parse_from(base.into_iter().chain([
                "--auto-chain",
                "--checkpoint-store",
                "/store"
            ]))
            .is_ok()
        );
        assert!(
            crate::Args::try_parse_from(base.into_iter().chain([
                "--initialize",
                "--checkpoint-store",
                "/store"
            ]))
            .is_ok()
        );
        assert!(
            crate::Args::try_parse_from(base.into_iter().chain([
                "--auto-chain",
                "--initialize",
                "--checkpoint-store",
                "/store"
            ]))
            .is_err()
        );
        assert!(
            crate::Args::try_parse_from(base.into_iter().chain([
                "--auto-chain",
                "--checkpoint-store",
                "/store",
                "--previous-checkpoint",
                "/previous",
                "--expected-checkpoint",
                "pin"
            ]))
            .is_err()
        );
    }

    #[test]
    fn checkpoint_store_enforces_isolation_never_auto_initializes_and_chains_atomically() {
        let witness_dir = private_tempdir();
        let store_dir = private_tempdir();
        let witness_canon = witness_dir.path().canonicalize().unwrap();

        // Store inside witness_dir is refused.
        let nested = witness_dir.path().join("store");
        fs::DirBuilder::new().mode(0o700).create(&nested).unwrap();
        assert!(CheckpointStore::open(&nested, &witness_canon, true).is_err());

        // Auto-chain without prior initialization is refused (never auto-initializes).
        assert!(CheckpointStore::open(store_dir.path(), &witness_canon, false).is_err());

        // Initialize seeds an empty store with a signed envelope.
        {
            let store = CheckpointStore::open(store_dir.path(), &witness_canon, true).unwrap();
            store.stage(b"first").unwrap();
            assert!(!store_dir.path().join("latest.json").exists());
            store.publish().unwrap();
        }
        assert!(CheckpointStore::open(store_dir.path(), &witness_canon, true).is_err());
        {
            let store = CheckpointStore::open(store_dir.path(), &witness_canon, false).unwrap();
            store.stage(b"next").unwrap();
            assert_eq!(
                fs::read(store_dir.path().join("latest.json")).unwrap(),
                b"first"
            );
            assert_eq!(
                fs::read(store_dir.path().join("staged.json")).unwrap(),
                b"next"
            );
            // Another scan cannot interleave the two writes.
            assert!(CheckpointStore::open(store_dir.path(), &witness_canon, false).is_err());
            store.publish().unwrap();
            assert_eq!(
                fs::read(store_dir.path().join("latest.json")).unwrap(),
                b"next"
            );
        }
        // Refuse redirected retained state, including a pending generation.
        symlink(
            store_dir.path().join("latest.json"),
            store_dir.path().join("staged.json"),
        )
        .unwrap();
        assert!(CheckpointStore::open(store_dir.path(), &witness_canon, false).is_err());
        fs::remove_file(store_dir.path().join("staged.json")).unwrap();

        // Group-readable store directory is refused.
        fs::set_permissions(store_dir.path(), fs::Permissions::from_mode(0o750)).unwrap();
        assert!(CheckpointStore::open(store_dir.path(), &witness_canon, false).is_err());
    }

    #[test]
    fn witnessed_history_never_silently_reinitializes_or_accepts_a_stale_pin() {
        let dir = private_tempdir();
        let first = witness(1, 100);
        let mut store = WitnessStore::open(dir.path(), None, true).unwrap();
        store.advance(first.clone()).unwrap();
        assert!(WitnessStore::open(dir.path(), Some(first.checkpoint), false).is_err());
        drop(store);
        assert!(WitnessStore::open(dir.path(), None, true).is_err());
        assert!(WitnessStore::open(dir.path(), Some(sha256(&[0])), false).is_err());
        let mut store = WitnessStore::open(dir.path(), Some(first.checkpoint), false).unwrap();
        assert!(store.advance(witness(2, 99)).is_err());
        store.advance(witness(2, 101)).unwrap();
        drop(store);
        assert!(WitnessStore::open(dir.path(), Some(first.checkpoint), false).is_err());
    }

    #[test]
    fn changed_witness_fails_compare_and_swap_without_overwriting_it() {
        let dir = private_tempdir();
        let mut store = WitnessStore::open(dir.path(), None, true).unwrap();
        let external = witness(7, 12);
        crate::write_new(
            &dir.path().join("current.json"),
            &canonical_bytes_of(&external).unwrap(),
        )
        .unwrap();
        assert!(store.advance(witness(8, 13)).is_err());
        assert_eq!(
            json::<Witness>(&dir.path().join("current.json"), 4096).unwrap(),
            external
        );
    }

    #[test]
    fn unsafe_paths_and_interrupted_witness_updates_refuse() {
        let dir = private_tempdir();
        let alias = dir.path().join("alias");
        symlink(dir.path(), &alias).unwrap();
        assert!(WitnessStore::open(&alias, None, true).is_err());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o750)).unwrap();
        assert!(WitnessStore::open(dir.path(), None, true).is_err());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        symlink(dir.path().join("missing"), dir.path().join("audit.lock")).unwrap();
        assert!(WitnessStore::open(dir.path(), None, true).is_err());
        fs::remove_file(dir.path().join("audit.lock")).unwrap();
        let mut store = WitnessStore::open(dir.path(), None, true).unwrap();
        crate::write_new(&dir.path().join("current.pending"), b"incomplete").unwrap();
        assert!(store.advance(witness(1, 1)).is_err());
        assert!(!dir.path().join("current.json").exists());
    }

    #[test]
    fn strict_receipt_input_rejects_duplicate_keys_and_excess_bytes() {
        let dir = private_tempdir();
        let file = dir.path().join("input");
        crate::write_new(&file, br#"{"checkpoint":"x","checkpoint":"y","at":1}"#).unwrap();
        assert!(json::<Witness>(&file, 4096).is_err());
        assert!(read(&file, 2).is_err());
    }

    #[test]
    fn checkpoint_sources_are_exclusive_and_must_match_custody() {
        let caller = SpiffeId::parse("spiffe://example.test/ns/audit/sa/reader").unwrap();
        let file = Some(Path::new("must-not-be-opened"));
        let spec = CheckpointToken {
            module: "absent".into(),
            token_label: "checkpoint".into(),
            pin_file: "absent".into(),
        };
        for (custody, path, token) in [
            (KeyCustody::Evaluation, None, None),
            (KeyCustody::Hardware, None, None),
            (KeyCustody::Hardware, file, None),
            (KeyCustody::Evaluation, None, Some(&spec)),
            (KeyCustody::Evaluation, file, Some(&spec)),
            (KeyCustody::Hardware, file, Some(&spec)),
        ] {
            let error = checkpoint_manager(custody, path, token, caller.clone())
                .err()
                .unwrap();
            assert!(error.to_string().contains("exactly one checkpoint key"));
        }
        let error = checkpoint_manager(KeyCustody::Hardware, None, Some(&spec), caller)
            .err()
            .unwrap();
        assert!(error.to_string().contains("hardware ledger checkpoint"));
        assert!(
            serde_json::from_value::<CheckpointToken>(serde_json::json!({
                "module":"/trusted/lib.so","token_label":"ledger","pin_file":"/private/pin",
                "pin":"forbidden"
            }))
            .is_err()
        );
    }

    #[test]
    fn dedicated_checkpoint_key_cannot_sign_for_another_purpose_or_identity() {
        let caller = SpiffeId::parse("spiffe://example.test/ns/audit/sa/reader").unwrap();
        let manager = CheckpointKey {
            key: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
            caller: caller.clone(),
        };
        assert!(manager.root_public_key(RootKeyClass::Issuer).is_err());
        assert!(
            manager
                .sign_with_root(RootKeyClass::Issuer, &caller, b"test")
                .is_err()
        );
        let other = SpiffeId::parse("spiffe://example.test/ns/gateway/sa/server").unwrap();
        assert!(
            manager
                .sign_with_root(RootKeyClass::LedgerCheckpoint, &other, b"test")
                .is_err()
        );
        assert!(
            manager
                .sign_with_root(RootKeyClass::LedgerCheckpoint, &caller, b"test")
                .is_ok()
        );
        assert!(
            manager
                .derive(DerivationMaster::SessionSeal, &caller, &[b"test"])
                .is_err()
        );
    }

    /// Reads `events` as the receipt stream of one scan. `large` selects the
    /// `large_scan_max_bytes` reader; without it the capacity plan reads.
    fn load(
        fix: &Fixture,
        events: &[serde_json::Value],
        large: Option<u64>,
    ) -> Result<(AuditLedger, ReceiptCounts, usize)> {
        load_text(fix, &serde_json::to_vec(events).unwrap(), large)
    }

    /// Like [`load`], for a file that `serde_json` would not write.
    fn load_text(
        fix: &Fixture,
        text: &[u8],
        large: Option<u64>,
    ) -> Result<(AuditLedger, ReceiptCounts, usize)> {
        let dir = private_tempdir();
        let path = dir.path().join("receipts.json");
        crate::write_new(&path, text).unwrap();
        let budget = ScanBudget::new(10, 0, 1_000, large, None).unwrap();
        receipt_ledger(&path, fix.ledger_id.clone(), &fix.roots, fix.now, &budget)
    }

    #[test]
    fn a_refused_receipt_event_is_named_and_its_record_is_not_shown() {
        const HIDDEN: &str = "hidden_record_content";
        const NODE: &str = "spiffe://tatarus.example/ns/gateway/sa/processor#pod-proc-0";
        let fix = fixture();
        let register = |chain: &NodeChain| serde_json::json!({"kind":"register","value":chain});
        let receipt = |signed: &SignedReceipt| serde_json::json!({"kind":"receipt","value":signed});
        let (first, link) = signed_receipt(&fix, 1, None, 1);
        let (second, next_link) = signed_receipt(&fix, 2, Some(link), 2);
        let stream = |third: serde_json::Value| [register(&fix.node_chain), receipt(&first), third];
        let signed = |payload: &[u8]| SignedReceipt {
            envelope: dsse::sign(payload_type::RECEIPT, payload, &[&fix.node_key]).unwrap(),
        };
        for large in [None, Some(1 << 20)] {
            let (_, counts, _) = load(&fix, &stream(receipt(&second)), large).unwrap();
            assert_eq!(counts.operations.len(), 2);
        }

        // The content changes after signing, so the signature fails.
        let mut altered = second.clone();
        let text = String::from_utf8(altered.envelope.payload.clone()).unwrap();
        altered.envelope.payload = text.replace("get_record", HIDDEN).into_bytes();
        // A valid signature over a payload that is not in canonical form.
        let spaced = signed(&[b" ".as_slice(), &second.envelope.payload].concat());
        // A receipt that skips a sequence number.
        let (skips, _) = signed_receipt(&fix, 3, Some(next_link), 3);
        // A payload that states no node and no sequence.
        let unreadable = signed(HIDDEN.as_bytes());
        let claim = |seq| format!("(receipt claiming {NODE}, sequence {seq})");
        for (third, event, reason) in [
            (altered, claim(2), "signature verification failed"),
            (spaced, claim(2), "not valid RFC 8785 canonical JSON"),
            (skips, claim(3), "receipt sequence gap or replay"),
            (
                unreadable,
                "(receipt)".to_owned(),
                "not valid RFC 8785 canonical JSON",
            ),
        ] {
            let error = load(&fix, &stream(receipt(&third)), None).err().unwrap();
            assert_eq!(
                error.to_string(),
                format!("receipt stream event 3 {event} was refused")
            );
            assert!(error.downcast_ref::<LedgerError>().is_some());
            let shown = format!("{error:#} {error:?}");
            assert!(shown.contains(reason), "the reason {reason} is missing");
            assert!(!shown.contains(HIDDEN), "record content is shown");
        }

        // A chain that the pinned roots did not certify.
        let foreign = fixture().node_chain;
        let error = load(&fix, &[register(&foreign)], None).err().unwrap();
        assert_eq!(
            error.to_string(),
            format!("receipt stream event 1 (node chain claiming {NODE}) was refused")
        );
        assert!(matches!(
            error.downcast_ref::<LedgerError>(),
            Some(LedgerError::InvalidNodeChain(_))
        ));

        // An event that is not of the stream's form stops the read itself.
        let mut extra = receipt(&second);
        extra["value"][HIDDEN] = serde_json::json!(HIDDEN);
        let unknown_kind = serde_json::json!({"kind":HIDDEN,"value":{}});
        for large in [None, Some(1 << 20)] {
            for third in [&extra, &unknown_kind] {
                let error = load(&fix, &stream(third.clone()), large).err().unwrap();
                assert_eq!(error.to_string(), "receipt stream event 3 was refused");
                let shown = format!("{error:#} {error:?}");
                assert!(shown.contains("does not fit the type"), "no reason");
                assert!(!shown.contains(HIDDEN), "record content is shown");
            }
        }
    }

    #[test]
    fn each_claim_of_a_refused_receipt_event_is_read_on_its_own() {
        const HIDDEN: &str = "hidden_record_content";
        const NODE: &str = "spiffe://tatarus.example/ns/gateway/sa/processor";
        let fix = fixture();
        let register = serde_json::json!({"kind":"register","value":&fix.node_chain});
        let (first, link) = signed_receipt(&fix, 1, None, 1);
        let (second, _) = signed_receipt(&fix, 2, Some(link), 2);
        let stream = |third: &SignedReceipt| {
            [
                register.clone(),
                serde_json::json!({"kind":"receipt","value":&first}),
                serde_json::json!({"kind":"receipt","value":third}),
            ]
        };
        // The second receipt with one body member replaced, or removed, and
        // signed again with the node's key.
        let with = |name: &str, value: Option<serde_json::Value>| {
            let mut payload: serde_json::Value =
                serde_json::from_slice(&second.envelope.payload).unwrap();
            let body = payload["body"].as_object_mut().unwrap();
            match value {
                Some(value) => body.insert(name.to_owned(), value),
                None => body.remove(name),
            };
            SignedReceipt {
                envelope: dsse::sign(
                    payload_type::RECEIPT,
                    &serde_json::to_vec(&payload).unwrap(),
                    &[&fix.node_key],
                )
                .unwrap(),
            }
        };
        let both = format!("{NODE}#pod-proc-0");
        for (third, claim) in [
            (
                with("pod_uid", Some(HIDDEN.into())),
                format!("{NODE}, sequence 2"),
            ),
            (with("seq", None), both.clone()),
            (with("seq", Some("2".into())), both.clone()),
            (with("seq", Some(HIDDEN.into())), both.clone()),
            (
                with("node_id", Some(HIDDEN.into())),
                "sequence 2".to_owned(),
            ),
            (with("node_id", None), "sequence 2".to_owned()),
        ] {
            let error = load(&fix, &stream(&third), None).err().unwrap();
            assert_eq!(
                error.to_string(),
                format!("receipt stream event 3 (receipt claiming {claim}) was refused")
            );
            let shown = format!("{error:#} {error:?}");
            assert!(!shown.contains(HIDDEN), "record content is shown");
        }

        // A node certificate with a pod that cannot be read still names the node.
        let mut chain = fix.node_chain.clone();
        let mut certificate: serde_json::Value =
            serde_json::from_slice(&chain.node_certificate.payload).unwrap();
        certificate["pod_uid"] = HIDDEN.into();
        chain.node_certificate.payload = serde_json::to_vec(&certificate).unwrap();
        let refused = serde_json::json!({"kind":"register","value":&chain});
        let error = load(&fix, &[refused], None).err().unwrap();
        assert_eq!(
            error.to_string(),
            format!("receipt stream event 1 (node chain claiming {NODE}) was refused")
        );
        let shown = format!("{error:#} {error:?}");
        assert!(!shown.contains(HIDDEN), "record content is shown");
    }

    #[test]
    fn a_receipt_stream_refused_as_a_whole_says_that_no_event_is_named() {
        const HIDDEN: &str = "hidden_record_content";
        const WHOLE: &str = "the receipt stream was refused as a whole, so no event is named";
        let fix = fixture();
        let register = serde_json::json!({"kind":"register","value":&fix.node_chain});
        let stream = |second: &str| format!("[{register},{second}]").into_bytes();
        let twice = format!(r#"{{"kind":"{HIDDEN}","kind":"{HIDDEN}","value":{{}}}}"#);
        let deep = format!(
            r#"{{"kind":"receipt","value":{}"{HIDDEN}"{}}}"#,
            "[".repeat(40),
            "]".repeat(40)
        );
        for large in [None, Some(1 << 20)] {
            for (second, reason) in [
                (&twice, "two members with the same name"),
                (&deep, "nested more than 32 deep"),
            ] {
                let error = load_text(&fix, &stream(second), large).err().unwrap();
                assert_eq!(error.to_string(), WHOLE);
                assert!(error.downcast_ref::<ParseAsError>().is_some());
                let shown = format!("{error:#} {error:?}");
                assert!(shown.contains(reason), "the reason {reason} is missing");
                assert!(!shown.contains(HIDDEN), "record content is shown");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_reads_all_tls_replicas_and_refuses_a_missing_replica_or_changed_membership() {
        use tatarus_core::{PersonId, TrustDomain};
        use tatarus_devpki::DevCa;
        use tatarus_net::{ServerLimits, ServerTlsPolicy};
        use tatarus_trust::{Role, TrustRoot, TrustRootsDocument, TrustSigner};
        use tatarus_wal::{ReplicaConfig, WalAccess, WalStore, sign_access_document};
        use tokio::sync::oneshot;

        let dir = private_tempdir();
        let witness_dir = dir.path().join("witness");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&witness_dir)
            .unwrap();
        let domain = TrustDomain::parse("audit.test").unwrap();
        let caller = SpiffeId::parse("spiffe://audit.test/ns/audit/sa/reader").unwrap();
        let now = SystemClock.now();
        let hour = Duration::from_secs(3600);
        let checkpoint_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let administrator = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let document = TrustRootsDocument::new(
            domain.clone(),
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::LedgerCheckpoint,
                key: checkpoint_key.public_key().clone(),
                not_before: now.minus(hour),
                not_after: now.plus(hour),
            }],
            vec![TrustSigner {
                subject: PersonId::parse("person:auditor1").unwrap(),
                key: administrator.public_key().clone(),
                roles: BTreeSet::from([Role::PlatformAdmin]),
                not_after: now.plus(hour),
            }],
        );
        let root_bytes = document.to_canonical_bytes().unwrap();
        let roots = Arc::new(TrustRoots::load(&root_bytes, &sha256(&root_bytes)).unwrap());
        let ca = DevCa::generate(&domain).unwrap();
        let client = ca.issue_workload(&caller, None, hour, now).unwrap();
        let cert = dir.path().join("reader.pem");
        let keyfile = dir.path().join("reader.key");
        let bundle = dir.path().join("ca.pem");
        crate::write_new(&cert, client.cert_chain_pem().as_bytes()).unwrap();
        crate::write_new(&keyfile, client.private_key_pem().as_bytes()).unwrap();
        crate::write_new(&bundle, ca.bundle_pem().as_bytes()).unwrap();
        let root_file = dir.path().join("roots.json");
        crate::write_new(&root_file, &root_bytes).unwrap();
        let checkpoint_file = dir.path().join("checkpoint.key");
        crate::write_new(&checkpoint_file, &checkpoint_key.to_pkcs8().unwrap()).unwrap();
        let receipts = dir.path().join("receipts.json");
        crate::write_new(&receipts, b"[]").unwrap();
        let grants = WalAccess::new().allow_reader(caller.clone());
        let mut peers = Vec::new();
        let ids: BTreeSet<_> = (0..3)
            .map(|n| {
                SpiffeId::parse(&format!("spiffe://audit.test/ns/wal/sa/replica-{n}")).unwrap()
            })
            .collect();
        let document =
            sign_access_document(1, "audit-deployment", &ids, &grants, &[&administrator]).unwrap();
        let rotated =
            sign_access_document(2, "audit-deployment", &ids, &grants, &[&administrator]).unwrap();
        let access = SignedAccess::load(&document, &roots, now).unwrap();
        let mut servers = Vec::new();
        for (n, id) in ids.into_iter().enumerate() {
            let issued = ca.issue_workload(&id, None, hour, now).unwrap();
            let identity = tatarus_net::WorkloadIdentity::from_pem(
                issued.cert_chain_pem().as_bytes(),
                issued.private_key_pem().as_bytes(),
                ca.bundle_pem().as_bytes(),
            )
            .unwrap();
            let source = IdentitySource::fixed(identity, Arc::new(SystemClock));
            let tls = tatarus_net::server_config(
                source,
                ServerTlsPolicy {
                    allowed_trust_domains: BTreeSet::from([domain.clone()]),
                    require_pod_uid: false,
                },
            )
            .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            peers.push(serde_json::json!({"host":"127.0.0.1", "port":listener.local_addr().unwrap().port(), "identity":id}));
            let (store, opened) = WalStore::open(
                &dir.path().join(format!("wal-{n}")),
                tatarus_wal::store::default_log_options(),
            )
            .unwrap();
            let config = ReplicaConfig {
                identity: id,
                access: grants.clone(),
                access_version: access.version(),
                access_digest: *access.digest(),
                access_not_before: access.not_before(),
                access_not_after: access.not_after(),
                publication: None,
                roots: roots.clone(),
                clock: Arc::new(SystemClock),
                limits: ServerLimits {
                    shutdown_grace: Duration::from_millis(100),
                    ..ReplicaConfig::default_limits()
                },
            };
            let (stop, stopped) = oneshot::channel::<()>();
            let task = tokio::spawn(tatarus_wal::serve(
                listener,
                tls,
                store,
                opened,
                config,
                async move {
                    stopped.await.ok();
                },
            ));
            servers.push((stop, task));
        }
        let access_file = dir.path().join("access.json");
        crate::write_new(&access_file, &document).unwrap();
        let config = serde_json::json!({
            "identity":{"certificate_chain":cert,"private_key":keyfile,"trust_bundle":bundle,"spiffe_id":caller},
            "trust_roots":root_file,"trust_roots_sha256":sha256(&root_bytes),"access":access_file,
            "deployment":"audit-deployment","replicas":peers,"checkpoint_key":checkpoint_file,
            "witness_dir":witness_dir,"receipt_stream":receipts,"max_copies":10001,"deadline_ms":2000,
            "capacity_plan":{"memory_bytes":536870912,"receipt_stream_bytes":16777216,"receipt_events":10001,"output_bytes":16777216}
        });
        let config_file = dir.path().join("config.json");
        crate::write_new(&config_file, &canonical_bytes_of(&config).unwrap()).unwrap();
        let first = dir.path().join("first");
        let store_dir = private_tempdir();
        let scheduled_output = private_tempdir();
        let initial = Args {
            config: config_file.clone(),
            expected_identity: Some(
                SpiffeId::parse("spiffe://audit.test/ns/audit/sa/wrong").unwrap(),
            ),
            output: first.clone(),
            initialize: true,
            previous_checkpoint: None,
            expected_checkpoint: None,
            auto_chain: false,
            checkpoint_store: Some(store_dir.path().to_path_buf()),
        };
        let mismatch = run(initial).await.unwrap_err();
        assert!(mismatch.to_string().contains("--expected-identity"));
        assert!(!witness_dir.join("audit.lock").exists());
        assert!(!store_dir.path().join("store.lock").exists());
        let initialize = || Args {
            config: config_file.clone(),
            expected_identity: Some(caller.clone()),
            output: first.clone(),
            initialize: true,
            previous_checkpoint: None,
            expected_checkpoint: None,
            auto_chain: false,
            checkpoint_store: Some(store_dir.path().to_path_buf()),
        };
        let mut reservation = config.clone();
        reservation["require_free_copies"] = serde_json::json!(10_002);
        fs::write(&config_file, canonical_bytes_of(&reservation).unwrap()).unwrap();
        let error = run(initialize()).await.unwrap_err();
        assert!(error.to_string().contains("exceed max_copies"), "{error:#}");
        assert!(!first.exists());
        assert!(!witness_dir.join("audit.lock").exists());
        assert!(!store_dir.path().join("store.lock").exists());

        // An empty log fits when the full copy budget is reserved.
        reservation["require_free_copies"] = serde_json::json!(10_001);
        fs::write(&config_file, canonical_bytes_of(&reservation).unwrap()).unwrap();
        run(initialize()).await.unwrap();
        fs::write(&config_file, canonical_bytes_of(&config).unwrap()).unwrap();

        let scheduled = || Args {
            config: config_file.clone(),
            expected_identity: Some(caller.clone()),
            output: scheduled_output.path().to_path_buf(),
            initialize: false,
            previous_checkpoint: None,
            expected_checkpoint: None,
            auto_chain: true,
            checkpoint_store: Some(store_dir.path().to_path_buf()),
        };
        let latest = store_dir.path().join("latest.json");
        let staged = store_dir.path().join("staged.json");
        let retained = fs::read(&latest).unwrap();
        // Simulate interruption after the witness commit but before publication.
        fs::rename(&latest, &staged).unwrap();
        fs::write(&staged, b"corrupt").unwrap();
        assert!(run(scheduled()).await.is_err());
        assert!(!latest.exists());
        fs::write(&staged, &retained).unwrap();
        run(scheduled()).await.unwrap();
        assert!(latest.exists() && !staged.exists());
        // An interrupted write before the witness commit leaves the prior valid.
        crate::write_new(&staged, b"abandoned").unwrap();
        run(scheduled()).await.unwrap();
        assert!(latest.exists() && !staged.exists());
        let saved: Witness = json(&witness_dir.join("current.json"), 4096).unwrap();
        let report: serde_json::Value = json(&first.join("report.json"), REPORT_LIMIT).unwrap();
        assert_eq!(report.get("clean"), Some(&serde_json::Value::Bool(true)));
        assert_eq!(report.get("heads").unwrap().as_object().unwrap().len(), 3);
        let next = || Args {
            config: config_file.clone(),
            expected_identity: None,
            output: dir.path().join("next"),
            initialize: false,
            previous_checkpoint: Some(latest.clone()),
            expected_checkpoint: Some(saved.checkpoint.to_hex()),
            auto_chain: false,
            checkpoint_store: None,
        };
        let error = run_within(next(), 1).await.unwrap_err();
        assert!(error.to_string().contains("report exceeds"), "{error}");
        assert!(!dir.path().join("next").exists());
        assert_eq!(
            json::<Witness>(&witness_dir.join("current.json"), 4096).unwrap(),
            saved
        );
        assert_eq!(report.get("profile").unwrap(), "production");
        // A test deployment cannot inherit even an empty production checkpoint.
        let mut test = config.clone();
        test["test_environment_evaluation_custody"] = serde_json::json!(true);
        fs::write(&config_file, canonical_bytes_of(&test).unwrap()).unwrap();
        assert!(run(next()).await.is_err());
        assert_eq!(
            json::<Witness>(&witness_dir.join("current.json"), 4096).unwrap(),
            saved
        );
        let isolated = private_tempdir();
        test["witness_dir"] = serde_json::json!(isolated.path());
        fs::write(&config_file, canonical_bytes_of(&test).unwrap()).unwrap();
        let rehearsal = dir.path().join("rehearsal");
        run(Args {
            config: config_file.clone(),
            output: rehearsal.clone(),
            expected_identity: None,
            auto_chain: false,
            checkpoint_store: None,
            initialize: true,
            previous_checkpoint: None,
            expected_checkpoint: None,
        })
        .await
        .unwrap();
        let test_report: serde_json::Value =
            json(&rehearsal.join("report.json"), REPORT_LIMIT).unwrap();
        assert_eq!(test_report.get("profile").unwrap(), "test-environment");
        // The new version has the same members and grants, but none of the
        // replicas has loaded it. No checkpoint may be made from this read.
        let pin_path = isolated.path().join("current.json");
        let prior: Witness = json(&pin_path, 4096).unwrap();
        fs::write(&access_file, rotated).unwrap();
        let mut rotated_read = next();
        rotated_read.previous_checkpoint = Some(rehearsal.join("checkpoint.json"));
        rotated_read.expected_checkpoint = Some(prior.checkpoint.to_hex());
        let error = run(rotated_read).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("applies another access document"),
            "{error:#}"
        );
        assert_eq!(json::<Witness>(&pin_path, 4096).unwrap(), prior);
        assert!(!dir.path().join("next").exists());
        fs::write(&access_file, &document).unwrap();
        fs::write(&config_file, canonical_bytes_of(&config).unwrap()).unwrap();
        let mut altered: Envelope = json(&latest, 128 * 1024).unwrap();
        altered.payload.push(0);
        let altered_path = dir.path().join("altered-checkpoint.json");
        crate::write_new(&altered_path, &canonical_bytes_of(&altered).unwrap()).unwrap();
        let mut invalid_checkpoint = next();
        invalid_checkpoint.previous_checkpoint = Some(altered_path);
        assert!(run(invalid_checkpoint).await.is_err());
        assert_eq!(
            json::<Witness>(&witness_dir.join("current.json"), 4096).unwrap(),
            saved
        );
        // Omission of a signed member is refused before opening any network connection.
        let mut incomplete = config.clone();
        incomplete
            .get_mut("replicas")
            .unwrap()
            .as_array_mut()
            .unwrap()
            .pop();
        fs::write(&config_file, canonical_bytes_of(&incomplete).unwrap()).unwrap();
        assert!(run(next()).await.is_err());
        fs::write(&config_file, canonical_bytes_of(&config).unwrap()).unwrap();
        // A write quorum still available is insufficient for a complete audit.
        let (stop, task) = servers.pop().unwrap();
        stop.send(()).unwrap();
        task.await.unwrap();
        let error = run(next()).await.unwrap_err();
        assert!(
            matches!(
                error.downcast_ref(),
                Some(tatarus_wal::UnionError::Transport { .. })
            ),
            "{error:#}"
        );
        assert!(!dir.path().join("next").exists());
        assert_eq!(
            json::<Witness>(&witness_dir.join("current.json"), 4096).unwrap(),
            saved
        );
        for (stop, task) in servers {
            stop.send(()).unwrap();
            task.await.unwrap();
        }
    }
}
