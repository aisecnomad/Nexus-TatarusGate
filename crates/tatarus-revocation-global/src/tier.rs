//! Authoritative multi-region global revocation tier (`RMP-059`, `RMP-065`,
//! `DEP-072`, `DEP-074`, `DEP-206`, `DEP-207`, `DEP-233`, `DEP-234`,
//! `DEP-268`, `OPS-026`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{KeyId, Sha256Digest, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_crypto::{PublicKey, SignError, Signer, frame_fields, sha256};
use tatarus_revocation::{Freshness, Operation};
use thiserror::Error;

use crate::partition::PartitionModeController;

mod storage;

/// Minimum number of distinct regions required for the global revocation tier (`DEP-206`).
pub const MIN_GLOBAL_REGIONS: usize = 3;

/// Maximum cross-cluster kill propagation time (`DEP-268`, `RMP-065`): 5 seconds.
pub const MAX_GLOBAL_KILL_PROPAGATION: Duration = Duration::from_secs(5);

/// Domain tag for signed global revocation entries.
pub const GLOBAL_REVOCATION_DOMAIN: &[u8] = b"tatarus.revocation.global.entry.v1";

/// Maximum offline revocation targets buffered in [`ClusterRevocationNode`]'s
/// outbox (`AG-AUD-036`). A kill issued while the outbox is full is still
/// enforced locally and still pushed by
/// [`ClusterRevocationNode::reconcile_with_global`], but its receipt says
/// [`KillPropagationStatus::LocalOnlyOutboxFull`] (`CCA-052`).
pub const MAX_PENDING_OUTBOX: usize = 4_096;

/// Longest region name accepted, in bytes: one DNS label (`CCA-024`).
pub const MAX_REGION_NAME_LEN: usize = 63;

/// The spelling a region name is compared in (`CCA-024`).
///
/// Surrounding white space is dropped and ASCII letters are lowercased, so
/// `US-East-1`, `us-east-1` and ` US-EAST-1 ` are one region, not three
/// failure domains. What remains must be a DNS label: 1 to
/// [`MAX_REGION_NAME_LEN`] ASCII letters, digits or hyphens, not starting or
/// ending with a hyphen. Anything else, including any character outside
/// ASCII, is refused. This is the rule
/// `tatarus_state_store::topology::normalize_zone_name` applies to zone names.
#[must_use]
pub fn normalize_region_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let is_label = !bytes.is_empty()
        && bytes.len() <= MAX_REGION_NAME_LEN
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-');
    is_label.then(|| trimmed.to_ascii_lowercase())
}

/// Target covered by a global revocation entry (`OPS-026`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RevocationTarget {
    /// Revoked delegation tree (`Txn`).
    Tree(Txn),
    /// Revoked workload identity (`SpiffeId`).
    Workload(SpiffeId),
    /// Revoked user principal (`Subject`).
    Principal(Subject),
}

impl RevocationTarget {
    fn canonical_tag(&self) -> (&'static str, &str) {
        match self {
            Self::Tree(t) => ("tree", t.as_str()),
            Self::Workload(w) => ("workload", w.as_str()),
            Self::Principal(s) => ("principal", s.as_str()),
        }
    }
}

/// Cryptographically signed revocation record replicated across global regions (`DEP-072`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGlobalRevocation {
    /// Monotonic global sequence number (`>= 1`).
    pub sequence: u64,
    /// Originating cluster identifier.
    pub origin_cluster: String,
    /// Target revoked by this entry.
    pub target: RevocationTarget,
    /// Timestamp when the kill was issued.
    pub issued_at: UnixMillis,
    /// Signing key ID of the issuing authority.
    pub signer_key_id: KeyId,
    /// Raw Ed25519/ES256 signature over the framed entry fields.
    pub signature: Vec<u8>,
}

impl SignedGlobalRevocation {
    fn transcript(
        sequence: u64,
        origin_cluster: &str,
        target: &RevocationTarget,
        issued_at: UnixMillis,
    ) -> Vec<u8> {
        let (kind, val) = target.canonical_tag();
        frame_fields(&[
            GLOBAL_REVOCATION_DOMAIN,
            &sequence.to_be_bytes(),
            origin_cluster.as_bytes(),
            kind.as_bytes(),
            val.as_bytes(),
            &issued_at.0.to_be_bytes(),
        ])
    }

    /// Signs a global revocation entry.
    ///
    /// # Errors
    /// Returns [`GlobalTierError::Sign`] if cryptographic signing fails.
    pub fn sign(
        signer: &dyn Signer,
        sequence: u64,
        origin_cluster: impl Into<String>,
        target: RevocationTarget,
        issued_at: UnixMillis,
    ) -> Result<Self, GlobalTierError> {
        let origin_cluster = origin_cluster.into();
        let transcript = Self::transcript(sequence, &origin_cluster, &target, issued_at);
        let signature = signer.sign(&transcript)?;
        Ok(Self {
            sequence,
            origin_cluster,
            target,
            issued_at,
            signer_key_id: signer.key_id(),
            signature,
        })
    }

    /// Verifies this revocation entry against `trusted_key`.
    ///
    /// # Errors
    /// Returns [`GlobalTierError::InvalidSignature`] if key ID mismatches or verification fails.
    pub fn verify(&self, trusted_key: &PublicKey) -> Result<(), GlobalTierError> {
        if trusted_key.key_id() != self.signer_key_id {
            return Err(GlobalTierError::InvalidSignature);
        }
        let transcript = Self::transcript(
            self.sequence,
            &self.origin_cluster,
            &self.target,
            self.issued_at,
        );
        trusted_key
            .verify(&transcript, &self.signature)
            .map_err(|_| GlobalTierError::InvalidSignature)
    }
}

/// Errors returned by [`GlobalRevocationTier`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GlobalTierError {
    /// Fewer than [`MIN_GLOBAL_REGIONS`] (3) distinct regions were configured (`DEP-206`).
    #[error("global revocation tier requires at least 3 distinct regions (DEP-206)")]
    InsufficientRegions,
    /// A region name is not a DNS label after trimming and ASCII lowercasing
    /// (`CCA-024`): see [`normalize_region_name`].
    #[error("region name is not a DNS label (CCA-024)")]
    InvalidRegionName,
    /// Underlying cryptographic signing failed.
    #[error("revocation signing failed: {0}")]
    Sign(#[from] SignError),
    /// Entry signature failed cryptographic verification.
    #[error("revocation entry signature is invalid")]
    InvalidSignature,
    /// Fewer than quorum regions were reachable to commit the global write.
    #[error("global revocation tier lost write quorum")]
    QuorumUnavailable,
    /// Named region does not exist in this tier.
    #[error("unknown region")]
    UnknownRegion,
    /// Cluster local revocation outbox reached capacity while disconnected
    /// (`AG-AUD-036`). The kill is enforced locally and held for
    /// [`ClusterRevocationNode::reconcile_with_global`] (`CCA-052`).
    #[error("cluster revocation outbox is full")]
    OutboxFull,
    /// The queue and its signed history prefix could not be recovered or committed.
    #[error("durable revocation checkpoint unavailable")]
    OutboxUnreadable,
    /// A previously observed signed history is shorter or differs at the same sequence.
    #[error("global revocation history does not extend the observed prefix")]
    HistoryMismatch,
}

/// Operational health of a global-tier region (`DEP-074`, `DEP-207`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionHealth {
    /// Region is healthy and serving reads/writes.
    Healthy,
    /// Whole region is lost / destroyed (`DEP-074`, `DEP-207`).
    Lost,
}

/// Propagation outcome returned to an operator immediately upon issuing a kill
/// (`DEP-233`, `DEP-234`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KillPropagationStatus {
    /// Kill reached global-tier quorum and survives loss of the originating cluster (`DEP-233`).
    GlobalCommitted {
        /// Global sequence assigned by the tier.
        sequence: u64,
        /// Number of regions that durably committed the entry.
        committed_regions: usize,
    },
    /// Originating cluster accepted the kill locally, but could NOT reach global quorum;
    /// explicitly flagged to the operator at issue time (`DEP-234`). The kill
    /// is queued in the outbox for [`ClusterRevocationNode::reconcile_with_global`].
    LocalOnlyNotYetGlobal,
    /// As [`Self::LocalOnlyNotYetGlobal`], but the outbox already held
    /// [`MAX_PENDING_OUTBOX`] kills (`AG-AUD-036`, `CCA-052`). The kill is
    /// enforced locally and held apart, and `reconcile_with_global` pushes it
    /// after the outbox. The operator is told the outbox is saturated.
    LocalOnlyOutboxFull,
    /// Local denial is in force but the durable checkpoint failed. A global
    /// write may have committed. Isolate this node and reconcile before retry.
    StorageFailure,
}

/// Receipt returned to an operator when issuing a kill in a cluster (`DEP-233`, `DEP-234`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillDispatchReceipt {
    /// Target that was killed.
    pub target: RevocationTarget,
    /// Originating cluster ID.
    pub origin_cluster: String,
    /// Timestamp when the kill was issued.
    pub issued_at: UnixMillis,
    /// Whether the kill is durably global or local-only (`DEP-233`, `DEP-234`).
    pub status: KillPropagationStatus,
}

#[derive(Debug, Clone)]
struct RegionReplica {
    health: RegionHealth,
    entries: BTreeMap<u64, SignedGlobalRevocation>,
}

/// Authoritative multi-region global revocation tier (`DEP-072`, `DEP-074`,
/// `DEP-206`, `DEP-207`, `DEP-233`, `DEP-234`, `DEP-268`, `OPS-026`).
#[derive(Debug)]
pub struct GlobalRevocationTier {
    regions: BTreeMap<String, RegionReplica>,
    trusted_key: PublicKey,
    // Prefix digests index committed records only. They never substitute
    // for the quorum and signature checks of an authoritative read.
    head_sequence: u64,
    prefixes: BTreeMap<u64, Sha256Digest>,
}

impl GlobalRevocationTier {
    /// Creates a global revocation tier spanning at least [`MIN_GLOBAL_REGIONS`] (3)
    /// distinct regions (`DEP-206`).
    ///
    /// Region names are compared after [`normalize_region_name`], so case
    /// variants of one name count once (`CCA-024`).
    ///
    /// # Errors
    /// Returns [`GlobalTierError::InvalidRegionName`] if a name is not a DNS
    /// label, and [`GlobalTierError::InsufficientRegions`] if fewer than 3
    /// distinct names remain.
    pub fn new(
        region_ids: impl IntoIterator<Item = String>,
        trusted_key: PublicKey,
    ) -> Result<Self, GlobalTierError> {
        let mut regions = BTreeMap::new();
        for rid in region_ids {
            let name = normalize_region_name(&rid).ok_or(GlobalTierError::InvalidRegionName)?;
            regions.insert(
                name,
                RegionReplica {
                    health: RegionHealth::Healthy,
                    entries: BTreeMap::new(),
                },
            );
        }
        if regions.len() < MIN_GLOBAL_REGIONS {
            return Err(GlobalTierError::InsufficientRegions);
        }
        Ok(Self {
            regions,
            trusted_key,
            head_sequence: 0,
            prefixes: BTreeMap::new(),
        })
    }

    /// Quorum size required for durable commits (`regions.len() / 2 + 1`).
    #[must_use]
    pub fn quorum_size(&self) -> usize {
        self.regions
            .len()
            .checked_div(2)
            .unwrap_or(0)
            .saturating_add(1)
    }

    /// Number of configured regions (`>= 3`).
    #[must_use]
    pub fn region_count(&self) -> usize {
        self.regions.len()
    }

    /// Number of currently healthy regions.
    #[must_use]
    pub fn healthy_region_count(&self) -> usize {
        self.regions
            .values()
            .filter(|r| r.health == RegionHealth::Healthy)
            .count()
    }

    /// Marks an entire region as lost (`DEP-074`, `DEP-207`), dropping its
    /// local replica while leaving all surviving regions intact with zero restore delay.
    ///
    /// `region_id` is compared after [`normalize_region_name`].
    ///
    /// # Errors
    /// Returns [`GlobalTierError::UnknownRegion`] if `region_id` is not registered.
    pub fn simulate_region_loss(&mut self, region_id: &str) -> Result<(), GlobalTierError> {
        let Some(replica) =
            normalize_region_name(region_id).and_then(|name| self.regions.get_mut(&name))
        else {
            return Err(GlobalTierError::UnknownRegion);
        };
        replica.health = RegionHealth::Lost;
        replica.entries.clear();
        Ok(())
    }

    /// Commits a signed kill across all currently healthy regions if healthy
    /// count meets quorum (`DEP-072`, `DEP-206`).
    ///
    /// # Errors
    /// Returns [`GlobalTierError::QuorumUnavailable`] if fewer than quorum regions are healthy.
    pub fn commit_global_kill(
        &mut self,
        signer: &dyn Signer,
        origin_cluster: &str,
        target: RevocationTarget,
        issued_at: UnixMillis,
    ) -> Result<(SignedGlobalRevocation, usize), GlobalTierError> {
        let healthy = self.healthy_region_count();
        if healthy < self.quorum_size() {
            return Err(GlobalTierError::QuorumUnavailable);
        }
        let seq = self
            .head_sequence()
            .checked_add(1)
            .ok_or(GlobalTierError::HistoryMismatch)?;
        let entry = SignedGlobalRevocation::sign(signer, seq, origin_cluster, target, issued_at)?;
        entry.verify(&self.trusted_key)?;

        let mut committed = 0_usize;
        for replica in self.regions.values_mut() {
            if replica.health == RegionHealth::Healthy {
                replica.entries.insert(seq, entry.clone());
                committed = committed.saturating_add(1);
            }
        }
        let prior = self
            .prefixes
            .last_key_value()
            .map_or(&[][..], |(_, hash)| hash.as_bytes().as_slice());
        let prefix = sha256(&frame_fields(&[
            b"tatarus.revocation.global.prefix.v1",
            prior,
            self.trusted_key.as_bytes(),
            &SignedGlobalRevocation::transcript(seq, origin_cluster, &entry.target, issued_at),
            &entry.signature,
        ]));
        self.prefixes.insert(seq, prefix);
        self.head_sequence = seq;
        Ok((entry, committed))
    }

    /// The sequence of the last kill committed, or 0 before the first.
    /// Sequences run from 1 with no gaps: one is spent only by a commit that
    /// reached quorum.
    #[must_use]
    pub const fn head_sequence(&self) -> u64 {
        self.head_sequence
    }

    pub(crate) fn prefix(&self, sequence: u64) -> Option<Sha256Digest> {
        self.prefixes.get(&sequence).copied()
    }

    // A healthy read quorum intersects the committing quorum. The
    // monitor needs one particular signed record, not a full replay of
    // the 30-day history for every observation. Never refresh a node from
    // this lookup. Only authoritative_read checks completeness.
    pub(crate) fn drill_entry(&self, sequence: u64) -> Option<&SignedGlobalRevocation> {
        if self.healthy_region_count() < self.quorum_size() {
            return None;
        }
        let entry = self
            .regions
            .values()
            .filter(|region| region.health == RegionHealth::Healthy)
            .find_map(|region| region.entries.get(&sequence))?;
        entry.verify(&self.trusted_key).ok()?;
        (entry.sequence == sequence).then_some(entry)
    }

    pub(crate) fn authority_id(&self) -> KeyId {
        self.trusted_key.key_id()
    }

    /// Reads the authoritative union of verified entries from all healthy regions
    /// (`DEP-074`, `DEP-207`: zero restore delay on whole-region loss).
    ///
    /// # Errors
    /// Returns [`GlobalTierError::QuorumUnavailable`] if zero healthy regions remain.
    pub fn authoritative_entries(&self) -> Result<Vec<SignedGlobalRevocation>, GlobalTierError> {
        self.authoritative_read().map(|read| read.entries)
    }

    /// Reads the union of verified entries from all healthy regions, with the
    /// evidence needed to tell whether it is the whole list (`F109-3`): how
    /// many healthy regions served it, the commit quorum, and the tier's head.
    ///
    /// # Errors
    /// Returns [`GlobalTierError::QuorumUnavailable`] if zero healthy regions remain.
    pub fn authoritative_read(&self) -> Result<AuthoritativeRead, GlobalTierError> {
        let healthy_regions = self.healthy_region_count();
        if healthy_regions == 0 {
            return Err(GlobalTierError::QuorumUnavailable);
        }
        let mut merged = BTreeMap::new();
        for replica in self.regions.values() {
            if replica.health == RegionHealth::Healthy {
                for (seq, entry) in &replica.entries {
                    if entry.verify(&self.trusted_key).is_ok() {
                        merged.entry(*seq).or_insert_with(|| entry.clone());
                    }
                }
            }
        }
        Ok(AuthoritativeRead {
            entries: merged.into_values().collect(),
            head_sequence: self.head_sequence(),
            healthy_regions,
            quorum: self.quorum_size(),
        })
    }
}

/// One read of the global tier, with the evidence needed to judge whether it
/// is the whole authoritative list (`F109-3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritativeRead {
    /// Verified entries in sequence order.
    pub entries: Vec<SignedGlobalRevocation>,
    /// The tier's head when it was read ([`GlobalRevocationTier::head_sequence`]).
    pub head_sequence: u64,
    /// Healthy regions that served the read.
    pub healthy_regions: usize,
    /// The commit quorum ([`GlobalRevocationTier::quorum_size`]).
    pub quorum: usize,
}

impl AuthoritativeRead {
    /// Whether this read is the whole list: a quorum of healthy regions
    /// served it, so it meets every commit quorum, and it holds every
    /// sequence from 1 to the head, each verified (`F109-3`).
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.healthy_regions >= self.quorum
            && u64::try_from(self.entries.len()).is_ok_and(|n| n == self.head_sequence)
            && self
                .entries
                .iter()
                .zip(1_u64..)
                .all(|(entry, expected)| entry.sequence == expected)
    }
}

/// The authenticated delegation tree a call runs under, taken from the verified
/// token and the tree's record, never from the caller's own claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeFacts<'a> {
    /// The cluster where the tree started.
    pub origin_cluster: &'a str,
    /// When the tree started, or `None` if its record does not say.
    pub started_at: Option<UnixMillis>,
}

/// One call, as the revocation gate of a cluster in the global tier sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterCall<'a> {
    /// Every revocation target the call carries: its tree, workload and
    /// principal. A kill on any of them refuses the call.
    pub targets: &'a [RevocationTarget],
    /// The revocation class of the operation, from the signed Registry.
    pub operation: Operation,
    /// The tree the call runs under, or `None` for a call that starts a new
    /// tree in this cluster.
    pub tree: Option<TreeFacts<'a>>,
}

/// What a cluster knows about a call's targets, and how current that
/// knowledge is (`RMP-059`, `DEP-268`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalRevocationView {
    /// A kill on this cluster's list matches one of the call's targets.
    pub listed: bool,
    /// The age of this cluster's last full sync with the global tier, on the
    /// degradation ladder. A cluster that has never synced is
    /// [`Freshness::Unverified`].
    pub freshness: Freshness,
}

/// The revocation gate's answer for one call in a cluster of the global tier.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterAdmission {
    /// The cluster's view of the global list is current enough for the call.
    Allowed,
    /// The call runs only because two people declared partition mode for this
    /// cluster. Its receipt must carry the partition-mode flag.
    AllowedInPartitionMode,
    /// A kill on this cluster's list matches the call. Nothing lifts this.
    Revoked,
    /// The cluster's view of the global list is too old for the operation.
    Stale(Freshness),
    /// The call named no revocation target, so no kill could be checked
    /// against it. Every call carries at least its tree, workload and
    /// principal; a caller that passes none is refused, never admitted.
    NoTargets,
}

/// Per-cluster revocation view participating in the global tier (`RMP-059`,
/// `DEP-233`, `DEP-234`, `DEP-268`, `OPS-026`).
///
/// A cluster never answers "not revoked" on its own: its list holds only the
/// kills it has seen. [`Self::admit`] grades the call against the age of the
/// last full sync with the global tier, so a cluster that is cut off follows the
/// degradation ladder and one that has never synced refuses everything
/// (`CC-SWARM-014`).
///
/// That age is the longer of the caller's wall-clock age and the time the
/// node's own [`MonotonicClock`] has run since the last full sync, so a wall
/// clock that ran ahead at a sync, or is held still, cannot make the cluster
/// read younger than it is (review comment 6234683308 on `CCA-022`). The same
/// age dates the sync when the gate asks whether a tree started before it, so
/// the skew cannot make a later tree count as live either.
#[derive(Debug)]
pub struct ClusterRevocationNode {
    cluster_id: String,
    connected_to_global: bool,
    local_revocations: BTreeSet<RevocationTarget>,
    /// Denials seen only on conflicting histories. Retain the first signed
    /// issue time for storage, never as an application time or delivery request.
    conflict_denials: BTreeMap<RevocationTarget, UnixMillis>,
    applied_sequences: BTreeMap<u64, UnixMillis>,
    prefix: Option<(u64, Sha256Digest)>,
    pending_outbox: VecDeque<(RevocationTarget, UnixMillis)>,
    /// Kills issued while the outbox was full, held for reconcile (`CCA-052`).
    /// Not bounded, by design: a kill is never dropped. Kills are issued by
    /// operators, so this grows only with the kill rate while cut off.
    overflow: BTreeMap<RevocationTarget, UnixMillis>,
    last_global_sync: Option<UnixMillis>,
    /// The node's monotonic reading when its last full sync began.
    last_global_sync_monotonic: Option<Duration>,
    monotonic: MonotonicClock,
    global_head: u64,
    storage: Option<storage::Checkpoint>,
    storage_failed: bool,
}

/// A monotonic clock a [`ClusterRevocationNode`] reads at each full sync and
/// whenever it grades a call: the time since a fixed point of its own, which
/// never goes backwards.
///
/// [`MonotonicClock::system`] counts the time the host was suspended: on Linux
/// and Android it reads `CLOCK_BOOTTIME`, so a host that sleeps and resumes
/// with a wall clock that was not corrected still ages its last sync by the
/// time it slept. Elsewhere it reads [`std::time::Instant`], which on some platforms,
/// macOS among them, does not advance while the host sleeps; there that case
/// rests on the wall clock. A virtual machine its hypervisor pauses may see no
/// time pass on any guest clock, and that case too rests on the wall clock
/// being corrected on resume. Tests replace the clock with
/// [`MonotonicClock::from_fn`].
#[derive(Clone)]
pub struct MonotonicClock(Arc<dyn Fn() -> Duration + Send + Sync>);

impl MonotonicClock {
    /// The host's monotonic clock, counting suspend where the host can.
    #[must_use]
    pub fn system() -> Self {
        Self(Arc::new(system_monotonic))
    }

    /// A clock that reads `read`: the time since a fixed point. It must never
    /// go backwards.
    #[must_use]
    pub fn from_fn(read: impl Fn() -> Duration + Send + Sync + 'static) -> Self {
        Self(Arc::new(read))
    }

    fn now(&self) -> Duration {
        (self.0)()
    }
}

/// `CLOCK_BOOTTIME`: monotonic, and counting the time the host was suspended.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn system_monotonic() -> Duration {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::from_secs(u64::try_from(now.tv_sec).unwrap_or(0)).saturating_add(
        Duration::from_nanos(u64::try_from(now.tv_nsec).unwrap_or(0)),
    )
}

/// [`std::time::Instant`], measured from the first reading in this process.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn system_monotonic() -> Duration {
    use std::time::Instant;
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed()
}

impl fmt::Debug for MonotonicClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MonotonicClock")
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::system()
    }
}

impl ClusterRevocationNode {
    /// Creates a new cluster revocation node connected to the global tier.
    ///
    /// The node has not synced yet, so its freshness is
    /// [`Freshness::Unverified`] and [`Self::admit`] refuses every call until
    /// the first [`Self::sync_from_global`] succeeds.
    #[must_use]
    pub fn new(cluster_id: impl Into<String>) -> Self {
        Self {
            cluster_id: cluster_id.into(),
            connected_to_global: true,
            local_revocations: BTreeSet::new(),
            conflict_denials: BTreeMap::new(),
            applied_sequences: BTreeMap::new(),
            prefix: None,
            pending_outbox: VecDeque::new(),
            overflow: BTreeMap::new(),
            last_global_sync: None,
            last_global_sync_monotonic: None,
            monotonic: MonotonicClock::system(),
            global_head: 0,
            storage: None,
            storage_failed: false,
        }
    }

    /// Attaches single-writer storage before the first read or write.
    /// Restores queued and conflict-only denials and the signed history
    /// prefix, never freshness.
    /// Reserve the path, its `.next` staging file and `.checkpoint` guard
    /// (including guard sidecars) in a private persistent directory.
    /// Without this, restart loses the queue and the history witness.
    ///
    /// # Errors
    /// Returns [`GlobalTierError::OutboxUnreadable`] on late attachment,
    /// unsafe or unavailable storage, or a mismatched checkpoint.
    pub fn with_durable_outbox(
        mut self,
        path: impl Into<PathBuf>,
    ) -> Result<Self, GlobalTierError> {
        if self.storage.is_some()
            || self.prefix.is_some()
            || !self.local_revocations.is_empty()
            || self.last_global_sync.is_some()
        {
            return Err(GlobalTierError::OutboxUnreadable);
        }
        let (storage, text) = storage::Checkpoint::open(path.into(), &self.cluster_id)
            .map_err(|_| GlobalTierError::OutboxUnreadable)?;
        self.load_outbox(&text)?;
        self.storage = Some(storage);
        self.persist_outbox()?;
        Ok(self)
    }

    /// Whether a kill is awaiting delivery or the checkpoint needs repair.
    #[must_use]
    pub fn outbox_needs_alert(&self) -> bool {
        self.storage_failed || !self.pending_outbox.is_empty() || !self.overflow.is_empty()
    }

    /// Replaces the monotonic clock the node ages its last full sync by.
    #[must_use]
    pub fn with_monotonic_clock(mut self, clock: MonotonicClock) -> Self {
        self.monotonic = clock;
        self
    }

    /// Cluster identifier.
    #[must_use]
    pub fn cluster_id(&self) -> &str {
        &self.cluster_id
    }

    /// Simulates cutting or restoring this cluster's link to the global tier (`RMP-059`).
    pub fn set_global_connectivity(&mut self, connected: bool) {
        self.connected_to_global = connected;
    }

    /// Whether this cluster can currently reach the global tier.
    #[must_use]
    pub const fn is_connected_to_global(&self) -> bool {
        self.connected_to_global
    }

    /// Number of offline-issued revocations currently waiting in the local outbox (`AG-AUD-036`).
    #[must_use]
    pub fn pending_outbox_len(&self) -> usize {
        self.pending_outbox.len()
    }

    /// Number of kills issued while the outbox was full, held for
    /// [`Self::reconcile_with_global`] after the outbox (`CCA-052`).
    #[must_use]
    pub fn overflow_len(&self) -> usize {
        self.overflow.len()
    }

    /// Holds a kill that did not reach the global tier until
    /// [`Self::reconcile_with_global`] pushes it, and says where it is held.
    fn hold_for_global(
        &mut self,
        target: RevocationTarget,
        issued_at: UnixMillis,
    ) -> KillPropagationStatus {
        if self.pending_outbox.iter().any(|(t, _)| t == &target) {
            return KillPropagationStatus::LocalOnlyNotYetGlobal;
        }
        if self.overflow.contains_key(&target) {
            return KillPropagationStatus::LocalOnlyOutboxFull;
        }
        if self.pending_outbox.len() < MAX_PENDING_OUTBOX {
            self.pending_outbox.push_back((target, issued_at));
            return KillPropagationStatus::LocalOnlyNotYetGlobal;
        }
        self.overflow.insert(target, issued_at);
        KillPropagationStatus::LocalOnlyOutboxFull
    }

    // A repeated sequence alone does not identify the revocation. A
    // node may have committed locally since its last full read, so its
    // witness must advance on the write and outbox paths as well.
    pub(crate) fn matches_history(&self, tier: &GlobalRevocationTier) -> bool {
        !self.storage_failed
            && self
                .prefix
                .is_none_or(|(seq, digest)| tier.prefixes.get(&seq) == Some(&digest))
    }

    fn check_history(&mut self, tier: &GlobalRevocationTier) -> Result<(), GlobalTierError> {
        if self.storage_failed {
            return Err(GlobalTierError::OutboxUnreadable);
        }
        if self.matches_history(tier) {
            return Ok(());
        }
        self.last_global_sync = None;
        self.last_global_sync_monotonic = None;
        Err(GlobalTierError::HistoryMismatch)
    }

    fn remember(&mut self, tier: &GlobalRevocationTier, sequence: u64, now: UnixMillis) {
        self.applied_sequences.entry(sequence).or_insert(now);
        if self.prefix.is_none_or(|(seen, _)| sequence > seen) {
            // Only private commit and verified read paths call this
            // method. Do not discard a prior witness on an absent index.
            if let Some(digest) = tier.prefix(sequence) {
                self.prefix = Some((sequence, digest));
            }
        }
    }

    fn dispatch_kill(
        &mut self,
        tier: &mut GlobalRevocationTier,
        signer: &dyn Signer,
        target: RevocationTarget,
        issued_at: UnixMillis,
    ) -> KillDispatchReceipt {
        // Always enforce locally immediately.
        self.local_revocations.insert(target.clone());
        // This explicit request will either commit or enter the outbox.
        self.conflict_denials.remove(&target);

        let status = if self.connected_to_global && self.check_history(tier).is_ok() {
            match tier.commit_global_kill(signer, &self.cluster_id, target.clone(), issued_at) {
                Ok((entry, committed_regions)) => {
                    self.remember(tier, entry.sequence, issued_at);
                    KillPropagationStatus::GlobalCommitted {
                        sequence: entry.sequence,
                        committed_regions,
                    }
                }
                Err(_) => self.hold_for_global(target.clone(), issued_at),
            }
        } else {
            self.hold_for_global(target.clone(), issued_at)
        };

        KillDispatchReceipt {
            target,
            origin_cluster: self.cluster_id.clone(),
            issued_at,
            status: if self.persist_outbox().is_ok() {
                status
            } else {
                KillPropagationStatus::StorageFailure
            },
        }
    }

    /// Fallible kill dispatch that enforces locally immediately and returns
    /// [`GlobalTierError::OutboxFull`] if disconnected/quorum-lost and the bounded local
    /// outbox is already saturated (`AG-AUD-036`).
    ///
    /// The kill is enforced locally and held for [`Self::reconcile_with_global`]
    /// either way: the error reports that the outbox is saturated, not that the
    /// kill was dropped (`CCA-052`).
    ///
    /// # Errors
    /// Returns [`GlobalTierError::OutboxFull`] when global propagation fails and `pending_outbox`
    /// is at [`MAX_PENDING_OUTBOX`]. A failed checkpoint returns
    /// [`GlobalTierError::OutboxUnreadable`] even if the global write committed.
    pub fn try_issue_kill(
        &mut self,
        tier: &mut GlobalRevocationTier,
        signer: &dyn Signer,
        target: RevocationTarget,
        issued_at: UnixMillis,
    ) -> Result<KillDispatchReceipt, GlobalTierError> {
        let receipt = self.dispatch_kill(tier, signer, target, issued_at);
        match receipt.status {
            KillPropagationStatus::StorageFailure => Err(GlobalTierError::OutboxUnreadable),
            KillPropagationStatus::LocalOnlyOutboxFull => Err(GlobalTierError::OutboxFull),
            KillPropagationStatus::GlobalCommitted { .. }
            | KillPropagationStatus::LocalOnlyNotYetGlobal => Ok(receipt),
        }
    }

    /// Issues a kill on this cluster, forwarding to the global tier if connected
    /// (`DEP-233`) or flagging [`KillPropagationStatus::LocalOnlyNotYetGlobal`]
    /// immediately to the operator and queuing into the bounded local outbox (`DEP-234`, `AG-AUD-036`).
    ///
    /// When the outbox is full the receipt says
    /// [`KillPropagationStatus::LocalOnlyOutboxFull`], never the status of a
    /// queued kill, and the kill is still pushed by
    /// [`Self::reconcile_with_global`] (`CCA-052`).
    /// A failed checkpoint supersedes these statuses with
    /// [`KillPropagationStatus::StorageFailure`].
    pub fn issue_kill(
        &mut self,
        tier: &mut GlobalRevocationTier,
        signer: &dyn Signer,
        target: RevocationTarget,
        issued_at: UnixMillis,
    ) -> KillDispatchReceipt {
        self.dispatch_kill(tier, signer, target, issued_at)
    }

    /// Reconciles buffered local-only revocations to the global tier once connectivity and quorum
    /// return, then synchronizes remaining authoritative global entries (`AG-AUD-036`). The
    /// outbox is pushed first, then the kills issued while it was full (`CCA-052`).
    ///
    /// # Errors
    /// Returns [`GlobalTierError`] if disconnected or if global commit fails (leaving unpushed
    /// entries in the outbox), or if a checkpoint fails after a commit.
    pub fn reconcile_with_global(
        &mut self,
        tier: &mut GlobalRevocationTier,
        signer: &dyn Signer,
        now: UnixMillis,
    ) -> Result<usize, GlobalTierError> {
        if !self.connected_to_global {
            return Err(GlobalTierError::QuorumUnavailable);
        }
        self.check_history(tier)?;
        let delivered = self.drain_outbox(tier, signer, now);
        // Save the successful part even if the signer failed halfway. After
        // a crash, retry against the signed quorum log before appending.
        self.persist_outbox()?;
        let pushed = delivered?;
        let synced = self.sync_from_global(tier, now)?;
        Ok(pushed.saturating_add(synced))
    }

    fn drain_outbox(
        &mut self,
        tier: &mut GlobalRevocationTier,
        signer: &dyn Signer,
        now: UnixMillis,
    ) -> Result<usize, GlobalTierError> {
        if !self.outbox_needs_alert() {
            return Ok(0);
        }
        let mut delivered = BTreeMap::new();
        if self.storage.is_some() {
            let read = tier.authoritative_read()?;
            if !read.is_complete() {
                return Err(GlobalTierError::QuorumUnavailable);
            }
            for entry in read.entries {
                if entry.origin_cluster == self.cluster_id {
                    delivered.insert((entry.target, entry.issued_at), entry.sequence);
                }
            }
        }
        let mut pushed = 0_usize;
        while let Some((target, issued_at)) = self.pending_outbox.front().cloned().or_else(|| {
            self.overflow
                .first_key_value()
                .map(|(target, issued_at)| (target.clone(), *issued_at))
        }) {
            let sequence = if let Some(sequence) = delivered.get(&(target.clone(), issued_at)) {
                *sequence
            } else {
                let (entry, _) =
                    tier.commit_global_kill(signer, &self.cluster_id, target.clone(), issued_at)?;
                pushed = pushed.saturating_add(1);
                entry.sequence
            };
            self.remember(tier, sequence, now);
            if self.pending_outbox.pop_front().is_none() {
                let _ = self.overflow.remove(&target);
            }
        }
        Ok(pushed)
    }

    /// Synchronizes all authoritative global revocations into this cluster (`DEP-268`, `RMP-065`),
    /// returning the count of newly applied entries.
    ///
    /// A full sync records `now` as the time of the last sync, and the node's
    /// own [`MonotonicClock`] as read before the tier was. The age is never
    /// less than the monotonic time since then, so a `now` that runs ahead
    /// cannot make a cluster cut off in the meantime read younger than it is,
    /// and a replayed old `now` only makes it read older. Until the clock
    /// passes a `now` that ran ahead, the cluster is
    /// [`Freshness::Unverified`] and fails closed; the next full sync on the
    /// corrected clock ends that, as it does after a clock stepped back.
    ///
    /// # Errors
    /// Returns [`GlobalTierError::HistoryMismatch`] on rollback or a conflicting
    /// signed prefix. Storage failure returns [`GlobalTierError::OutboxUnreadable`].
    /// The node needs the original prefix after a mismatch. A storage
    /// failure requires recovery and a new node before a full sync.
    /// Returns [`GlobalTierError::QuorumUnavailable`] if this cluster is partitioned
    /// or the global tier has no healthy regions.
    pub fn sync_from_global(
        &mut self,
        tier: &GlobalRevocationTier,
        now: UnixMillis,
    ) -> Result<usize, GlobalTierError> {
        if !self.connected_to_global {
            return Err(GlobalTierError::QuorumUnavailable);
        }
        // Read before the tier answers, so the age counts the read itself.
        let contact = self.monotonic.now();
        let history = self.check_history(tier);
        let read = tier.authoritative_read()?;
        if let Err(reason) = history {
            // Keep both sets of denials. Never credit a conflicting
            // history with freshness, applied times or outbox delivery.
            for entry in read.entries {
                if self.local_revocations.insert(entry.target.clone()) {
                    self.conflict_denials.insert(entry.target, entry.issued_at);
                }
            }
            self.persist_outbox()?;
            return Err(reason);
        }
        let complete = read.is_complete();
        let mut newly_applied = 0_usize;
        for entry in read.entries {
            self.global_head = self.global_head.max(entry.sequence);
            if !self.applied_sequences.contains_key(&entry.sequence) {
                self.remember(tier, entry.sequence, now);
                // The accepted signed prefix now covers this denial.
                self.conflict_denials.remove(&entry.target);
                self.local_revocations.insert(entry.target);
                newly_applied = newly_applied.saturating_add(1);
            }
        }
        self.persist_outbox()?;
        // Every entry read is applied: an extra revocation never widens access.
        // But only a read that is the whole list makes the cluster current
        // (`F109-3`), and only such a full sync counts as contact with the
        // global tier: committing a kill does not show what others committed.
        if complete {
            self.global_head = self.global_head.max(read.head_sequence);
            self.last_global_sync = Some(now);
            // The read was live contact with the tier, whatever `now` says.
            self.last_global_sync_monotonic = Some(contact);
        }
        Ok(newly_applied)
    }

    /// When this cluster last read the whole authoritative list, if ever.
    #[must_use]
    pub const fn last_global_sync(&self) -> Option<UnixMillis> {
        self.last_global_sync
    }

    /// The highest global sequence number this cluster has applied. The
    /// heartbeat a cluster sends its gateways carries it.
    #[must_use]
    pub const fn global_head(&self) -> u64 {
        self.global_head
    }

    /// Classifies the age of the last full sync with the global tier on the
    /// degradation ladder (`DEP-268`).
    ///
    /// A cluster that has never synced, or whose clock reads earlier than its
    /// last sync, cannot know its age and is [`Freshness::Unverified`].
    /// Otherwise the age is the longer of `now` less the last sync and the
    /// node's monotonic time since that sync.
    #[must_use]
    pub fn global_freshness(&self, now: UnixMillis) -> Freshness {
        Freshness::at_gateway(self.sync_age(now))
    }

    fn sync_age(&self, now: UnixMillis) -> Option<Duration> {
        let synced = self.last_global_sync.filter(|synced| now.0 >= synced.0)?;
        let monotonic = self
            .last_global_sync_monotonic
            .map_or(Duration::ZERO, |at| self.monotonic.now().saturating_sub(at));
        Some(now.since(synced).max(monotonic))
    }

    /// Timestamp when `sequence` was applied on this cluster, if applied.
    #[must_use]
    pub fn applied_at(&self, sequence: u64) -> Option<UnixMillis> {
        self.applied_sequences.get(&sequence).copied()
    }

    /// Whether `target` is on this cluster's list (`OPS-026`).
    ///
    /// This is membership only. `false` says nothing about kills committed in
    /// other clusters that this one has not seen, so it never admits a call on
    /// its own: use [`Self::admit`]. Nothing removes an entry, and no
    /// break-glass bypass reaches this list.
    #[must_use]
    pub fn is_listed(&self, target: &RevocationTarget) -> bool {
        self.local_revocations.contains(target)
    }

    /// What this cluster knows about `targets` at `now`.
    #[must_use]
    pub fn view(&self, targets: &[RevocationTarget], now: UnixMillis) -> GlobalRevocationView {
        GlobalRevocationView {
            listed: targets.iter().any(|target| self.is_listed(target)),
            freshness: self.global_freshness(now),
        }
    }

    /// The revocation gate for one call in this cluster (`RMP-059`, `DEP-268`,
    /// `OBS-161`, `OPS-026`).
    ///
    /// - A listed target refuses the call, whatever else holds.
    /// - Otherwise the age of the last full sync with the global tier decides,
    ///   by the same ladder a gateway follows: from 5 seconds on only
    ///   read-only calls and additive internal writes on trees that started
    ///   before that sync run, from 15 minutes on only read-only calls, and a
    ///   cluster that has never synced runs nothing.
    /// - A call that names no target is refused ([`ClusterAdmission::NoTargets`]).
    /// - While two people have declared partition mode for this cluster, a
    ///   call on a tree that started here, or one that starts a new tree here,
    ///   runs whatever its class, and must be flagged in its receipt. A kill
    ///   issued elsewhere during the partition is not seen: that is the
    ///   exposure the two signers accepted. Calls on trees from other clusters
    ///   still follow the ladder, and partition mode never stands in for a
    ///   cluster that has never synced. Partition mode ends as soon as contact
    ///   returns: once this cluster has completed a full sync after the mode
    ///   was activated, it is no longer honoured, whatever its expiry. "After"
    ///   is judged on the wall clock, the only clock the declaration and the
    ///   sync share: the sync counts if its time is not before the
    ///   activation. A wall clock stepped back between the activation and the
    ///   sync can hide that sync
    ///   until the clock passes the activation again; while syncs go on, the
    ///   cluster is current and the mode is not used, so the exposure is that
    ///   the declaration still covers a new cut in that window, up to its
    ///   expiry or [`PartitionModeController::end_partition_mode`].
    pub fn admit(
        &self,
        call: &ClusterCall<'_>,
        partitions: &PartitionModeController,
        now: UnixMillis,
    ) -> ClusterAdmission {
        if call.targets.is_empty() {
            return ClusterAdmission::NoTargets;
        }
        let view = self.view(call.targets, now);
        if view.listed {
            return ClusterAdmission::Revoked;
        }
        if view
            .freshness
            .permits(call.operation, self.tree_predates_sync(call.tree, now))
        {
            return ClusterAdmission::Allowed;
        }
        let tree_starts_here = call
            .tree
            .is_none_or(|tree| tree.origin_cluster == self.cluster_id);
        let partition_in_force = partitions
            .partition_active_since(&self.cluster_id, now)
            .zip(self.last_global_sync)
            .is_some_and(|(since, synced)| synced.0 < since.0);
        if view.freshness != Freshness::Unverified && tree_starts_here && partition_in_force {
            return ClusterAdmission::AllowedInPartitionMode;
        }
        ClusterAdmission::Stale(view.freshness)
    }

    /// Whether the tree is live: it started before the last full sync, so every
    /// kill committed before it started is on this cluster's list.
    ///
    /// The sync is dated `now` less its age, not by its own stamp: the age is
    /// the longer of the wall and monotonic ages, so this date is never later
    /// than the stamp, and a stamp taken on a clock that ran ahead cannot make
    /// a tree that started after the sync count as live.
    fn tree_predates_sync(&self, tree: Option<TreeFacts<'_>>, now: UnixMillis) -> bool {
        self.sync_age(now)
            .map(|age| now.minus(age))
            .zip(tree.and_then(|tree| tree.started_at))
            .is_some_and(|(synced, started)| (1..synced.0).contains(&started.0))
    }
}

fn outbox_line(bucket: &str, target: &RevocationTarget, issued_at: UnixMillis) -> String {
    let (kind, id) = target.canonical_tag();
    format!("{bucket}\t{kind}\t{id}\t{}\n", issued_at.as_millis())
}

fn parse_outbox_line(line: &str) -> Option<(&str, RevocationTarget, UnixMillis)> {
    let mut parts = line.split('\t');
    let bucket = parts.next()?;
    let kind = parts.next()?;
    let id = parts.next()?;
    let issued_at = UnixMillis(parts.next()?.parse().ok()?);
    if parts.next().is_some() {
        return None;
    }
    let target = match kind {
        "tree" => RevocationTarget::Tree(Txn::parse(id).ok()?),
        "workload" => RevocationTarget::Workload(SpiffeId::parse(id).ok()?),
        "principal" => RevocationTarget::Principal(Subject::parse(id).ok()?),
        _ => return None,
    };
    Some((bucket, target, issued_at))
}
