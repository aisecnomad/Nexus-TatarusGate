//! Authoritative multi-region global revocation tier (`RMP-059`, `RMP-065`,
//! `DEP-072`, `DEP-074`, `DEP-206`, `DEP-207`, `DEP-233`, `DEP-234`,
//! `DEP-268`, `OPS-026`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{KeyId, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_crypto::{PublicKey, SignError, Signer, frame_fields};
use thiserror::Error;

/// Minimum number of distinct regions required for the global revocation tier (`DEP-206`).
pub const MIN_GLOBAL_REGIONS: usize = 3;

/// Maximum cross-cluster kill propagation time (`DEP-268`, `RMP-065`): 5 seconds.
pub const MAX_GLOBAL_KILL_PROPAGATION: Duration = Duration::from_secs(5);

/// Domain tag for signed global revocation entries.
pub const GLOBAL_REVOCATION_DOMAIN: &[u8] = b"tatarus.revocation.global.entry.v1";

/// Maximum offline revocation targets buffered in [`ClusterRevocationNode`] before failing closed (`AG-AUD-036`).
pub const MAX_PENDING_OUTBOX: usize = 4_096;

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
    /// Cluster local revocation outbox reached capacity while disconnected (`AG-AUD-036`).
    #[error("cluster revocation outbox is full")]
    OutboxFull,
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
    /// Originating cluster accepted the kill locally, queued it for global
    /// reconciliation, and could NOT yet reach global quorum; explicitly flagged
    /// to the operator at issue time (`DEP-234`).
    LocalOnlyNotYetGlobal,
    /// Originating cluster accepted the kill locally, but could NOT reach global
    /// quorum AND its bounded local outbox was already saturated (`AG-AUD-036`);
    /// operator MUST manually reconcile once global connectivity returns.
    LocalOnlyOutboxFull,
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
    next_sequence: u64,
}

impl GlobalRevocationTier {
    /// Creates a global revocation tier spanning at least [`MIN_GLOBAL_REGIONS`] (3)
    /// distinct regions (`DEP-206`).
    ///
    /// # Errors
    /// Returns [`GlobalTierError::InsufficientRegions`] if fewer than 3 distinct
    /// non-empty region identifiers are supplied.
    pub fn new(
        region_ids: impl IntoIterator<Item = String>,
        trusted_key: PublicKey,
    ) -> Result<Self, GlobalTierError> {
        let mut regions = BTreeMap::new();
        for rid in region_ids {
            let trimmed = rid.trim().to_owned();
            if !trimmed.is_empty() {
                regions.insert(
                    trimmed,
                    RegionReplica {
                        health: RegionHealth::Healthy,
                        entries: BTreeMap::new(),
                    },
                );
            }
        }
        if regions.len() < MIN_GLOBAL_REGIONS {
            return Err(GlobalTierError::InsufficientRegions);
        }
        Ok(Self {
            regions,
            trusted_key,
            next_sequence: 1,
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
    /// # Errors
    /// Returns [`GlobalTierError::UnknownRegion`] if `region_id` is not registered.
    pub fn simulate_region_loss(&mut self, region_id: &str) -> Result<(), GlobalTierError> {
        let Some(replica) = self.regions.get_mut(region_id) else {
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
        let seq = self.next_sequence;
        let entry = SignedGlobalRevocation::sign(signer, seq, origin_cluster, target, issued_at)?;
        entry.verify(&self.trusted_key)?;

        let mut committed = 0_usize;
        for replica in self.regions.values_mut() {
            if replica.health == RegionHealth::Healthy {
                replica.entries.insert(seq, entry.clone());
                committed = committed.saturating_add(1);
            }
        }
        self.next_sequence = self.next_sequence.saturating_add(1);
        Ok((entry, committed))
    }

    /// Reads the authoritative union of verified entries from all healthy regions
    /// (`DEP-074`, `DEP-207`: zero restore delay on whole-region loss).
    ///
    /// # Errors
    /// Returns [`GlobalTierError::QuorumUnavailable`] if zero healthy regions remain.
    pub fn authoritative_entries(&self) -> Result<Vec<SignedGlobalRevocation>, GlobalTierError> {
        if self.healthy_region_count() == 0 {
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
        Ok(merged.into_values().collect())
    }
}

/// Per-cluster revocation view participating in the global tier (`RMP-059`,
/// `DEP-233`, `DEP-234`, `DEP-268`, `OPS-026`).
#[derive(Debug)]
pub struct ClusterRevocationNode {
    cluster_id: String,
    connected_to_global: bool,
    local_revocations: BTreeSet<RevocationTarget>,
    applied_sequences: BTreeMap<u64, UnixMillis>,
    pending_outbox: VecDeque<(RevocationTarget, UnixMillis)>,
    outbox_dropped_count: u64,
}

impl ClusterRevocationNode {
    /// Creates a new cluster revocation node connected to the global tier.
    #[must_use]
    pub fn new(cluster_id: impl Into<String>) -> Self {
        Self {
            cluster_id: cluster_id.into(),
            connected_to_global: true,
            local_revocations: BTreeSet::new(),
            applied_sequences: BTreeMap::new(),
            pending_outbox: VecDeque::new(),
            outbox_dropped_count: 0,
        }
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

    /// Cumulative count of offline-issued revocations enforced locally that could
    /// NOT be queued for automatic global reconciliation because `pending_outbox`
    /// was saturated (`AG-AUD-036`).
    #[must_use]
    pub const fn outbox_dropped_count(&self) -> u64 {
        self.outbox_dropped_count
    }

    fn enqueue_outbox(
        &mut self,
        target: RevocationTarget,
        issued_at: UnixMillis,
    ) -> Result<(), GlobalTierError> {
        if self.pending_outbox.iter().any(|(t, _)| t == &target) {
            return Ok(());
        }
        if self.pending_outbox.len() >= MAX_PENDING_OUTBOX {
            self.outbox_dropped_count = self.outbox_dropped_count.saturating_add(1);
            return Err(GlobalTierError::OutboxFull);
        }
        self.pending_outbox.push_back((target, issued_at));
        Ok(())
    }

    /// Fallible kill dispatch that enforces locally immediately and returns
    /// [`GlobalTierError::OutboxFull`] if disconnected/quorum-lost and the bounded local
    /// outbox is already saturated (`AG-AUD-036`).
    ///
    /// # Errors
    /// Returns [`GlobalTierError::OutboxFull`] when global propagation fails and `pending_outbox`
    /// is at [`MAX_PENDING_OUTBOX`].
    pub fn try_issue_kill(
        &mut self,
        tier: &mut GlobalRevocationTier,
        signer: &dyn Signer,
        target: RevocationTarget,
        issued_at: UnixMillis,
    ) -> Result<KillDispatchReceipt, GlobalTierError> {
        // Always enforce locally immediately.
        self.local_revocations.insert(target.clone());

        let status = if self.connected_to_global {
            match tier.commit_global_kill(signer, &self.cluster_id, target.clone(), issued_at) {
                Ok((entry, committed_regions)) => {
                    self.applied_sequences.insert(entry.sequence, issued_at);
                    KillPropagationStatus::GlobalCommitted {
                        sequence: entry.sequence,
                        committed_regions,
                    }
                }
                Err(_) => {
                    self.enqueue_outbox(target.clone(), issued_at)?;
                    KillPropagationStatus::LocalOnlyNotYetGlobal
                }
            }
        } else {
            self.enqueue_outbox(target.clone(), issued_at)?;
            KillPropagationStatus::LocalOnlyNotYetGlobal
        };

        Ok(KillDispatchReceipt {
            target,
            origin_cluster: self.cluster_id.clone(),
            issued_at,
            status,
        })
    }

    /// Issues a kill on this cluster, forwarding to the global tier if connected
    /// (`DEP-233`), flagging [`KillPropagationStatus::LocalOnlyNotYetGlobal`] when
    /// queued into the bounded local outbox (`DEP-234`), or explicitly returning
    /// [`KillPropagationStatus::LocalOnlyOutboxFull`] if the outbox is saturated
    /// so operators are never misled that an unqueued kill will auto-reconcile
    /// (`AG-AUD-036`).
    pub fn issue_kill(
        &mut self,
        tier: &mut GlobalRevocationTier,
        signer: &dyn Signer,
        target: RevocationTarget,
        issued_at: UnixMillis,
    ) -> KillDispatchReceipt {
        match self.try_issue_kill(tier, signer, target.clone(), issued_at) {
            Ok(receipt) => receipt,
            Err(GlobalTierError::OutboxFull) => KillDispatchReceipt {
                target,
                origin_cluster: self.cluster_id.clone(),
                issued_at,
                status: KillPropagationStatus::LocalOnlyOutboxFull,
            },
            Err(_) => KillDispatchReceipt {
                target,
                origin_cluster: self.cluster_id.clone(),
                issued_at,
                status: KillPropagationStatus::LocalOnlyNotYetGlobal,
            },
        }
    }

    /// Reconciles buffered local-only revocations to the global tier once connectivity and quorum
    /// return, then synchronizes remaining authoritative global entries (`AG-AUD-036`).
    ///
    /// # Errors
    /// Returns [`GlobalTierError`] if disconnected or if global commit fails (leaving unpushed
    /// entries in the outbox).
    pub fn reconcile_with_global(
        &mut self,
        tier: &mut GlobalRevocationTier,
        signer: &dyn Signer,
        now: UnixMillis,
    ) -> Result<usize, GlobalTierError> {
        if !self.connected_to_global {
            return Err(GlobalTierError::QuorumUnavailable);
        }
        let mut pushed = 0_usize;
        while let Some((target, issued_at)) = self.pending_outbox.front().cloned() {
            let (entry, _) =
                tier.commit_global_kill(signer, &self.cluster_id, target, issued_at)?;
            self.applied_sequences.insert(entry.sequence, now);
            let _ = self.pending_outbox.pop_front();
            pushed = pushed.saturating_add(1);
        }
        let synced = self.sync_from_global(tier, now)?;
        Ok(pushed.saturating_add(synced))
    }

    /// Synchronizes all authoritative global revocations into this cluster (`DEP-268`, `RMP-065`),
    /// returning the count of newly applied entries.
    ///
    /// # Errors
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
        let entries = tier.authoritative_entries()?;
        let mut newly_applied = 0_usize;
        for entry in entries {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                self.applied_sequences.entry(entry.sequence)
            {
                slot.insert(now);
                self.local_revocations.insert(entry.target);
                newly_applied = newly_applied.saturating_add(1);
            }
        }
        Ok(newly_applied)
    }

    /// Timestamp when `sequence` was applied on this cluster, if applied.
    #[must_use]
    pub fn applied_at(&self, sequence: u64) -> Option<UnixMillis> {
        self.applied_sequences.get(&sequence).copied()
    }

    /// Checks whether `target` is revoked (`OPS-026`).
    ///
    /// A break-glass bypass NEVER lifts or suspends a revocation entry!
    #[must_use]
    pub fn is_revoked(&self, target: &RevocationTarget, break_glass_bypass: bool) -> bool {
        let _bypass_cannot_lift_revocation = break_glass_bypass;
        self.local_revocations.contains(target)
    }
}
