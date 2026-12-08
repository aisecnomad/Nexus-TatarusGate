//! Fenced-failover Token Service database with atomic mint transactions,
//! high-impact running totals, single-use approval consumption, monotonic taint
//! watermarks, 50 ms deadline enforcement, and zone-loss survival
//! (`RMP-037`, `RMP-038`, `RMP-041`, `DEP-076`, `DEP-077`, `DEP-078`,
//! `DEP-086`, `DEP-087`, `DEP-097`, `DEP-155`, `DEP-165`, `DEP-166`,
//! `DEP-168`, `DEP-171`, `DEP-172`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{TaintFlags, TicketId, Txn, UnixMillis};
use thiserror::Error;

use crate::topology::{MIN_POSTGRES_ZONES, normalize_zone_name};

/// Maximum primary PostgreSQL call deadline (`DEP-165`): 50 ms.
pub const PRIMARY_DB_DEADLINE: Duration = Duration::from_millis(50);

/// Maximum lifetime of already-live trees if the entire primary database is
/// lost in a region (`DEP-171`): 60 seconds.
pub const PRIMARY_LOSS_TREE_SURVIVAL: Duration = Duration::from_secs(60);

/// Monotonic fencing epoch issued to each primary (`RMP-038`, `DEP-078`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FencingEpoch(pub u64);

/// Lease held by a Token Service database primary (`RMP-038`, `DEP-078`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryLease {
    /// Primary instance identifier.
    pub primary_id: String,
    /// Availability zone hosting this primary.
    pub zone: String,
    /// Monotonic fencing epoch. Any write carrying an epoch below the store's
    /// current epoch is rejected immediately.
    pub epoch: FencingEpoch,
}

/// Availability state of the cluster's primary database (`DEP-166`, `DEP-168`, `DEP-171`, `DEP-172`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterDbState {
    /// Primary is healthy and accepting fenced writes.
    Healthy,
    /// Failover is underway: live trees keep reading from replicas (`DEP-166`),
    /// while new trees, approvals and Registry writes wait (`DEP-168`).
    FailoverInProgress,
    /// Region lost the primary database entirely: live trees end within 60 s
    /// (`DEP-171`) and governed traffic stops until restored (`DEP-172`).
    PrimaryLost {
        /// Timestamp when primary loss occurred.
        lost_at: UnixMillis,
    },
}

/// Authoritative delegation-tree (`Txn`) state stored in PostgreSQL (`DEP-086`, `DEP-087`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnRecord {
    /// Delegation tree identifier.
    pub txn: Txn,
    /// Tenant identifier.
    pub tenant_id: String,
    /// Authoritative taint flags (monotonically non-decreasing across mints).
    pub taint_watermark: TaintFlags,
    /// Remaining call budget.
    pub remaining_calls: u64,
    /// Remaining delegation hops.
    pub remaining_hops: u8,
    /// Creation timestamp.
    pub created_at: UnixMillis,
}

/// Atomic mint transaction written in PostgreSQL by the Token Service
/// (`RMP-037`, `DEP-076`, `DEP-097`).
#[derive(Debug, Clone)]
pub struct MintTransaction {
    /// Tenant owning the call.
    pub tenant_id: String,
    /// Delegation tree (`Txn`) being minted for.
    pub txn: Txn,
    /// High-impact limit bucket key (e.g. `"daily_refund_usd_cents"`).
    pub limit_bucket: String,
    /// Amount to add to the high-impact running total (`RMP-037`).
    pub spend_amount: u64,
    /// Hard cap on the running total (`DEP-097`).
    pub hard_limit: u64,
    /// Optional human-approval ticket consumed atomically in this mint (`DEP-076`).
    pub consume_approval: Option<TicketId>,
    /// Optional taint flags to OR into the tree's taint watermark (`DEP-076`).
    pub raise_taint: TaintFlags,
}

/// Receipt of a committed atomic mint transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintCommitReceipt {
    /// Epoch under which the transaction committed.
    pub epoch: FencingEpoch,
    /// New cumulative running total for `(tenant_id, limit_bucket)`.
    pub new_running_total: u64,
    /// Updated taint watermark for `txn`.
    pub new_taint_watermark: TaintFlags,
    /// Number of surviving zones holding the committed state (`DEP-077`).
    pub replicated_zones: usize,
}

/// Errors returned by [`FencedTokenDatabase`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StateStoreError {
    /// Fewer than 3 distinct availability zones were supplied (`RMP-041`). Names
    /// are compared after [`normalize_zone_name`], so case variants of one name
    /// count once (`CCA-024`).
    #[error("PostgreSQL state store requires at least 3 distinct zones (RMP-041)")]
    InsufficientZones,
    /// A zone name is not a DNS label after trimming and ASCII lowercasing (`CCA-024`).
    #[error("zone name is not a DNS label (CCA-024)")]
    InvalidZoneName,
    /// Named zone does not exist or is offline.
    #[error("zone is unknown or unavailable")]
    ZoneUnavailable,
    /// Former primary attempted a write with a stale fencing epoch (`RMP-038`, `DEP-078`).
    #[error(
        "stale primary fenced: lease epoch {lease_epoch} < current epoch {current_epoch} (RMP-038)"
    )]
    FencedStalePrimary {
        /// Epoch presented by the former primary.
        lease_epoch: u64,
        /// Current authoritative epoch.
        current_epoch: u64,
    },
    /// Database call exceeded the 50 ms primary deadline (`DEP-165`).
    #[error("primary database exceeded 50 ms deadline (DEP-165)")]
    DeadlineExceeded,
    /// Database is failing over: new trees, approvals, and Registry writes must wait (`DEP-168`).
    #[error("database failover in progress; write operations must wait (DEP-168)")]
    FailoverWait,
    /// Primary database is lost; governed traffic stops until restored (`DEP-172`).
    #[error("primary database lost; governed traffic stopped until restored (DEP-172)")]
    PrimaryLostStopped,
    /// Primary database was lost more than 60 seconds ago; live tree has ended (`DEP-171`).
    #[error("live tree ended after 60 seconds without primary database (DEP-171)")]
    LiveTreeExpiredAfterPrimaryLoss,
    /// High-impact running total would exceed the hard limit (`RMP-037`, `DEP-097`).
    #[error(
        "high-impact hard limit exceeded: current {current} + requested {requested} > limit {limit}"
    )]
    HighImpactLimitExceeded {
        /// Current committed running total.
        current: u64,
        /// Requested spend amount.
        requested: u64,
        /// Hard limit.
        limit: u64,
    },
    /// Approval ticket was already consumed in an earlier mint transaction (`DEP-076`).
    #[error("approval ticket has already been consumed")]
    ApprovalAlreadyConsumed,
    /// Delegation tree (`Txn`) does not exist in the store.
    #[error("delegation tree record not found")]
    UnknownTxn,
    /// Mint transaction tenant does not match the delegation tree owner (`DEP-086`).
    #[error("mint transaction tenant does not match delegation tree tenant")]
    TenantMismatch,
    /// Delegation tree (`Txn`) already exists and cannot be overwritten (`DEP-086`).
    #[error("delegation tree already exists and cannot be overwritten")]
    DuplicateTxn,
    /// Fewer than 2 of 3 zones are online to satisfy database write quorum (`DEP-077`).
    #[error("fenced token database lost zone write quorum")]
    QuorumUnavailable,
    /// Delegation tree has zero remaining call budget (`AG-AUD-035`).
    #[error("delegation tree call budget exhausted")]
    CallBudgetExhausted,
    /// Caller attempted to raise an established bucket's authoritative `hard_limit` (`F111-1`, `TG-AUD-061`).
    #[error(
        "mint transaction attempted to raise authoritative bucket hard limit from {configured} to {requested}"
    )]
    HardLimitTampered {
        /// Authoritative bucket ceiling stored in the database.
        configured: u64,
        /// Higher ceiling supplied by the caller.
        requested: u64,
    },
}

#[derive(Debug, Clone, Default)]
struct ZoneReplicaState {
    online: bool,
    commit_seq: u64,
    running_totals: BTreeMap<(String, String), u64>,
    bucket_limits: BTreeMap<(String, String), u64>,
    consumed_approvals: BTreeSet<TicketId>,
    txns: BTreeMap<Txn, TxnRecord>,
}

/// Three-zone fenced-failover Token Service database (`RMP-037`, `RMP-038`,
/// `RMP-041`, `DEP-076..078`, `DEP-086..087`, `DEP-097`, `DEP-155`,
/// `DEP-165..172`).
#[derive(Debug)]
pub struct FencedTokenDatabase {
    zones: BTreeMap<String, ZoneReplicaState>,
    active_lease: PrimaryLease,
    db_state: ClusterDbState,
    /// Every instant at which the primary was lost, kept after the database is
    /// restored (`CCA-019`). A tree that existed at a loss ends 60 s after it
    /// (`DEP-171`) whether or not a failover restored the primary in between,
    /// so these instants are the watermarks that [`Self::read_live_txn`] and
    /// [`Self::commit_mint_tx`] check for the rest of the database's life.
    primary_losses: BTreeSet<UnixMillis>,
}

impl FencedTokenDatabase {
    /// Creates a 3-zone PostgreSQL state store and returns the initial [`PrimaryLease`] (`RMP-041`).
    ///
    /// Zone names are compared after [`normalize_zone_name`], the same spelling
    /// [`crate::StoreDeploymentConfig::validate`] counts by, so `"AZ-1"`,
    /// `"az-1"` and `"az-1 "` are one zone, not three failure domains (`CCA-024`).
    ///
    /// # Errors
    /// Returns [`StateStoreError::InvalidZoneName`] if a name is not a DNS label and
    /// [`StateStoreError::InsufficientZones`] if fewer than 3 distinct zones remain.
    pub fn new(
        zone_names: impl IntoIterator<Item = String>,
        initial_primary_id: impl Into<String>,
    ) -> Result<(Self, PrimaryLease), StateStoreError> {
        let mut zones = BTreeMap::new();
        for z in zone_names {
            let normalized = normalize_zone_name(&z).ok_or(StateStoreError::InvalidZoneName)?;
            zones.insert(
                normalized,
                ZoneReplicaState {
                    online: true,
                    ..ZoneReplicaState::default()
                },
            );
        }
        if zones.len() < MIN_POSTGRES_ZONES {
            return Err(StateStoreError::InsufficientZones);
        }
        let first_zone = zones.keys().next().cloned().unwrap_or_default();
        let lease = PrimaryLease {
            primary_id: initial_primary_id.into(),
            zone: first_zone,
            epoch: FencingEpoch(1),
        };
        Ok((
            Self {
                zones,
                active_lease: lease.clone(),
                db_state: ClusterDbState::Healthy,
                primary_losses: BTreeSet::new(),
            },
            lease,
        ))
    }

    /// Instants at which the primary was lost, oldest first (`CCA-019`). They
    /// survive a restoring failover: trees that existed at a loss stay ended.
    pub fn primary_losses(&self) -> impl Iterator<Item = UnixMillis> + '_ {
        self.primary_losses.iter().copied()
    }

    /// Whether a tree created at `created_at` has ended under `DEP-171` as seen at
    /// `now`: it existed at a primary loss and 60 s have passed since that loss,
    /// or the clock reads earlier than that loss and cannot be trusted. The verdict
    /// does not depend on whether the primary has since been restored (`CCA-019`).
    fn tree_ended_after_primary_loss(&self, created_at: UnixMillis, now: UnixMillis) -> bool {
        self.primary_losses.iter().any(|&lost_at| {
            created_at.0 <= lost_at.0
                && (now.0 < lost_at.0 || now.since(lost_at) > PRIMARY_LOSS_TREE_SURVIVAL)
        })
    }

    /// Current authoritative [`FencingEpoch`].
    #[must_use]
    pub const fn current_epoch(&self) -> FencingEpoch {
        self.active_lease.epoch
    }

    /// Current [`ClusterDbState`].
    #[must_use]
    pub const fn db_state(&self) -> ClusterDbState {
        self.db_state
    }

    /// Number of currently online availability zones.
    #[must_use]
    pub fn online_zone_count(&self) -> usize {
        self.zones.values().filter(|z| z.online).count()
    }

    /// Simulates losing one availability zone (`RMP-041`, `DEP-077`, `DEP-087`).
    /// If the primary resided in the lost zone, caller must invoke [`Self::complete_failover`].
    ///
    /// A lost primary stays [`ClusterDbState::PrimaryLost`]: losing a zone on top
    /// of it does not relabel the outage as a failover (`CCA-019`).
    ///
    /// # Errors
    /// Returns [`StateStoreError::ZoneUnavailable`] if `zone` is unknown.
    pub fn simulate_zone_loss(&mut self, zone: &str) -> Result<(), StateStoreError> {
        let zone = normalize_zone_name(zone).ok_or(StateStoreError::ZoneUnavailable)?;
        let Some(replica) = self.zones.get_mut(&zone) else {
            return Err(StateStoreError::ZoneUnavailable);
        };
        replica.online = false;
        if self.active_lease.zone == zone && self.db_state == ClusterDbState::Healthy {
            self.db_state = ClusterDbState::FailoverInProgress;
        }
        Ok(())
    }

    /// Restores a previously lost availability zone, resynchronizing its replica
    /// snapshot from the highest-commit online zone before marking it online.
    ///
    /// # Errors
    /// Returns [`StateStoreError::ZoneUnavailable`] if `zone` is unknown or no
    /// online replica remains to resynchronize from.
    pub fn recover_zone(&mut self, zone: &str) -> Result<(), StateStoreError> {
        let zone = normalize_zone_name(zone).ok_or(StateStoreError::ZoneUnavailable)?;
        if !self.zones.contains_key(&zone) {
            return Err(StateStoreError::ZoneUnavailable);
        }
        let source = self
            .authoritative_online_replica()
            .cloned()
            .ok_or(StateStoreError::ZoneUnavailable)?;
        let Some(target) = self.zones.get_mut(&zone) else {
            return Err(StateStoreError::ZoneUnavailable);
        };
        if !target.online {
            target.commit_seq = source.commit_seq;
            target.running_totals = source.running_totals;
            target.bucket_limits = source.bucket_limits;
            target.consumed_approvals = source.consumed_approvals;
            target.txns = source.txns;
            target.online = true;
        }
        Ok(())
    }

    fn authoritative_online_replica(&self) -> Option<&ZoneReplicaState> {
        if self.db_state == ClusterDbState::Healthy
            && let Some(primary) = self.zones.get(&self.active_lease.zone)
            && primary.online
        {
            return Some(primary);
        }
        self.zones
            .values()
            .filter(|r| r.online)
            .max_by_key(|r| r.commit_seq)
    }

    /// Begins a planned or unplanned failover (`DEP-166`, `DEP-168`).
    ///
    /// A lost primary stays [`ClusterDbState::PrimaryLost`] until
    /// [`Self::complete_failover`] installs a new fenced primary: beginning a
    /// failover never turns a stopped region back into one whose trees read
    /// without limit (`CCA-019`).
    pub fn begin_failover(&mut self) {
        if self.db_state == ClusterDbState::Healthy {
            self.db_state = ClusterDbState::FailoverInProgress;
        }
    }

    /// Completes a fenced failover to `new_primary_id` in `new_zone`, strictly
    /// incrementing [`FencingEpoch`] so any partitioned former primary is
    /// permanently fenced (`RMP-038`, `DEP-078`).
    ///
    /// This is also how a region leaves [`ClusterDbState::PrimaryLost`]. The loss
    /// stays on record: trees that existed at it still end 60 s after it
    /// (`DEP-171`, `CCA-019`); only trees opened on the new primary are unaffected.
    ///
    /// # Errors
    /// Returns [`StateStoreError::ZoneUnavailable`] if `new_zone` is not online.
    pub fn complete_failover(
        &mut self,
        new_primary_id: impl Into<String>,
        new_zone: &str,
    ) -> Result<PrimaryLease, StateStoreError> {
        let new_zone = normalize_zone_name(new_zone).ok_or(StateStoreError::ZoneUnavailable)?;
        let is_online = self.zones.get(&new_zone).is_some_and(|z| z.online);
        if !is_online {
            return Err(StateStoreError::ZoneUnavailable);
        }
        let next_epoch = FencingEpoch(self.active_lease.epoch.0.saturating_add(1));
        let new_lease = PrimaryLease {
            primary_id: new_primary_id.into(),
            zone: new_zone,
            epoch: next_epoch,
        };
        self.active_lease = new_lease.clone();
        self.db_state = ClusterDbState::Healthy;
        Ok(new_lease)
    }

    /// Marks the entire primary database as lost in the region (`DEP-171`, `DEP-172`).
    ///
    /// The instant is kept for the life of the database (`CCA-019`): see
    /// [`Self::primary_losses`]. A loss reported while one is already in force
    /// keeps the earlier instant as the state's `lost_at`, since trees end from
    /// the first loss, and records the later one too.
    pub fn simulate_primary_loss(&mut self, lost_at: UnixMillis) {
        self.primary_losses.insert(lost_at);
        if !matches!(self.db_state, ClusterDbState::PrimaryLost { .. }) {
            self.db_state = ClusterDbState::PrimaryLost { lost_at };
        }
    }

    fn verify_write_lease(
        &self,
        lease: &PrimaryLease,
        observed_latency: Duration,
    ) -> Result<(), StateStoreError> {
        if observed_latency > PRIMARY_DB_DEADLINE {
            return Err(StateStoreError::DeadlineExceeded);
        }
        match self.db_state {
            ClusterDbState::Healthy => {}
            ClusterDbState::FailoverInProgress => return Err(StateStoreError::FailoverWait),
            ClusterDbState::PrimaryLost { .. } => return Err(StateStoreError::PrimaryLostStopped),
        }
        if lease.epoch != self.active_lease.epoch
            || lease.primary_id != self.active_lease.primary_id
            || lease.zone != self.active_lease.zone
        {
            return Err(StateStoreError::FencedStalePrimary {
                lease_epoch: lease.epoch.0,
                current_epoch: self.active_lease.epoch.0,
            });
        }
        let online_zones = self.zones.values().filter(|r| r.online).count();
        if online_zones < 2 {
            return Err(StateStoreError::QuorumUnavailable);
        }
        Ok(())
    }

    /// Pins the authoritative `hard_limit` for `(tenant_id, limit_bucket)` across
    /// all online zones (`F111-1`, `TG-AUD-061`, `DEP-097`).
    ///
    /// Once configured, any subsequent [`Self::commit_mint_tx`] call attempting
    /// to pass a higher `hard_limit` fails closed with
    /// [`StateStoreError::HardLimitTampered`], and narrowing cannot drop below
    /// already-committed spend.
    ///
    /// # Errors
    /// Returns [`StateStoreError`] if fenced, timed out, failing over, or below
    /// already-committed spend.
    pub fn configure_bucket_limit(
        &mut self,
        lease: &PrimaryLease,
        tenant_id: impl Into<String>,
        limit_bucket: impl Into<String>,
        hard_limit: u64,
        observed_latency: Duration,
    ) -> Result<(), StateStoreError> {
        self.verify_write_lease(lease, observed_latency)?;
        let key = (tenant_id.into(), limit_bucket.into());
        let primary_replica = self
            .zones
            .get(&self.active_lease.zone)
            .filter(|r| r.online)
            .ok_or(StateStoreError::ZoneUnavailable)?;
        let current = primary_replica
            .running_totals
            .get(&key)
            .copied()
            .unwrap_or(0);
        if current > hard_limit {
            return Err(StateStoreError::HighImpactLimitExceeded {
                current,
                requested: 0,
                limit: hard_limit,
            });
        }
        for replica in self.zones.values_mut() {
            if replica.online {
                replica.bucket_limits.insert(key.clone(), hard_limit);
                replica.commit_seq = replica.commit_seq.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Registers a new delegation tree (`Txn`) record across all online zones (`DEP-086`, `DEP-168`).
    ///
    /// # Errors
    /// Returns [`StateStoreError`] if fenced, timed out, or failing over.
    pub fn open_txn(
        &mut self,
        lease: &PrimaryLease,
        record: TxnRecord,
        observed_latency: Duration,
    ) -> Result<(), StateStoreError> {
        self.verify_write_lease(lease, observed_latency)?;
        let primary_replica = self
            .zones
            .get(&self.active_lease.zone)
            .filter(|r| r.online)
            .ok_or(StateStoreError::ZoneUnavailable)?;
        if primary_replica.txns.contains_key(&record.txn) {
            return Err(StateStoreError::DuplicateTxn);
        }
        for replica in self.zones.values_mut() {
            if replica.online {
                replica.txns.insert(record.txn.clone(), record.clone());
                replica.commit_seq = replica.commit_seq.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Executes `io_work` under a monotonic [`std::time::Instant`] stopwatch and
    /// commits `tx` only if wall-clock elapsed time stays within
    /// [`PRIMARY_DB_DEADLINE`] (`50 ms`, `DEP-165`, `TG-AUD-061`). `now` is the
    /// authenticated time of the mint, as for [`Self::commit_mint_tx`].
    ///
    /// # Errors
    /// Fails closed with [`StateStoreError::DeadlineExceeded`] without mutating
    /// any state if `io_work` exceeds 50 ms.
    pub fn commit_mint_tx_measured<F>(
        &mut self,
        lease: &PrimaryLease,
        tx: &MintTransaction,
        now: UnixMillis,
        io_work: F,
    ) -> Result<MintCommitReceipt, StateStoreError>
    where
        F: FnOnce() -> Result<(), StateStoreError>,
    {
        let started = std::time::Instant::now();
        io_work()?;
        let elapsed = started.elapsed();
        self.commit_mint_tx(lease, tx, elapsed, now)
    }

    /// Commits an atomic mint transaction updating high-impact running totals,
    /// single-use approval consumption, and monotonic taint watermark together
    /// across all online zones (`RMP-037`, `RMP-038`, `DEP-076`, `DEP-077`,
    /// `DEP-078`, `DEP-097`, `DEP-155`, `DEP-165`).
    ///
    /// `now` is the authenticated time of the mint. A tree that existed at a
    /// primary loss has ended 60 s after it (`DEP-171`) even once a failover has
    /// restored the primary, and no mint lands on it (`CCA-019`).
    ///
    /// # Errors
    /// Returns [`StateStoreError`] without mutating any state if the primary is
    /// fenced, the 50 ms deadline is exceeded, failover/loss is active, the tree
    /// ended after a primary loss, the approval was already consumed, the caller
    /// attempted to raise an established bucket's `hard_limit` (`F111-1`), or the
    /// hard limit would be exceeded.
    pub fn commit_mint_tx(
        &mut self,
        lease: &PrimaryLease,
        tx: &MintTransaction,
        observed_latency: Duration,
        now: UnixMillis,
    ) -> Result<MintCommitReceipt, StateStoreError> {
        self.verify_write_lease(lease, observed_latency)?;

        let primary_replica = self
            .zones
            .get(&self.active_lease.zone)
            .filter(|r| r.online)
            .ok_or(StateStoreError::ZoneUnavailable)?;

        let existing_txn = primary_replica
            .txns
            .get(&tx.txn)
            .ok_or(StateStoreError::UnknownTxn)?;
        if existing_txn.tenant_id != tx.tenant_id {
            return Err(StateStoreError::TenantMismatch);
        }
        if self.tree_ended_after_primary_loss(existing_txn.created_at, now) {
            return Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss);
        }
        if existing_txn.remaining_calls == 0 {
            return Err(StateStoreError::CallBudgetExhausted);
        }

        // 1. Validate single-use approval consumption (`DEP-076`).
        if let Some(ticket) = &tx.consume_approval
            && primary_replica.consumed_approvals.contains(ticket)
        {
            return Err(StateStoreError::ApprovalAlreadyConsumed);
        }

        // 2. Validate authoritative high-impact running total (`RMP-037`, `DEP-097`, `F111-1`).
        let total_key = (tx.tenant_id.clone(), tx.limit_bucket.clone());
        let effective_limit = match primary_replica.bucket_limits.get(&total_key).copied() {
            Some(configured) if tx.hard_limit > configured => {
                return Err(StateStoreError::HardLimitTampered {
                    configured,
                    requested: tx.hard_limit,
                });
            }
            Some(configured) => configured.min(tx.hard_limit),
            None => tx.hard_limit,
        };
        let current = primary_replica
            .running_totals
            .get(&total_key)
            .copied()
            .unwrap_or(0);
        let Some(new_total) = current.checked_add(tx.spend_amount) else {
            return Err(StateStoreError::HighImpactLimitExceeded {
                current,
                requested: tx.spend_amount,
                limit: effective_limit,
            });
        };
        if new_total > effective_limit {
            return Err(StateStoreError::HighImpactLimitExceeded {
                current,
                requested: tx.spend_amount,
                limit: effective_limit,
            });
        }

        // 3. Compute monotonic taint watermark (`DEP-076`: never clears existing flags).
        let new_watermark = TaintFlags {
            untrusted_content: existing_txn.taint_watermark.untrusted_content
                || tx.raise_taint.untrusted_content,
            sensitive_data: existing_txn.taint_watermark.sensitive_data
                || tx.raise_taint.sensitive_data,
        };

        // 4. Commit atomically across all online zones (`DEP-077`).
        let mut replicated_zones = 0_usize;
        for replica in self.zones.values_mut() {
            if replica.online {
                replica
                    .bucket_limits
                    .entry(total_key.clone())
                    .or_insert(effective_limit);
                replica.running_totals.insert(total_key.clone(), new_total);
                if let Some(ticket) = &tx.consume_approval {
                    replica.consumed_approvals.insert(ticket.clone());
                }
                if let Some(rec) = replica.txns.get_mut(&tx.txn) {
                    rec.taint_watermark = new_watermark;
                    rec.remaining_calls = rec.remaining_calls.saturating_sub(1);
                }
                replica.commit_seq = replica.commit_seq.saturating_add(1);
                replicated_zones = replicated_zones.saturating_add(1);
            }
        }

        Ok(MintCommitReceipt {
            epoch: self.active_lease.epoch,
            new_running_total: new_total,
            new_taint_watermark: new_watermark,
            replicated_zones,
        })
    }

    /// Reads an already-live delegation tree (`Txn`) record (`DEP-086`, `DEP-166`, `DEP-171`).
    ///
    /// - During `FailoverInProgress`, live trees continue reading from any online zone replica (`DEP-166`).
    /// - A tree that existed at a primary loss ends once `now - lost_at > 60s`
    ///   (`DEP-171`), and stays ended after a failover restores the primary; a
    ///   clock that reads earlier than the loss ends it too (`CCA-019`).
    ///
    /// # Errors
    /// Returns [`StateStoreError`] if no online replica exists, the tree is unknown,
    /// or the tree ended after a primary loss.
    pub fn read_live_txn(&self, txn: &Txn, now: UnixMillis) -> Result<TxnRecord, StateStoreError> {
        let replica = self
            .authoritative_online_replica()
            .ok_or(StateStoreError::ZoneUnavailable)?;
        let record = replica
            .txns
            .get(txn)
            .cloned()
            .ok_or(StateStoreError::UnknownTxn)?;
        if self.tree_ended_after_primary_loss(record.created_at, now) {
            return Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss);
        }
        Ok(record)
    }

    /// Reads the authoritative running total for `(tenant_id, limit_bucket)` from
    /// an online zone replica (`RMP-037`, `DEP-077`).
    #[must_use]
    pub fn running_total(&self, tenant_id: &str, limit_bucket: &str) -> u64 {
        self.authoritative_online_replica()
            .and_then(|r| {
                r.running_totals
                    .get(&(tenant_id.to_owned(), limit_bucket.to_owned()))
                    .copied()
            })
            .unwrap_or(0)
    }

    /// Whether `ticket` has been durably consumed in PostgreSQL (`DEP-076`).
    #[must_use]
    pub fn is_approval_consumed(&self, ticket: &TicketId) -> bool {
        self.authoritative_online_replica()
            .is_some_and(|r| r.consumed_approvals.contains(ticket))
    }
}
