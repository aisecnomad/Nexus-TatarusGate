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
    /// The tree was live when the primary database was lost and has ended: it
    /// takes no mint, and reads only for 60 seconds after the loss (`DEP-171`).
    #[error("live tree ended after the loss of the primary database (DEP-171)")]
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
    /// Delegation tree has zero remaining hop budget (`AG-AUD-035`).
    #[error("delegation tree hop budget exhausted")]
    HopBudgetExhausted,
    /// Limit bucket was not pre-configured via [`FencedTokenDatabase::configure_bucket_limit`]
    /// while strict pre-configured bucket mode is enabled (`AG-AUD-035`).
    #[error("high-impact limit bucket is not pre-configured")]
    UnconfiguredLimitBucket,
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
    /// Every tree that a replica held when the primary was lost, with the
    /// earliest such loss, kept after the database is restored (`CCA-019`).
    /// Membership is decided by what the replicas held at the instant of the
    /// report, never by a timestamp the tree carries, so a tree opened on a
    /// skewed clock cannot read as newer than the loss. Such a tree takes no
    /// further mint and reads only inside the 60 s survival window (`DEP-171`),
    /// whether or not a failover has restored the primary in between. The map
    /// is bounded by the trees the replicas hold; a repeated report adds no entry.
    ended_trees: BTreeMap<Txn, UnixMillis>,
    /// The latest instant this database has acted on: a committed mint's `now`
    /// or a reported loss. A read with an earlier `now` is judged at this
    /// instant, so a replayed timestamp cannot reopen a survival window the
    /// database has already seen close (`CCA-019`).
    clock_high_water: UnixMillis,
    /// When `true`, refuse mints against buckets that were not explicitly pinned via
    /// [`Self::configure_bucket_limit`] (`AG-AUD-035`).
    require_configured_bucket_limits: bool,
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
                ended_trees: BTreeMap::new(),
                clock_high_water: UnixMillis(0),
                require_configured_bucket_limits: false,
            },
            lease,
        ))
    }

    /// Requires every `(tenant_id, limit_bucket)` used by mint transactions to be
    /// explicitly pre-configured via [`Self::configure_bucket_limit`] (`AG-AUD-035`).
    #[must_use]
    pub const fn with_require_configured_bucket_limits(mut self, strict: bool) -> Self {
        self.require_configured_bucket_limits = strict;
        self
    }

    /// The instant of the primary loss that ended `txn`, if a replica held the
    /// tree when the primary was lost (`CCA-019`); the earliest such instant when
    /// the loss was reported more than once. `None` for a tree opened after every
    /// loss on record, and for an unknown tree. The record survives a restoring
    /// failover.
    #[must_use]
    pub fn tree_ended_at(&self, txn: &Txn) -> Option<UnixMillis> {
        self.ended_trees.get(txn).copied()
    }

    /// Whether `txn` may no longer be read at `now` (`DEP-171`, `CCA-019`): a
    /// tree a primary loss caught reads for 60 s after the loss and not after,
    /// and never at a clock that reads earlier than the loss. `now` is judged
    /// against the latest instant the database has acted on, so a caller cannot
    /// wind the window back open with an old timestamp once a later one has
    /// been seen. A tree no loss caught never ends this way.
    fn tree_read_ended(&self, txn: &Txn, now: UnixMillis) -> bool {
        self.ended_trees.get(txn).is_some_and(|&lost_at| {
            now < lost_at || self.observed_now(now).since(lost_at) > PRIMARY_LOSS_TREE_SURVIVAL
        })
    }

    /// `now`, or the latest instant this database has acted on if that is later.
    fn observed_now(&self, now: UnixMillis) -> UnixMillis {
        now.max(self.clock_high_water)
    }

    /// Records that this database has acted at `now`.
    fn advance_clock(&mut self, now: UnixMillis) {
        self.clock_high_water = self.clock_high_water.max(now);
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
    /// stays on record: the trees it caught take no mint on the new primary and
    /// read only inside their 60 s window (`DEP-171`, `CCA-019`); only trees
    /// opened on the new primary are unaffected.
    ///
    /// # Errors
    /// Returns [`StateStoreError::ZoneUnavailable`] if `new_zone` is not online, or
    /// [`StateStoreError::QuorumUnavailable`] if fewer than 2 zones remain online (`AG-AUD-035`).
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
        if self.online_zone_count() < 2 {
            return Err(StateStoreError::QuorumUnavailable);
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
    /// Every tree any replica holds at this instant is recorded as ended by this
    /// loss, for the life of the database (`CCA-019`): see
    /// [`Self::tree_ended_at`]. A report while a loss is already in force moves
    /// `lost_at` earlier when the new report is earlier, for the state and for
    /// every tree the loss caught, and never later: a loss can turn out to have
    /// begun sooner than first reported, not later. It adds no entry for a tree
    /// already on record, so any number of reports stays bounded by the trees held.
    pub fn simulate_primary_loss(&mut self, lost_at: UnixMillis) {
        for txn in self.zones.values().flat_map(|replica| replica.txns.keys()) {
            self.ended_trees
                .entry(txn.clone())
                .and_modify(|at| *at = (*at).min(lost_at))
                .or_insert(lost_at);
        }
        self.db_state = match self.db_state {
            ClusterDbState::PrimaryLost { lost_at: earlier } => ClusterDbState::PrimaryLost {
                lost_at: earlier.min(lost_at),
            },
            ClusterDbState::Healthy | ClusterDbState::FailoverInProgress => {
                ClusterDbState::PrimaryLost { lost_at }
            }
        };
        self.advance_clock(lost_at);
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
    /// `now` is the authenticated time of the mint; a committed mint makes it the
    /// latest instant the database has acted on. A tree that a replica held when
    /// the primary was lost takes no further mint, whatever `now` says (`DEP-171`,
    /// `CCA-019`): the only primary that could accept one is the fenced successor,
    /// and the tree is ending. Trees opened on that successor are unaffected.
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
        self.commit_delegated_mint_tx(lease, tx, false, observed_latency, now)
    }

    /// Atomically validates and commits a mint transaction, optionally consuming one
    /// delegation hop from `remaining_hops` (`DEP-076`, `AG-AUD-035`, `CCA-019`).
    ///
    /// # Errors
    /// Returns [`StateStoreError`] without mutating any state if the primary is fenced,
    /// the 50 ms deadline is exceeded, failover/loss is active, the tree ended after a
    /// primary loss, call or hop budget is exhausted, strict bucket mode sees an
    /// unconfigured bucket, the approval was already consumed, the caller attempted to
    /// raise an established bucket's `hard_limit`, or the hard limit would be exceeded.
    pub fn commit_delegated_mint_tx(
        &mut self,
        lease: &PrimaryLease,
        tx: &MintTransaction,
        consumes_hop: bool,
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
        if self.ended_trees.contains_key(&tx.txn) {
            return Err(StateStoreError::LiveTreeExpiredAfterPrimaryLoss);
        }
        if existing_txn.remaining_calls == 0 {
            return Err(StateStoreError::CallBudgetExhausted);
        }
        if consumes_hop && existing_txn.remaining_hops == 0 {
            return Err(StateStoreError::HopBudgetExhausted);
        }

        // 1. Validate single-use approval consumption (`DEP-076`).
        if let Some(ticket) = &tx.consume_approval
            && primary_replica.consumed_approvals.contains(ticket)
        {
            return Err(StateStoreError::ApprovalAlreadyConsumed);
        }

        // 2. Validate authoritative high-impact running total (`RMP-037`, `DEP-097`, `F111-1`, `AG-AUD-035`).
        let total_key = (tx.tenant_id.clone(), tx.limit_bucket.clone());
        let effective_limit = match primary_replica.bucket_limits.get(&total_key).copied() {
            Some(configured) if tx.hard_limit > configured => {
                return Err(StateStoreError::HardLimitTampered {
                    configured,
                    requested: tx.hard_limit,
                });
            }
            Some(configured) => configured.min(tx.hard_limit),
            None if self.require_configured_bucket_limits => {
                return Err(StateStoreError::UnconfiguredLimitBucket);
            }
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
                    if consumes_hop {
                        rec.remaining_hops = rec.remaining_hops.saturating_sub(1);
                    }
                }
                replica.commit_seq = replica.commit_seq.saturating_add(1);
                replicated_zones = replicated_zones.saturating_add(1);
            }
        }
        self.advance_clock(now);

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
    /// - A tree that a replica held at a primary loss reads for 60 s after the
    ///   loss and not after (`DEP-171`), failover or no failover; a clock earlier
    ///   than the loss ends it too, and `now` cannot wind the window back open
    ///   once the database has acted at a later instant (`CCA-019`).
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
        if self.tree_read_ended(txn, now) {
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
