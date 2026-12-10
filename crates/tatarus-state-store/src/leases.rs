//! Read leases: a sink waits for reads in flight, briefly (`DAT-125..130`).
//!
//! Taint is written when a response is scanned at gate 8. A call to an
//! external sink that is decided while a read of the same tree is still in
//! flight would be decided on the state the tree had before that read, and
//! the read's content could then leave before its taint exists. A read
//! therefore registers a lease on its tree, and a sink decision in that tree
//! looks at the leases first.
//!
//! [`ReadLeaseTable`] is that contract as a deterministic table. It holds no
//! clock: every timestamp is the caller's. A deployment keeps the table in
//! the Valkey security instance (`DEP-047`), so that a sink decided on one
//! node sees a read another node sent.
//!
//! # What it keeps
//!
//! - **A sink is never decided as clear while a read is in flight.**
//!   [`ReadLeaseTable::check_sink`] answers [`SinkLeaseCheck::Clear`] only
//!   when the tree has no open lease. With one open it answers
//!   [`SinkLeaseCheck::Wait`] for at most [`SINK_LEASE_WAIT`] from the sink's
//!   arrival and [`SinkLeaseCheck::Tainted`] after that (`DAT-126`,
//!   `DAT-128`).
//! - **A lease ends only after the write.** [`ReadLeaseTable::end_after_write`]
//!   takes the flags the response raised and the tree's watermark as the
//!   store confirmed it. It refuses, and the lease stays open, unless the
//!   watermark holds every flag raised (`DAT-129`, `DAT-130`).
//! - **A lease nobody ends runs out on its own.** A lease lasts its call
//!   deadline plus [`READ_LEASE_GRACE`]. A node that crashes holding one
//!   costs the tree at most that long, during which sinks are decided as
//!   tainted and are never blocked for more than the wait (`DAT-127`).
//!   Dropping a [`ReadLease`] is the same as crashing: it stays open until it
//!   expires. That is the safe end for a read whose response never came.
//! - **The table is bounded**, per tree and in total. A read that cannot
//!   register is not covered, and [`ReadLeaseTable::register`] says so: the
//!   caller refuses the read. It must not send it uncovered.
//!
//! # Where the specification leaves a choice
//!
//! `DAT-Q14`: "treats the tree as tainted" does not say which flags are
//! assumed. A read in flight may raise either flag, so
//! [`SinkLeaseCheck::taint`] assumes both, as [`TaintView::effective`] does
//! for a record that cannot be read.
//!
//! # What this module does not do
//!
//! It models the flags only. The data classes and compartments a response
//! raises are labels the tree also carries, and their write is not checked
//! here. It does not sleep: the caller waits and asks again. It is not
//! wired to a gate: nothing registers a lease for a read or checks one for a
//! sink yet.

use std::collections::BTreeMap;
use std::time::Duration;

use tatarus_core::limits::deadline::SANDBOX_CALL;
use tatarus_core::{TaintFlags, TaintView, Txn, UnixMillis};
use thiserror::Error;

/// How long a lease outlives its read's call deadline (`DAT-125`).
pub const READ_LEASE_GRACE: Duration = Duration::from_secs(5);

/// The call deadline of a read that names none: 30 seconds, so its lease
/// lasts 35 (`DAT-125`).
pub const DEFAULT_READ_CALL_DEADLINE: Duration = SANDBOX_CALL;

/// How long a sink decision waits for open leases before it treats the tree
/// as tainted (`DAT-126`).
pub const SINK_LEASE_WAIT: Duration = Duration::from_secs(2);

/// Open leases one tree may hold.
pub const MAX_READ_LEASES_PER_TREE: usize = 256;

/// Open leases the table may hold.
pub const MAX_READ_LEASES: usize = 65_536;

const _: () = {
    // The default the specification states: 35 seconds.
    assert!(DEFAULT_READ_CALL_DEADLINE.as_secs() + READ_LEASE_GRACE.as_secs() == 35);
    assert!(SINK_LEASE_WAIT.as_millis() < READ_LEASE_GRACE.as_millis());
    assert!(MAX_READ_LEASES_PER_TREE < MAX_READ_LEASES);
};

/// A read in flight on a tree.
///
/// It is not `Clone`, and it ends one way: [`ReadLeaseTable::end_after_write`]
/// or [`ReadLeaseTable::end_unsent`]. Dropped, it stays open in the table
/// until it expires.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a lease that is dropped stays open until it expires"]
pub struct ReadLease {
    txn: Txn,
    id: u64,
    expires_at: UnixMillis,
}

impl ReadLease {
    /// The tree the read belongs to.
    #[must_use]
    pub const fn txn(&self) -> &Txn {
        &self.txn
    }

    /// When the lease runs out if nobody ends it.
    #[must_use]
    pub const fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }
}

/// Why a read could not register its lease. The read is not covered and
/// must not be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LeaseError {
    /// The tree already holds [`MAX_READ_LEASES_PER_TREE`] open leases.
    #[error("the tree holds its limit of open read leases")]
    TreeFull,
    /// The table holds [`MAX_READ_LEASES`] open leases.
    #[error("the lease table is full")]
    TableFull,
}

/// A lease that was not ended because gate 8's write is not confirmed.
#[derive(Debug, PartialEq, Eq, Error)]
#[error("the tree's watermark does not hold what the response raised")]
pub struct NotWritten {
    /// The lease, still open. End it once the write is confirmed.
    pub lease: ReadLease,
    /// The flags the response raised that the watermark does not hold.
    pub missing: TaintFlags,
}

/// What a sink decision may assume about the reads in flight on its tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a sink is decided only on Clear or Tainted"]
pub enum SinkLeaseCheck {
    /// No read is in flight: decide on the tree's state as it reads.
    Clear,
    /// A read is in flight and the sink has not waited [`SINK_LEASE_WAIT`]
    /// yet. Ask again when a lease of the tree ends, and at `until` at the
    /// latest.
    Wait {
        /// The time by which to ask again.
        until: UnixMillis,
    },
    /// A read is still in flight after the wait: decide as tainted.
    Tainted,
}

impl SinkLeaseCheck {
    /// The taint a sink is decided on, given the tree's state as `read` from
    /// the store. `None` while the sink still has to wait.
    ///
    /// After the wait, a tree whose record was read becomes
    /// [`TaintFlags::ALL`]: the read in flight may raise either flag. A
    /// record that could not be read is fully tainted already and stays as
    /// it is, so the reason it could not be read is not lost.
    #[must_use]
    pub const fn taint(self, read: TaintView) -> Option<TaintView> {
        match self {
            Self::Clear => Some(read),
            Self::Wait { .. } => None,
            Self::Tainted => Some(match read {
                TaintView::Known(_) => TaintView::Known(TaintFlags::ALL),
                TaintView::Assumed => TaintView::Assumed,
                TaintView::Unknown => TaintView::Unknown,
            }),
        }
    }
}

/// The open read leases of every tree (`DAT-125..130`).
///
/// See the [module documentation](self).
#[derive(Debug, Default)]
pub struct ReadLeaseTable {
    /// Open leases by tree: lease id to expiry.
    trees: BTreeMap<Txn, BTreeMap<u64, UnixMillis>>,
    open: usize,
    next_id: u64,
}

impl ReadLeaseTable {
    /// An empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            trees: BTreeMap::new(),
            open: 0,
            next_id: 0,
        }
    }

    /// Registers the lease of a read on `txn`, before the read is sent.
    ///
    /// The lease lasts `call_deadline` plus [`READ_LEASE_GRACE`]. A read
    /// that names no deadline has [`DEFAULT_READ_CALL_DEADLINE`].
    ///
    /// # Errors
    /// Returns a [`LeaseError`] when the tree or the table is at its limit
    /// of open leases. The read is then not covered and must not be sent.
    pub fn register(
        &mut self,
        now: UnixMillis,
        txn: &Txn,
        call_deadline: Duration,
    ) -> Result<ReadLease, LeaseError> {
        self.prune_tree(now, txn);
        if self
            .trees
            .get(txn)
            .is_some_and(|leases| leases.len() >= MAX_READ_LEASES_PER_TREE)
        {
            return Err(LeaseError::TreeFull);
        }
        if self.open >= MAX_READ_LEASES {
            // Only a full table pays for a sweep of every tree.
            self.prune_all(now);
            if self.open >= MAX_READ_LEASES {
                return Err(LeaseError::TableFull);
            }
        }
        // An id is never reused, so a lease can only end itself.
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(LeaseError::TableFull)?;
        let expires_at = now.plus(call_deadline.saturating_add(READ_LEASE_GRACE));
        self.trees
            .entry(txn.clone())
            .or_default()
            .insert(id, expires_at);
        self.open = self.open.saturating_add(1);
        Ok(ReadLease {
            txn: txn.clone(),
            id,
            expires_at,
        })
    }

    /// Ends the lease of a read whose response has passed gate 8.
    ///
    /// `raised` is every flag the response raised, and `watermark` is the
    /// tree's watermark as the store confirmed it after gate 8's write
    /// (`MintCommitReceipt::new_taint_watermark`). A response that raised
    /// nothing has [`TaintFlags::CLEAN`] for `raised`.
    ///
    /// # Errors
    /// Returns [`NotWritten`] with the lease, still open, when the watermark
    /// does not hold every flag raised: the content must not be released,
    /// and the lease must not end, before the write (`DAT-129`, `DAT-130`).
    pub fn end_after_write(
        &mut self,
        lease: ReadLease,
        raised: TaintFlags,
        watermark: TaintFlags,
    ) -> Result<(), NotWritten> {
        let missing = TaintFlags {
            untrusted_content: raised.untrusted_content && !watermark.untrusted_content,
            sensitive_data: raised.sensitive_data && !watermark.sensitive_data,
        };
        if missing.is_tainted() {
            return Err(NotWritten { lease, missing });
        }
        self.close(&lease);
        Ok(())
    }

    /// Ends the lease of a read that was never sent, so no response exists.
    ///
    /// A read that was sent and got no answer is not this case: drop its
    /// lease and let it run out.
    pub fn end_unsent(&mut self, lease: ReadLease) {
        self.close(&lease);
    }

    /// What a sink decision on `txn` may assume, for a sink call that
    /// arrived at `sink_arrived_at`.
    pub fn check_sink(
        &mut self,
        now: UnixMillis,
        txn: &Txn,
        sink_arrived_at: UnixMillis,
    ) -> SinkLeaseCheck {
        self.prune_tree(now, txn);
        let Some(last_expiry) = self
            .trees
            .get(txn)
            .and_then(|leases| leases.values().max().copied())
        else {
            return SinkLeaseCheck::Clear;
        };
        let give_up_at = sink_arrived_at.plus(SINK_LEASE_WAIT);
        if now >= give_up_at {
            SinkLeaseCheck::Tainted
        } else {
            SinkLeaseCheck::Wait {
                until: give_up_at.min(last_expiry),
            }
        }
    }

    /// Open leases on `txn` as of `now`.
    #[must_use]
    pub fn open_leases(&self, now: UnixMillis, txn: &Txn) -> usize {
        self.trees.get(txn).map_or(0, |leases| {
            leases.values().filter(|expiry| **expiry > now).count()
        })
    }

    /// Leases the table holds, expired ones not yet pruned included.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.open
    }

    /// Whether the table holds no lease.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.open == 0
    }

    fn close(&mut self, lease: &ReadLease) {
        let Some(leases) = self.trees.get_mut(&lease.txn) else {
            return;
        };
        if leases.remove(&lease.id).is_some() {
            self.open = self.open.saturating_sub(1);
        }
        if leases.is_empty() {
            self.trees.remove(&lease.txn);
        }
    }

    /// Drops the leases of one tree that have run out. A sink check and a
    /// registration touch only their own tree, so their cost is bounded by
    /// [`MAX_READ_LEASES_PER_TREE`] whatever the table holds.
    fn prune_tree(&mut self, now: UnixMillis, txn: &Txn) {
        let Some(leases) = self.trees.get_mut(txn) else {
            return;
        };
        let before = leases.len();
        leases.retain(|_, expiry| *expiry > now);
        self.open = self
            .open
            .saturating_sub(before.saturating_sub(leases.len()));
        if leases.is_empty() {
            self.trees.remove(txn);
        }
    }

    /// Drops every lease that has run out.
    fn prune_all(&mut self, now: UnixMillis) {
        let mut dropped = 0usize;
        self.trees.retain(|_, leases| {
            let before = leases.len();
            leases.retain(|_, expiry| *expiry > now);
            dropped = dropped.saturating_add(before.saturating_sub(leases.len()));
            !leases.is_empty()
        });
        self.open = self.open.saturating_sub(dropped);
    }
}
