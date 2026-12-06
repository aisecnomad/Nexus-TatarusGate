//! Per-delegation-tree budget tracking.
//!
//! Each delegation tree has its own set of counters. The tree is the unit of
//! work in TatarusGate: one human action creates a root token, and the agents
//! it delegates to share the tree's budgets.

use serde::{Deserialize, Serialize};
use tatarus_core::Txn;

use crate::counter::{BudgetCounter, CounterSnapshot, Gauge};
use crate::error::TotalsError;
use crate::window::RateWindow;

/// Per-delegation-tree counters.
///
/// Created when the first token for a tree is minted and held until the tree
/// expires. All counters are enforced inline on the request path.
pub struct TreeBudget {
    txn: Txn,
    calls: BudgetCounter,
    pending_approvals: Gauge,
    delegations_per_hour: RateWindow,
}

impl TreeBudget {
    /// Creates a budget for a new delegation tree.
    ///
    /// `call_ceiling` is the maximum calls the tree may make (usually
    /// [`CALLS_PER_TREE`](tatarus_core::limits::delegation::CALLS_PER_TREE)).
    /// `pending_ceiling` is the maximum pending approvals (usually
    /// [`PENDING_PER_TREE`](tatarus_core::limits::approval::PENDING_PER_TREE)).
    /// `delegations_ceiling` is the maximum delegations per hour (usually
    /// [`DELEGATIONS_PER_HOUR_PER_ROOT`](tatarus_core::limits::delegation::DELEGATIONS_PER_HOUR_PER_ROOT)).
    ///
    /// # Errors
    /// Returns [`TotalsError::InvalidConfig`] on bad rate-window parameters.
    pub fn new(
        txn: Txn,
        call_ceiling: u64,
        pending_ceiling: u64,
        delegations_ceiling: u64,
    ) -> Result<Self, TotalsError> {
        Ok(Self {
            txn,
            calls: BudgetCounter::new(call_ceiling),
            pending_approvals: Gauge::new(pending_ceiling),
            delegations_per_hour: RateWindow::new(3_600_000, 60, delegations_ceiling)?,
        })
    }

    /// The delegation tree's identifier.
    #[must_use]
    pub fn txn(&self) -> &Txn {
        &self.txn
    }

    /// Records one call against the tree's call budget.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when the tree has used all its
    /// calls.
    pub fn spend_call(&self) -> Result<u64, TotalsError> {
        self.calls.try_spend(1)
    }

    /// How many calls remain.
    #[must_use]
    pub fn calls_remaining(&self) -> u64 {
        self.calls.remaining()
    }

    /// Acquires one pending-approval slot.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when the tree already has the
    /// maximum number of pending approvals.
    pub fn acquire_approval_slot(&self) -> Result<u64, TotalsError> {
        self.pending_approvals.acquire()
    }

    /// Releases one pending-approval slot (the approval completed or
    /// expired).
    pub fn release_approval_slot(&self) {
        self.pending_approvals.release();
    }

    /// How many approval slots remain.
    #[must_use]
    pub fn approval_slots_remaining(&self) -> u64 {
        self.pending_approvals.remaining()
    }

    /// Records one delegation event at the given time.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when the tree has exceeded its
    /// delegations-per-hour limit.
    pub fn record_delegation(&mut self, now: tatarus_core::UnixMillis) -> Result<u64, TotalsError> {
        self.delegations_per_hour.record(now)
    }

    /// How many delegations remain in this window.
    #[must_use]
    pub fn delegations_remaining(&self) -> u64 {
        self.delegations_per_hour.remaining()
    }

    /// A snapshot of all counters, for logging or diagnostics.
    #[must_use]
    pub fn snapshot(&self) -> TreeSnapshot {
        TreeSnapshot {
            txn: self.txn.as_str().to_owned(),
            calls: CounterSnapshot::from_budget(&self.calls),
            pending_approvals: CounterSnapshot::from_gauge(&self.pending_approvals),
            delegations_total: self.delegations_per_hour.snapshot().total,
            delegations_ceiling: self.delegations_per_hour.ceiling(),
        }
    }
}

/// A serialisable snapshot of a tree's budget state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeSnapshot {
    /// The delegation tree ID as a string.
    pub txn: String,
    /// Call counter.
    pub calls: CounterSnapshot,
    /// Pending approval gauge.
    pub pending_approvals: CounterSnapshot,
    /// Current delegations in the rate window.
    pub delegations_total: u64,
    /// The per-hour delegation ceiling.
    pub delegations_ceiling: u64,
}

#[cfg(test)]
mod tests {
    use tatarus_core::UnixMillis;

    use super::*;

    fn txn() -> Txn {
        Txn::from_random([0xaa; 16])
    }

    #[test]
    fn tree_budget_tracks_calls() {
        let tree = TreeBudget::new(txn(), 5, 3, 500).unwrap();
        for _ in 0..5 {
            tree.spend_call().unwrap();
        }
        assert_eq!(tree.calls_remaining(), 0);
        assert!(tree.spend_call().is_err());
    }

    #[test]
    fn tree_budget_tracks_pending_approvals() {
        let tree = TreeBudget::new(txn(), 200, 3, 500).unwrap();
        tree.acquire_approval_slot().unwrap();
        tree.acquire_approval_slot().unwrap();
        tree.acquire_approval_slot().unwrap();
        assert!(tree.acquire_approval_slot().is_err());
        tree.release_approval_slot();
        assert_eq!(tree.approval_slots_remaining(), 1);
        tree.acquire_approval_slot().unwrap();
    }

    #[test]
    fn tree_budget_rate_limits_delegations() {
        let mut tree = TreeBudget::new(txn(), 200, 3, 5).unwrap();
        let now = UnixMillis::from_secs(1_700_000_000);
        for _ in 0..5 {
            tree.record_delegation(now).unwrap();
        }
        assert!(tree.record_delegation(now).is_err());
    }

    #[test]
    fn tree_snapshot_round_trips() {
        let tree = TreeBudget::new(txn(), 200, 3, 500).unwrap();
        tree.spend_call().unwrap();
        tree.spend_call().unwrap();
        let snap = tree.snapshot();
        let json = serde_json::to_string(&snap).unwrap();
        let back: TreeSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back.calls.value, 2);
        assert_eq!(back.calls.ceiling, 200);
    }
}
