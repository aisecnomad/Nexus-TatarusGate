//! The totals store: an in-memory index of tree budgets and caller-scoped
//! rate windows.
//!
//! The gateway's enforcement point looks counters up in the store before
//! admitting a request. The store has a 10 ms deadline
//! ([`COUNTER_STORE`](tatarus_core::limits::deadline::COUNTER_STORE)), so
//! the in-memory path must be fast.
//!
//! This module provides [`TotalsStore`], the in-memory implementation.
//! A production deployment wraps it with an I/O layer that persists state
//! to a durable counter store; this crate has no I/O.

use std::collections::HashMap;

use tatarus_core::{Txn, UnixMillis};

use crate::counter::BudgetCounter;
use crate::error::TotalsError;
use crate::identity::{IdentityBudget, IdentityClass, IdentityClassConfig, IdentitySnapshot};
use crate::tree::{TreeBudget, TreeSnapshot};
use crate::window::RateWindow;

/// Configuration for creating tree budgets.
#[derive(Debug, Clone)]
pub struct TreeConfig {
    /// Maximum calls per tree.
    pub call_ceiling: u64,
    /// Maximum pending approvals per tree.
    pub pending_ceiling: u64,
    /// Maximum delegations per hour per tree.
    pub delegations_per_hour_ceiling: u64,
}

impl Default for TreeConfig {
    fn default() -> Self {
        Self {
            call_ceiling: u64::from(tatarus_core::limits::delegation::CALLS_PER_TREE),
            pending_ceiling: u64::from(tatarus_core::limits::approval::PENDING_PER_TREE),
            delegations_per_hour_ceiling: u64::from(
                tatarus_core::limits::delegation::DELEGATIONS_PER_HOUR_PER_ROOT,
            ),
        }
    }
}

/// A keyed rate window that the store manages for per-caller or per-user
/// limits.
struct CallerWindow {
    window: RateWindow,
}

/// An in-memory counter store.
///
/// Holds per-tree budgets, per-caller rate windows, per-identity budgets, and
/// named global counters. Not thread-safe on its own; the gateway wraps it in
/// a `RwLock` or similar.
pub struct TotalsStore {
    trees: HashMap<Txn, TreeBudget>,
    tree_config: TreeConfig,
    caller_windows: HashMap<String, CallerWindow>,
    global_counters: HashMap<String, BudgetCounter>,
    identities: HashMap<String, IdentityBudget>,
    identity_configs: HashMap<IdentityClass, IdentityClassConfig>,
}

impl TotalsStore {
    /// A new empty store.
    #[must_use]
    pub fn new(tree_config: TreeConfig) -> Self {
        let mut identity_configs = HashMap::new();
        identity_configs.insert(IdentityClass::User, IdentityClassConfig::user_defaults());
        identity_configs.insert(
            IdentityClass::Workload,
            IdentityClassConfig::workload_defaults(),
        );
        identity_configs.insert(IdentityClass::Team, IdentityClassConfig::team_defaults());
        Self {
            trees: HashMap::new(),
            tree_config,
            caller_windows: HashMap::new(),
            global_counters: HashMap::new(),
            identities: HashMap::new(),
            identity_configs,
        }
    }

    /// Overrides the budget config for a given identity class.
    pub fn set_identity_config(&mut self, class: IdentityClass, config: IdentityClassConfig) {
        self.identity_configs.insert(class, config);
    }

    /// Looks up or creates the tree budget for `txn`. Returns a mutable
    /// reference to the budget.
    ///
    /// # Errors
    /// Returns [`TotalsError::InvalidConfig`] if the rate window cannot be
    /// created (should not happen with valid config).
    pub fn tree(&mut self, txn: &Txn) -> Result<&mut TreeBudget, TotalsError> {
        if !self.trees.contains_key(txn) {
            let budget = TreeBudget::new(
                txn.clone(),
                self.tree_config.call_ceiling,
                self.tree_config.pending_ceiling,
                self.tree_config.delegations_per_hour_ceiling,
            )?;
            self.trees.insert(txn.clone(), budget);
        }
        self.trees
            .get_mut(txn)
            .ok_or(TotalsError::InvalidConfig("tree not found after insert"))
    }

    /// Takes a snapshot of a tree's counters. Returns `None` if the tree is
    /// not tracked.
    #[must_use]
    pub fn tree_snapshot(&self, txn: &Txn) -> Option<TreeSnapshot> {
        self.trees.get(txn).map(TreeBudget::snapshot)
    }

    /// Removes a tree's counters (the tree has expired).
    pub fn remove_tree(&mut self, txn: &Txn) {
        self.trees.remove(txn);
    }

    /// How many trees are tracked.
    #[must_use]
    pub fn tree_count(&self) -> usize {
        self.trees.len()
    }

    /// Records one event in a caller-scoped rate window. If the window does
    /// not exist, it is created with the given parameters.
    ///
    /// `key` identifies the window (e.g. `"tokens_per_sec:<caller_id>"`).
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when the rate limit is exceeded,
    /// or [`TotalsError::InvalidConfig`] on bad window parameters.
    pub fn record_caller_event(
        &mut self,
        key: &str,
        now: UnixMillis,
        window_ms: i64,
        bucket_count: usize,
        ceiling: u64,
    ) -> Result<u64, TotalsError> {
        if !self.caller_windows.contains_key(key) {
            let window = RateWindow::new(window_ms, bucket_count, ceiling)?;
            self.caller_windows.insert(
                key.to_owned(),
                CallerWindow { window },
            );
        }
        let entry = self
            .caller_windows
            .get_mut(key)
            .ok_or(TotalsError::InvalidConfig("window not found after insert"))?;
        entry.window.record(now)
    }

    /// Checks the remaining budget in a caller-scoped rate window. Returns
    /// `None` if no window exists for the key.
    #[must_use]
    pub fn caller_remaining(&self, key: &str) -> Option<u64> {
        self.caller_windows
            .get(key)
            .map(|cw| cw.window.remaining())
    }

    /// Removes a caller's rate window.
    pub fn remove_caller_window(&mut self, key: &str) {
        self.caller_windows.remove(key);
    }

    /// Spends one unit from a named global counter with the given ceiling.
    /// Creates the counter if it does not exist.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when the ceiling is exceeded.
    pub fn spend_global(&mut self, name: &str, ceiling: u64) -> Result<u64, TotalsError> {
        if !self.global_counters.contains_key(name) {
            self.global_counters
                .insert(name.to_owned(), BudgetCounter::new(ceiling));
        }
        let counter = self
            .global_counters
            .get(name)
            .ok_or(TotalsError::InvalidConfig("counter not found after insert"))?;
        counter.try_spend(1)
    }

    /// Resets a named global counter (a time window has rolled over).
    pub fn reset_global(&mut self, name: &str) {
        if let Some(counter) = self.global_counters.get(name) {
            counter.reset();
        }
    }

    /// Looks up or creates the identity budget for the given key and class.
    ///
    /// `key` is the identity's unique identifier (e.g. a subject or SPIFFE ID).
    ///
    /// # Errors
    /// Returns [`TotalsError::InvalidConfig`] if the rate windows cannot be
    /// created.
    pub fn identity(
        &mut self,
        key: &str,
        class: IdentityClass,
    ) -> Result<&mut IdentityBudget, TotalsError> {
        if !self.identities.contains_key(key) {
            let config = self
                .identity_configs
                .get(&class)
                .cloned()
                .unwrap_or_else(|| IdentityClassConfig::defaults_for(class));
            let budget = IdentityBudget::new(class, &config)?;
            self.identities.insert(key.to_owned(), budget);
        }
        self.identities
            .get_mut(key)
            .ok_or(TotalsError::InvalidConfig("identity not found after insert"))
    }

    /// Takes a snapshot of an identity's budget state. Returns `None` if the
    /// identity is not tracked.
    #[must_use]
    pub fn identity_snapshot(&self, key: &str) -> Option<IdentitySnapshot> {
        self.identities.get(key).map(IdentityBudget::snapshot)
    }

    /// Removes an identity's budget (the identity's session has ended).
    pub fn remove_identity(&mut self, key: &str) {
        self.identities.remove(key);
    }

    /// How many identities are tracked.
    #[must_use]
    pub fn identity_count(&self) -> usize {
        self.identities.len()
    }
}

impl Default for TotalsStore {
    fn default() -> Self {
        Self::new(TreeConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn txn(seed: u8) -> Txn {
        Txn::from_random([seed; 16])
    }

    #[test]
    fn store_creates_and_tracks_trees() {
        let mut store = TotalsStore::default();
        let t = txn(1);
        {
            let tree = store.tree(&t).unwrap();
            tree.spend_call().unwrap();
            tree.spend_call().unwrap();
        }
        assert_eq!(store.tree_count(), 1);
        let snap = store.tree_snapshot(&t).unwrap();
        assert_eq!(snap.calls.value, 2);
    }

    #[test]
    fn store_removes_expired_trees() {
        let mut store = TotalsStore::default();
        let t = txn(1);
        store.tree(&t).unwrap();
        assert_eq!(store.tree_count(), 1);
        store.remove_tree(&t);
        assert_eq!(store.tree_count(), 0);
        assert!(store.tree_snapshot(&t).is_none());
    }

    #[test]
    fn store_caller_rate_limiting() {
        let mut store = TotalsStore::default();
        let now = UnixMillis::from_secs(1_700_000_000);
        let key = "tokens_per_sec:caller-1";

        // 1-second window, 1 bucket, ceiling 3
        for _ in 0..3 {
            store
                .record_caller_event(key, now, 1_000, 1, 3)
                .unwrap();
        }
        assert!(store.record_caller_event(key, now, 1_000, 1, 3).is_err());
        assert_eq!(store.caller_remaining(key), Some(0));
    }

    #[test]
    fn store_global_counters() {
        let mut store = TotalsStore::default();
        store.spend_global("roots_per_user_hour:user-1", 3).unwrap();
        store.spend_global("roots_per_user_hour:user-1", 3).unwrap();
        store.spend_global("roots_per_user_hour:user-1", 3).unwrap();
        assert!(store.spend_global("roots_per_user_hour:user-1", 3).is_err());
        store.reset_global("roots_per_user_hour:user-1");
        store.spend_global("roots_per_user_hour:user-1", 3).unwrap();
    }

    #[test]
    fn store_identity_budgets() {
        let mut store = TotalsStore::default();
        let now = UnixMillis::from_secs(1_700_000_000);

        store
            .set_identity_config(
                crate::identity::IdentityClass::User,
                crate::identity::IdentityClassConfig {
                    roots_per_hour: 2,
                    approval_requests_per_hour: 1,
                    tokens_per_second: 10,
                },
            );

        let budget = store
            .identity("user:alice", crate::identity::IdentityClass::User)
            .unwrap();
        budget.record_root(now).unwrap();
        budget.record_root(now).unwrap();
        assert!(budget.record_root(now).is_err());

        let snap = store.identity_snapshot("user:alice").unwrap();
        assert_eq!(snap.roots.total, 2);
        assert_eq!(store.identity_count(), 1);

        store.remove_identity("user:alice");
        assert_eq!(store.identity_count(), 0);
        assert!(store.identity_snapshot("user:alice").is_none());
    }

    #[test]
    fn store_identities_are_independent() {
        let mut store = TotalsStore::default();
        let now = UnixMillis::from_secs(1_700_000_000);

        store.set_identity_config(
            crate::identity::IdentityClass::User,
            crate::identity::IdentityClassConfig {
                roots_per_hour: 1,
                approval_requests_per_hour: 1,
                tokens_per_second: 10,
            },
        );

        store
            .identity("user:alice", crate::identity::IdentityClass::User)
            .unwrap()
            .record_root(now)
            .unwrap();
        assert!(store
            .identity("user:alice", crate::identity::IdentityClass::User)
            .unwrap()
            .record_root(now)
            .is_err());

        // bob is independent
        store
            .identity("user:bob", crate::identity::IdentityClass::User)
            .unwrap()
            .record_root(now)
            .unwrap();
        assert_eq!(store.identity_count(), 2);
    }

    #[test]
    fn store_multiple_trees_independent() {
        let mut store = TotalsStore::new(TreeConfig {
            call_ceiling: 2,
            pending_ceiling: 1,
            delegations_per_hour_ceiling: 100,
        });
        let t1 = txn(1);
        let t2 = txn(2);

        store.tree(&t1).unwrap().spend_call().unwrap();
        store.tree(&t1).unwrap().spend_call().unwrap();
        assert!(store.tree(&t1).unwrap().spend_call().is_err());

        // t2 is independent
        store.tree(&t2).unwrap().spend_call().unwrap();
        assert_eq!(store.tree(&t2).unwrap().calls_remaining(), 1);
    }
}
