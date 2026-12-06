//! Authoritative transaction state.
//!
//! A delegation tree has exactly one [`TransactionState`] record that tracks
//! its full lifecycle. Counters are monotonic: hop count and action count can
//! only increase. Budget spending is monotonic: once spent, it cannot be
//! recovered within the same tree.

use serde::{Deserialize, Serialize};
use tatarus_core::{Subject, Txn, UnixMillis};

use crate::error::SessionError;

/// The lifecycle state of a delegation tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeState {
    /// The tree is live; tokens may be minted and exchanged.
    Active,
    /// The tree is paused; existing tokens remain valid but new minting is
    /// blocked.
    Suspended,
    /// The tree has been permanently stopped.
    Terminated,
    /// The tree's last token has expired naturally.
    Expired,
}

impl TreeState {
    /// Whether this state is final: terminated or expired trees cannot change.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Terminated | Self::Expired)
    }

    /// Label for display and error messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Terminated => "terminated",
            Self::Expired => "expired",
        }
    }
}

/// Authoritative state of a delegation tree.
///
/// Each delegation tree has exactly one of these. The enforcement point checks
/// this record before minting a new token or accepting an existing one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionState {
    /// The delegation tree identifier.
    pub txn: Txn,
    /// The user at the root of the tree.
    pub root_subject: Subject,
    /// When the tree was created.
    pub created_at: UnixMillis,
    /// Current lifecycle state.
    pub state: TreeState,
    /// Number of token exchanges (hops) in this tree. Monotonic.
    pub hop_count: u64,
    /// Number of dispatched actions in this tree. Monotonic.
    pub action_count: u64,
    /// Total budget units spent in this tree. Monotonic.
    pub budget_spent: u64,
}

impl TransactionState {
    /// Create a new active transaction for a delegation tree.
    #[must_use]
    pub fn new(txn: Txn, root_subject: Subject, now: UnixMillis) -> Self {
        Self {
            txn,
            root_subject,
            created_at: now,
            state: TreeState::Active,
            hop_count: 0,
            action_count: 0,
            budget_spent: 0,
        }
    }

    /// Transition to a new state.
    ///
    /// # Errors
    /// Returns an error if the current state is terminal, or if already in
    /// the target state.
    pub fn update_state(&mut self, new_state: TreeState) -> Result<(), SessionError> {
        if self.state.is_terminal() {
            return Err(SessionError::TransactionAlreadyInState {
                state: self.state.as_str(),
            });
        }
        if self.state == new_state {
            return Err(SessionError::TransactionAlreadyInState {
                state: new_state.as_str(),
            });
        }
        self.state = new_state;
        Ok(())
    }

    /// Record a token exchange (hop). Increments the monotonic hop counter.
    ///
    /// # Errors
    /// Returns an error if the state is terminal.
    pub fn record_hop(&mut self) -> Result<u64, SessionError> {
        if self.state.is_terminal() {
            return Err(SessionError::TransactionAlreadyInState {
                state: self.state.as_str(),
            });
        }
        self.hop_count = self.hop_count.saturating_add(1);
        Ok(self.hop_count)
    }

    /// Record a dispatched action. Increments the monotonic action counter.
    ///
    /// # Errors
    /// Returns an error if the state is terminal.
    pub fn record_action(&mut self) -> Result<u64, SessionError> {
        if self.state.is_terminal() {
            return Err(SessionError::TransactionAlreadyInState {
                state: self.state.as_str(),
            });
        }
        self.action_count = self.action_count.saturating_add(1);
        Ok(self.action_count)
    }

    /// Spend budget units. The spending is checked against a ceiling before
    /// being applied.
    ///
    /// # Errors
    /// Returns [`SessionError::BudgetExceeded`] if the spend would exceed
    /// the ceiling. Returns a terminal-state error if the tree is done.
    pub fn spend_budget(&mut self, cost: u64, ceiling: u64) -> Result<u64, SessionError> {
        if self.state.is_terminal() {
            return Err(SessionError::TransactionAlreadyInState {
                state: self.state.as_str(),
            });
        }
        let new_total = self.budget_spent.saturating_add(cost);
        if new_total > ceiling {
            return Err(SessionError::BudgetExceeded {
                spent: self.budget_spent,
                cost,
                ceiling,
            });
        }
        self.budget_spent = new_total;
        Ok(self.budget_spent)
    }

    /// Check whether a proposed spend fits within the budget ceiling without
    /// actually spending.
    #[must_use]
    pub fn check_budget(&self, cost: u64, ceiling: u64) -> bool {
        self.budget_spent.saturating_add(cost) <= ceiling
    }
}

/// Persistent storage for transaction state.
///
/// Implementations are responsible for durability, atomicity and concurrency.
pub trait TransactionStore {
    /// Create a new transaction record.
    ///
    /// # Errors
    /// Returns an error if a transaction with the same `txn` already exists.
    fn create(&mut self, state: TransactionState) -> Result<(), SessionError>;

    /// Look up a transaction by its delegation tree identifier.
    ///
    /// # Errors
    /// Returns [`SessionError::TransactionNotFound`] if no record exists.
    fn get(&self, txn: &Txn) -> Result<&TransactionState, SessionError>;

    /// Look up a transaction mutably.
    ///
    /// # Errors
    /// Returns [`SessionError::TransactionNotFound`] if no record exists.
    fn get_mut(&mut self, txn: &Txn) -> Result<&mut TransactionState, SessionError>;

    /// Transition a tree to a new state.
    ///
    /// # Errors
    /// Returns an error if the transaction is not found or the transition is
    /// invalid.
    fn update_state(&mut self, txn: &Txn, new_state: TreeState) -> Result<(), SessionError>;

    /// Record a dispatched action in the tree.
    ///
    /// # Errors
    /// Returns an error if the transaction is not found or is terminal.
    fn record_action(&mut self, txn: &Txn) -> Result<u64, SessionError>;

    /// Check whether a spend fits within the ceiling.
    ///
    /// # Errors
    /// Returns an error if the transaction is not found.
    fn check_budget(&self, txn: &Txn, cost: u64, ceiling: u64) -> Result<bool, SessionError>;
}

#[cfg(test)]
mod tests {
    use tatarus_core::{Subject, UserHandle};

    use super::*;

    fn test_txn() -> Txn {
        Txn::from_random([0xBB; 16])
    }

    fn test_subject() -> Subject {
        Subject::User(UserHandle::from_bytes([0x11; 8]))
    }

    fn now() -> UnixMillis {
        UnixMillis::from_secs(1_700_000_000)
    }

    #[test]
    fn new_transaction_is_active_with_zero_counters() {
        let ts = TransactionState::new(test_txn(), test_subject(), now());
        assert_eq!(ts.state, TreeState::Active);
        assert_eq!(ts.hop_count, 0);
        assert_eq!(ts.action_count, 0);
        assert_eq!(ts.budget_spent, 0);
    }

    #[test]
    fn record_hop_increments_monotonically() {
        let mut ts = TransactionState::new(test_txn(), test_subject(), now());
        assert_eq!(ts.record_hop().expect("ok"), 1);
        assert_eq!(ts.record_hop().expect("ok"), 2);
        assert_eq!(ts.record_hop().expect("ok"), 3);
        assert_eq!(ts.hop_count, 3);
    }

    #[test]
    fn record_action_increments_monotonically() {
        let mut ts = TransactionState::new(test_txn(), test_subject(), now());
        assert_eq!(ts.record_action().expect("ok"), 1);
        assert_eq!(ts.record_action().expect("ok"), 2);
        assert_eq!(ts.action_count, 2);
    }

    #[test]
    fn spend_budget_within_ceiling() {
        let mut ts = TransactionState::new(test_txn(), test_subject(), now());
        assert_eq!(ts.spend_budget(10, 100).expect("ok"), 10);
        assert_eq!(ts.spend_budget(50, 100).expect("ok"), 60);
        assert_eq!(ts.budget_spent, 60);
    }

    #[test]
    fn spend_budget_exceeds_ceiling() {
        let mut ts = TransactionState::new(test_txn(), test_subject(), now());
        ts.spend_budget(90, 100).expect("ok");
        let err = ts.spend_budget(11, 100).unwrap_err();
        assert_eq!(
            err,
            SessionError::BudgetExceeded {
                spent: 90,
                cost: 11,
                ceiling: 100,
            }
        );
        assert_eq!(ts.budget_spent, 90, "budget unchanged after rejection");
    }

    #[test]
    fn check_budget_does_not_mutate() {
        let ts = TransactionState::new(test_txn(), test_subject(), now());
        assert!(ts.check_budget(50, 100));
        assert!(!ts.check_budget(101, 100));
        assert_eq!(ts.budget_spent, 0, "check_budget must not change spent");
    }

    #[test]
    fn terminated_tree_rejects_hop() {
        let mut ts = TransactionState::new(test_txn(), test_subject(), now());
        ts.update_state(TreeState::Terminated).expect("ok");
        assert!(ts.record_hop().is_err());
    }

    #[test]
    fn terminated_tree_rejects_action() {
        let mut ts = TransactionState::new(test_txn(), test_subject(), now());
        ts.update_state(TreeState::Terminated).expect("ok");
        assert!(ts.record_action().is_err());
    }

    #[test]
    fn terminated_tree_rejects_spend() {
        let mut ts = TransactionState::new(test_txn(), test_subject(), now());
        ts.update_state(TreeState::Terminated).expect("ok");
        assert!(ts.spend_budget(1, 100).is_err());
    }

    #[test]
    fn expired_tree_is_terminal() {
        let mut ts = TransactionState::new(test_txn(), test_subject(), now());
        ts.update_state(TreeState::Expired).expect("ok");
        assert!(ts.state.is_terminal());
        assert!(ts.update_state(TreeState::Active).is_err());
    }

    #[test]
    fn suspend_and_resume_tree() {
        let mut ts = TransactionState::new(test_txn(), test_subject(), now());
        ts.update_state(TreeState::Suspended).expect("suspend");
        assert_eq!(ts.state, TreeState::Suspended);
        ts.update_state(TreeState::Active).expect("resume");
        assert_eq!(ts.state, TreeState::Active);
    }

    #[test]
    fn same_state_transition_rejected() {
        let mut ts = TransactionState::new(test_txn(), test_subject(), now());
        let err = ts.update_state(TreeState::Active).unwrap_err();
        assert_eq!(
            err,
            SessionError::TransactionAlreadyInState { state: "active" }
        );
    }
}
