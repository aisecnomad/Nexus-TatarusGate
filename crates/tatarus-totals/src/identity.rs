//! Per-identity budget tracking.
//!
//! Each identity (user, workload, or team) gets its own set of rate windows
//! and budget counters. The [`IdentityBudget`] holds them; the
//! [`TotalsStore`](crate::TotalsStore) indexes them by identity key.
//!
//! The ceilings come from the specification's limits and from the Registry.
//! A deployment may lower them but never raise them past the spec ceiling.

use serde::{Deserialize, Serialize};

use tatarus_core::UnixMillis;

use crate::error::TotalsError;
use crate::window::{RateWindow, WindowSnapshot};

/// The class of identity a budget belongs to.
///
/// Different classes carry different default ceilings from the specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityClass {
    /// An edge user whose sign-in the edge validated.
    User,
    /// A workload on mutual TLS (a SPIFFE identity).
    Workload,
    /// A team for aggregate team-level budgets.
    Team,
}

/// Configuration for one identity class's budgets.
#[derive(Debug, Clone)]
pub struct IdentityClassConfig {
    /// Maximum new delegation-tree roots per hour.
    pub roots_per_hour: u64,
    /// Maximum approval requests per hour.
    pub approval_requests_per_hour: u64,
    /// Maximum token requests per second.
    pub tokens_per_second: u64,
}

impl IdentityClassConfig {
    /// The spec defaults for a user identity.
    #[must_use]
    pub fn user_defaults() -> Self {
        Self {
            roots_per_hour: u64::from(
                tatarus_core::limits::delegation::ROOTS_PER_USER_HOUR,
            ),
            approval_requests_per_hour: u64::from(
                tatarus_core::limits::approval::REQUESTS_PER_USER_HOUR,
            ),
            tokens_per_second: u64::from(
                tatarus_core::limits::delegation::TOKENS_PER_SECOND_PER_CALLER,
            ),
        }
    }

    /// The spec defaults for a workload identity.
    #[must_use]
    pub fn workload_defaults() -> Self {
        Self {
            roots_per_hour: u64::from(
                tatarus_core::limits::delegation::SELF_STARTED_ROOTS_PER_HOUR,
            ),
            approval_requests_per_hour: u64::from(
                tatarus_core::limits::approval::REQUESTS_PER_AGENT_HOUR,
            ),
            tokens_per_second: u64::from(
                tatarus_core::limits::delegation::TOKENS_PER_SECOND_PER_CALLER,
            ),
        }
    }

    /// The spec defaults for a team identity.
    #[must_use]
    pub fn team_defaults() -> Self {
        Self {
            roots_per_hour: u64::from(
                tatarus_core::limits::delegation::ROOTS_PER_USER_HOUR,
            )
            .saturating_mul(10),
            approval_requests_per_hour: u64::from(
                tatarus_core::limits::approval::REQUESTS_PER_TEAM_HOUR,
            ),
            tokens_per_second: u64::from(
                tatarus_core::limits::delegation::TOKENS_PER_SECOND_PER_CALLER,
            )
            .saturating_mul(5),
        }
    }

    /// Returns the defaults for the given class.
    #[must_use]
    pub fn defaults_for(class: IdentityClass) -> Self {
        match class {
            IdentityClass::User => Self::user_defaults(),
            IdentityClass::Workload => Self::workload_defaults(),
            IdentityClass::Team => Self::team_defaults(),
        }
    }
}

const HOUR_MS: i64 = 3_600_000;
const SECOND_MS: i64 = 1_000;
const HOUR_BUCKETS: usize = 60;
const SECOND_BUCKETS: usize = 10;

/// Budget state for one identity.
///
/// Holds rate windows for each kind of limit the specification defines at the
/// identity level. All windows are in-memory; a production deployment persists
/// snapshots to meet failover requirements.
pub struct IdentityBudget {
    class: IdentityClass,
    roots: RateWindow,
    approvals: RateWindow,
    tokens: RateWindow,
}

impl IdentityBudget {
    /// Creates a new budget for the given identity class.
    ///
    /// # Errors
    /// Returns [`TotalsError::InvalidConfig`] if the rate windows cannot be
    /// created (should not happen with valid config).
    pub fn new(
        class: IdentityClass,
        config: &IdentityClassConfig,
    ) -> Result<Self, TotalsError> {
        Ok(Self {
            class,
            roots: RateWindow::new(HOUR_MS, HOUR_BUCKETS, config.roots_per_hour)?,
            approvals: RateWindow::new(
                HOUR_MS,
                HOUR_BUCKETS,
                config.approval_requests_per_hour,
            )?,
            tokens: RateWindow::new(
                SECOND_MS,
                SECOND_BUCKETS,
                config.tokens_per_second,
            )?,
        })
    }

    /// The identity class this budget belongs to.
    #[must_use]
    pub fn class(&self) -> IdentityClass {
        self.class
    }

    /// Records a new delegation-tree root started by this identity.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when the per-hour ceiling is
    /// reached.
    pub fn record_root(&mut self, now: UnixMillis) -> Result<u64, TotalsError> {
        self.roots.record(now)
    }

    /// Records an approval request from this identity.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when the per-hour ceiling is
    /// reached.
    pub fn record_approval_request(
        &mut self,
        now: UnixMillis,
    ) -> Result<u64, TotalsError> {
        self.approvals.record(now)
    }

    /// Records a token request from this identity.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when the per-second ceiling is
    /// reached.
    pub fn record_token_request(
        &mut self,
        now: UnixMillis,
    ) -> Result<u64, TotalsError> {
        self.tokens.record(now)
    }

    /// How many more roots this identity may start in the current window.
    #[must_use]
    pub fn roots_remaining(&self) -> u64 {
        self.roots.remaining()
    }

    /// How many more approval requests this identity may make.
    #[must_use]
    pub fn approvals_remaining(&self) -> u64 {
        self.approvals.remaining()
    }

    /// How many more token requests this identity may make.
    #[must_use]
    pub fn tokens_remaining(&self) -> u64 {
        self.tokens.remaining()
    }

    /// A serialisable snapshot of all windows.
    #[must_use]
    pub fn snapshot(&self) -> IdentitySnapshot {
        IdentitySnapshot {
            class: self.class,
            roots: self.roots.snapshot(),
            approvals: self.approvals.snapshot(),
            tokens: self.tokens.snapshot(),
        }
    }
}

/// A serialisable snapshot of one identity's budget state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentitySnapshot {
    /// The identity class.
    pub class: IdentityClass,
    /// Roots-per-hour window state.
    pub roots: WindowSnapshot,
    /// Approval-requests-per-hour window state.
    pub approvals: WindowSnapshot,
    /// Token-requests-per-second window state.
    pub tokens: WindowSnapshot,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> UnixMillis {
        UnixMillis::from_secs(1_700_000_000)
    }

    fn user_config() -> IdentityClassConfig {
        IdentityClassConfig {
            roots_per_hour: 3,
            approval_requests_per_hour: 2,
            tokens_per_second: 5,
        }
    }

    #[test]
    fn roots_budget_enforced() {
        let mut budget =
            IdentityBudget::new(IdentityClass::User, &user_config()).unwrap();
        let t = now();
        assert_eq!(budget.roots_remaining(), 3);
        budget.record_root(t).unwrap();
        budget.record_root(t).unwrap();
        budget.record_root(t).unwrap();
        assert_eq!(budget.roots_remaining(), 0);
        assert!(budget.record_root(t).is_err());
    }

    #[test]
    fn approval_budget_enforced() {
        let mut budget =
            IdentityBudget::new(IdentityClass::Workload, &user_config()).unwrap();
        let t = now();
        budget.record_approval_request(t).unwrap();
        budget.record_approval_request(t).unwrap();
        assert_eq!(budget.approvals_remaining(), 0);
        assert!(budget.record_approval_request(t).is_err());
    }

    #[test]
    fn token_budget_enforced() {
        let mut budget =
            IdentityBudget::new(IdentityClass::User, &user_config()).unwrap();
        let t = now();
        for _ in 0..5 {
            budget.record_token_request(t).unwrap();
        }
        assert_eq!(budget.tokens_remaining(), 0);
        assert!(budget.record_token_request(t).is_err());
    }

    #[test]
    fn windows_are_independent() {
        let mut budget =
            IdentityBudget::new(IdentityClass::User, &user_config()).unwrap();
        let t = now();
        for _ in 0..3 {
            budget.record_root(t).unwrap();
        }
        assert!(budget.record_root(t).is_err());
        budget.record_approval_request(t).unwrap();
        budget.record_token_request(t).unwrap();
    }

    #[test]
    fn snapshot_captures_state() {
        let mut budget =
            IdentityBudget::new(IdentityClass::Team, &user_config()).unwrap();
        let t = now();
        budget.record_root(t).unwrap();
        budget.record_approval_request(t).unwrap();
        let snap = budget.snapshot();
        assert_eq!(snap.class, IdentityClass::Team);
        assert_eq!(snap.roots.total, 1);
        assert_eq!(snap.approvals.total, 1);
        assert_eq!(snap.tokens.total, 0);
    }

    #[test]
    fn default_configs_use_spec_limits() {
        let user = IdentityClassConfig::user_defaults();
        assert_eq!(user.roots_per_hour, 60);
        assert_eq!(user.approval_requests_per_hour, 12);
        assert_eq!(user.tokens_per_second, 50);

        let workload = IdentityClassConfig::workload_defaults();
        assert_eq!(workload.roots_per_hour, 20);
        assert_eq!(workload.approval_requests_per_hour, 12);

        let team = IdentityClassConfig::team_defaults();
        assert_eq!(team.approval_requests_per_hour, 60);
    }

    #[test]
    fn class_round_trips_through_json() {
        for class in [
            IdentityClass::User,
            IdentityClass::Workload,
            IdentityClass::Team,
        ] {
            let json = serde_json::to_string(&class).unwrap();
            let back: IdentityClass = serde_json::from_str(&json).unwrap();
            assert_eq!(back, class);
        }
    }
}
