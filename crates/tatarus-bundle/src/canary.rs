//! Canary rollout: gradually shift traffic from the active to the candidate
//! policy store.
//!
//! A canary starts at 0% and can be advanced in steps. At each step, a
//! deterministic fraction of requests (by transaction hash) is evaluated
//! against the candidate store. The canary can be paused, rolled back, or
//! promoted to 100%.
//!
//! The selection is deterministic: the same transaction always goes to the
//! same store, so a retry sees the same policy.

use tatarus_core::Txn;
use tatarus_crypto::sha256;
use tatarus_policy::{Decision, DecisionInput, PolicyStore, evaluate};

/// A canary rollout percentage, in basis points (0 = 0%, 10_000 = 100%).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CanaryPercent(u16);

impl CanaryPercent {
    /// 0% — all traffic goes to the active store.
    pub const ZERO: Self = Self(0);
    /// 100% — all traffic goes to the candidate store.
    pub const FULL: Self = Self(10_000);

    /// Creates a canary percentage from basis points (0–10_000).
    /// Returns `None` if the value exceeds 10_000.
    #[must_use]
    pub fn new(basis_points: u16) -> Option<Self> {
        if basis_points <= 10_000 {
            Some(Self(basis_points))
        } else {
            None
        }
    }

    /// The basis points value.
    #[must_use]
    pub fn basis_points(self) -> u16 {
        self.0
    }

    /// Whether this is 100%.
    #[must_use]
    pub fn is_full(self) -> bool {
        self.0 == 10_000
    }

    /// Whether this is 0%.
    #[must_use]
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// Determines which store a transaction should use, deterministically.
///
/// The selection is based on the first two bytes of SHA-256(txn), mapped
/// to 0–9999. The same transaction always selects the same store.
#[must_use]
pub fn selects_candidate(txn: &Txn, percent: CanaryPercent) -> bool {
    if percent.is_zero() {
        return false;
    }
    if percent.is_full() {
        return true;
    }
    let hash = sha256(txn.as_str().as_bytes());
    let bytes = hash.as_bytes();
    let Some(b0) = bytes.first() else {
        return false;
    };
    let Some(b1) = bytes.get(1) else {
        return false;
    };
    let bucket = (u16::from(*b0) << 8 | u16::from(*b1)) % 10_000;
    bucket < percent.basis_points()
}

/// The state of a canary rollout.
#[derive(Debug, Clone)]
pub struct CanaryState {
    /// Current rollout percentage.
    pub percent: CanaryPercent,
    /// The active store's floor version.
    pub active_floor_version: tatarus_policy::BundleVersion,
    /// The candidate store's floor version.
    pub candidate_floor_version: tatarus_policy::BundleVersion,
    /// Whether the canary is paused (no advancement).
    pub paused: bool,
}

impl CanaryState {
    /// Creates a new canary at 0%.
    #[must_use]
    pub fn new(
        active_floor_version: tatarus_policy::BundleVersion,
        candidate_floor_version: tatarus_policy::BundleVersion,
    ) -> Self {
        Self {
            percent: CanaryPercent::ZERO,
            active_floor_version,
            candidate_floor_version,
            paused: false,
        }
    }

    /// Advances the canary to a new percentage. Returns `false` if the
    /// canary is paused or the new percentage is not higher.
    pub fn advance(&mut self, new_percent: CanaryPercent) -> bool {
        if self.paused || new_percent <= self.percent {
            return false;
        }
        self.percent = new_percent;
        true
    }

    /// Pauses the canary at its current percentage.
    pub fn pause(&mut self) {
        self.paused = true;
    }

    /// Resumes a paused canary.
    pub fn resume(&mut self) {
        self.paused = false;
    }

    /// Rolls back the canary to 0%.
    pub fn rollback(&mut self) {
        self.percent = CanaryPercent::ZERO;
        self.paused = false;
    }

    /// Promotes the canary to 100%.
    pub fn promote(&mut self) {
        self.percent = CanaryPercent::FULL;
        self.paused = false;
    }
}

/// Evaluates a request during a canary rollout.
///
/// If the transaction selects the candidate store, it is evaluated there;
/// otherwise the active store decides. The caller always gets one decision.
#[must_use]
pub fn canary_evaluate(
    active: &PolicyStore,
    candidate: &PolicyStore,
    input: &DecisionInput,
    txn: &Txn,
    percent: CanaryPercent,
) -> CanaryDecision {
    let uses_candidate = selects_candidate(txn, percent);
    let store = if uses_candidate { candidate } else { active };
    let decision = evaluate(store, input);
    CanaryDecision {
        decision,
        used_candidate: uses_candidate,
    }
}

/// The result of a canary evaluation.
#[derive(Debug)]
pub struct CanaryDecision {
    /// The authoritative decision.
    pub decision: Decision,
    /// Whether the candidate store was used.
    pub used_candidate: bool,
}
