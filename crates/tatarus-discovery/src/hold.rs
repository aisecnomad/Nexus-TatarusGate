//! Automatic holds: temporary blocks on unapproved workloads.
//!
//! A hold expires after 1 hour unless a human confirms it. Every new
//! rule starts in dry-run. Platform identities are exempt.

use serde::{Deserialize, Serialize};
use tatarus_core::{SpiffeId, UnixMillis};

use crate::budget::HOLD_EXPIRY_MS;

/// The state of an automatic hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HoldState {
    /// Active but unconfirmed. Expires after `HOLD_EXPIRY_MS`.
    Pending,
    /// A human confirmed the hold.
    Confirmed,
    /// The hold expired without confirmation.
    Expired,
    /// The hold was released (found to be a false positive).
    Released,
    /// Dry-run mode: logged but not enforced.
    DryRun,
}

/// An automatic hold on a workload identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    /// The identity being held.
    identity: SpiffeId,
    /// When the hold was created.
    created_at: UnixMillis,
    /// Current state.
    state: HoldState,
    /// Whether this hold started as dry-run (every new rule does).
    dry_run_origin: bool,
}

impl Hold {
    /// Creates a new hold. If `dry_run` is true, the hold is logged
    /// but not enforced.
    #[must_use]
    pub fn new(identity: SpiffeId, created_at: UnixMillis, dry_run: bool) -> Self {
        let state = if dry_run {
            HoldState::DryRun
        } else {
            HoldState::Pending
        };
        Self {
            identity,
            created_at,
            state,
            dry_run_origin: dry_run,
        }
    }

    /// The held identity.
    #[must_use]
    pub fn identity(&self) -> &SpiffeId {
        &self.identity
    }

    /// When the hold was created.
    #[must_use]
    pub fn created_at(&self) -> UnixMillis {
        self.created_at
    }

    /// Current state.
    #[must_use]
    pub fn state(&self) -> HoldState {
        self.state
    }

    /// Whether this hold originated from a dry-run rule.
    #[must_use]
    pub fn is_dry_run_origin(&self) -> bool {
        self.dry_run_origin
    }

    /// Whether the hold is currently blocking traffic.
    #[must_use]
    pub fn is_enforced(&self) -> bool {
        matches!(self.state, HoldState::Pending | HoldState::Confirmed)
    }

    /// Whether the hold has expired at the given time.
    #[must_use]
    pub fn is_expired(&self, now: UnixMillis) -> bool {
        if self.state == HoldState::Confirmed {
            return false;
        }
        let deadline = self
            .created_at
            .as_millis()
            .saturating_add(i64::try_from(HOLD_EXPIRY_MS).unwrap_or(i64::MAX));
        now.as_millis() >= deadline
    }

    /// Checks expiry and transitions to `Expired` if applicable.
    /// Returns `true` if the hold expired.
    pub fn check_expiry(&mut self, now: UnixMillis) -> bool {
        if self.state == HoldState::Pending && self.is_expired(now) {
            self.state = HoldState::Expired;
            true
        } else {
            false
        }
    }

    /// A human confirms the hold, making it permanent until released.
    /// Returns `false` if not in `Pending` state.
    pub fn confirm(&mut self) -> bool {
        if self.state == HoldState::Pending {
            self.state = HoldState::Confirmed;
            true
        } else {
            false
        }
    }

    /// Release the hold (false positive or resolved).
    /// Returns `false` if not in an active state.
    pub fn release(&mut self) -> bool {
        if matches!(self.state, HoldState::Pending | HoldState::Confirmed) {
            self.state = HoldState::Released;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> SpiffeId {
        SpiffeId::parse("spiffe://example.org/agent/rogue").expect("valid")
    }

    #[test]
    fn new_hold_is_pending() {
        let h = Hold::new(identity(), UnixMillis(100_000), false);
        assert_eq!(h.state(), HoldState::Pending);
        assert!(h.is_enforced());
        assert!(!h.is_dry_run_origin());
    }

    #[test]
    fn dry_run_hold_not_enforced() {
        let h = Hold::new(identity(), UnixMillis(100_000), true);
        assert_eq!(h.state(), HoldState::DryRun);
        assert!(!h.is_enforced());
        assert!(h.is_dry_run_origin());
    }

    #[test]
    fn hold_expires_after_one_hour() {
        let mut h = Hold::new(identity(), UnixMillis(100_000), false);
        let expiry = i64::try_from(HOLD_EXPIRY_MS).unwrap_or(i64::MAX);
        let before = 100_000 + expiry - 1;
        assert!(!h.is_expired(UnixMillis(before)));
        let at = 100_000 + expiry;
        assert!(h.is_expired(UnixMillis(at)));
        assert!(h.check_expiry(UnixMillis(at)));
        assert_eq!(h.state(), HoldState::Expired);
    }

    #[test]
    fn confirmed_hold_does_not_expire() {
        let mut h = Hold::new(identity(), UnixMillis(100_000), false);
        assert!(h.confirm());
        let expiry = i64::try_from(HOLD_EXPIRY_MS).unwrap_or(i64::MAX);
        let far_future = 100_000 + expiry * 10;
        assert!(!h.is_expired(UnixMillis(far_future)));
        assert!(h.is_enforced());
    }

    #[test]
    fn confirm_only_from_pending() {
        let mut h = Hold::new(identity(), UnixMillis(100_000), false);
        let expiry = i64::try_from(HOLD_EXPIRY_MS).unwrap_or(i64::MAX);
        h.check_expiry(UnixMillis(100_000 + expiry));
        assert!(!h.confirm());
    }

    #[test]
    fn release_from_pending_or_confirmed() {
        let mut h1 = Hold::new(identity(), UnixMillis(100_000), false);
        assert!(h1.release());
        assert_eq!(h1.state(), HoldState::Released);
        assert!(!h1.is_enforced());

        let mut h2 = Hold::new(identity(), UnixMillis(100_000), false);
        h2.confirm();
        assert!(h2.release());
        assert_eq!(h2.state(), HoldState::Released);
    }

    #[test]
    fn release_from_expired_fails() {
        let mut h = Hold::new(identity(), UnixMillis(100_000), false);
        let expiry = i64::try_from(HOLD_EXPIRY_MS).unwrap_or(i64::MAX);
        h.check_expiry(UnixMillis(100_000 + expiry));
        assert!(!h.release());
    }
}
