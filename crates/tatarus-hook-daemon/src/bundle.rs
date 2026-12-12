//! Policy bundle freshness tracking.
//!
//! The daemon pulls signed policy bundles from the PAP at a regular
//! interval (default 10 seconds). When the bundle has not been
//! refreshed for [`STALENESS_LIMIT_MS`] (15 minutes), only a separately
//! authorized offline operation can proceed.

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, UnixMillis};

/// 15 minutes in milliseconds.
pub const STALENESS_LIMIT_MS: u64 = 15 * 60 * 1000;

/// Default pull interval in milliseconds (10 seconds).
pub const DEFAULT_PULL_INTERVAL_MS: u64 = 10_000;

/// How stale the current policy bundle is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BundleStaleness {
    /// The bundle was refreshed within the pull interval.
    Fresh,
    /// The bundle is older than one pull interval but within the
    /// staleness limit.
    Aging,
    /// The bundle reached its limit or freshness cannot be established.
    Stale,
}

/// Tracks the state of the latest policy bundle.
#[derive(Debug, Clone)]
pub struct BundleState {
    /// Digest of the most recently loaded bundle.
    bundle_digest: Option<Sha256Digest>,
    /// When the bundle was last successfully pulled.
    last_pull: Option<UnixMillis>,
    /// How often the daemon should pull (milliseconds).
    pull_interval_ms: u64,
    /// Total successful pulls since daemon start.
    total_pulls: u64,
    /// Total failed pull attempts.
    total_failures: u64,
}

impl BundleState {
    /// Creates a new state with no loaded bundle.
    #[must_use]
    pub fn new(pull_interval_ms: u64) -> Self {
        Self {
            bundle_digest: None,
            last_pull: None,
            pull_interval_ms: pull_interval_ms.max(1000),
            total_pulls: 0,
            total_failures: 0,
        }
    }

    /// Record a verified synchronization. Reject a regressing clock or
    /// two different bundles claiming the same synchronization instant.
    pub fn record_pull(&mut self, digest: Sha256Digest, now: UnixMillis) {
        if let Some(last) = self.last_pull
            && (now < last || (now == last && self.bundle_digest != Some(digest)))
        {
            self.bundle_digest = None;
            self.record_failure();
            return;
        }
        self.bundle_digest = Some(digest);
        self.last_pull = Some(now);
        self.total_pulls = self.total_pulls.saturating_add(1);
    }

    /// Records a failed pull attempt.
    pub fn record_failure(&mut self) {
        self.total_failures = self.total_failures.saturating_add(1);
    }

    /// The digest of the loaded bundle, if any.
    #[must_use]
    pub fn bundle_digest(&self) -> Option<&Sha256Digest> {
        self.bundle_digest.as_ref()
    }

    /// Whether a bundle is loaded without a detected rollback.
    #[must_use]
    pub fn has_bundle(&self) -> bool {
        self.bundle_digest.is_some()
    }

    /// Evaluates how stale the bundle is at the given time.
    #[must_use]
    pub fn staleness(&self, now: UnixMillis) -> BundleStaleness {
        let Some(age) = self.age(now) else {
            return BundleStaleness::Stale;
        };
        if age >= STALENESS_LIMIT_MS {
            BundleStaleness::Stale
        } else if age <= self.pull_interval_ms {
            BundleStaleness::Fresh
        } else {
            BundleStaleness::Aging
        }
    }

    fn age(&self, now: UnixMillis) -> Option<u64> {
        self.bundle_digest?;
        let last = self.last_pull?;
        u64::try_from(now.as_millis().checked_sub(last.as_millis())?).ok()
    }

    /// Last successful refresh, paired with the installed bundle. A detected
    /// rollback invalidates the pair even if the previous time is retained.
    #[must_use]
    pub fn synchronized_at(&self) -> Option<UnixMillis> {
        self.bundle_digest.and(self.last_pull)
    }

    pub(crate) fn offline_window(&self, now: UnixMillis) -> bool {
        const END: u64 = STALENESS_LIMIT_MS + 72 * 60 * 60 * 1000;
        self.age(now)
            .is_some_and(|age| (STALENESS_LIMIT_MS..END).contains(&age))
    }

    /// Total successful pulls.
    #[must_use]
    pub fn total_pulls(&self) -> u64 {
        self.total_pulls
    }

    /// Total failed pulls.
    #[must_use]
    pub fn total_failures(&self) -> u64 {
        self.total_failures
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([byte; 32])
    }

    #[test]
    fn no_bundle_is_stale() {
        let state = BundleState::new(DEFAULT_PULL_INTERVAL_MS);
        assert_eq!(state.staleness(UnixMillis(100_000)), BundleStaleness::Stale);
        assert!(!state.has_bundle());
    }

    #[test]
    fn fresh_after_pull() {
        let mut state = BundleState::new(DEFAULT_PULL_INTERVAL_MS);
        state.record_pull(digest(1), UnixMillis(100_000));
        assert_eq!(state.staleness(UnixMillis(105_000)), BundleStaleness::Fresh);
        assert!(state.has_bundle());
        assert_eq!(state.total_pulls(), 1);
    }

    #[test]
    fn aging_after_one_interval() {
        let mut state = BundleState::new(DEFAULT_PULL_INTERVAL_MS);
        state.record_pull(digest(1), UnixMillis(100_000));
        // 10_001 ms later: past pull_interval but within staleness limit.
        assert_eq!(state.staleness(UnixMillis(110_001)), BundleStaleness::Aging);
    }

    #[test]
    fn stale_after_fifteen_minutes() {
        let mut state = BundleState::new(DEFAULT_PULL_INTERVAL_MS);
        state.record_pull(digest(1), UnixMillis(100_000));
        // 15 minutes + 1 ms later.
        let stale_time = 100_000 + i64::try_from(STALENESS_LIMIT_MS).unwrap_or(i64::MAX) + 1;
        assert_eq!(
            state.staleness(UnixMillis(stale_time)),
            BundleStaleness::Stale
        );
    }

    #[test]
    fn the_fifteen_minute_boundary_ends_online_authority() {
        let mut state = BundleState::new(DEFAULT_PULL_INTERVAL_MS);
        state.record_pull(digest(1), UnixMillis(100_000));
        let at_limit = 100_000 + i64::try_from(STALENESS_LIMIT_MS).unwrap_or(i64::MAX);
        assert_eq!(
            state.staleness(UnixMillis(at_limit.saturating_sub(1))),
            BundleStaleness::Aging
        );
        assert_eq!(
            state.staleness(UnixMillis(at_limit)),
            BundleStaleness::Stale
        );
    }

    #[test]
    fn failure_tracking() {
        let mut state = BundleState::new(DEFAULT_PULL_INTERVAL_MS);
        state.record_failure();
        state.record_failure();
        assert_eq!(state.total_failures(), 2);
        assert_eq!(state.total_pulls(), 0);
    }

    #[test]
    fn pull_interval_has_one_second_floor() {
        let state = BundleState::new(500);
        let _staleness = state.staleness(UnixMillis(0));
        // The internal interval should be clamped to 1000.
        let mut s = BundleState::new(500);
        s.record_pull(digest(1), UnixMillis(0));
        assert_eq!(s.staleness(UnixMillis(999)), BundleStaleness::Fresh);
        assert_eq!(s.staleness(UnixMillis(1001)), BundleStaleness::Aging);
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    fn digest_from(byte: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([byte; 32])
    }

    proptest! {
        #[test]
        fn no_bundle_is_always_stale(
            now in 0i64..i64::MAX,
            interval in 1000u64..100_000,
        ) {
            let state = BundleState::new(interval);
            prop_assert_eq!(state.staleness(UnixMillis(now)), BundleStaleness::Stale);
        }

        #[test]
        fn fresh_at_pull_time(
            pull_time in 0i64..i64::MAX / 2,
            interval in 1000u64..100_000,
        ) {
            let mut state = BundleState::new(interval);
            state.record_pull(digest_from(1), UnixMillis(pull_time));
            prop_assert_eq!(
                state.staleness(UnixMillis(pull_time)),
                BundleStaleness::Fresh
            );
        }

        #[test]
        fn staleness_monotonically_worsens(
            pull_time in 0i64..1_000_000,
            interval in 1000u64..10_000,
        ) {
            let mut state = BundleState::new(interval);
            state.record_pull(digest_from(1), UnixMillis(pull_time));

            let fresh = state.staleness(UnixMillis(pull_time));
            let aging = state.staleness(UnixMillis(
                pull_time.saturating_add(
                    i64::try_from(interval).unwrap_or(i64::MAX).saturating_add(1),
                ),
            ));
            let stale = state.staleness(UnixMillis(
                pull_time.saturating_add(
                    i64::try_from(STALENESS_LIMIT_MS).unwrap_or(i64::MAX).saturating_add(1),
                ),
            ));

            prop_assert_eq!(fresh, BundleStaleness::Fresh);
            prop_assert_eq!(aging, BundleStaleness::Aging);
            prop_assert_eq!(stale, BundleStaleness::Stale);
        }
    }
}

#[test]
fn configured_pull_frequency_cannot_extend_policy_freshness() {
    let mut state = BundleState::new(u64::MAX);
    state.record_pull(Sha256Digest::from_bytes([1; 32]), UnixMillis(1));
    assert_eq!(state.staleness(UnixMillis(900_002)), BundleStaleness::Stale);
}

#[test]
fn rollback_during_pull_cannot_restore_freshness() {
    let mut state = BundleState::new(DEFAULT_PULL_INTERVAL_MS);
    let digest = Sha256Digest::from_bytes([1; 32]);
    state.record_pull(digest, UnixMillis(100));
    state.record_pull(Sha256Digest::from_bytes([2; 32]), UnixMillis(99));
    assert_eq!(state.staleness(UnixMillis(99)), BundleStaleness::Stale);
    assert_eq!(state.staleness(UnixMillis(101)), BundleStaleness::Stale);
    assert_eq!(state.total_failures(), 1);
    state.record_pull(digest, UnixMillis(102));
    assert_eq!(state.staleness(UnixMillis(102)), BundleStaleness::Fresh);
}
