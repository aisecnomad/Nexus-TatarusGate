//! Time.
//!
//! Token expiry, ticket lifetimes and revocation freshness all depend on the
//! clock, so no component reads it directly. Each takes a [`Clock`], which a
//! service backs with the system clock and a test backs with [`ManualClock`].
//! Arithmetic on timestamps saturates instead of wrapping, so an absurd input
//! produces an absurd but ordered timestamp and never a small one.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// A point in time: milliseconds since the Unix epoch, UTC.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(transparent)]
pub struct UnixMillis(pub i64);

impl UnixMillis {
    /// The Unix epoch.
    pub const EPOCH: Self = Self(0);

    /// Builds a timestamp from whole seconds since the epoch, as JWT `iat`
    /// and `exp` claims carry them.
    #[must_use]
    pub const fn from_secs(secs: i64) -> Self {
        Self(secs.saturating_mul(1000))
    }

    /// Whole seconds since the epoch, rounded toward negative infinity.
    #[must_use]
    pub const fn as_secs(self) -> i64 {
        self.0.div_euclid(1000)
    }

    /// Milliseconds since the epoch.
    #[must_use]
    pub const fn as_millis(self) -> i64 {
        self.0
    }

    /// This time plus a duration, saturating at the far future.
    #[must_use]
    pub fn plus(self, d: Duration) -> Self {
        let millis = i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        Self(self.0.saturating_add(millis))
    }

    /// This time minus a duration, saturating at the far past.
    #[must_use]
    pub fn minus(self, d: Duration) -> Self {
        let millis = i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        Self(self.0.saturating_sub(millis))
    }

    /// How long ago `earlier` was, seen from this time. Zero when `earlier`
    /// is not in the past.
    #[must_use]
    pub fn since(self, earlier: Self) -> Duration {
        let diff = self.0.saturating_sub(earlier.0);
        u64::try_from(diff).map_or(Duration::ZERO, Duration::from_millis)
    }

    /// The absolute difference between two times. Used to compare a local
    /// clock with a signed time.
    #[must_use]
    pub fn abs_diff(self, other: Self) -> Duration {
        Duration::from_millis(self.0.abs_diff(other.0))
    }
}

/// A source of the current time.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// The current time.
    fn now(&self) -> UnixMillis;
}

/// The operating system's wall clock.
///
/// A deployment synchronises it from authenticated time sources and checks it
/// against the signed time in every revocation heartbeat. A clock set before
/// the epoch reads as the epoch, which makes every token look not yet valid
/// and every freshness timestamp look stale: both are the safe direction.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixMillis {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        UnixMillis(millis)
    }
}

/// A clock that moves only when told to. For tests and simulations.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicI64);

impl ManualClock {
    /// A clock that reads `start`.
    #[must_use]
    pub fn new(start: UnixMillis) -> Self {
        Self(AtomicI64::new(start.0))
    }

    /// Sets the clock.
    pub fn set(&self, now: UnixMillis) {
        self.0.store(now.0, Ordering::SeqCst);
    }

    /// Moves the clock forward.
    pub fn advance(&self, d: Duration) {
        let millis = i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        // `fetch_update` with a saturating add never fails: the closure always
        // returns `Some`.
        let _previous = self
            .0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                Some(v.saturating_add(millis))
            });
    }
}

impl Clock for ManualClock {
    fn now(&self) -> UnixMillis {
        UnixMillis(self.0.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_saturates() {
        let t = UnixMillis(i64::MAX - 5);
        assert_eq!(t.plus(Duration::from_secs(1)), UnixMillis(i64::MAX));
        assert_eq!(
            UnixMillis(i64::MIN + 5).minus(Duration::from_secs(1)),
            UnixMillis(i64::MIN)
        );
        assert_eq!(UnixMillis(0).plus(Duration::MAX), UnixMillis(i64::MAX));
    }

    #[test]
    fn since_is_zero_for_the_future() {
        let now = UnixMillis(10_000);
        assert_eq!(now.since(UnixMillis(4_000)), Duration::from_secs(6));
        assert_eq!(now.since(UnixMillis(11_000)), Duration::ZERO);
        assert_eq!(now.abs_diff(UnixMillis(11_000)), Duration::from_secs(1));
    }

    #[test]
    fn seconds_round_toward_negative_infinity() {
        assert_eq!(UnixMillis(1_999).as_secs(), 1);
        assert_eq!(UnixMillis(-1).as_secs(), -1);
        assert_eq!(
            UnixMillis::from_secs(1_795_478_400).as_millis(),
            1_795_478_400_000
        );
    }

    #[test]
    fn manual_clock_moves_only_when_told() {
        let clock = ManualClock::new(UnixMillis(1_000));
        assert_eq!(clock.now(), UnixMillis(1_000));
        clock.advance(Duration::from_millis(250));
        assert_eq!(clock.now(), UnixMillis(1_250));
        clock.set(UnixMillis(5));
        assert_eq!(clock.now(), UnixMillis(5));
    }
}
