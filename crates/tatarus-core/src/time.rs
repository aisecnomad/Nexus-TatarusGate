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
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use tatarus_core::UnixMillis;
///
/// let t = UnixMillis::from_secs(1_700_000_000);
/// assert_eq!(t.as_secs(), 1_700_000_000);
///
/// let later = t.plus(Duration::from_secs(60));
/// assert_eq!(later.since(t), Duration::from_secs(60));
/// ```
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

    /// The time as an RFC 3339 timestamp in UTC with millisecond precision,
    /// such as `2026-12-03T14:36:07.123Z`.
    ///
    /// Receipts carry time as text so that a person and a third-party verifier
    /// read the same value. Years outside 0000 to 9999 cannot be written in
    /// RFC 3339, so a time outside that range is clamped to the nearest end of
    /// it. No receipt is written with such a time unless the clock is broken,
    /// and a clamped time is still ordered correctly against real ones.
    #[must_use]
    pub fn to_rfc3339(self) -> String {
        // 0000-01-01T00:00:00.000Z and 9999-12-31T23:59:59.999Z.
        const MIN: i64 = -62_167_219_200_000;
        const MAX: i64 = 253_402_300_799_999;
        let millis = self.0.clamp(MIN, MAX);
        let days = millis.div_euclid(86_400_000);
        let ms_of_day = millis.rem_euclid(86_400_000);
        let (year, month, day) = civil_from_days(days);
        let (hour, minute, second, ms) = (
            ms_of_day / 3_600_000,
            ms_of_day / 60_000 % 60,
            ms_of_day / 1000 % 60,
            ms_of_day % 1000,
        );
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
    }
}

/// Converts days since the Unix epoch to a proleptic Gregorian date.
///
/// This is the `civil_from_days` algorithm by Howard Hinnant, which is exact
/// for every day in the range [`UnixMillis::to_rfc3339`] passes in. All
/// intermediate values are small, so the plain arithmetic cannot overflow.
#[allow(clippy::arithmetic_side_effects)]
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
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
///
/// # Examples
///
/// ```
/// use tatarus_core::{Clock, ManualClock, UnixMillis};
///
/// let clock = ManualClock::new(UnixMillis::from_secs(1_700_000_000));
/// assert_eq!(clock.now(), UnixMillis::from_secs(1_700_000_000));
///
/// clock.set(UnixMillis::from_secs(1_700_000_060));
/// assert_eq!(clock.now(), UnixMillis::from_secs(1_700_000_060));
/// ```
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
        // A compare-exchange loop and not `fetch_update`, which newer toolchains
        // deprecate under another name. The saturating add never fails, so the
        // loop ends as soon as no other thread moved the clock in between.
        let mut current = self.0.load(Ordering::SeqCst);
        loop {
            match self.0.compare_exchange_weak(
                current,
                current.saturating_add(millis),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(seen) => current = seen,
            }
        }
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
    fn rfc3339_matches_known_dates() {
        // Reference values computed independently with
        // `date -u -d @<seconds> +%Y-%m-%dT%H:%M:%S`.
        let cases: &[(i64, &str)] = &[
            (0, "1970-01-01T00:00:00.000Z"),
            (1_795_478_400_123, "2026-11-24T00:00:00.123Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (951_868_799_999, "2000-02-29T23:59:59.999Z"),
            (951_868_800_000, "2000-03-01T00:00:00.000Z"),
            (4_107_542_399_000, "2100-02-28T23:59:59.000Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
            (-1, "1969-12-31T23:59:59.999Z"),
            (-86_400_000, "1969-12-31T00:00:00.000Z"),
            (1_709_164_800_000, "2024-02-29T00:00:00.000Z"),
            (1_735_689_599_999, "2024-12-31T23:59:59.999Z"),
        ];
        for (millis, expected) in cases {
            assert_eq!(UnixMillis(*millis).to_rfc3339(), *expected, "{millis}");
        }
    }

    #[test]
    fn rfc3339_clamps_times_it_cannot_write() {
        assert_eq!(
            UnixMillis(i64::MIN).to_rfc3339(),
            "0000-01-01T00:00:00.000Z"
        );
        assert_eq!(
            UnixMillis(i64::MAX).to_rfc3339(),
            "9999-12-31T23:59:59.999Z"
        );
    }

    #[test]
    fn rfc3339_agrees_with_day_counting_over_four_centuries() {
        // Walk every day from 1900-03-01 for 400 years and check that the
        // formatted date advances by exactly one calendar day each step.
        let mut expected = (1900_i64, 3_i64, 1_i64);
        let start_days = -25_508_i64; // 1900-03-01
        for offset in 0..146_097_i64 {
            let text = UnixMillis((start_days + offset) * 86_400_000).to_rfc3339();
            let want = format!(
                "{:04}-{:02}-{:02}T00:00:00.000Z",
                expected.0, expected.1, expected.2
            );
            assert_eq!(text, want);
            let leap = (expected.0 % 4 == 0 && expected.0 % 100 != 0) || expected.0 % 400 == 0;
            let days_in_month = match expected.1 {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                _ if leap => 29,
                _ => 28,
            };
            expected = if expected.2 < days_in_month {
                (expected.0, expected.1, expected.2 + 1)
            } else if expected.1 < 12 {
                (expected.0, expected.1 + 1, 1)
            } else {
                (expected.0 + 1, 1, 1)
            };
        }
    }

    #[test]
    fn concurrent_advances_are_all_counted() {
        // No advance may be lost to a race, and one near the top of the range
        // saturates and does not wrap. The threads start together, so that a
        // read-modify-write that is not atomic loses updates on every run.
        const THREADS: usize = 16;
        let clock = std::sync::Arc::new(ManualClock::new(UnixMillis(0)));
        let start = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let clock = std::sync::Arc::clone(&clock);
                let start = std::sync::Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    for _ in 0..5_000 {
                        clock.advance(Duration::from_millis(1));
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(clock.now(), UnixMillis(80_000));
        clock.set(UnixMillis(i64::MAX - 1));
        clock.advance(Duration::from_millis(10));
        assert_eq!(clock.now(), UnixMillis(i64::MAX));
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
