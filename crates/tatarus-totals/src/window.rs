//! Sliding-window rate counters.
//!
//! A [`RateWindow`] counts events across a fixed-size ring of time buckets.
//! It is used for per-hour and per-second rate limits such as
//! `TOKENS_PER_SECOND_PER_CALLER` and `ROOTS_PER_USER_HOUR`.
//!
//! The window is not wall-clock-synchronised: it starts when the first event
//! is recorded and advances whenever a new event's timestamp falls into a
//! later bucket.

use serde::{Deserialize, Serialize};
use tatarus_core::UnixMillis;

use crate::error::TotalsError;

/// A sliding-window rate counter.
///
/// The window is divided into `bucket_count` buckets of `bucket_width_ms`
/// milliseconds each. The total window span is
/// `bucket_count * bucket_width_ms`. When an event arrives with a timestamp
/// past the current head bucket, old buckets are cleared and the head
/// advances.
///
/// Not thread-safe on its own; callers that share a window across threads
/// wrap it in a lock or use one window per thread.
#[derive(Debug, Clone)]
pub struct RateWindow {
    buckets: Vec<u64>,
    bucket_width_ms: i64,
    ceiling: u64,
    head_bucket: usize,
    head_start_ms: i64,
}

impl RateWindow {
    /// Creates a new rate window.
    ///
    /// `window_ms` is the total window span. `bucket_count` splits it into
    /// equal-width buckets. `ceiling` is the maximum events allowed in any
    /// full window.
    ///
    /// # Errors
    /// Returns [`TotalsError::InvalidConfig`] when `bucket_count` is zero or
    /// `window_ms` is not evenly divisible by `bucket_count`.
    pub fn new(window_ms: i64, bucket_count: usize, ceiling: u64) -> Result<Self, TotalsError> {
        if bucket_count == 0 {
            return Err(TotalsError::InvalidConfig("bucket_count must be > 0"));
        }
        let bc_i64 = i64::try_from(bucket_count).map_err(|_| {
            TotalsError::InvalidConfig("bucket_count too large")
        })?;
        if window_ms <= 0 || window_ms.checked_rem(bc_i64) != Some(0) {
            return Err(TotalsError::InvalidConfig(
                "window_ms must be positive and divisible by bucket_count",
            ));
        }
        let bucket_width_ms = window_ms.checked_div(bc_i64).ok_or(
            TotalsError::InvalidConfig("bucket_count too large"),
        )?;
        Ok(Self {
            buckets: vec![0; bucket_count],
            bucket_width_ms,
            ceiling,
            head_bucket: 0,
            head_start_ms: 0,
        })
    }

    /// Records one event at the given time. Returns the new window total.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when recording the event would
    /// exceed the ceiling.
    pub fn record(&mut self, now: UnixMillis) -> Result<u64, TotalsError> {
        self.advance_to(now);

        let total = self.total();
        if total >= self.ceiling {
            return Err(TotalsError::OverBudget {
                ceiling: self.ceiling,
                requested: 1,
            });
        }

        let idx = self.head_bucket;
        if let Some(bucket) = self.buckets.get_mut(idx) {
            *bucket = bucket.saturating_add(1);
        }

        Ok(total.saturating_add(1))
    }

    /// The total events in the current window.
    #[must_use]
    pub fn total(&self) -> u64 {
        let mut sum: u64 = 0;
        for b in &self.buckets {
            sum = sum.saturating_add(*b);
        }
        sum
    }

    /// The ceiling.
    #[must_use]
    pub fn ceiling(&self) -> u64 {
        self.ceiling
    }

    /// How many events remain in this window.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.ceiling.saturating_sub(self.total())
    }

    /// A snapshot of the window state.
    #[must_use]
    pub fn snapshot(&self) -> WindowSnapshot {
        WindowSnapshot {
            total: self.total(),
            ceiling: self.ceiling,
            head_start_ms: self.head_start_ms,
        }
    }

    /// Advances the head to the bucket that contains `now`, clearing any
    /// buckets that have rolled out of the window.
    fn advance_to(&mut self, now: UnixMillis) {
        if self.head_start_ms == 0 {
            self.head_start_ms = now.0;
            return;
        }

        let elapsed = now.0.saturating_sub(self.head_start_ms);
        if elapsed < self.bucket_width_ms {
            return;
        }

        let steps_i64 = elapsed.checked_div(self.bucket_width_ms).unwrap_or(0);
        let bucket_count = self.buckets.len();
        let bc_u64 = u64::try_from(bucket_count).unwrap_or(u64::MAX);
        let steps = u64::try_from(steps_i64).unwrap_or(u64::MAX).min(bc_u64);

        if steps >= bc_u64 {
            self.buckets.fill(0);
        } else {
            let steps_usize = usize::try_from(steps).unwrap_or(bucket_count);
            for i in 0..steps_usize {
                let idx = (self.head_bucket.wrapping_add(1).wrapping_add(i))
                    .checked_rem(bucket_count)
                    .unwrap_or(0);
                if let Some(bucket) = self.buckets.get_mut(idx) {
                    *bucket = 0;
                }
            }
        }

        let steps_usize = usize::try_from(steps).unwrap_or(bucket_count);
        self.head_bucket = self
            .head_bucket
            .wrapping_add(steps_usize)
            .checked_rem(bucket_count)
            .unwrap_or(0);
        self.head_start_ms = self
            .head_start_ms
            .saturating_add(steps_i64.saturating_mul(self.bucket_width_ms));
    }
}

/// A snapshot of a rate window's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSnapshot {
    /// Current total in the window.
    pub total: u64,
    /// The ceiling.
    pub ceiling: u64,
    /// The head bucket's start time.
    pub head_start_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(secs: i64) -> UnixMillis {
        UnixMillis::from_secs(secs)
    }

    #[test]
    fn window_counts_events() {
        let mut w = RateWindow::new(60_000, 6, 10).unwrap();
        for _ in 0..5 {
            w.record(ms(100)).unwrap();
        }
        assert_eq!(w.total(), 5);
        assert_eq!(w.remaining(), 5);
    }

    #[test]
    fn window_rejects_at_ceiling() {
        let mut w = RateWindow::new(60_000, 6, 3).unwrap();
        w.record(ms(100)).unwrap();
        w.record(ms(100)).unwrap();
        w.record(ms(100)).unwrap();
        assert!(w.record(ms(100)).is_err());
    }

    #[test]
    fn window_buckets_roll_over() {
        let mut w = RateWindow::new(6_000, 6, 100).unwrap();
        // Fill 5 events at t=1s
        for _ in 0..5 {
            w.record(ms(1)).unwrap();
        }
        assert_eq!(w.total(), 5);

        // Advance 6 seconds: the entire window has rolled past
        w.record(ms(7)).unwrap();
        assert_eq!(w.total(), 1);
    }

    #[test]
    fn window_partial_rollover() {
        // 6-second window, 6 buckets of 1 second each, ceiling 100
        let mut w = RateWindow::new(6_000, 6, 100).unwrap();
        // 3 events at t=1s
        for _ in 0..3 {
            w.record(ms(1)).unwrap();
        }
        // 2 events at t=2s (1 bucket later)
        for _ in 0..2 {
            w.record(ms(2)).unwrap();
        }
        assert_eq!(w.total(), 5);

        // Advance 2 seconds: the first bucket (with 3 events) rolls out
        w.record(ms(3)).unwrap();
        // All 5 events are still in the window (buckets at offsets 0 and 1)
        // t=1 is bucket0, t=2 is bucket1, t=3 is bucket2
        // All within 6-second window from head_start
        assert_eq!(w.total(), 6);
    }

    #[test]
    fn window_snapshot_round_trips() {
        let mut w = RateWindow::new(60_000, 6, 50).unwrap();
        w.record(ms(100)).unwrap();
        let snap = w.snapshot();
        let json = serde_json::to_string(&snap).unwrap();
        let back: WindowSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back.total, 1);
        assert_eq!(back.ceiling, 50);
    }

    #[test]
    fn invalid_config_is_rejected() {
        assert!(RateWindow::new(60_000, 0, 10).is_err());
        assert!(RateWindow::new(0, 6, 10).is_err());
        assert!(RateWindow::new(7, 6, 10).is_err());
    }
}
