//! Automation budget for the discovery scanner.
//!
//! The scanner may issue automatic holds, but only within a strict
//! budget: at most 3 holds in any 10-minute window, and no more than 5%
//! of known backends in any 1-hour window. A hold expires after 1 hour
//! unless a human confirms it. Platform identities are exempt from the
//! backend percentage cap. Every new rule starts in dry-run.

use tatarus_core::UnixMillis;

/// Budget limits for automatic holds.
pub const MAX_HOLDS_PER_10_MIN: u32 = 3;

/// Window for the per-10-minute cap, in milliseconds.
pub const HOLD_WINDOW_MS: u64 = 10 * 60 * 1000;

/// Maximum percentage of backends that can be held in one hour.
pub const MAX_BACKEND_PERCENT_PER_HOUR: u8 = 5;

/// Window for the per-hour backend percentage cap, in milliseconds.
pub const BACKEND_WINDOW_MS: u64 = 60 * 60 * 1000;

/// How long an unconfirmed hold stays active, in milliseconds (1 hour).
pub const HOLD_EXPIRY_MS: u64 = 60 * 60 * 1000;

/// Tracks recent automatic holds and enforces the budget.
#[derive(Debug, Clone)]
pub struct AutomationBudget {
    /// Never admit a hold before a time at which records have been pruned.
    watermark: Option<UnixMillis>,
    /// Timestamps of recent holds (within the 10-minute window).
    recent_holds: Vec<UnixMillis>,
    /// Timestamps and backend counts of holds in the 1-hour window.
    hourly_holds: Vec<UnixMillis>,
    /// Total known backends (non-platform).
    total_backends: u32,
    /// Platform-exempt backends (not counted toward the percentage).
    platform_backends: u32,
}

/// Why a hold was denied by the budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDeny {
    /// The clock moved behind the last observation.
    ClockRollback,
    /// The 10-minute window cap was reached.
    WindowCapReached,
    /// The 1-hour backend percentage cap was reached.
    BackendPercentageReached,
}

impl AutomationBudget {
    /// Creates a new budget tracker.
    #[must_use]
    pub fn new(total_backends: u32, platform_backends: u32) -> Self {
        Self {
            watermark: None,
            recent_holds: Vec::new(),
            hourly_holds: Vec::new(),
            total_backends,
            platform_backends,
        }
    }

    /// Updates the backend counts (called when inventory refreshes).
    pub fn update_backend_counts(&mut self, total: u32, platform: u32) {
        self.total_backends = total;
        self.platform_backends = platform;
    }

    /// Prunes holds that have fallen outside their windows.
    fn prune(&mut self, now: UnixMillis) {
        let now = self.watermark.map_or(now, |last| last.max(now));
        self.watermark = Some(now);
        let window_cutoff = now
            .as_millis()
            .saturating_sub(i64::try_from(HOLD_WINDOW_MS).unwrap_or(i64::MAX));
        self.recent_holds
            .retain(|ts| ts.as_millis() > window_cutoff);

        let hourly_cutoff = now
            .as_millis()
            .saturating_sub(i64::try_from(BACKEND_WINDOW_MS).unwrap_or(i64::MAX));
        self.hourly_holds
            .retain(|ts| ts.as_millis() > hourly_cutoff);
    }

    /// The number of non-platform backends.
    fn eligible_backends(&self) -> u32 {
        self.total_backends.saturating_sub(self.platform_backends)
    }

    /// How many backends can be held this hour (5% of eligible, at least 1
    /// if there are any eligible backends).
    fn hourly_backend_cap(&self) -> u32 {
        let eligible = self.eligible_backends();
        if eligible == 0 {
            return 0;
        }
        // 5% rounded up, minimum 1.
        let product = u64::from(eligible).saturating_mul(u64::from(MAX_BACKEND_PERCENT_PER_HOUR));
        let cap = product.div_ceil(100);
        u32::try_from(cap.min(u64::from(u32::MAX))).unwrap_or(u32::MAX)
    }

    /// Checks whether a new automatic hold is within budget.
    pub fn check(&mut self, now: UnixMillis) -> Result<(), BudgetDeny> {
        if self.watermark.is_some_and(|last| now < last) {
            return Err(BudgetDeny::ClockRollback);
        }
        self.prune(now);

        // 10-minute window cap.
        if self.recent_holds.len() >= MAX_HOLDS_PER_10_MIN as usize {
            return Err(BudgetDeny::WindowCapReached);
        }

        // 1-hour backend percentage cap.
        let cap = self.hourly_backend_cap();
        if self.hourly_holds.len() >= cap as usize {
            return Err(BudgetDeny::BackendPercentageReached);
        }

        Ok(())
    }

    /// Records a hold that was issued.
    pub fn record_hold(&mut self, now: UnixMillis) {
        self.watermark = Some(self.watermark.map_or(now, |last| last.max(now)));
        self.recent_holds.push(now);
        self.hourly_holds.push(now);
    }

    /// How many holds have been issued in the current 10-minute window.
    #[must_use]
    pub fn holds_in_window(&mut self, now: UnixMillis) -> u32 {
        self.prune(now);
        u32::try_from(self.recent_holds.len()).unwrap_or(u32::MAX)
    }

    /// How many holds have been issued in the current 1-hour window.
    #[must_use]
    pub fn holds_in_hour(&mut self, now: UnixMillis) -> u32 {
        self.prune(now);
        u32::try_from(self.hourly_holds.len()).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_budget_allows_holds() {
        let mut b = AutomationBudget::new(100, 10);
        assert!(b.check(UnixMillis(100_000)).is_ok());
    }

    #[test]
    fn window_cap_reached_after_three() {
        let mut b = AutomationBudget::new(100, 10);
        for i in 0..3 {
            assert!(b.check(UnixMillis(100_000 + i * 1000)).is_ok());
            b.record_hold(UnixMillis(100_000 + i * 1000));
        }
        assert_eq!(
            b.check(UnixMillis(103_000)),
            Err(BudgetDeny::WindowCapReached)
        );
    }

    #[test]
    fn window_cap_resets_after_10_minutes() {
        let mut b = AutomationBudget::new(100, 10);
        for i in 0..3 {
            b.record_hold(UnixMillis(100_000 + i * 1000));
        }
        // 10 minutes + 1ms later, the window has cleared.
        let after_window = 100_000 + i64::try_from(HOLD_WINDOW_MS).unwrap_or(i64::MAX) + 1;
        assert!(b.check(UnixMillis(after_window)).is_ok());
    }

    #[test]
    fn backend_percentage_cap() {
        // 20 non-platform backends: 5% = 1 hold per hour.
        let mut b = AutomationBudget::new(30, 10);
        assert_eq!(b.hourly_backend_cap(), 1);
        assert!(b.check(UnixMillis(100_000)).is_ok());
        b.record_hold(UnixMillis(100_000));
        assert_eq!(
            b.check(UnixMillis(100_001)),
            Err(BudgetDeny::BackendPercentageReached)
        );
    }

    #[test]
    fn backend_percentage_resets_after_hour() {
        let mut b = AutomationBudget::new(30, 10);
        b.record_hold(UnixMillis(100_000));
        let after_hour = 100_000 + i64::try_from(BACKEND_WINDOW_MS).unwrap_or(i64::MAX) + 1;
        assert!(b.check(UnixMillis(after_hour)).is_ok());
    }

    #[test]
    fn zero_backends_means_zero_cap() {
        let mut b = AutomationBudget::new(5, 5);
        assert_eq!(b.hourly_backend_cap(), 0);
        assert_eq!(
            b.check(UnixMillis(100_000)),
            Err(BudgetDeny::BackendPercentageReached)
        );
    }

    #[test]
    fn update_backend_counts() {
        let mut b = AutomationBudget::new(10, 10);
        assert_eq!(b.hourly_backend_cap(), 0);
        b.update_backend_counts(100, 10);
        assert_eq!(b.eligible_backends(), 90);
        assert!(b.hourly_backend_cap() > 0);
    }

    #[test]
    fn a_clock_rollback_cannot_reopen_a_pruned_budget() {
        let mut budget = AutomationBudget::new(1000, 0);
        for _ in 0..MAX_HOLDS_PER_10_MIN {
            budget.check(UnixMillis(0)).unwrap();
            budget.record_hold(UnixMillis(0));
        }
        let later = UnixMillis(600_000);
        assert_eq!(budget.holds_in_window(later), 0);
        assert_eq!(budget.check(UnixMillis(0)), Err(BudgetDeny::ClockRollback));
        assert_eq!(budget.check(later), Ok(()));
    }

    #[test]
    fn holds_in_window_counts_correctly() {
        let mut b = AutomationBudget::new(100, 0);
        b.record_hold(UnixMillis(100_000));
        b.record_hold(UnixMillis(200_000));
        assert_eq!(b.holds_in_window(UnixMillis(200_000)), 2);
        assert_eq!(b.holds_in_hour(UnixMillis(200_000)), 2);
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn window_cap_never_exceeded(
            timestamps in proptest::collection::vec(0_i64..1_000_000, 0..20),
        ) {
            let mut b = AutomationBudget::new(1000, 0);
            let mut issued = Vec::new();
            for &ts in &timestamps {
                let now = UnixMillis(ts);
                if b.check(now).is_ok() {
                    b.record_hold(now);
                    issued.push(ts);
                }
            }
            // Use the full history, independent of the tracker's pruning.
            for &end in &issued {
                let start = end.saturating_sub(i64::try_from(HOLD_WINDOW_MS).unwrap());
                let count = issued.iter().filter(|&&ts| ts > start && ts <= end).count();
                prop_assert!(count <= MAX_HOLDS_PER_10_MIN as usize);
            }
            prop_assert!(issued.len() <= timestamps.len());
        }

        #[test]
        fn hold_count_monotonic(
            n_holds in 0_u32..10,
        ) {
            let mut b = AutomationBudget::new(1000, 0);
            for i in 0..n_holds {
                b.record_hold(UnixMillis(100_000_i64.saturating_add(i64::from(i).saturating_mul(1000))));
            }
            prop_assert_eq!(b.holds_in_window(UnixMillis(110_000)), n_holds);
        }
    }
}
