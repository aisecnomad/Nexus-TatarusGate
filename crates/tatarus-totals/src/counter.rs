//! Atomic budget counters.
//!
//! A [`BudgetCounter`] is a monotonically increasing counter with a fixed
//! ceiling. `try_spend` increments the counter only if the ceiling is not
//! breached, using a compare-and-swap loop so that concurrent callers race
//! safely.
//!
//! A [`Gauge`] is an up-and-down counter with a ceiling, used for things like
//! pending approval counts.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::TotalsError;

/// A monotonically increasing counter with a fixed ceiling.
///
/// All operations are lock-free and use `Relaxed` ordering, which is
/// appropriate because the counter is a best-effort rate limit, not a
/// happens-before synchronisation primitive. The ceiling is never exceeded:
/// every `try_spend` that would breach it returns an error.
#[derive(Debug)]
pub struct BudgetCounter {
    value: AtomicU64,
    ceiling: u64,
}

impl BudgetCounter {
    /// A new counter starting at zero with the given ceiling.
    #[must_use]
    pub fn new(ceiling: u64) -> Self {
        Self {
            value: AtomicU64::new(0),
            ceiling,
        }
    }

    /// A new counter starting at `initial`, which must not exceed `ceiling`.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when `initial > ceiling`.
    pub fn with_initial(ceiling: u64, initial: u64) -> Result<Self, TotalsError> {
        if initial > ceiling {
            return Err(TotalsError::OverBudget {
                ceiling,
                requested: initial,
            });
        }
        Ok(Self {
            value: AtomicU64::new(initial),
            ceiling,
        })
    }

    /// Tries to increment the counter by `amount`. Returns the new value on
    /// success, or an error if the ceiling would be exceeded.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when `current + amount > ceiling`.
    pub fn try_spend(&self, amount: u64) -> Result<u64, TotalsError> {
        loop {
            let current = self.value.load(Ordering::Relaxed);
            let next = current.checked_add(amount).ok_or(TotalsError::OverBudget {
                ceiling: self.ceiling,
                requested: amount,
            })?;
            if next > self.ceiling {
                return Err(TotalsError::OverBudget {
                    ceiling: self.ceiling,
                    requested: amount,
                });
            }
            if self
                .value
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(next);
            }
        }
    }

    /// The current value.
    #[must_use]
    pub fn current(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }

    /// How many units remain before the ceiling.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.ceiling.saturating_sub(self.value.load(Ordering::Relaxed))
    }

    /// The ceiling.
    #[must_use]
    pub fn ceiling(&self) -> u64 {
        self.ceiling
    }

    /// Resets the counter to zero. Used when a time window rolls over.
    pub fn reset(&self) {
        self.value.store(0, Ordering::Relaxed);
    }
}

/// An up-and-down counter with a ceiling, for tracking in-flight items such
/// as pending approvals.
///
/// [`acquire`](Gauge::acquire) increments the gauge; [`release`](Gauge::release)
/// decrements it. Neither exceeds the ceiling nor underflows zero.
#[derive(Debug)]
pub struct Gauge {
    value: AtomicU64,
    ceiling: u64,
}

impl Gauge {
    /// A new gauge starting at zero.
    #[must_use]
    pub fn new(ceiling: u64) -> Self {
        Self {
            value: AtomicU64::new(0),
            ceiling,
        }
    }

    /// Increments the gauge by one. Returns the new value.
    ///
    /// # Errors
    /// Returns [`TotalsError::OverBudget`] when the gauge is at its ceiling.
    pub fn acquire(&self) -> Result<u64, TotalsError> {
        loop {
            let current = self.value.load(Ordering::Relaxed);
            let next = current.checked_add(1).ok_or(TotalsError::OverBudget {
                ceiling: self.ceiling,
                requested: 1,
            })?;
            if next > self.ceiling {
                return Err(TotalsError::OverBudget {
                    ceiling: self.ceiling,
                    requested: 1,
                });
            }
            if self
                .value
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(next);
            }
        }
    }

    /// Decrements the gauge by one. Saturates at zero.
    pub fn release(&self) {
        loop {
            let current = self.value.load(Ordering::Relaxed);
            if current == 0 {
                return;
            }
            if self
                .value
                .compare_exchange_weak(
                    current,
                    current.saturating_sub(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                return;
            }
        }
    }

    /// The current value.
    #[must_use]
    pub fn current(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }

    /// The ceiling.
    #[must_use]
    pub fn ceiling(&self) -> u64 {
        self.ceiling
    }

    /// How many slots remain.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.ceiling.saturating_sub(self.value.load(Ordering::Relaxed))
    }
}

/// A snapshot of a counter's state, suitable for serialisation and logging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterSnapshot {
    /// Current value.
    pub value: u64,
    /// The ceiling.
    pub ceiling: u64,
}

impl CounterSnapshot {
    /// Takes a snapshot from a [`BudgetCounter`].
    #[must_use]
    pub fn from_budget(c: &BudgetCounter) -> Self {
        Self {
            value: c.current(),
            ceiling: c.ceiling(),
        }
    }

    /// Takes a snapshot from a [`Gauge`].
    #[must_use]
    pub fn from_gauge(g: &Gauge) -> Self {
        Self {
            value: g.current(),
            ceiling: g.ceiling(),
        }
    }

    /// How many units remain.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.ceiling.saturating_sub(self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_counter_spends_until_ceiling() {
        let c = BudgetCounter::new(5);
        assert_eq!(c.remaining(), 5);
        assert_eq!(c.try_spend(3).unwrap(), 3);
        assert_eq!(c.remaining(), 2);
        assert_eq!(c.try_spend(2).unwrap(), 5);
        assert_eq!(c.remaining(), 0);
        assert!(c.try_spend(1).is_err());
    }

    #[test]
    fn budget_counter_rejects_overshoot() {
        let c = BudgetCounter::new(10);
        assert!(c.try_spend(11).is_err());
        assert_eq!(c.current(), 0);
    }

    #[test]
    fn budget_counter_reset() {
        let c = BudgetCounter::new(10);
        c.try_spend(7).unwrap();
        c.reset();
        assert_eq!(c.current(), 0);
        assert_eq!(c.remaining(), 10);
    }

    #[test]
    fn budget_counter_with_initial() {
        let c = BudgetCounter::with_initial(10, 5).unwrap();
        assert_eq!(c.current(), 5);
        assert_eq!(c.remaining(), 5);
        assert!(BudgetCounter::with_initial(10, 11).is_err());
    }

    #[test]
    fn gauge_acquire_and_release() {
        let g = Gauge::new(3);
        assert_eq!(g.acquire().unwrap(), 1);
        assert_eq!(g.acquire().unwrap(), 2);
        assert_eq!(g.acquire().unwrap(), 3);
        assert!(g.acquire().is_err());
        g.release();
        assert_eq!(g.current(), 2);
        assert_eq!(g.acquire().unwrap(), 3);
    }

    #[test]
    fn gauge_release_saturates_at_zero() {
        let g = Gauge::new(10);
        g.release();
        assert_eq!(g.current(), 0);
    }

    #[test]
    fn counter_snapshot_round_trips() {
        let c = BudgetCounter::new(200);
        c.try_spend(42).unwrap();
        let snap = CounterSnapshot::from_budget(&c);
        let json = serde_json::to_string(&snap).unwrap();
        let back: CounterSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back.value, 42);
        assert_eq!(back.ceiling, 200);
        assert_eq!(back.remaining(), 158);
    }
}
