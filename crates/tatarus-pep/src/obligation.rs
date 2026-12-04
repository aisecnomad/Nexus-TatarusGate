//! A count of calls that were started and never finished.
//!
//! Rust cannot stop a value from being dropped. An adapter that drops a
//! [`Reserved`](crate::Reserved) step, or a [`Forward`](crate::Forward) it
//! never ended, has left a budget reservation that nobody will release and,
//! after gate 7, a dispatch intent that nobody will close. That can happen
//! without a bug in sight: a cancelled future drops whatever it held.
//!
//! This module makes the leak visible. Every step that holds a reservation
//! carries an obligation. Finishing the call, by any of the routes this crate
//! offers, discharges it. Dropping the step counts it.

use std::sync::atomic::{AtomicU64, Ordering};

static ABANDONED: AtomicU64 = AtomicU64::new(0);

/// How many calls in this process were dropped while they held a budget
/// reservation, without being refused, abandoned or completed.
///
/// A correct adapter keeps this at zero. Export it as a metric and alert on
/// any increase: each count is a reservation that was not released and may
/// be a dispatch intent that was not closed.
#[must_use]
pub fn abandoned() -> u64 {
    ABANDONED.load(Ordering::Relaxed)
}

/// The duty to finish a call that holds a reservation.
#[derive(Debug)]
pub(crate) struct Obligation {
    open: bool,
}

impl Obligation {
    pub(crate) const fn open() -> Self {
        Self { open: true }
    }

    /// The call was finished through this crate.
    pub(crate) fn discharge(mut self) {
        self.open = false;
    }
}

impl Drop for Obligation {
    fn drop(&mut self) {
        if self.open {
            ABANDONED.fetch_add(1, Ordering::Relaxed);
        }
    }
}
