//! A count of calls that were started and never finished.
//!
//! Rust cannot stop a value from being dropped. An adapter that drops a
//! [`Reserved`](crate::Reserved) step, a [`Forward`](crate::Forward) it never
//! ended, or a [`Refused`](crate::Refused) whose budget it never looked at,
//! has left a reservation that nobody will release and, after gate 7, an
//! operation that nobody will close. That can happen without a bug in sight:
//! a cancelled future drops whatever it held.
//!
//! This module makes the leak visible. Every value that holds a reservation
//! carries an obligation. Finishing the call through this crate, or reading
//! what a result says to do with the reservation, discharges it. Dropping
//! the value first counts it.
//!
//! A value passed to [`std::mem::forget`] is never dropped and so is never
//! counted. Nothing in safe Rust can prevent that.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static ABANDONED: AtomicU64 = AtomicU64::new(0);

/// How many values in this process were dropped while they still held a
/// budget reservation nobody had been told about: a step that was not
/// continued, a forward that was not ended, or a refusal or pause whose
/// reservation was never read.
///
/// A correct adapter keeps this at zero. Export it as a metric and alert on
/// any increase: each count is a reservation that was not released and may
/// be an operation that was not closed.
#[must_use]
pub fn abandoned() -> u64 {
    ABANDONED.load(Ordering::Relaxed)
}

/// The duty to deal with a reservation.
#[derive(Debug)]
pub(crate) struct Obligation {
    open: AtomicBool,
}

impl Obligation {
    /// A reservation is held and nobody has been told.
    pub(crate) const fn open() -> Self {
        Self {
            open: AtomicBool::new(true),
        }
    }

    /// Nothing is held.
    pub(crate) const fn none() -> Self {
        Self {
            open: AtomicBool::new(false),
        }
    }

    /// The call moved on through this crate.
    pub(crate) fn discharge(self) {
        self.acknowledge();
    }

    /// The adapter read what it has to do with the reservation.
    pub(crate) fn acknowledge(&self) {
        self.open.store(false, Ordering::Relaxed);
    }
}

impl Drop for Obligation {
    fn drop(&mut self) {
        if *self.open.get_mut() {
            ABANDONED.fetch_add(1, Ordering::Relaxed);
        }
    }
}
