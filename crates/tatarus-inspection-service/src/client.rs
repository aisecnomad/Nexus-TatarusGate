//! One fast-path check as the Engine sees it, with no I/O.
//!
//! The Engine owns the socket, the timer and the clock. This module owns the
//! rules about them: whether a call may be sent at all (the circuit breaker),
//! how long it may take (the deadline), what counts as having been answered,
//! and what a check that was not answered is called. Keeping the rules apart
//! from the I/O means they can be tested exactly, at the boundaries, without
//! a service, a socket or a sleep.
//!
//! The steps for one check:
//!
//! 1. [`FastPathClient::begin`] asks the breaker. A refusal is a miss and
//!    nothing is sent.
//! 2. The caller sends [`ScreenRequest::to_json`] and waits for at most
//!    [`Pending::deadline`], timing it with a monotonic clock.
//! 3. [`FastPathClient::finish`] takes what came back, or nothing, and the
//!    time. It returns [`Verdict::Inspected`] with a checked reply, or
//!    [`Verdict::Missed`] with the cause.
//! 4. For a miss, the caller asks [`crate::miss::decide_miss`] what the miss
//!    does to the call. There is no variant of [`Verdict`] that means "carry
//!    on": a check that did not come back with a valid answer in time never
//!    turns into a pass by itself.
//!
//! A reply that arrives at or after the deadline is never read, even when it
//! is valid. A reply that is read and found invalid counts as a failure of
//! the service, like a timeout, for the breaker.
//!
//! The clock is a [`Duration`] since an origin the caller chooses, taken from
//! a monotonic source. If it is ever seen to run backwards the check is
//! counted as late: a measurement that cannot be trusted is not read as a
//! fast answer.

use std::time::Duration;

use tatarus_core::Sha256Digest;
use tatarus_inspection::DetectorPin;

use crate::breaker::{
    Admission, Breaker, BreakerConfig, BreakerState, CallOutcome, Permit, Refusal, WindowCounts,
};
use crate::contract::{ReplyError, ScreenReply, ScreenRequest, ValidatedReply};
use crate::deadline::{Deadlines, Direction, Timeliness};

/// Why a check did not come back with a valid answer in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissCause {
    /// The breaker refused the call. Nothing was sent.
    BreakerRefused(Refusal),
    /// The answer, if any, came at or after the deadline.
    Late,
    /// There was no answer: the service could not be reached, or the
    /// connection failed.
    Unreachable,
    /// An answer came in time and was refused.
    InvalidReply(ReplyError),
}

/// What the caller got from the service.
#[derive(Debug, Clone, Copy)]
pub enum Answer<'a> {
    /// The bytes of a reply.
    Bytes(&'a [u8]),
    /// Nothing: the service was not reached, or the connection failed, or the
    /// caller gave up when its timer fired.
    Absent,
}

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a Missed verdict must be resolved with decide_miss; it is never a pass"]
pub enum Verdict {
    /// A reply came in time and checked out.
    Inspected(Box<ValidatedReply>),
    /// No valid answer came in time. See [`crate::miss::decide_miss`].
    Missed(MissCause),
}

/// A check that has been admitted and is waiting for its answer.
///
/// Give it back to [`FastPathClient::finish`], with the request it was begun
/// for: it remembers that request's digest, and a check finished with another
/// request is a miss and is not read. A check that is dropped without being
/// finished, because the caller was cancelled, tells the breaker nothing,
/// except that an unfinished probe is treated as failed once the cool-down
/// has passed.
#[derive(Debug)]
#[must_use = "report the check with FastPathClient::finish"]
pub struct Pending {
    permit: Permit,
    direction: Direction,
    request_digest: Sha256Digest,
    started: Duration,
    deadline: Duration,
}

impl Pending {
    /// How long the caller may wait for the answer.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }
}

/// The checks of one fast-path endpoint: its deadlines and its breaker.
///
/// A client is not shared between threads without a lock, and it does not
/// need to be: it does no I/O, so every call is short.
#[derive(Debug)]
pub struct FastPathClient {
    deadlines: Deadlines,
    breaker: Breaker,
}

impl FastPathClient {
    /// A client with the given deadlines and breaker settings.
    #[must_use]
    pub fn new(deadlines: Deadlines, breaker: BreakerConfig) -> Self {
        Self {
            deadlines,
            breaker: Breaker::new(breaker),
        }
    }

    /// The deadlines.
    #[must_use]
    pub const fn deadlines(&self) -> &Deadlines {
        &self.deadlines
    }

    /// Where the breaker stands, as of the last time it was told.
    ///
    /// The breaker itself is not handed out: a caller that could call its
    /// `admit` and `record` could open it, close it or count calls that never
    /// happened.
    #[must_use]
    pub const fn breaker_state(&self) -> BreakerState {
        self.breaker.state()
    }

    /// The calls and failures in the breaker's window ending at `now`.
    #[must_use]
    pub fn breaker_counts(&mut self, now: Duration) -> WindowCounts {
        self.breaker.counts(now)
    }

    /// How many times the breaker has found the clock far behind a reading it
    /// had already seen and started over (see the module documentation of
    /// [`crate::breaker`]). A count that grows means the caller's clock is not
    /// the monotonic one this crate asks for.
    #[must_use]
    pub const fn clock_resets(&self) -> u64 {
        self.breaker.clock_resets()
    }

    /// Starts a check at `now`.
    ///
    /// # Errors
    /// [`MissCause::BreakerRefused`] when the breaker does not let the call
    /// go. The call is a miss and nothing is sent.
    pub fn begin(&mut self, now: Duration, request: &ScreenRequest) -> Result<Pending, MissCause> {
        match self.breaker.admit(now) {
            Admission::Granted(permit) => {
                let direction = request.direction();
                Ok(Pending {
                    permit,
                    direction,
                    request_digest: *request.digest(),
                    started: now,
                    deadline: self.deadlines.of(direction),
                })
            }
            Admission::Refused(refusal) => Err(MissCause::BreakerRefused(refusal)),
        }
    }

    /// Ends a check at `now`.
    ///
    /// `request` and `pin` are the ones the check was started with. If
    /// `request` is not the request `pending` was begun for, the check is a
    /// miss with [`ReplyError::RequestMismatch`] and nothing is read: a verdict
    /// for one call must not be applied to another when several checks are in
    /// flight and the caller pairs them wrongly. The breaker is told how it
    /// ended, and a mismatch is told as a failure, because a check the
    /// breaker cannot attribute is not a success.
    pub fn finish(
        &mut self,
        pending: Pending,
        now: Duration,
        answer: Answer<'_>,
        request: &ScreenRequest,
        pin: &DetectorPin,
    ) -> Verdict {
        let Pending {
            permit,
            direction,
            request_digest,
            started,
            ..
        } = pending;
        let timeliness = match now.checked_sub(started) {
            Some(elapsed) => self.deadlines.timeliness(direction, elapsed),
            None => Timeliness::Late,
        };
        let verdict = if request_digest != *request.digest() {
            Verdict::Missed(MissCause::InvalidReply(ReplyError::RequestMismatch))
        } else {
            match (timeliness, answer) {
                (Timeliness::Late, _) => Verdict::Missed(MissCause::Late),
                (Timeliness::InTime, Answer::Absent) => Verdict::Missed(MissCause::Unreachable),
                (Timeliness::InTime, Answer::Bytes(bytes)) => {
                    match ScreenReply::from_json(bytes).and_then(|reply| reply.bind(request, pin)) {
                        Ok(reply) => Verdict::Inspected(Box::new(reply)),
                        Err(error) => Verdict::Missed(MissCause::InvalidReply(error)),
                    }
                }
            }
        };
        let outcome = match verdict {
            Verdict::Inspected(_) => CallOutcome::Success,
            Verdict::Missed(_) => CallOutcome::Failure,
        };
        self.breaker.record(now, permit, outcome);
        verdict
    }
}
