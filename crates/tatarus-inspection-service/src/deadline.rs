//! The deadline of a fast-path check (`DEP-133`).
//!
//! The fast-path service has 250 ms to answer the scan of a request and
//! 250 ms to answer the scan of a response. A check is measured by whoever
//! does the I/O, with a monotonic clock: a wall clock that steps back while
//! a check is waiting would make the check look young.

use std::time::Duration;

/// The deadline the specification gives each direction: 250 ms (`DEP-133`).
pub const SPECIFIED_DEADLINE: Duration = Duration::from_millis(250);

/// The longest deadline [`Deadlines::new`] accepts: ten seconds, forty times
/// the specified one. The specification lists 250 ms as a tunable and gives
/// no range. A deadline with no practical end would make "late" mean
/// nothing, and a check that waits that long is not a fast path.
pub const MAX_DEADLINE: Duration = Duration::from_secs(10);

/// Which scan a fast-path check belongs to.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// The scan of the request, at gate 6.
    Request,
    /// The scan of the response, at gate 8.
    Response,
}

impl Direction {
    /// The name used on the wire and in receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// Whether an answer came in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timeliness {
    /// The answer came before the deadline.
    InTime,
    /// The answer came at the deadline or after it. It is a miss.
    Late,
}

/// Why a deadline was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeadlineError {
    /// A deadline of no length would make every check a miss.
    #[error("a fast-path deadline cannot be zero")]
    Zero,
    /// A deadline over [`MAX_DEADLINE`] is not a fast path's.
    #[error("a fast-path deadline cannot be longer than ten seconds")]
    TooLong,
}

/// The deadline of each direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadlines {
    request: Duration,
    response: Duration,
}

impl Deadlines {
    /// 250 ms in each direction, as the specification has it.
    pub const SPECIFIED: Self = Self {
        request: SPECIFIED_DEADLINE,
        response: SPECIFIED_DEADLINE,
    };

    /// Deadlines of the given lengths. The specification lists the 250 ms as
    /// a tunable and gives no range, so the bounds here are the ones that
    /// keep a deadline meaningful: neither is zero and neither is over
    /// [`MAX_DEADLINE`].
    ///
    /// The clock of a check starts when the caller begins it, which is after
    /// it has built and serialised the request. That time is not part of the
    /// deadline unless the caller begins the check first.
    ///
    /// # Errors
    /// [`DeadlineError`] for a deadline of no length or over ten seconds.
    pub fn new(request: Duration, response: Duration) -> Result<Self, DeadlineError> {
        if request.is_zero() || response.is_zero() {
            return Err(DeadlineError::Zero);
        }
        if request > MAX_DEADLINE || response > MAX_DEADLINE {
            return Err(DeadlineError::TooLong);
        }
        Ok(Self { request, response })
    }

    /// The deadline of `direction`.
    #[must_use]
    pub const fn of(&self, direction: Direction) -> Duration {
        match direction {
            Direction::Request => self.request,
            Direction::Response => self.response,
        }
    }

    /// Whether an answer that took `elapsed` to arrive was in time. An
    /// answer that arrives at the deadline is late: the timer fires at the
    /// deadline, and the check is a miss from then on.
    #[must_use]
    pub fn timeliness(&self, direction: Direction, elapsed: Duration) -> Timeliness {
        if elapsed < self.of(direction) {
            Timeliness::InTime
        } else {
            Timeliness::Late
        }
    }
}

impl Default for Deadlines {
    fn default() -> Self {
        Self::SPECIFIED
    }
}
