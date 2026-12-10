//! The deadline of a fast-path check (`DEP-133`).
//!
//! The fast-path service has 250 ms to answer the scan of a request and
//! 250 ms to answer the scan of a response. A check is measured by whoever
//! does the I/O, with a monotonic clock: a wall clock that steps back while
//! a check is waiting would make the check look young.

use std::time::Duration;

/// The deadline the specification gives each direction: 250 ms (`DEP-133`).
pub const SPECIFIED_DEADLINE: Duration = Duration::from_millis(250);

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

/// A deadline of no length, which would make every check a miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a fast-path deadline cannot be zero")]
pub struct ZeroDeadline;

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
    /// a tunable and gives no range, so the only bound here is that neither
    /// is zero.
    ///
    /// # Errors
    /// [`ZeroDeadline`] for a deadline of no length.
    pub fn new(request: Duration, response: Duration) -> Result<Self, ZeroDeadline> {
        if request.is_zero() || response.is_zero() {
            return Err(ZeroDeadline);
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
