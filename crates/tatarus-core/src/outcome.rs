//! How a dispatched call ended.

use serde::{Deserialize, Serialize};

/// The outcome that closes a dispatch intent.
///
/// A call can fail after the backend has acted, so "the request failed" is not
/// one state. The four outcomes keep apart what the caller may do next: retry,
/// give up, or wait for the outcome to be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The backend confirmed the action. If the response is then withheld,
    /// the receipt says both: the action happened and the caller did not see
    /// its result.
    Committed,
    /// The backend refused and nothing changed. Reservations are released.
    Rejected,
    /// Nothing left the enforcement point. Reservations are released and the
    /// caller may retry.
    NotSent,
    /// The request was sent and no answer came. There is no automatic retry
    /// and no failover, and further high-impact calls from the tree to that
    /// target are held until the outcome is resolved.
    Unknown,
}

impl Outcome {
    /// Whether the caller may safely send the same call again.
    #[must_use]
    pub const fn caller_may_retry(self) -> bool {
        matches!(self, Self::NotSent)
    }

    /// Whether budget and spend reserved for the call are released.
    #[must_use]
    pub const fn releases_reservations(self) -> bool {
        matches!(self, Self::Rejected | Self::NotSent)
    }

    /// Whether the outcome still has to be resolved by a re-send, a status
    /// lookup or a person.
    #[must_use]
    pub const fn needs_resolution(self) -> bool {
        matches!(self, Self::Unknown)
    }

    /// The name used in receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Rejected => "rejected",
            Self::NotSent => "not_sent",
            Self::Unknown => "unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_not_sent_may_be_retried_by_the_caller() {
        use Outcome::{Committed, NotSent, Rejected, Unknown};
        assert_eq!(
            [Committed, Rejected, NotSent, Unknown].map(Outcome::caller_may_retry),
            [false, false, true, false]
        );
        assert_eq!(
            [Committed, Rejected, NotSent, Unknown].map(Outcome::releases_reservations),
            [false, true, true, false]
        );
        assert!(Unknown.needs_resolution());
    }
}
