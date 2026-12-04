//! The revocation policy shared by a gateway verifier and its enforcement point.
//!
//! Callers supply the age of a verified heartbeat and classify the operation
//! from authenticated context and the signed Registry. This crate evaluates
//! the revocation gate alone. Dispatch still requires the other policy gates.

#![forbid(unsafe_code)]

use std::time::Duration;

const WARNING_AT: Duration = Duration::from_millis(2_500);
const RESTRICT_AT: Duration = Duration::from_secs(5);
const PAGE_AT: Duration = Duration::from_secs(30);
const CONTAIN_AT: Duration = Duration::from_secs(15 * 60);

/// The state of a gateway or a boundary sidecar on the push stream.
/// States are ordered from least to most restrictive.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Freshness {
    /// The heartbeat is within half the freshness budget.
    Fresh,
    /// At least half of the budget has elapsed.
    Warning,
    /// The budget has elapsed and only limited activity on live trees can run.
    Restricted,
    /// The outage has reached the on-call paging threshold.
    SustainedPartition,
    /// Only reads on live trees can run.
    Contained,
    /// The verifier has no valid freshness proof for the current head.
    Unverified,
}

impl Freshness {
    /// Classify the age of the last verified heartbeat for the current head.
    #[must_use]
    pub fn at_gateway(age: Option<Duration>) -> Self {
        let Some(age) = age else {
            return Self::Unverified;
        };
        if age >= CONTAIN_AT {
            Self::Contained
        } else if age >= PAGE_AT {
            Self::SustainedPartition
        } else if age >= RESTRICT_AT {
            Self::Restricted
        } else if age >= WARNING_AT {
            Self::Warning
        } else {
            Self::Fresh
        }
    }

    /// Check whether this state permits the operation under the freshness rules.
    /// During a partition, an otherwise permitted operation requires a live tree
    /// that the verifier can establish began before its last trusted heartbeat.
    #[must_use]
    pub const fn permits(self, operation: Operation, live_tree: bool) -> bool {
        match self {
            Self::Fresh | Self::Warning => true,
            Self::Restricted | Self::SustainedPartition => {
                live_tree
                    && matches!(
                        operation,
                        Operation::ReadOnly | Operation::AdditiveInternalWrite
                    )
            }
            Self::Contained => live_tree && matches!(operation, Operation::ReadOnly),
            Self::Unverified => false,
        }
    }
}

/// The revocation-relevant classification of an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Read-only activity below the high-impact threshold.
    ReadOnly,
    /// An additive internal write below the high-impact threshold.
    AdditiveInternalWrite,
    /// A destructive write below the high-impact threshold.
    DestructiveWrite,
    /// Any action whose trusted classification makes it high-impact.
    HighImpact,
    /// An action that creates a delegation.
    NewDelegation,
}

/// A verifier's evaluation of revocation for a single call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RevocationView {
    /// A verified kill matches the call or its tenant.
    pub listed: bool,
    /// How current the verified history is.
    pub freshness: Freshness,
    /// The authenticated tree started before the signed time of this heartbeat.
    pub tree_predates_heartbeat: bool,
}
