//! The revocation policy shared by a gateway verifier and its enforcement point.
//!
//! Callers supply the age of a verified heartbeat and classify the operation
//! from authenticated context and the signed Registry. This crate evaluates
//! the revocation gate alone. Dispatch still requires the other policy gates.

use std::time::Duration;

const WARNING_AT: Duration = Duration::from_millis(2_500);
const RESTRICT_AT: Duration = Duration::from_secs(5);
const PAGE_AT: Duration = Duration::from_secs(30);
const CONTAIN_AT: Duration = Duration::from_secs(15 * 60);

/// The age at which a verifier's copy of the revocation list is hard-stale
/// and permits nothing, whatever the operation or the tree.
///
/// [`Freshness::at_gateway`] itself stays the specification's ladder, which
/// ends at [`Freshness::Contained`]: reads on trees that began before the last
/// trusted heartbeat. No delegation tree lives longer than eight hours
/// (`tatarus_core::limits::delegation::TREE_MAX_TTL`, which
/// `tatarus-revocation-api` pins to this value at compile time), so a tree
/// that began before a heartbeat this old has ended, and there is nothing
/// left that a copy this old could rightly permit. A verifier that keeps its
/// last verified copy through a head mismatch, so that the ladder rather than
/// an immediate loss of proof governs what is permitted, reports
/// [`Freshness::Unverified`] from this age on (`Replica::freshness` in
/// `tatarus-revocation-state` does).
pub const HARD_STALE_AT: Duration = Duration::from_secs(8 * 60 * 60);

const _: () = {
    assert!(WARNING_AT.as_millis() * 2 == RESTRICT_AT.as_millis());
    assert!(WARNING_AT.as_millis() < RESTRICT_AT.as_millis());
    assert!(RESTRICT_AT.as_millis() < PAGE_AT.as_millis());
    assert!(PAGE_AT.as_millis() < CONTAIN_AT.as_millis());
    assert!(CONTAIN_AT.as_millis() < HARD_STALE_AT.as_millis());
};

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
    pub fn permits(self, operation: impl Into<Operation>, live_tree: bool) -> bool {
        let operation = operation.into();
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
    /// This is false if either proof is missing.
    pub tree_predates_heartbeat: bool,
}
