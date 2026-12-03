//! What a workload keeps between requests.

use serde::{Deserialize, Serialize};

/// What a workload declares it keeps between requests, which decides where taint,
/// budgets and kills attach and what a root it starts for itself is linked to.
/// Architecture specification, "Roots and state isolation".
///
/// `tatarus-core` has no type for this, so it is defined here (see the crate's
/// report under "wanted in tatarus-core"). Move it there when a second crate needs it.
///
/// The order is by how much the workload shares: `PerTxnPod` shares nothing and
/// `SharedMutable` shares the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateIsolation {
    /// One pod instance serves one tree and is destroyed afterwards.
    PerTxnPod,
    /// One instance serves one user and keeps that user's state between requests.
    SingleUser,
    /// The workload keeps nothing between requests and keeps concurrent requests apart.
    PerRequest,
    /// Requests can reach state left by other requests.
    SharedMutable,
}

impl StateIsolation {
    /// The reading of an entry that does not declare its isolation: "an entry without
    /// it is treated as shared_mutable" (Architecture specification, "Roots and state
    /// isolation").
    pub const LEAST_ISOLATED: Self = Self::SharedMutable;

    /// Reads a recorded declaration, taking "not recorded" as [`Self::LEAST_ISOLATED`].
    #[must_use]
    pub fn from_recorded(recorded: Option<Self>) -> Self {
        recorded.unwrap_or(Self::LEAST_ISOLATED)
    }

    /// The name used in the Registry file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerTxnPod => "per_txn_pod",
            Self::SingleUser => "single_user",
            Self::PerRequest => "per_request",
            Self::SharedMutable => "shared_mutable",
        }
    }
}
