//! Error types for the totals crate.

use serde::{Deserialize, Serialize};

/// An error from a budget or rate-limit operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum TotalsError {
    /// The operation would exceed a budget ceiling.
    #[error("over budget: ceiling {ceiling}, requested {requested}")]
    OverBudget {
        /// The ceiling that was (or would be) exceeded.
        ceiling: u64,
        /// How many units were requested.
        requested: u64,
    },

    /// A configuration parameter is invalid.
    #[error("invalid config: {0}")]
    InvalidConfig(&'static str),
}
