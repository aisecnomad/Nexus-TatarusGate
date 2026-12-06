//! OPA advisor errors.

use std::fmt;

/// Why an OPA evaluation failed.
///
/// An OPA failure is never fatal to the request: when OPA is unavailable the
/// system proceeds without the advisor's restrictions. The caller decides
/// whether to log the error and continue or to treat repeated failures as a
/// signal to disable the advisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpaError {
    /// The OPA service could not be reached.
    Unavailable,
    /// The OPA service did not answer within its deadline.
    DeadlineExceeded,
    /// The OPA response could not be parsed.
    Malformed(String),
    /// The OPA policy returned a structured error.
    PolicyError(String),
}

impl fmt::Display for OpaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("OPA service unavailable"),
            Self::DeadlineExceeded => f.write_str("OPA evaluation timed out"),
            Self::Malformed(msg) => write!(f, "OPA response malformed: {msg}"),
            Self::PolicyError(msg) => write!(f, "OPA policy error: {msg}"),
        }
    }
}

impl std::error::Error for OpaError {}
