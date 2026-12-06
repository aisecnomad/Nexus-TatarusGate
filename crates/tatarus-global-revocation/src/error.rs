//! Errors of the global revocation tier.

/// An error from the global revocation tier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GlobalRevocationError {
    /// The cluster identifier is not an RFC 1123 label.
    #[error("cluster id must be an RFC 1123 label: 1-63 lowercase alphanumeric or hyphen")]
    InvalidClusterId,
    /// The named cluster is not registered in the global tier.
    #[error("unknown cluster")]
    UnknownCluster,
    /// A kill with this selector has already been recorded at the global tier.
    #[error("duplicate kill: selector already recorded")]
    DuplicateKill,
    /// The propagation sequence is not contiguous with the cluster's last
    /// acknowledged sequence.
    #[error("non-contiguous propagation: expected sequence {expected}, got {got}")]
    NonContiguous {
        /// The sequence the cluster expected next.
        expected: u64,
        /// The sequence that was delivered.
        got: u64,
    },
    /// The global tier has reached its entry limit.
    #[error("global revocation tier is at capacity ({0} entries)")]
    AtCapacity(usize),
    /// The kill's signature could not be verified.
    #[error("kill signature verification failed")]
    SignatureInvalid,
    /// A required digest does not match.
    #[error("digest mismatch")]
    DigestMismatch,
}
