//! Provenance errors.

/// An error from provenance verification or attestation building.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProvenanceError {
    /// The attestation's signature could not be verified.
    #[error("attestation signature verification failed")]
    SignatureInvalid,
    /// A required digest is missing or does not match.
    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch {
        /// The expected digest.
        expected: String,
        /// The actual digest.
        actual: String,
    },
    /// The builder identity is the same as the source owner.
    #[error("builder and source owner must differ for independent verification")]
    SameBuilderAndOwner,
    /// The attestation is not for the expected predicate type.
    #[error("unexpected predicate type: {0}")]
    UnexpectedPredicateType(String),
    /// The attestation has no subjects.
    #[error("attestation must have at least one subject")]
    NoSubjects,
    /// A subject has no digests.
    #[error("subject must have at least one digest")]
    NoDigests,
    /// The attestation timestamp is in the future.
    #[error("attestation timestamp is in the future")]
    FutureTimestamp,
    /// JSON serialization failed.
    #[error("serialization: {0}")]
    Serialization(String),
}

impl From<serde_json::Error> for ProvenanceError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serialization(e.to_string())
    }
}
