//! Ceremony error types.

use thiserror::Error;

/// Errors during key ceremony operations.
#[derive(Debug, Error)]
pub enum CeremonyError {
    /// The share count is outside the valid range (2..=255).
    #[error("share count must be between 2 and 255, got {0}")]
    InvalidShareCount(u8),

    /// The threshold is outside the valid range for the share count.
    #[error("threshold must be >= 2 and <= share count ({share_count}), got {threshold}")]
    InvalidThreshold {
        /// The requested threshold.
        threshold: u8,
        /// The total share count.
        share_count: u8,
    },

    /// Not enough shares were provided for reconstruction.
    #[error("need at least {threshold} shares to reconstruct, got {provided}")]
    InsufficientShares {
        /// The required threshold.
        threshold: u8,
        /// The number of shares provided.
        provided: usize,
    },

    /// Reconstructed key material does not match the expected public key.
    #[error("reconstructed key does not match the expected public key")]
    ShareVerificationFailed,

    /// Key generation or reconstruction failed.
    #[error("key generation failed: {0}")]
    KeyGenerationFailed(String),

    /// Serialisation of the ceremony record failed.
    #[error("serialisation failed: {0}")]
    SerializationFailed(String),
}
