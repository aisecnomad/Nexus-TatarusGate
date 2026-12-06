//! Vault operation errors.

use std::fmt;

/// Why a vault operation failed.
///
/// Every variant is a denial or an operational failure. The vault never
/// releases a credential on error, and the caller never retries on a policy
/// denial — only on [`VaultError::Unavailable`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    /// The release request's origin does not match any origin pinned on the
    /// credential's release policy.
    #[error("the request origin is not in the credential's pinned origins")]
    OriginMismatch,

    /// The credential is not in this tenant's vault, or was revoked.
    #[error("credential not found or revoked")]
    CredentialNotFound,

    /// The credential's release policy denies the request for a reason other
    /// than origin or trust tier.
    #[error("the release policy denies this request: {reason}")]
    PolicyDenied {
        /// A short description the operator can act on. Never contains the
        /// credential value.
        reason: PolicyDeniedReason,
    },

    /// The caller's trust tier is below the credential's required tier.
    #[error("trust tier {caller} is below the required tier {required}")]
    TrustTierInsufficient {
        /// The tier the caller presented.
        caller: u8,
        /// The tier the credential requires.
        required: u8,
    },

    /// The credential has reached its per-delegation-tree usage limit.
    #[error("the credential's per-tree usage limit has been reached")]
    UsageLimitReached,

    /// The credential entry already exists in the vault.
    #[error("a credential with this identifier already exists in this tenant")]
    AlreadyExists,

    /// The vault backend is temporarily unreachable.
    #[error("vault backend unavailable: {detail}")]
    Unavailable {
        /// Enough to log, never enough to leak a credential.
        detail: String,
    },

    /// The sealed credential could not be opened — wrong key, corrupted
    /// storage, or a binding mismatch.
    #[error("the sealed credential is not authentic")]
    Sealed,
}

/// A structured reason a release policy denied a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDeniedReason {
    /// Human approval is required and was not presented.
    ApprovalRequired,
    /// A custom policy condition failed.
    Custom(String),
}

impl fmt::Display for PolicyDeniedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApprovalRequired => f.write_str("approval required"),
            Self::Custom(s) => f.write_str(s),
        }
    }
}
