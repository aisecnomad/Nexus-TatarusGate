//! Error types for OAuth 2.1 resource-server operations.

use serde::{Deserialize, Serialize};

/// An error from token extraction or request binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum OAuthError {
    /// No `Authorization` header was present.
    #[error("missing Authorization header")]
    MissingAuthorizationHeader,

    /// The `Authorization` header is present but cannot be parsed.
    #[error("malformed Authorization header")]
    MalformedAuthorizationHeader,

    /// The scheme is not `Bearer` or `DPoP`.
    #[error("unsupported authorization scheme: {0}")]
    UnsupportedScheme(String),

    /// The token value is empty after the scheme.
    #[error("empty token value")]
    EmptyToken,

    /// The token value contains characters outside the RFC 6750 token68 set.
    #[error("token contains invalid characters")]
    InvalidTokenCharacters,

    /// A `DPoP` proof header is required but missing.
    #[error("missing DPoP proof header")]
    MissingDpopProof,

    /// A `DPoP` proof header is present but malformed.
    #[error("malformed DPoP proof")]
    MalformedDpopProof,

    /// Multiple `Authorization` headers were sent; exactly one is required.
    #[error("multiple Authorization headers")]
    MultipleAuthorizationHeaders,

    /// The token value is too long.
    #[error("token value exceeds maximum length")]
    TokenTooLong,

    /// The JWT has the wrong number of segments or cannot be base64-decoded.
    #[error("malformed JWT: {0}")]
    MalformedJwt(String),

    /// The token has expired.
    #[error("token expired")]
    ExpiredToken,

    /// The token was issued in the future.
    #[error("token issued in the future (clock skew)")]
    ClockSkew,

    /// The issuer is not in the trusted list.
    #[error("untrusted issuer: {0}")]
    UntrustedIssuer(String),

    /// The token's audience does not match the expected value.
    #[error("missing required audience")]
    MissingAudience,

    /// The token's signature is invalid.
    #[error("token signature verification failed")]
    SignatureInvalid,

    /// The required scope is not present.
    #[error("insufficient scope: required {required}, presented {presented}")]
    InsufficientScope {
        /// The scope the resource server requires.
        required: String,
        /// The scopes the token carries.
        presented: String,
    },

    /// Claims deserialization failed.
    #[error("claims deserialization: {0}")]
    ClaimsDeserialization(String),
}

/// The error code per RFC 6750 §3.1 for a `WWW-Authenticate` challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BearerErrorCode {
    /// The request lacks valid credentials.
    InvalidRequest,
    /// The token is expired, revoked, or otherwise invalid.
    InvalidToken,
    /// The scope is insufficient.
    InsufficientScope,
}

impl BearerErrorCode {
    /// The error string as it appears in the `WWW-Authenticate` header.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidToken => "invalid_token",
            Self::InsufficientScope => "insufficient_scope",
        }
    }
}

impl core::fmt::Display for BearerErrorCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}
