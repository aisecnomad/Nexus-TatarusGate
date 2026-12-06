//! Authentication errors mapped to RFC 6750 error codes.

use tatarus_token::TokenError;

/// Why authentication failed.
///
/// Each variant maps to an RFC 6750 section 3.1 error code that the
/// [`WwwAuthenticate`](super::WwwAuthenticate) challenge carries.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// No `Authorization` header, or its value is not parseable as a bearer
    /// token. RFC 6750 §3.1 `invalid_request`.
    #[error("missing or malformed bearer token")]
    MissingToken,

    /// The header holds more than one bearer token. A request must carry
    /// exactly one (RFC 6750 §2). RFC 6750 §3.1 `invalid_request`.
    #[error("request carries more than one bearer token")]
    MultipleTokens,

    /// The bearer string is empty or longer than the maximum accepted length.
    /// RFC 6750 §3.1 `invalid_request`.
    #[error("bearer token is empty or too long")]
    TokenLength,

    /// The bearer string contains a byte outside the `b64token` ABNF
    /// (`ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/"`
    /// followed by any number of `"="`). RFC 6750 §3.1 `invalid_request`.
    #[error("bearer token contains a forbidden character")]
    TokenSyntax,

    /// The signing key for the token could not be found.
    /// RFC 6750 §3.1 `invalid_token`.
    #[error("no signing key matched the token")]
    UnknownKey,

    /// Token verification failed: bad signature, expired, wrong audience,
    /// wrong issuer, or presenter mismatch. RFC 6750 §3.1 `invalid_token`.
    #[error("token verification failed: {0}")]
    InvalidToken(#[from] TokenError),
}

impl AuthError {
    /// The RFC 6750 §3.1 error code.
    #[must_use]
    pub const fn rfc6750_error(&self) -> &'static str {
        match self {
            Self::MissingToken
            | Self::MultipleTokens
            | Self::TokenLength
            | Self::TokenSyntax => "invalid_request",
            Self::UnknownKey | Self::InvalidToken(_) => "invalid_token",
        }
    }

    /// The HTTP status code per RFC 6750 §3.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::MissingToken => 401,
            Self::MultipleTokens | Self::TokenLength | Self::TokenSyntax => 400,
            Self::UnknownKey | Self::InvalidToken(_) => 401,
        }
    }
}
