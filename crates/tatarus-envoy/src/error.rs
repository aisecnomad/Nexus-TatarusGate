//! Errors produced by the Envoy ext-authz adapter.

/// Errors that can occur during ext-authz request processing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExtAuthzError {
    /// The request is missing a required field.
    #[error("missing field: {field}")]
    MissingField {
        /// The name of the missing field.
        field: &'static str,
    },

    /// The HTTP method is not recognised.
    #[error("invalid HTTP method")]
    InvalidMethod,

    /// The request path is empty or malformed.
    #[error("invalid request path")]
    InvalidPath,

    /// A header value contains non-ASCII or non-visible characters.
    #[error("invalid header value")]
    InvalidHeaderValue,

    /// The Authorization header is present but could not be parsed.
    #[error("malformed authorization header")]
    MalformedAuthorization,

    /// The bearer token exceeds the maximum allowed length.
    #[error("bearer token too long")]
    BearerTokenTooLong,
}
