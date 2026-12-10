//! Gateway error types that distinguish refusals from outages.
//!
//! The spec requires: "A refusal and an outage look different to the
//! caller." This module ensures callers never retry a refusal and never
//! give up on a transient outage.

use serde::{Deserialize, Serialize};

/// What kind of error the gateway returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GatewayErrorKind {
    /// The request was denied by policy. Do not retry: the same
    /// request will get the same answer.
    Refusal,
    /// The gateway is temporarily unreachable or overloaded. Retry
    /// with backoff.
    Outage,
    /// The request was malformed. Fix it before retrying.
    ClientError,
    /// The gateway encountered an internal error. May be transient.
    ServerError,
}

impl GatewayErrorKind {
    /// Whether the caller should retry.
    #[must_use]
    pub fn should_retry(&self) -> bool {
        matches!(self, Self::Outage | Self::ServerError)
    }
}

/// An error from the gateway.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[{kind:?}] {message}")]
pub struct GatewayError {
    /// The kind of error.
    kind: GatewayErrorKind,
    /// A human-readable message.
    message: String,
    /// The HTTP status code, if available.
    status_code: Option<u16>,
}

impl GatewayError {
    /// Creates a refusal error.
    #[must_use]
    pub fn refusal(message: String) -> Self {
        Self {
            kind: GatewayErrorKind::Refusal,
            message,
            status_code: Some(403),
        }
    }

    /// Creates an outage error.
    #[must_use]
    pub fn outage(message: String) -> Self {
        Self {
            kind: GatewayErrorKind::Outage,
            message,
            status_code: Some(503),
        }
    }

    /// Creates a client error.
    #[must_use]
    pub fn client_error(message: String, status_code: u16) -> Self {
        Self {
            kind: GatewayErrorKind::ClientError,
            message,
            status_code: Some(status_code),
        }
    }

    /// Creates a server error.
    #[must_use]
    pub fn server_error(message: String) -> Self {
        Self {
            kind: GatewayErrorKind::ServerError,
            message,
            status_code: Some(500),
        }
    }

    /// The error kind.
    #[must_use]
    pub fn kind(&self) -> GatewayErrorKind {
        self.kind
    }

    /// The error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The HTTP status code, if available.
    #[must_use]
    pub fn status_code(&self) -> Option<u16> {
        self.status_code
    }

    /// Whether the caller should retry.
    #[must_use]
    pub fn should_retry(&self) -> bool {
        self.kind.should_retry()
    }
}

/// Classifies an HTTP status code into a [`GatewayErrorKind`].
#[must_use]
pub fn classify_status(status: u16) -> GatewayErrorKind {
    match status {
        403 => GatewayErrorKind::Refusal,
        429 | 502 | 503 | 504 => GatewayErrorKind::Outage,
        400..=499 => GatewayErrorKind::ClientError,
        500..=599 => GatewayErrorKind::ServerError,
        _ => GatewayErrorKind::ServerError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_should_not_retry() {
        let err = GatewayError::refusal("policy denied".into());
        assert!(!err.should_retry());
        assert_eq!(err.kind(), GatewayErrorKind::Refusal);
    }

    #[test]
    fn outage_should_retry() {
        let err = GatewayError::outage("gateway down".into());
        assert!(err.should_retry());
        assert_eq!(err.kind(), GatewayErrorKind::Outage);
    }

    #[test]
    fn client_error_should_not_retry() {
        let err = GatewayError::client_error("bad request".into(), 400);
        assert!(!err.should_retry());
    }

    #[test]
    fn server_error_should_retry() {
        let err = GatewayError::server_error("internal error".into());
        assert!(err.should_retry());
    }

    #[test]
    fn classify_403_as_refusal() {
        assert_eq!(classify_status(403), GatewayErrorKind::Refusal);
    }

    #[test]
    fn classify_503_as_outage() {
        assert_eq!(classify_status(503), GatewayErrorKind::Outage);
    }

    #[test]
    fn classify_429_as_outage() {
        assert_eq!(classify_status(429), GatewayErrorKind::Outage);
    }

    #[test]
    fn classify_400_as_client_error() {
        assert_eq!(classify_status(400), GatewayErrorKind::ClientError);
    }

    #[test]
    fn classify_500_as_server_error() {
        assert_eq!(classify_status(500), GatewayErrorKind::ServerError);
    }

    #[test]
    fn error_display() {
        let err = GatewayError::refusal("denied by floor policy".into());
        let s = err.to_string();
        assert!(s.contains("Refusal"), "got: {s}");
        assert!(s.contains("denied by floor policy"), "got: {s}");
    }
}
