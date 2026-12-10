//! Gateway request and response types.
//!
//! These types model the SDK's view of a gateway interaction. The
//! response always carries enough information for the caller to
//! distinguish a refusal from an outage.

use serde::{Deserialize, Serialize};
use tatarus_core::{SpiffeId, ToolName, UnixMillis};

use crate::error::{classify_status, GatewayError, GatewayErrorKind};

/// A request to the gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayRequest {
    /// The tool being called.
    tool_name: ToolName,
    /// The calling agent's identity.
    caller_id: SpiffeId,
    /// When the request was created.
    created_at: UnixMillis,
}

impl GatewayRequest {
    /// Creates a new gateway request.
    #[must_use]
    pub fn new(tool_name: ToolName, caller_id: SpiffeId, created_at: UnixMillis) -> Self {
        Self {
            tool_name,
            caller_id,
            created_at,
        }
    }

    /// The tool being called.
    #[must_use]
    pub fn tool_name(&self) -> &ToolName {
        &self.tool_name
    }

    /// The calling agent.
    #[must_use]
    pub fn caller_id(&self) -> &SpiffeId {
        &self.caller_id
    }
}

/// The status of a gateway response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResponseStatus {
    /// The call was allowed.
    Allowed,
    /// The call was denied by policy.
    Denied,
    /// The call is held pending approval.
    Held,
}

/// A response from the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayResponse {
    /// The status of the decision.
    status: ResponseStatus,
    /// The receipt ID, if one was issued.
    receipt_id: Option<String>,
    /// The approval ticket ID, if the call is held.
    approval_ticket_id: Option<String>,
}

impl GatewayResponse {
    /// Creates an allowed response.
    #[must_use]
    pub fn allowed(receipt_id: String) -> Self {
        Self {
            status: ResponseStatus::Allowed,
            receipt_id: Some(receipt_id),
            approval_ticket_id: None,
        }
    }

    /// Creates a denied response.
    #[must_use]
    pub fn denied(receipt_id: String) -> Self {
        Self {
            status: ResponseStatus::Denied,
            receipt_id: Some(receipt_id),
            approval_ticket_id: None,
        }
    }

    /// Creates a held response.
    #[must_use]
    pub fn held(receipt_id: String, ticket_id: String) -> Self {
        Self {
            status: ResponseStatus::Held,
            receipt_id: Some(receipt_id),
            approval_ticket_id: Some(ticket_id),
        }
    }

    /// The response status.
    #[must_use]
    pub fn status(&self) -> ResponseStatus {
        self.status
    }

    /// The receipt ID.
    #[must_use]
    pub fn receipt_id(&self) -> Option<&str> {
        self.receipt_id.as_deref()
    }

    /// The approval ticket ID (only for held responses).
    #[must_use]
    pub fn approval_ticket_id(&self) -> Option<&str> {
        self.approval_ticket_id.as_deref()
    }

    /// Whether the call may proceed.
    #[must_use]
    pub fn may_proceed(&self) -> bool {
        self.status == ResponseStatus::Allowed
    }
}

/// Interprets an HTTP response from the gateway into a typed result.
///
/// This is the core of the "refusal vs outage" distinction. Status 200
/// means allowed, 403 means denied (do not retry), and 5xx/429 means
/// outage (retry with backoff).
pub fn interpret_http_response(
    status: u16,
    body: &str,
) -> Result<GatewayResponse, GatewayError> {
    match classify_status(status) {
        GatewayErrorKind::Refusal => Err(GatewayError::refusal(body.to_string())),
        GatewayErrorKind::Outage => Err(GatewayError::outage(body.to_string())),
        GatewayErrorKind::ClientError => {
            Err(GatewayError::client_error(body.to_string(), status))
        }
        GatewayErrorKind::ServerError => {
            Err(GatewayError::server_error(body.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_response_may_proceed() {
        let resp = GatewayResponse::allowed("rcpt-1".to_string());
        assert!(resp.may_proceed());
        assert_eq!(resp.status(), ResponseStatus::Allowed);
        assert!(resp.approval_ticket_id().is_none());
    }

    #[test]
    fn denied_response_may_not_proceed() {
        let resp = GatewayResponse::denied("rcpt-2".to_string());
        assert!(!resp.may_proceed());
        assert_eq!(resp.status(), ResponseStatus::Denied);
    }

    #[test]
    fn held_response_has_ticket() {
        let resp = GatewayResponse::held("rcpt-3".to_string(), "tkt-1".to_string());
        assert!(!resp.may_proceed());
        assert_eq!(resp.approval_ticket_id(), Some("tkt-1"));
    }

    #[test]
    fn interpret_403_is_refusal() {
        let err = interpret_http_response(403, "policy denied").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Refusal);
        assert!(!err.should_retry());
    }

    #[test]
    fn interpret_503_is_outage() {
        let err = interpret_http_response(503, "unavailable").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Outage);
        assert!(err.should_retry());
    }

    #[test]
    fn interpret_429_is_outage() {
        let err = interpret_http_response(429, "rate limited").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Outage);
        assert!(err.should_retry());
    }

    #[test]
    fn interpret_400_is_client_error() {
        let err = interpret_http_response(400, "bad request").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::ClientError);
        assert!(!err.should_retry());
    }

    #[test]
    fn request_construction() {
        let req = GatewayRequest::new(
            ToolName::parse("read_file").expect("valid"),
            SpiffeId::parse("spiffe://test.example/agent/a1").expect("valid"),
            UnixMillis(1_000_000),
        );
        assert_eq!(req.tool_name().as_str(), "read_file");
    }

    // --- Adversarial tests ---

    #[test]
    fn interpret_500_is_server_error() {
        let err = interpret_http_response(500, "internal error").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::ServerError);
        assert!(err.should_retry());
    }

    #[test]
    fn interpret_502_is_outage() {
        let err = interpret_http_response(502, "bad gateway").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Outage);
        assert!(err.should_retry());
    }

    #[test]
    fn interpret_504_is_outage() {
        let err = interpret_http_response(504, "timeout").unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Outage);
    }

    #[test]
    fn held_response_has_receipt_id() {
        let resp = GatewayResponse::held("rcpt-hold".to_string(), "tkt-1".to_string());
        assert_eq!(resp.receipt_id(), Some("rcpt-hold"));
        assert_eq!(resp.approval_ticket_id(), Some("tkt-1"));
        assert!(!resp.may_proceed());
    }

    #[test]
    fn allowed_response_has_receipt_id() {
        let resp = GatewayResponse::allowed("rcpt-allow".to_string());
        assert_eq!(resp.receipt_id(), Some("rcpt-allow"));
        assert!(resp.may_proceed());
    }

    #[test]
    fn denied_response_has_receipt_id() {
        let resp = GatewayResponse::denied("rcpt-deny".to_string());
        assert_eq!(resp.receipt_id(), Some("rcpt-deny"));
        assert!(!resp.may_proceed());
    }

    #[test]
    fn all_error_statuses_are_errors() {
        for status in [400, 401, 403, 404, 429, 500, 502, 503, 504] {
            assert!(interpret_http_response(status, "err").is_err());
        }
    }

    #[test]
    fn interpret_preserves_body_in_error() {
        let err = interpret_http_response(403, "policy: floor denies").unwrap_err();
        assert_eq!(err.message(), "policy: floor denies");
    }
}
