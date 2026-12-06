//! Envoy ext-authz check response types.
//!
//! The adapter produces a [`CheckResponse`] after the PEP pipeline runs.
//! This maps TatarusGate verdicts to the protocol Envoy expects.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use tatarus_core::{OperationId, Reason, Refusal, Stage, Subject, TicketId, TraceId};

use crate::headers;

/// The result sent back to Envoy's ext-authz filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckResponse {
    /// The request is allowed. Headers listed here are added to the upstream
    /// request.
    Allow {
        /// Headers to inject into the forwarded request.
        injected_headers: BTreeMap<String, String>,
    },

    /// The request is denied. Envoy returns the given status and body to the
    /// downstream caller.
    Deny {
        /// The HTTP status code to return (e.g. 401, 403, 429, 503).
        status_code: u16,
        /// A short JSON body explaining the denial.
        body: String,
        /// Headers to include in the error response.
        response_headers: BTreeMap<String, String>,
    },
}

impl CheckResponse {
    /// Builds an allow response with the standard trace headers injected.
    #[must_use]
    pub fn allow(
        trace_id: &TraceId,
        operation_id: &OperationId,
        subject: &Subject,
    ) -> Self {
        Self::Allow {
            injected_headers: headers::allow_headers(trace_id, operation_id, subject),
        }
    }

    /// Builds a deny response from a PEP [`Refusal`].
    #[must_use]
    pub fn from_refusal(refusal: &Refusal) -> Self {
        let status_code = refusal.http_status();
        let body = refusal_body(refusal);

        let mut response_headers = BTreeMap::new();
        response_headers.insert(
            "content-type".to_owned(),
            "application/json".to_owned(),
        );

        if let Some(trace_id) = &refusal.trace_id {
            response_headers.insert(
                headers::HEADER_TRACE_ID.to_owned(),
                trace_id.as_str().to_owned(),
            );
        }

        response_headers.insert(
            headers::HEADER_REASON.to_owned(),
            refusal.reason.as_str().to_owned(),
        );
        response_headers.insert(
            headers::HEADER_STAGE.to_owned(),
            refusal.stage.as_str().to_owned(),
        );

        if let Some(retry_secs) = refusal.retry_after_secs {
            response_headers.insert(
                "retry-after".to_owned(),
                retry_secs.to_string(),
            );
        }

        Self::Deny {
            status_code,
            body,
            response_headers,
        }
    }

    /// Builds a response for a paused (held-for-approval) call.
    ///
    /// Uses HTTP 202 Accepted with the approval ticket so the caller can
    /// poll or resubmit with the ticket.
    #[must_use]
    pub fn paused(
        refusal: &Refusal,
        ticket: &TicketId,
    ) -> Self {
        let mut response_headers = BTreeMap::new();
        response_headers.insert(
            "content-type".to_owned(),
            "application/json".to_owned(),
        );

        if let Some(trace_id) = &refusal.trace_id {
            response_headers.insert(
                headers::HEADER_TRACE_ID.to_owned(),
                trace_id.as_str().to_owned(),
            );
        }

        response_headers.insert(
            headers::HEADER_REASON.to_owned(),
            refusal.reason.as_str().to_owned(),
        );

        if let Some(retry_secs) = refusal.retry_after_secs {
            response_headers.insert(
                "retry-after".to_owned(),
                retry_secs.to_string(),
            );
        }

        let body = serde_json::to_string(&PausedBody {
            status: "pending",
            reason: refusal.reason.as_str(),
            ticket: ticket.as_str(),
        })
        .unwrap_or_default();

        Self::Deny {
            status_code: 202,
            body,
            response_headers,
        }
    }

    /// Whether this response allows the request through.
    #[must_use]
    pub const fn is_allow(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    /// The HTTP status code this response produces.
    #[must_use]
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Allow { .. } => 200,
            Self::Deny { status_code, .. } => *status_code,
        }
    }
}

/// The JSON body for a refusal.
#[derive(Serialize)]
struct RefusalBody<'a> {
    reason: &'a str,
    stage: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: Option<&'a str>,
}

/// The JSON body for a paused call.
#[derive(Serialize)]
struct PausedBody<'a> {
    status: &'a str,
    reason: &'a str,
    ticket: &'a str,
}

fn refusal_body(refusal: &Refusal) -> String {
    serde_json::to_string(&RefusalBody {
        reason: refusal.reason.as_str(),
        stage: refusal.stage.as_str(),
        trace_id: refusal.trace_id.as_ref().map(TraceId::as_str),
    })
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::UserHandle;

    #[test]
    fn allow_response_has_trace_headers() {
        let trace = TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
        let op = OperationId::from_random([0x01; 16]);
        let sub = Subject::User(UserHandle::from_bytes([0x42; 8]));

        let resp = CheckResponse::allow(&trace, &op, &sub);
        assert!(resp.is_allow());
        assert_eq!(resp.status_code(), 200);

        if let CheckResponse::Allow { injected_headers } = &resp {
            assert!(injected_headers.contains_key(headers::HEADER_TRACE_ID));
            assert!(injected_headers.contains_key(headers::HEADER_OPERATION_ID));
            assert!(injected_headers.contains_key(headers::HEADER_SUBJECT));
        }
    }

    #[test]
    fn deny_401_for_unauthenticated() {
        let refusal = Refusal::new(Reason::Unauthenticated, Stage::Authenticate);
        let resp = CheckResponse::from_refusal(&refusal);
        assert!(!resp.is_allow());
        assert_eq!(resp.status_code(), 401);
    }

    #[test]
    fn deny_403_for_policy_denied() {
        let refusal = Refusal::new(Reason::PolicyDenied, Stage::Authorize);
        let resp = CheckResponse::from_refusal(&refusal);
        assert_eq!(resp.status_code(), 403);
    }

    #[test]
    fn deny_429_for_rate_limited() {
        let refusal = Refusal::new(Reason::RateLimited, Stage::Admit)
            .with_retry_after_secs(5);
        let resp = CheckResponse::from_refusal(&refusal);
        assert_eq!(resp.status_code(), 429);

        if let CheckResponse::Deny { response_headers, .. } = &resp {
            assert_eq!(
                response_headers.get("retry-after").map(String::as_str),
                Some("5")
            );
        }
    }

    #[test]
    fn deny_503_for_dependency_unavailable() {
        let refusal = Refusal::new(Reason::DependencyUnavailable, Stage::Dispatch);
        let resp = CheckResponse::from_refusal(&refusal);
        assert_eq!(resp.status_code(), 503);
    }

    #[test]
    fn deny_includes_reason_and_stage_headers() {
        let trace = TraceId::parse("aaaabbbbccccddddeeee11112222333a").unwrap();
        let refusal = Refusal::new(Reason::InvalidToken, Stage::VerifyTokens)
            .with_trace(trace);
        let resp = CheckResponse::from_refusal(&refusal);

        if let CheckResponse::Deny { response_headers, .. } = &resp {
            assert_eq!(
                response_headers.get(headers::HEADER_REASON).map(String::as_str),
                Some("invalid_token")
            );
            assert_eq!(
                response_headers.get(headers::HEADER_STAGE).map(String::as_str),
                Some("gate2")
            );
            assert_eq!(
                response_headers.get(headers::HEADER_TRACE_ID).map(String::as_str),
                Some("aaaabbbbccccddddeeee11112222333a")
            );
        }
    }

    #[test]
    fn deny_body_is_json() {
        let refusal = Refusal::new(Reason::PolicyDenied, Stage::Authorize);
        let resp = CheckResponse::from_refusal(&refusal);

        if let CheckResponse::Deny { body, .. } = &resp {
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(
                parsed.get("reason").and_then(|v| v.as_str()),
                Some("policy_denied")
            );
            assert_eq!(
                parsed.get("stage").and_then(|v| v.as_str()),
                Some("gate5")
            );
        }
    }

    #[test]
    fn paused_response_contains_ticket() {
        let refusal = Refusal::new(Reason::ApprovalRequired, Stage::Dispatch);
        let ticket = TicketId::from_random([0xAA; 16]);
        let resp = CheckResponse::paused(&refusal, &ticket);

        assert_eq!(resp.status_code(), 202);
        if let CheckResponse::Deny { body, .. } = &resp {
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(
                parsed.get("status").and_then(|v| v.as_str()),
                Some("pending")
            );
            assert!(parsed.get("ticket").and_then(|v| v.as_str()).is_some());
        }
    }

    #[test]
    fn every_reason_produces_a_valid_response() {
        for reason in Reason::ALL {
            let refusal = Refusal::new(*reason, Stage::Authorize);
            let resp = CheckResponse::from_refusal(&refusal);
            let status = resp.status_code();
            assert!(
                (200..600).contains(&status),
                "reason {reason} produced invalid status {status}"
            );
        }
    }
}
