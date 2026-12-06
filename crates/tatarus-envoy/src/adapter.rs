//! The ext-authz adapter: maps Envoy check requests to PEP pipeline inputs
//! and PEP verdicts back to Envoy check responses.

use std::collections::BTreeMap;

use tatarus_core::{OperationId, Refusal, Subject, TicketId, TraceId};

use crate::error::ExtAuthzError;
use crate::request::CheckRequest;
use crate::response::CheckResponse;

/// The source of a caller's identity, as determined from the check request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerIdentity {
    /// Identity from a bearer token (to be verified by the token service).
    BearerToken(String),
    /// Identity from mTLS source principal (SPIFFE ID).
    MtlsPrincipal(String),
    /// No identity could be determined.
    Anonymous,
}

/// Extracted fields from a [`CheckRequest`] that the PEP pipeline needs.
#[derive(Debug, Clone)]
pub struct PipelineInput {
    /// The HTTP method.
    pub method: http::Method,
    /// The request path.
    pub path: String,
    /// The caller's identity source.
    pub caller: CallerIdentity,
    /// Sanitised request headers (no `x-tatarus-*`).
    pub headers: BTreeMap<String, String>,
    /// The source address, if available.
    pub source_address: Option<String>,
    /// The destination, if available.
    pub destination: Option<String>,
}

/// The adapter that translates between Envoy ext-authz and the PEP pipeline.
pub struct ExtAuthzAdapter {
    _private: (),
}

impl ExtAuthzAdapter {
    /// Creates a new adapter.
    #[must_use]
    pub fn new() -> Self {
        Self { _private: () }
    }

    /// Extracts the pipeline inputs from an Envoy check request.
    ///
    /// This performs:
    /// 1. HTTP method parsing
    /// 2. Bearer token extraction (if present)
    /// 3. Source principal extraction (from mTLS)
    /// 4. Header sanitisation
    ///
    /// # Errors
    /// Returns [`ExtAuthzError`] if the request is structurally invalid.
    pub fn extract(&self, req: &CheckRequest) -> Result<PipelineInput, ExtAuthzError> {
        let method = req.http_method()?;

        let caller = match req.bearer_token() {
            Ok(Some(token)) => CallerIdentity::BearerToken(token.to_owned()),
            Ok(None) => match &req.source_principal {
                Some(principal) if !principal.is_empty() => {
                    CallerIdentity::MtlsPrincipal(principal.clone())
                }
                _ => CallerIdentity::Anonymous,
            },
            Err(_) => CallerIdentity::Anonymous,
        };

        Ok(PipelineInput {
            method,
            path: req.path.clone(),
            caller,
            headers: req.headers.clone(),
            source_address: req.source_address.clone(),
            destination: req.destination.clone(),
        })
    }

    /// Builds an allow response with the standard gateway headers injected.
    #[must_use]
    pub fn allow_response(
        &self,
        trace_id: &TraceId,
        operation_id: &OperationId,
        subject: &Subject,
    ) -> CheckResponse {
        CheckResponse::allow(trace_id, operation_id, subject)
    }

    /// Builds a deny response from a PEP refusal.
    #[must_use]
    pub fn deny_response(&self, refusal: &Refusal) -> CheckResponse {
        CheckResponse::from_refusal(refusal)
    }

    /// Builds a paused (held-for-approval) response.
    #[must_use]
    pub fn paused_response(
        &self,
        refusal: &Refusal,
        ticket: &TicketId,
    ) -> CheckResponse {
        CheckResponse::paused(refusal, ticket)
    }
}

impl Default for ExtAuthzAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::{Reason, Stage, UserHandle};

    fn make_headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn extract_bearer_caller() {
        let adapter = ExtAuthzAdapter::new();
        let req = CheckRequest::new(
            "GET".into(),
            "/api/v1/resources".into(),
            make_headers(&[("authorization", "Bearer eyJ.payload.sig")]),
            None,
            None,
            None,
        )
        .unwrap();

        let input = adapter.extract(&req).unwrap();
        assert_eq!(input.method, http::Method::GET);
        assert!(matches!(input.caller, CallerIdentity::BearerToken(ref t) if t == "eyJ.payload.sig"));
    }

    #[test]
    fn extract_mtls_caller() {
        let adapter = ExtAuthzAdapter::new();
        let req = CheckRequest::new(
            "POST".into(),
            "/api/v1/actions".into(),
            BTreeMap::new(),
            Some("spiffe://example.com/agent/worker-01".into()),
            None,
            None,
        )
        .unwrap();

        let input = adapter.extract(&req).unwrap();
        assert!(
            matches!(input.caller, CallerIdentity::MtlsPrincipal(ref p) if p == "spiffe://example.com/agent/worker-01")
        );
    }

    #[test]
    fn extract_anonymous_when_no_credentials() {
        let adapter = ExtAuthzAdapter::new();
        let req = CheckRequest::new(
            "GET".into(),
            "/health".into(),
            BTreeMap::new(),
            None,
            None,
            None,
        )
        .unwrap();

        let input = adapter.extract(&req).unwrap();
        assert!(matches!(input.caller, CallerIdentity::Anonymous));
    }

    #[test]
    fn bearer_takes_precedence_over_mtls() {
        let adapter = ExtAuthzAdapter::new();
        let req = CheckRequest::new(
            "GET".into(),
            "/api".into(),
            make_headers(&[("authorization", "Bearer tok")]),
            Some("spiffe://example.com/agent/worker".into()),
            None,
            None,
        )
        .unwrap();

        let input = adapter.extract(&req).unwrap();
        assert!(matches!(input.caller, CallerIdentity::BearerToken(_)));
    }

    #[test]
    fn allow_response_is_200() {
        let adapter = ExtAuthzAdapter::new();
        let trace = TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
        let op = OperationId::from_random([0x42; 16]);
        let sub = Subject::User(UserHandle::from_bytes([0x01; 8]));

        let resp = adapter.allow_response(&trace, &op, &sub);
        assert!(resp.is_allow());
        assert_eq!(resp.status_code(), 200);
    }

    #[test]
    fn deny_response_maps_status() {
        let adapter = ExtAuthzAdapter::new();
        let refusal = Refusal::new(Reason::Revoked, Stage::VerifyTokens);
        let resp = adapter.deny_response(&refusal);
        assert_eq!(resp.status_code(), 401);
    }

    #[test]
    fn paused_response_is_202() {
        let adapter = ExtAuthzAdapter::new();
        let refusal = Refusal::new(Reason::ApprovalRequired, Stage::Dispatch);
        let ticket = TicketId::from_random([0xBB; 16]);
        let resp = adapter.paused_response(&refusal, &ticket);
        assert_eq!(resp.status_code(), 202);
    }

    #[test]
    fn empty_source_principal_treated_as_anonymous() {
        let adapter = ExtAuthzAdapter::new();
        let req = CheckRequest::new(
            "GET".into(),
            "/api".into(),
            BTreeMap::new(),
            Some(String::new()),
            None,
            None,
        )
        .unwrap();

        let input = adapter.extract(&req).unwrap();
        assert!(matches!(input.caller, CallerIdentity::Anonymous));
    }

    #[test]
    fn destination_and_source_address_carried_through() {
        let adapter = ExtAuthzAdapter::new();
        let req = CheckRequest::new(
            "GET".into(),
            "/api".into(),
            BTreeMap::new(),
            None,
            Some("10.0.0.5:8080".into()),
            Some("10.0.0.1:12345".into()),
        )
        .unwrap();

        let input = adapter.extract(&req).unwrap();
        assert_eq!(input.destination.as_deref(), Some("10.0.0.5:8080"));
        assert_eq!(input.source_address.as_deref(), Some("10.0.0.1:12345"));
    }
}
