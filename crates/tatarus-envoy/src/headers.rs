//! Header injection and sanitisation for the Envoy ext-authz adapter.
//!
//! All gateway-internal headers use the `x-tatarus-` prefix. Incoming headers
//! with that prefix are stripped before the request reaches the pipeline — an
//! upstream caller must not be able to forge trace context or subject claims.
//! On an allow response, the adapter injects the trace context and subject
//! the pipeline established.

use std::collections::BTreeMap;

use tatarus_core::{OperationId, Subject, TraceId};

/// The header prefix reserved for gateway-internal use.
pub const TATARUS_HEADER_PREFIX: &str = "x-tatarus-";

/// Header name for the trace ID.
pub const HEADER_TRACE_ID: &str = "x-tatarus-trace-id";

/// Header name for the operation ID.
pub const HEADER_OPERATION_ID: &str = "x-tatarus-operation-id";

/// Header name for the authenticated subject.
pub const HEADER_SUBJECT: &str = "x-tatarus-subject";

/// Header name for the stage that refused.
pub const HEADER_STAGE: &str = "x-tatarus-stage";

/// Header name for the reason code on a denial.
pub const HEADER_REASON: &str = "x-tatarus-reason";

/// Removes all headers whose name starts with `x-tatarus-` (case-insensitive).
///
/// Returns the sanitised map. The original is consumed.
#[must_use]
pub fn sanitize_incoming(headers: BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .into_iter()
        .filter(|(name, _)| !name.to_ascii_lowercase().starts_with(TATARUS_HEADER_PREFIX))
        .collect()
}

/// Builds the headers to inject into an allowed request forwarded upstream.
#[must_use]
pub fn allow_headers(
    trace_id: &TraceId,
    operation_id: &OperationId,
    subject: &Subject,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    headers.insert(HEADER_TRACE_ID.to_owned(), trace_id.as_str().to_owned());
    headers.insert(
        HEADER_OPERATION_ID.to_owned(),
        operation_id.as_str().to_owned(),
    );
    headers.insert(HEADER_SUBJECT.to_owned(), subject.to_string());
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_tatarus_headers() {
        let mut headers = BTreeMap::new();
        headers.insert("authorization".to_owned(), "Bearer tok".to_owned());
        headers.insert("x-tatarus-trace-id".to_owned(), "spoofed".to_owned());
        headers.insert("X-Tatarus-Subject".to_owned(), "evil".to_owned());
        headers.insert("x-custom-header".to_owned(), "keep".to_owned());

        let clean = sanitize_incoming(headers);
        assert_eq!(clean.len(), 2);
        assert!(clean.contains_key("authorization"));
        assert!(clean.contains_key("x-custom-header"));
        assert!(!clean.contains_key("x-tatarus-trace-id"));
        assert!(!clean.contains_key("X-Tatarus-Subject"));
    }

    #[test]
    fn sanitize_handles_empty_map() {
        let clean = sanitize_incoming(BTreeMap::new());
        assert!(clean.is_empty());
    }

    #[test]
    fn allow_headers_contain_all_three() {
        let trace = TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
        let op = OperationId::from_random([0x42; 16]);
        let sub = Subject::User(tatarus_core::UserHandle::from_bytes([0x42; 8]));

        let h = allow_headers(&trace, &op, &sub);
        assert_eq!(h.get(HEADER_TRACE_ID).map(String::as_str), Some("4bf92f3577b34da6a3ce929d0e0e4736"));
        assert!(h.contains_key(HEADER_OPERATION_ID));
        assert!(h.contains_key(HEADER_SUBJECT));
    }

    #[test]
    fn sanitize_is_case_insensitive() {
        let mut headers = BTreeMap::new();
        headers.insert("X-TATARUS-TRACE-ID".to_owned(), "spoofed".to_owned());
        headers.insert("x-Tatarus-Subject".to_owned(), "evil".to_owned());
        headers.insert("content-type".to_owned(), "application/json".to_owned());

        let clean = sanitize_incoming(headers);
        assert_eq!(clean.len(), 1);
        assert!(clean.contains_key("content-type"));
    }
}
