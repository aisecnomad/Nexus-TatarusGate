//! Envoy ext-authz check request types.
//!
//! [`CheckRequest`] is the logical representation of what Envoy sends to the
//! authorization service. It captures the HTTP attributes the adapter needs
//! to build a PEP [`Call`](tatarus_core) without requiring gRPC or protobuf
//! types — the gRPC service layer converts the wire message into this struct.

use std::collections::BTreeMap;

use crate::error::ExtAuthzError;
use crate::headers;

/// Maximum bearer token length in bytes.
const MAX_BEARER_LEN: usize = 16_384;

/// The bearer token scheme prefix.
const BEARER_PREFIX: &str = "Bearer ";
const BEARER_PREFIX_LOWER: &str = "bearer ";

/// A parsed ext-authz check request.
///
/// Fields mirror the subset of `envoy.service.auth.v3.CheckRequest` that
/// the adapter uses. The gRPC or HTTP service layer populates this from
/// the wire format.
#[derive(Debug, Clone)]
pub struct CheckRequest {
    /// The HTTP method: GET, POST, etc.
    pub method: String,
    /// The request path, including any query string.
    pub path: String,
    /// All request headers, lowercased keys.
    pub headers: BTreeMap<String, String>,
    /// The source principal from Envoy's connection metadata, if present.
    /// Typically a SPIFFE ID when mTLS is used.
    pub source_principal: Option<String>,
    /// The destination address, if Envoy provided it.
    pub destination: Option<String>,
    /// The source address, if Envoy provided it.
    pub source_address: Option<String>,
}

impl CheckRequest {
    /// Builds a check request and sanitises gateway-internal headers.
    ///
    /// # Errors
    /// Returns [`ExtAuthzError::MissingField`] when method or path is empty.
    pub fn new(
        method: String,
        path: String,
        headers: BTreeMap<String, String>,
        source_principal: Option<String>,
        destination: Option<String>,
        source_address: Option<String>,
    ) -> Result<Self, ExtAuthzError> {
        if method.is_empty() {
            return Err(ExtAuthzError::MissingField { field: "method" });
        }
        if path.is_empty() {
            return Err(ExtAuthzError::InvalidPath);
        }
        let sanitised = headers::sanitize_incoming(headers);
        Ok(Self {
            method,
            path,
            headers: sanitised,
            source_principal,
            destination,
            source_address,
        })
    }

    /// Extracts the bearer token from the Authorization header, if present.
    ///
    /// Returns `Ok(None)` when the header is missing. Returns an error when
    /// the header is present but malformed or the token exceeds the maximum
    /// length.
    ///
    /// # Errors
    /// [`ExtAuthzError::MalformedAuthorization`] on a non-Bearer scheme.
    /// [`ExtAuthzError::BearerTokenTooLong`] when the token exceeds 16 KiB.
    pub fn bearer_token(&self) -> Result<Option<&str>, ExtAuthzError> {
        let auth = match self.headers.get("authorization") {
            Some(v) => v,
            None => return Ok(None),
        };

        let token = if auth.starts_with(BEARER_PREFIX) {
            auth.get(BEARER_PREFIX.len()..)
        } else if auth.starts_with(BEARER_PREFIX_LOWER) {
            auth.get(BEARER_PREFIX_LOWER.len()..)
        } else {
            return Err(ExtAuthzError::MalformedAuthorization);
        };

        let token = token.ok_or(ExtAuthzError::MalformedAuthorization)?;

        if token.is_empty() {
            return Err(ExtAuthzError::MalformedAuthorization);
        }

        if token.len() > MAX_BEARER_LEN {
            return Err(ExtAuthzError::BearerTokenTooLong);
        }

        Ok(Some(token))
    }

    /// Returns the HTTP method parsed as an `http::Method`.
    ///
    /// # Errors
    /// [`ExtAuthzError::InvalidMethod`] when the method string is not valid.
    pub fn http_method(&self) -> Result<http::Method, ExtAuthzError> {
        self.method
            .parse::<http::Method>()
            .map_err(|_| ExtAuthzError::InvalidMethod)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn extracts_bearer_token() {
        let req = CheckRequest::new(
            "GET".into(),
            "/api/v1".into(),
            make_headers(&[("authorization", "Bearer eyJhbGciOi.payload.sig")]),
            None,
            None,
            None,
        )
        .unwrap();

        assert_eq!(
            req.bearer_token().unwrap(),
            Some("eyJhbGciOi.payload.sig")
        );
    }

    #[test]
    fn bearer_is_case_insensitive() {
        let req = CheckRequest::new(
            "POST".into(),
            "/api".into(),
            make_headers(&[("authorization", "bearer mytoken123")]),
            None,
            None,
            None,
        )
        .unwrap();

        assert_eq!(req.bearer_token().unwrap(), Some("mytoken123"));
    }

    #[test]
    fn missing_authorization_returns_none() {
        let req = CheckRequest::new(
            "GET".into(),
            "/health".into(),
            BTreeMap::new(),
            None,
            None,
            None,
        )
        .unwrap();

        assert_eq!(req.bearer_token().unwrap(), None);
    }

    #[test]
    fn non_bearer_scheme_is_malformed() {
        let req = CheckRequest::new(
            "GET".into(),
            "/api".into(),
            make_headers(&[("authorization", "Basic dXNlcjpwYXNz")]),
            None,
            None,
            None,
        )
        .unwrap();

        assert!(req.bearer_token().is_err());
    }

    #[test]
    fn empty_bearer_value_is_malformed() {
        let req = CheckRequest::new(
            "GET".into(),
            "/api".into(),
            make_headers(&[("authorization", "Bearer ")]),
            None,
            None,
            None,
        )
        .unwrap();

        assert!(req.bearer_token().is_err());
    }

    #[test]
    fn overlong_bearer_is_rejected() {
        let long_token = format!("Bearer {}", "a".repeat(16_385));
        let req = CheckRequest::new(
            "GET".into(),
            "/api".into(),
            make_headers(&[("authorization", &long_token)]),
            None,
            None,
            None,
        )
        .unwrap();

        let err = req.bearer_token().unwrap_err();
        assert!(matches!(err, ExtAuthzError::BearerTokenTooLong));
    }

    #[test]
    fn empty_method_rejected() {
        let result = CheckRequest::new(
            String::new(),
            "/api".into(),
            BTreeMap::new(),
            None,
            None,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn empty_path_rejected() {
        let result = CheckRequest::new(
            "GET".into(),
            String::new(),
            BTreeMap::new(),
            None,
            None,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn tatarus_headers_stripped_on_construction() {
        let req = CheckRequest::new(
            "GET".into(),
            "/api".into(),
            make_headers(&[
                ("authorization", "Bearer tok"),
                ("x-tatarus-trace-id", "spoofed"),
                ("accept", "application/json"),
            ]),
            None,
            None,
            None,
        )
        .unwrap();

        assert!(!req.headers.contains_key("x-tatarus-trace-id"));
        assert!(req.headers.contains_key("authorization"));
        assert!(req.headers.contains_key("accept"));
    }

    #[test]
    fn http_method_parses_valid() {
        let req = CheckRequest::new(
            "POST".into(),
            "/api".into(),
            BTreeMap::new(),
            None,
            None,
            None,
        )
        .unwrap();

        assert_eq!(req.http_method().unwrap(), http::Method::POST);
    }

    #[test]
    fn http_method_rejects_invalid() {
        let req = CheckRequest::new(
            "INVALID METHOD".into(),
            "/api".into(),
            BTreeMap::new(),
            None,
            None,
            None,
        )
        .unwrap();

        assert!(req.http_method().is_err());
    }
}
