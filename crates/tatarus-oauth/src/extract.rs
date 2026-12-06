//! Token extraction from HTTP requests.
//!
//! An OAuth 2.1 resource server accepts bearer tokens in the `Authorization`
//! header (RFC 6750 §2.1). TatarusGate also supports DPoP-bound tokens
//! (RFC 9449) where a proof-of-possession header accompanies the token.
//!
//! This module extracts the token value and identifies the scheme, without
//! verifying the token itself. Verification is the token crate's concern.

use http::header::HeaderMap;

use crate::error::OAuthError;

/// Maximum token length in bytes. JWS compact tokens in TatarusGate are
/// short (claims are small, Ed25519 signatures are 64 bytes), but we allow
/// up to 8 KiB for headroom.
const MAX_TOKEN_LEN: usize = 8192;

/// The authorization scheme the caller used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    /// RFC 6750 Bearer.
    Bearer,
    /// RFC 9449 DPoP-bound access token.
    DPoP,
}

impl AuthScheme {
    /// The scheme keyword as it appears in the `Authorization` header.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bearer => "Bearer",
            Self::DPoP => "DPoP",
        }
    }
}

impl core::fmt::Display for AuthScheme {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A token extracted from an HTTP request's `Authorization` header.
///
/// The token text is not printed by `Debug` to prevent accidental logging.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtractedToken {
    scheme: AuthScheme,
    value: String,
}

impl ExtractedToken {
    /// The authorization scheme.
    #[must_use]
    pub const fn scheme(&self) -> AuthScheme {
        self.scheme
    }

    /// The token value. This is a bearer secret until its key binding is
    /// verified.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl core::fmt::Debug for ExtractedToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtractedToken")
            .field("scheme", &self.scheme)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// A DPoP proof extracted from the `DPoP` header.
///
/// Not printed by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct DpopProof {
    value: String,
}

impl DpopProof {
    /// The proof JWT value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl core::fmt::Debug for DpopProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DpopProof(<redacted>)")
    }
}

/// The result of extracting authentication material from an HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    /// The access token.
    pub token: ExtractedToken,
    /// The DPoP proof, present only when `scheme == DPoP`.
    pub dpop_proof: Option<DpopProof>,
}

/// Extracts the access token (and optionally DPoP proof) from HTTP headers.
///
/// # Errors
/// Returns [`OAuthError`] when the headers are missing, malformed, or violate
/// RFC 6750 / RFC 9449 syntax.
pub fn extract_token(headers: &HeaderMap) -> Result<Extracted, OAuthError> {
    let auth_values: Vec<_> = headers
        .get_all(http::header::AUTHORIZATION)
        .into_iter()
        .collect();

    if auth_values.is_empty() {
        return Err(OAuthError::MissingAuthorizationHeader);
    }
    if auth_values.len() > 1 {
        return Err(OAuthError::MultipleAuthorizationHeaders);
    }

    let header_value = auth_values
        .first()
        .ok_or(OAuthError::MissingAuthorizationHeader)?;
    let header_str = header_value
        .to_str()
        .map_err(|_| OAuthError::MalformedAuthorizationHeader)?;

    let (scheme, token_str) = split_scheme_token(header_str)?;
    validate_token_chars(token_str)?;

    if token_str.len() > MAX_TOKEN_LEN {
        return Err(OAuthError::TokenTooLong);
    }

    let dpop_proof = if scheme == AuthScheme::DPoP {
        let proof = extract_dpop_proof(headers)?;
        Some(proof)
    } else {
        None
    };

    Ok(Extracted {
        token: ExtractedToken {
            scheme,
            value: token_str.to_owned(),
        },
        dpop_proof,
    })
}

/// Splits the `Authorization` header into scheme and token.
fn split_scheme_token(header: &str) -> Result<(AuthScheme, &str), OAuthError> {
    let header = header.trim_start();
    if header.is_empty() {
        return Err(OAuthError::MalformedAuthorizationHeader);
    }

    let space_pos = header
        .find(' ')
        .ok_or(OAuthError::MalformedAuthorizationHeader)?;

    let (scheme_str, rest) = header.split_at(space_pos);
    let token = rest.trim();

    if token.is_empty() {
        return Err(OAuthError::EmptyToken);
    }

    let scheme = match scheme_str {
        s if s.eq_ignore_ascii_case("Bearer") => AuthScheme::Bearer,
        s if s.eq_ignore_ascii_case("DPoP") => AuthScheme::DPoP,
        _ => {
            return Err(OAuthError::UnsupportedScheme(scheme_str.to_owned()));
        }
    };

    Ok((scheme, token))
}

/// RFC 6750 token68: `1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" )
/// *"="`. JWS compact also uses only base64url + "." separators.
fn validate_token_chars(token: &str) -> Result<(), OAuthError> {
    for byte in token.bytes() {
        if !is_token68_char(byte) {
            return Err(OAuthError::InvalidTokenCharacters);
        }
    }
    Ok(())
}

/// Whether `b` is in the token68 character set.
const fn is_token68_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || b == b'-'
        || b == b'.'
        || b == b'_'
        || b == b'~'
        || b == b'+'
        || b == b'/'
        || b == b'='
}

/// Extracts the DPoP proof JWT from the `DPoP` header.
fn extract_dpop_proof(headers: &HeaderMap) -> Result<DpopProof, OAuthError> {
    let dpop_header = headers
        .get("dpop")
        .ok_or(OAuthError::MissingDpopProof)?;

    let proof_str = dpop_header
        .to_str()
        .map_err(|_| OAuthError::MalformedDpopProof)?;

    let trimmed = proof_str.trim();
    if trimmed.is_empty() {
        return Err(OAuthError::MalformedDpopProof);
    }

    if trimmed.len() > MAX_TOKEN_LEN {
        return Err(OAuthError::MalformedDpopProof);
    }

    Ok(DpopProof {
        value: trimmed.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use http::header::{AUTHORIZATION, HeaderMap, HeaderValue};

    use super::*;

    fn headers_with(auth: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(AUTHORIZATION, HeaderValue::from_str(auth).unwrap());
        map
    }

    #[test]
    fn extracts_bearer_token() {
        let headers = headers_with("Bearer eyJhbGciOiJFZDI1NTE5In0.e30.abc");
        let result = extract_token(&headers).unwrap();
        assert_eq!(result.token.scheme(), AuthScheme::Bearer);
        assert_eq!(result.token.value(), "eyJhbGciOiJFZDI1NTE5In0.e30.abc");
        assert!(result.dpop_proof.is_none());
    }

    #[test]
    fn bearer_is_case_insensitive() {
        let headers = headers_with("bearer eyJhbGciOiJFZDI1NTE5In0.e30.abc");
        let result = extract_token(&headers).unwrap();
        assert_eq!(result.token.scheme(), AuthScheme::Bearer);
    }

    #[test]
    fn extracts_dpop_token_with_proof() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("DPoP token123"));
        headers.insert("dpop", HeaderValue::from_static("eyJhbGciOiJFUzI1NiJ9.e30.sig"));
        let result = extract_token(&headers).unwrap();
        assert_eq!(result.token.scheme(), AuthScheme::DPoP);
        assert!(result.dpop_proof.is_some());
    }

    #[test]
    fn dpop_without_proof_header_fails() {
        let headers = headers_with("DPoP token123");
        let err = extract_token(&headers).unwrap_err();
        assert_eq!(err, OAuthError::MissingDpopProof);
    }

    #[test]
    fn missing_auth_header_fails() {
        let headers = HeaderMap::new();
        let err = extract_token(&headers).unwrap_err();
        assert_eq!(err, OAuthError::MissingAuthorizationHeader);
    }

    #[test]
    fn empty_token_value_fails() {
        let headers = headers_with("Bearer ");
        let err = extract_token(&headers).unwrap_err();
        assert_eq!(err, OAuthError::EmptyToken);
    }

    #[test]
    fn unsupported_scheme_fails() {
        let headers = headers_with("Basic dXNlcjpwYXNz");
        let err = extract_token(&headers).unwrap_err();
        assert!(matches!(err, OAuthError::UnsupportedScheme(_)));
    }

    #[test]
    fn invalid_characters_fail() {
        let headers = headers_with("Bearer token with spaces");
        let err = extract_token(&headers).unwrap_err();
        assert_eq!(err, OAuthError::InvalidTokenCharacters);
    }

    #[test]
    fn token_too_long_fails() {
        let long_token = format!("Bearer {}", "a".repeat(8193));
        let headers = headers_with(&long_token);
        let err = extract_token(&headers).unwrap_err();
        assert_eq!(err, OAuthError::TokenTooLong);
    }

    #[test]
    fn debug_does_not_leak_token() {
        let headers = headers_with("Bearer secret123");
        let result = extract_token(&headers).unwrap();
        let debug = format!("{result:?}");
        assert!(!debug.contains("secret123"));
        assert!(debug.contains("redacted"));
    }

    #[test]
    fn multiple_auth_headers_rejected() {
        let mut headers = HeaderMap::new();
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer one"));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer two"));
        let err = extract_token(&headers).unwrap_err();
        assert_eq!(err, OAuthError::MultipleAuthorizationHeaders);
    }
}
