//! RFC 6750 §3 `WWW-Authenticate` challenge generation.

use crate::error::AuthError;

/// A `WWW-Authenticate: Bearer` challenge for a 401 response.
///
/// Callers build one from an [`AuthError`] and format it into the response
/// header. The challenge never includes `error_description`: giving the
/// caller the error code is enough, and the specifics of a failure stay in
/// the audit receipt (Architecture specification, identity rule 5).
#[derive(Debug, Clone)]
pub struct WwwAuthenticate {
    realm: String,
    error: Option<&'static str>,
}

impl WwwAuthenticate {
    /// Builds a challenge for `realm` with the error code from `err`.
    ///
    /// When the error is [`AuthError::MissingToken`] with status 401, the
    /// RFC says the response "SHOULD" include a `WWW-Authenticate` header
    /// without an `error` parameter (§3). Other 401 errors include the
    /// error code.
    #[must_use]
    pub fn from_error(realm: &str, err: &AuthError) -> Self {
        let error = match err {
            AuthError::MissingToken => None,
            AuthError::MultipleTokens
            | AuthError::TokenLength
            | AuthError::TokenSyntax
            | AuthError::UnknownKey
            | AuthError::InvalidToken(_) => Some(err.rfc6750_error()),
        };
        Self {
            realm: realm.to_owned(),
            error,
        }
    }

    /// Formats the challenge for a `WWW-Authenticate` header value.
    ///
    /// The result is `Bearer realm="<realm>"` or
    /// `Bearer realm="<realm>", error="<code>"`.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        match self.error {
            None => format!("Bearer realm=\"{}\"", self.realm),
            Some(code) => format!("Bearer realm=\"{}\", error=\"{}\"", self.realm, code),
        }
    }

    /// The realm string.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The RFC 6750 error code, if present.
    #[must_use]
    pub fn error_code(&self) -> Option<&'static str> {
        self.error
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_token_challenge_has_no_error() {
        let c = WwwAuthenticate::from_error("tatarusgate", &AuthError::MissingToken);
        assert_eq!(c.to_header_value(), "Bearer realm=\"tatarusgate\"");
        assert!(c.error_code().is_none());
    }

    #[test]
    fn invalid_token_challenge_has_error_code() {
        let c = WwwAuthenticate::from_error("tatarusgate", &AuthError::UnknownKey);
        assert_eq!(
            c.to_header_value(),
            "Bearer realm=\"tatarusgate\", error=\"invalid_token\""
        );
        assert_eq!(c.error_code(), Some("invalid_token"));
    }

    #[test]
    fn syntax_error_challenge_has_invalid_request() {
        let c = WwwAuthenticate::from_error("tatarusgate", &AuthError::TokenSyntax);
        assert_eq!(
            c.to_header_value(),
            "Bearer realm=\"tatarusgate\", error=\"invalid_request\""
        );
    }

    #[test]
    fn realm_is_accessible() {
        let c = WwwAuthenticate::from_error("my-realm", &AuthError::MissingToken);
        assert_eq!(c.realm(), "my-realm");
    }
}
