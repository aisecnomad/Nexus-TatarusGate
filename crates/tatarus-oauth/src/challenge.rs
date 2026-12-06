//! `WWW-Authenticate` challenge builder per RFC 6750 §3.
//!
//! When the resource server rejects a request (401 or 403), the response
//! carries a `WWW-Authenticate: Bearer ...` header that tells the client
//! what went wrong and what it must present.

use crate::error::BearerErrorCode;

/// Builds the value of a `WWW-Authenticate: Bearer` header.
///
/// Per RFC 6750 §3, a 401 response MUST include this header. A 403 MAY.
#[derive(Debug, Clone)]
pub struct Challenge {
    realm: Option<String>,
    error: Option<BearerErrorCode>,
    error_description: Option<String>,
    scope: Option<String>,
}

impl Challenge {
    /// An empty challenge. Use the builder methods to add fields.
    #[must_use]
    pub fn new() -> Self {
        Self {
            realm: None,
            error: None,
            error_description: None,
            scope: None,
        }
    }

    /// Sets the realm.
    #[must_use]
    pub fn realm(mut self, realm: impl Into<String>) -> Self {
        self.realm = Some(realm.into());
        self
    }

    /// Sets the error code.
    #[must_use]
    pub fn error(mut self, code: BearerErrorCode) -> Self {
        self.error = Some(code);
        self
    }

    /// Sets the error description.
    #[must_use]
    pub fn error_description(mut self, desc: impl Into<String>) -> Self {
        self.error_description = Some(desc.into());
        self
    }

    /// Sets the required scope.
    #[must_use]
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Renders the header value.
    ///
    /// Example output: `Bearer realm="tatarus", error="invalid_token"`.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        let mut parts: Vec<String> = Vec::new();

        if let Some(ref realm) = self.realm {
            parts.push(format!("realm=\"{}\"", escape_quoted(realm)));
        }
        if let Some(code) = self.error {
            parts.push(format!("error=\"{}\"", code.as_str()));
        }
        if let Some(ref desc) = self.error_description {
            parts.push(format!(
                "error_description=\"{}\"",
                escape_quoted(desc)
            ));
        }
        if let Some(ref scope) = self.scope {
            parts.push(format!("scope=\"{}\"", escape_quoted(scope)));
        }

        if parts.is_empty() {
            "Bearer".to_owned()
        } else {
            format!("Bearer {}", parts.join(", "))
        }
    }
}

impl Default for Challenge {
    fn default() -> Self {
        Self::new()
    }
}

/// Escapes `"` and `\` in a quoted-string value per RFC 7230 §3.2.6.
fn escape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_challenge() {
        assert_eq!(Challenge::new().to_header_value(), "Bearer");
    }

    #[test]
    fn challenge_with_realm() {
        let value = Challenge::new().realm("tatarus").to_header_value();
        assert_eq!(value, "Bearer realm=\"tatarus\"");
    }

    #[test]
    fn challenge_with_error() {
        let value = Challenge::new()
            .realm("tatarus")
            .error(BearerErrorCode::InvalidToken)
            .to_header_value();
        assert_eq!(
            value,
            "Bearer realm=\"tatarus\", error=\"invalid_token\""
        );
    }

    #[test]
    fn challenge_with_all_fields() {
        let value = Challenge::new()
            .realm("tatarus")
            .error(BearerErrorCode::InsufficientScope)
            .error_description("requires admin")
            .scope("admin")
            .to_header_value();
        assert!(value.contains("realm=\"tatarus\""));
        assert!(value.contains("error=\"insufficient_scope\""));
        assert!(value.contains("error_description=\"requires admin\""));
        assert!(value.contains("scope=\"admin\""));
    }

    #[test]
    fn quoted_string_escaping() {
        let value = Challenge::new()
            .error_description("say \"hello\"")
            .to_header_value();
        assert!(value.contains("say \\\"hello\\\""));
    }
}
