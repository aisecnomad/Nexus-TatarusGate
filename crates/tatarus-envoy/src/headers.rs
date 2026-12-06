//! Credential-safe header mutations for Envoy `ext_authz` and `ext_proc` (`MODE-086..088`).
//!
//! Inbound `Authorization` headers are stripped by Envoy itself (`MODE-087`).
//! The `ext_proc` server injects an [`ExchangedCredential`] only after Gate 7
//! completes (`MODE-086`), and never logs or formats credential values.

use std::fmt;

use thiserror::Error;

/// Client-supplied headers that are always stripped at the Envoy edge so a
/// caller cannot spoof identity, forwarding or internal TatarusGate headers.
pub const STRIPPED_UNTRUSTED_HEADERS: &[&str] = &[
    "authorization",
    "x-forwarded-client-cert",
    "x-forwarded-user",
    "x-forwarded-email",
    "x-tatarus-subject",
    "x-tatarus-txn",
    "x-tatarus-zone",
    "x-tatarus-taint",
    "x-tatarus-approved",
];

/// Error returned when constructing an [`ExchangedCredential`] from an invalid
/// header value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CredentialError {
    /// Credential string is empty or contains CR/LF/NUL control characters
    /// (HTTP header-injection defense).
    #[error("exchanged credential must be non-empty and contain no control characters")]
    InvalidCredentialValue,
}

/// Short-lived backend credential returned by the Token Service at Gate 7
/// (`MODE-086`).
///
/// Redacted in `Debug`, has no `Display` and no `Serialize`, so a credential
/// cannot reach a log line by accident.
#[derive(Clone, PartialEq, Eq)]
pub struct ExchangedCredential {
    header_value: String,
}

impl fmt::Debug for ExchangedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExchangedCredential(redacted)")
    }
}

impl ExchangedCredential {
    /// Constructs a `Bearer <token>` credential value after rejecting empty or
    /// control-character payloads.
    ///
    /// # Errors
    /// Returns [`CredentialError::InvalidCredentialValue`] if `token` is empty
    /// or contains whitespace/control characters.
    pub fn bearer(token: &str) -> Result<Self, CredentialError> {
        if token.is_empty() || token.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(CredentialError::InvalidCredentialValue);
        }
        Ok(Self {
            header_value: format!("Bearer {token}"),
        })
    }

    /// Returns the exact `Authorization` header value for injection into the
    /// upstream Envoy `HeaderMutation`.
    #[must_use]
    pub fn expose_header_value(&self) -> &str {
        &self.header_value
    }
}

/// Header mutations returned by `ext_proc` to Envoy before forwarding upstream
/// (`MODE-086..088`).
///
/// Redacts any `authorization` header value in `Debug` output.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct HeaderMutation {
    /// Lowercase header names to remove from the upstream request.
    pub remove_headers: Vec<String>,
    /// `(lowercase_name, value)` pairs to set on the upstream request.
    set_headers: Vec<(String, String)>,
}

impl fmt::Debug for HeaderMutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers: Vec<(&str, &str)> = self
            .set_headers
            .iter()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case("authorization") {
                    (k.as_str(), "<redacted>")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("HeaderMutation")
            .field("remove_headers", &self.remove_headers)
            .field("set_headers", &safe_headers)
            .finish()
    }
}

impl HeaderMutation {
    /// Builds a baseline mutation that removes every untrusted identity and
    /// inbound `Authorization` header (`MODE-087`).
    #[must_use]
    pub fn strip_untrusted() -> Self {
        Self {
            remove_headers: STRIPPED_UNTRUSTED_HEADERS
                .iter()
                .map(|h| (*h).to_owned())
                .collect(),
            set_headers: Vec::new(),
        }
    }

    /// Injects the Gate 7 exchanged credential into the upstream
    /// `authorization` header (`MODE-086`, `MODE-088`).
    pub fn set_authorization(&mut self, credential: &ExchangedCredential) {
        self.set_headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
        self.set_headers.push((
            "authorization".to_owned(),
            credential.expose_header_value().to_owned(),
        ));
    }

    /// Sets a non-secret metadata header (such as `x-tatarus-operation-id`).
    /// Silently rejects control characters to prevent HTTP header injection.
    pub fn set_header(&mut self, name: &str, value: &str) -> bool {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty()
            || lower.eq_ignore_ascii_case("authorization")
            || lower.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b':')
            || value.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return false;
        }
        self.set_headers.retain(|(k, _)| k != &lower);
        self.set_headers.push((lower, value.to_owned()));
        true
    }

    /// Returns the injected `authorization` header value, if present.
    #[must_use]
    pub fn authorization(&self) -> Option<&str> {
        self.set_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str())
    }

    /// Returns all `(name, value)` pairs to set.
    #[must_use]
    pub fn set_headers(&self) -> &[(String, String)] {
        &self.set_headers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_rejects_crlf_and_redacts_in_debug() {
        assert!(ExchangedCredential::bearer("").is_err());
        assert!(ExchangedCredential::bearer("abc\r\nX-Evil: 1").is_err());

        let cred = ExchangedCredential::bearer("tok-secret-999").unwrap();
        assert_eq!(format!("{cred:?}"), "ExchangedCredential(redacted)");

        let mut hm = HeaderMutation::strip_untrusted();
        hm.set_authorization(&cred);
        let dbg = format!("{hm:?}");
        assert!(!dbg.contains("tok-secret-999"));
        assert!(dbg.contains("<redacted>"));
        assert_eq!(hm.authorization(), Some("Bearer tok-secret-999"));
    }
}
