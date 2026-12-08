//! Credential-safe header mutations for Envoy `ext_authz` and `ext_proc` (`MODE-086..088`).
//!
//! Inbound `Authorization` headers are stripped by Envoy itself (`MODE-087`).
//! The `ext_proc` server injects a bound [`ExchangedCredential`] only after
//! Gate 7 completes (`MODE-086`), removes `"authorization"` from
//! `remove_headers` when injecting the fresh credential, rejects all control
//! and non-ASCII bytes (`>= 0x80`), and never logs or formats credential values.

use std::fmt;

use tatarus_core::{ResourceUri, Sha256Digest, Txn};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Client-supplied headers that are always stripped at the Envoy edge so a
/// caller cannot spoof identity, forwarding, client-certificate metadata,
/// Modern MCP header-bound parameters (`NTG-SWARM-006`), tracing baggage
/// (`OBS-126`), or internal TatarusGate headers (`TG-AUD-002`, `AG-AUD-019`).
pub const STRIPPED_UNTRUSTED_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "baggage",
    "forwarded",
    "x-forwarded",
    "x-forwarded-client-cert",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-user",
    "x-forwarded-email",
    "x-real-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-original-forwarded-for",
    "x-originating-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "x-client-cert",
    "x-ssl-client-cert",
    "ssl-client-cert",
    "x-original-url",
    "x-rewrite-url",
    "x-tatarus-subject",
    "x-tatarus-spiffe-id",
    "x-tatarus-actor",
    "x-tatarus-txn",
    "x-tatarus-zone",
    "x-tatarus-taint",
    "x-tatarus-approved",
    "x-tatarus-approval-ticket",
    "x-tatarus-expected-preview-digest",
    "x-tatarus-operation-id",
    "x-tatarus-trace-id",
    "mcp-method",
    "mcp-name",
    "mcp-protocol-version",
    "mcp-session-id",
];

/// Header prefixes stripped from untrusted inbound requests, including internal
/// TatarusGate headers (`x-tatarus-*`, `x-tatarus-partner-*`), proxy-forwarding
/// headers (`x-forwarded-*`, `x-envoy-*`), and Modern MCP parameter headers
/// (`mcp-*`, `mcp-param-*`).
pub const STRIPPED_UNTRUSTED_PREFIXES: &[&str] = &[
    "x-tatarus-",
    "x-tatarus-partner-",
    "x-forwarded-",
    "x-envoy-",
    "mcp-",
];

fn is_authorization_alias(lower: &str) -> bool {
    let collapsed = lower.replace(['_', '-'], "");
    collapsed == "authorization" || collapsed == "proxyauthorization"
}

fn is_untrusted_inbound_header(lower: &str) -> bool {
    if is_authorization_alias(lower) {
        return true;
    }
    let folded = lower.replace('_', "-");
    STRIPPED_UNTRUSTED_HEADERS.contains(&folded.as_str())
        || STRIPPED_UNTRUSTED_PREFIXES
            .iter()
            .any(|prefix| folded.starts_with(prefix))
}

/// The names of every header Envoy received on the inbound request, as the
/// `ext_authz` check request or the `ext_proc` request-headers message lists
/// them (`TG-AUD-002`, `NTG-SWARM-006`, `CCA-054`).
///
/// Every request-path entry point in [`crate::server`] takes this, so the
/// spellings that only a list of the request's own header names can catch
/// (the [`STRIPPED_UNTRUSTED_PREFIXES`] and underscore-folded names such as
/// `X_Tatarus_Subject`) are always stripped. It is never empty. Envoy's
/// request header map always holds the `:method` and `:path`
/// pseudo-headers, so an empty list can only mean the adapter did not pass
/// the names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundHeaderNames(Vec<String>);

impl InboundHeaderNames {
    /// Takes the inbound request's header names, trimmed and lowercased.
    ///
    /// # Errors
    /// Returns [`MissingInboundHeaders`] if no name is left once blank names
    /// are dropped.
    pub fn new<I, S>(names: I) -> Result<Self, MissingInboundHeaders>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let names: Vec<String> = names
            .into_iter()
            .map(|name| name.as_ref().trim().to_ascii_lowercase())
            .filter(|name| !name.is_empty())
            .collect();
        if names.is_empty() {
            return Err(MissingInboundHeaders);
        }
        Ok(Self(names))
    }

    /// The names, trimmed and lowercased, in the order given.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

/// Error returned when [`InboundHeaderNames::new`] is given no header name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the inbound request's header names were not supplied")]
pub struct MissingInboundHeaders;

/// Error returned when constructing an [`ExchangedCredential`] from an invalid
/// header value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CredentialError {
    /// Credential string is empty or contains whitespace, control, or non-ASCII
    /// characters (HTTP header-injection defense).
    #[error("exchanged credential must be non-empty visible ASCII with no control characters")]
    InvalidCredentialValue,
}

/// Short-lived backend credential returned by the Token Service at Gate 7
/// (`MODE-086`), cryptographically bound to `(audience, txn, cnf_thumbprint)`.
///
/// Redacted in `Debug`, has no `Display` and no `Serialize`, so a credential
/// cannot reach a log line by accident. It is not `Clone` and has no
/// equality, and its value is wiped from memory when it is dropped (`CCA-011`):
/// the only copy that leaves it is the one [`HeaderMutation::set_authorization`]
/// takes, which is wiped in turn when that mutation is dropped.
///
/// ```compile_fail
/// fn copy(credential: &tatarus_envoy::ExchangedCredential) -> tatarus_envoy::ExchangedCredential {
///     credential.clone()
/// }
/// ```
pub struct ExchangedCredential {
    header_value: Zeroizing<String>,
    bound_audience: ResourceUri,
    bound_txn: Option<Txn>,
    bound_cnf_thumbprint: Sha256Digest,
}

impl fmt::Debug for ExchangedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExchangedCredential(redacted)")
    }
}

impl ExchangedCredential {
    /// Constructs a `Bearer <token>` credential bound to `(bound_audience,
    /// bound_txn, bound_cnf_thumbprint)` after rejecting empty, whitespace,
    /// control, or non-ASCII (`>= 0x80`) payloads.
    ///
    /// # Errors
    /// Returns [`CredentialError::InvalidCredentialValue`] if `token` is empty
    /// or contains non-visible-ASCII bytes (`<= 0x20` or `>= 0x7F`).
    pub fn bound(
        token: &str,
        bound_audience: ResourceUri,
        bound_txn: Option<Txn>,
        bound_cnf_thumbprint: Sha256Digest,
    ) -> Result<Self, CredentialError> {
        if token.is_empty() || token.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return Err(CredentialError::InvalidCredentialValue);
        }
        Ok(Self {
            header_value: Zeroizing::new(format!("Bearer {token}")),
            bound_audience,
            bound_txn,
            bound_cnf_thumbprint,
        })
    }

    /// Target canonical audience URI this credential was minted for.
    #[must_use]
    pub const fn bound_audience(&self) -> &ResourceUri {
        &self.bound_audience
    }

    /// Delegation tree (`txn`) this credential belongs to, when minted from a
    /// verified delegation token.
    #[must_use]
    pub const fn bound_txn(&self) -> Option<&Txn> {
        self.bound_txn.as_ref()
    }

    /// Sender-constrained key thumbprint (`cnf.x5t#S256` / `jkt`) bound into
    /// this credential.
    #[must_use]
    pub const fn bound_cnf_thumbprint(&self) -> &Sha256Digest {
        &self.bound_cnf_thumbprint
    }

    /// Returns the exact `Authorization` header value for injection into the
    /// upstream Envoy `HeaderMutation`.
    #[must_use]
    pub fn expose_header_value(&self) -> &str {
        self.header_value.as_str()
    }
}

/// Header mutations returned by `ext_proc` to Envoy before forwarding upstream
/// (`MODE-086..088`).
///
/// Redacts any `authorization` header value in `Debug` output, and wipes
/// every value it sets from memory when it is dropped, the injected
/// credential included (`CCA-011`).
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
                if is_authorization_alias(&k.to_ascii_lowercase()) {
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

impl Drop for HeaderMutation {
    fn drop(&mut self) {
        for (_, value) in &mut self.set_headers {
            value.zeroize();
        }
    }
}

impl HeaderMutation {
    /// Builds a baseline mutation that removes every untrusted identity,
    /// forwarding, baggage, and inbound `Authorization` header (`MODE-087`).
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

    /// Adds any inbound header names matching [`STRIPPED_UNTRUSTED_HEADERS`],
    /// [`STRIPPED_UNTRUSTED_PREFIXES`], or underscore-folded/collapsed spellings
    /// (such as `X_Tatarus_Subject`, `Mcp_Param_Amount`, `X_Envoy_Internal`, or
    /// `Authoriza_tion`) to `remove_headers` (`TG-AUD-002`, `NTG-SWARM-006`).
    pub fn strip_untrusted_prefixes<S: AsRef<str>>(&mut self, inbound_header_names: &[S]) {
        for raw in inbound_header_names {
            let lower = raw.as_ref().trim().to_ascii_lowercase();
            if lower.is_empty() {
                continue;
            }
            if is_untrusted_inbound_header(&lower) && !self.remove_headers.contains(&lower) {
                self.remove_headers.push(lower);
            }
        }
    }

    /// Injects the Gate 7 exchanged credential into the upstream
    /// `authorization` header (`MODE-086`, `MODE-088`), removing
    /// `"authorization"` from `remove_headers` so Envoy does not strip the
    /// freshly injected credential (while preserving removal of any smuggled
    /// underscore variants such as `"authoriza_tion"`).
    pub fn set_authorization(&mut self, credential: &ExchangedCredential) {
        self.remove_headers
            .retain(|h| !h.eq_ignore_ascii_case("authorization"));
        self.set_headers.retain_mut(|(k, v)| {
            let keep = !k.eq_ignore_ascii_case("authorization");
            if !keep {
                v.zeroize();
            }
            keep
        });
        self.set_headers.push((
            "authorization".to_owned(),
            credential.expose_header_value().to_owned(),
        ));
    }

    /// Sets a non-secret metadata header (such as `x-tatarus-operation-id`).
    /// Rejects `authorization` (and underscore/hyphen aliases), control
    /// characters, and non-ASCII bytes (`>= 0x80`) to prevent HTTP header
    /// injection, and removes `lower` from `remove_headers` if set.
    pub fn set_header(&mut self, name: &str, value: &str) -> bool {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty()
            || is_authorization_alias(&lower)
            || lower.bytes().any(|b| b <= 0x20 || b >= 0x7F || b == b':')
            || value.bytes().any(|b| !(0x20..0x7F).contains(&b))
        {
            return false;
        }
        self.remove_headers.retain(|h| h != &lower);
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

    fn test_aud() -> ResourceUri {
        ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap()
    }

    fn test_cnf() -> Sha256Digest {
        Sha256Digest::from_bytes([0xAB; 32])
    }

    #[test]
    fn credential_rejects_crlf_and_redacts_in_debug() {
        assert!(ExchangedCredential::bound("", test_aud(), None, test_cnf()).is_err());
        assert!(
            ExchangedCredential::bound("abc\r\nX-Evil: 1", test_aud(), None, test_cnf()).is_err()
        );
        assert!(ExchangedCredential::bound("abc def", test_aud(), None, test_cnf()).is_err());
        assert!(
            ExchangedCredential::bound("abc\u{0080}def", test_aud(), None, test_cnf()).is_err()
        );

        let cred =
            ExchangedCredential::bound("tok-secret-999", test_aud(), None, test_cnf()).unwrap();
        assert_eq!(format!("{cred:?}"), "ExchangedCredential(redacted)");

        let mut hm = HeaderMutation::strip_untrusted();
        assert!(hm.remove_headers.contains(&"authorization".to_owned()));
        assert!(hm.remove_headers.contains(&"baggage".to_owned()));
        assert!(hm.remove_headers.contains(&"x-forwarded-for".to_owned()));
        assert!(
            hm.remove_headers
                .contains(&"x-tatarus-operation-id".to_owned())
        );

        hm.strip_untrusted_prefixes(&["X-Tatarus-Partner-Sig", "x-benign"]);
        assert!(
            hm.remove_headers
                .contains(&"x-tatarus-partner-sig".to_owned())
        );
        assert!(!hm.remove_headers.contains(&"x-benign".to_owned()));

        hm.set_authorization(&cred);
        assert!(!hm.remove_headers.contains(&"authorization".to_owned()));
        assert!(!hm.set_header("x-bad", "val\u{0080}ue"));
        assert!(!hm.set_header("x-bad\u{0080}", "ok"));
        let dbg = format!("{hm:?}");
        assert!(!dbg.contains("tok-secret-999"));
        assert!(dbg.contains("<redacted>"));
    }
}
