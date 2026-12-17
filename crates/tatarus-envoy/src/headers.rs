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
/// (`OBS-126`), the method a framework would run in place of the `POST` the
/// gates decided (`X-HTTP-Method-Override` and its two other spellings), or internal TatarusGate headers (`TG-AUD-002`, `AG-AUD-019`).
pub const STRIPPED_UNTRUSTED_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "dpop",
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
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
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

/// Folds a header name to the form the stripping rules match: ASCII letters
/// lowercased, every run of other bytes turned into one `-`, separators at
/// either end dropped, and any leading CGI `http-` removed.
///
/// An upstream may read a name that Envoy and this crate see as different
/// as one of the stripped names. Apache CGI, for one, turns every byte that
/// is not a letter or digit into `_` and adds `HTTP_`, so `X.Tatarus.Subject`
/// reaches it as `HTTP_X_TATARUS_SUBJECT`, exactly like `X-Tatarus-Subject`.
/// Folding every such spelling to `x-tatarus-subject` before matching strips
/// them all (`TG-AUD-002`, `NTG-SWARM-006`).
fn fold_header_name(name: &str) -> String {
    let mut folded = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            folded.push(c.to_ascii_lowercase());
        } else if !folded.is_empty() && !folded.ends_with('-') {
            folded.push('-');
        }
    }
    if folded.ends_with('-') {
        folded.pop();
    }
    let mut unprefixed = folded.as_str();
    while let Some(rest) = unprefixed.strip_prefix("http-") {
        unprefixed = rest;
    }
    unprefixed.to_owned()
}

/// Whether `name`, in any spelling the stripping rules fold, is
/// `Authorization`, `Proxy-Authorization` or the caller's `DPoP` proof, with or without separators
/// (`Authoriza_tion`) or a CGI `HTTP_` prefix.
///
/// An adapter that is shown the headers of a request after Envoy was told
/// to strip the caller's credential uses this to see whether one survived:
/// it is the same test the header mutation applies, so the two cannot
/// disagree about what counts as the credential.
#[must_use]
pub fn is_authorization_alias(name: &str) -> bool {
    let compact = fold_header_name(name).replace('-', "");
    matches!(
        compact.as_str(),
        "authorization" | "proxyauthorization" | "dpop"
    )
}

fn is_untrusted_inbound_header(name: &str) -> bool {
    if is_authorization_alias(name) {
        return true;
    }
    let folded = fold_header_name(name);
    // Folding drops a trailing separator, so a prefix followed by nothing but
    // separators (`x-tatarus--`) folds to the prefix's stem (`x-tatarus`).
    STRIPPED_UNTRUSTED_HEADERS.contains(&folded.as_str())
        || STRIPPED_UNTRUSTED_PREFIXES
            .iter()
            .any(|prefix| folded.starts_with(prefix) || folded == prefix.trim_end_matches('-'))
}

/// The names of every header Envoy received on the inbound request, as the
/// `ext_authz` check request or the `ext_proc` request-headers message lists
/// them (`TG-AUD-002`, `NTG-SWARM-006`, `CCA-054`).
///
/// Every request-path entry point in [`crate::server`] takes this, so the
/// spellings that only a list of the request's own header names can catch
/// (the [`STRIPPED_UNTRUSTED_PREFIXES`], and names that differ from a
/// stripped one only in their separators or a CGI `HTTP_` prefix, such as
/// `X_Tatarus_Subject`, `X.Tatarus.Subject` or `HTTP_X_TATARUS_SUBJECT`) are
/// always stripped.
///
/// It always holds the `:method` and `:path` pseudo-headers, which Envoy's
/// request header map carries on every request this crate mediates. A list
/// without both, such as an empty one or a hand-written list of the names the
/// adapter expects, is not the request's own, and could leave out exactly
/// the names that must be stripped, so it is refused at construction. An
/// HTTP/2 `CONNECT` request has no `:path` (RFC 9113, section 8.5) and is
/// therefore refused too; this crate does not mediate tunnels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundHeaderNames(Vec<String>);

impl InboundHeaderNames {
    /// Takes the inbound request's header names, trimmed and lowercased.
    ///
    /// # Errors
    /// Returns [`MissingInboundHeaders`] unless, once blank names are
    /// dropped, the names include both `:method` and `:path`.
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
        let holds = |pseudo: &str| names.iter().any(|name| name == pseudo);
        if !(holds(":method") && holds(":path")) {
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

/// Error returned when [`InboundHeaderNames::new`] is given names that are not
/// the inbound request's own: no names at all, or a list without both the
/// `:method` and `:path` pseudo-headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error(
    "the inbound request's header names were not supplied (the `:method` and `:path` pseudo-headers are missing)"
)]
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
    /// The credential holds its own copy of `token`, made in one allocation
    /// of the final size so no partial copy is freed unwiped. The bytes
    /// `token` borrows from are the caller's: the adapter that read the Token
    /// Service's reply should hold that reply, and every buffer the token
    /// passed through, in wiping storage such as [`Zeroizing`], because this
    /// crate never sees them.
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
        const SCHEME: &str = "Bearer ";
        // Sized once, so pushing never moves the token to a new buffer and
        // frees the old one unwiped.
        let mut header_value = Zeroizing::new(String::with_capacity(
            SCHEME.len().saturating_add(token.len()),
        ));
        header_value.push_str(SCHEME);
        header_value.push_str(token);
        Ok(Self {
            header_value,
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

    /// Adds to `remove_headers` every inbound header name that matches
    /// [`STRIPPED_UNTRUSTED_HEADERS`] or [`STRIPPED_UNTRUSTED_PREFIXES`] once
    /// folded: letters lowercased, every run of other bytes turned into one
    /// `-`, separators at either end and any CGI `HTTP_` prefix dropped. So
    /// `X_Tatarus_Subject`, `X.Tatarus.Subject`, `x__tatarus_subject`,
    /// `X--Tatarus-Subject`, `HTTP_X_TATARUS_SUBJECT`, `Mcp.Param.Amount` and
    /// `Authoriza_tion` are all removed, under the name the request used
    /// (`TG-AUD-002`, `NTG-SWARM-006`).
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

    /// `name` in the spellings an upstream may read as it: runs of other
    /// non-alphanumeric bytes between the words (and before the first), upper
    /// case, and the CGI form (`HTTP_` and every separator turned into `_`).
    fn separator_spellings(name: &str) -> Vec<String> {
        let mut spellings = vec![format!("HTTP_{}", name.replace('-', "_")).to_ascii_uppercase()];
        for separator in [".", "_", "__", "--", "~", "._-", "+", "!"] {
            let spelled = name.replace('-', separator);
            spellings.push(spelled.to_ascii_uppercase());
            spellings.push(format!("{separator}{spelled}"));
            spellings.push(spelled);
        }
        spellings
    }

    #[test]
    fn every_separator_spelling_of_an_untrusted_name_is_stripped() {
        let mut names: Vec<String> = STRIPPED_UNTRUSTED_HEADERS
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        for prefix in STRIPPED_UNTRUSTED_PREFIXES {
            names.push(format!("{prefix}smuggled-param"));
            // A prefix followed by separators only, as a prefix match on the
            // unfolded name strips it.
            names.push(format!("{prefix}-"));
            names.push((*prefix).to_owned());
        }
        for name in &names {
            for spelling in separator_spellings(name) {
                let mut hm = HeaderMutation::default();
                hm.strip_untrusted_prefixes(&[spelling.as_str()]);
                assert_eq!(
                    hm.remove_headers,
                    vec![spelling.to_ascii_lowercase()],
                    "`{spelling}` (a spelling of `{name}`) was not stripped"
                );
            }
        }

        for kept in [
            ":method",
            ":path",
            ":authority",
            "content-type",
            "content-length",
            "x-request-id",
            "x.request.id",
            "HTTP_X_REQUEST_ID",
            "accept",
            "user-agent",
            "traceparent",
            "http2-settings",
            "x-tatarusian",
            "mcpx-session",
            "authorization-hint",
        ] {
            let mut hm = HeaderMutation::default();
            hm.strip_untrusted_prefixes(&[kept]);
            assert!(
                hm.remove_headers.is_empty(),
                "`{kept}` is not an untrusted header and must pass"
            );
        }
    }

    #[test]
    fn the_credential_is_recognised_in_every_spelling_and_nothing_else_is() {
        for name in [
            "authorization",
            "Authorization",
            "AUTHORIZATION",
            "proxy-authorization",
            "Proxy-Authorization",
            "Authoriza_tion",
            "Proxy_Authorization",
            "HTTP_AUTHORIZATION",
            "HTTP_PROXY_AUTHORIZATION",
            "DPoP",
            "HTTP_DPoP",
            "D_P_O_P",
            ".authorization",
            "authorization--",
        ] {
            assert!(is_authorization_alias(name), "{name}");
            let mut mutation = HeaderMutation::strip_untrusted();
            mutation.strip_untrusted_prefixes(&[name]);
            assert!(mutation.remove_headers.contains(&name.to_ascii_lowercase()));
            assert!(!mutation.set_header(name, "forwarded-credential"));
        }
        for name in [
            "",
            "authorize",
            "x-authorization-hint",
            "authorization-extra",
            "www-authenticate",
            "x-tatarus-subject",
            ":path",
        ] {
            assert!(!is_authorization_alias(name), "{name}");
        }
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
