//! Short-lived third-party egress credentials with zeroization on drop,
//! `Debug` redaction, CRLF header-injection defense and refresh-token
//! rejection (`PRIN-133`, `ARCH-072`, `ARCH-177`).

use std::fmt;
use std::time::Duration;

use tatarus_core::UnixMillis;
use thiserror::Error;
use zeroize::Zeroizing;

/// Hard upper bound on any released short-lived third-party credential
/// lifetime (`ARCH-177`): 15 minutes. Long-lived secrets and refresh tokens are
/// never released.
pub const MAX_SHORT_LIVED_CREDENTIAL_TTL: Duration = Duration::from_secs(15 * 60);

/// Default short-lived credential lifetime ceiling when not narrowed per route:
/// 5 minutes.
pub const DEFAULT_MAX_CREDENTIAL_TTL: Duration = Duration::from_secs(5 * 60);

/// Minimum accepted brokered credential secret length in bytes (`NTG-SWARM-048`).
///
/// Prevents degenerate 1–5 byte secrets whose scrubbed representations would be
/// either weak or indistinguishable from ordinary response tokens.
pub const MIN_CREDENTIAL_SECRET_LEN: usize = 6;

/// Classification of a credential returned by an external vault (`ARCH-177`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    /// Short-lived OAuth2 / OIDC access token (`Bearer <token>`).
    ShortLivedAccessToken,
    /// Short-lived dynamically leased API key (e.g. Vault dynamic secret).
    ShortLivedApiKey,
    /// Forbidden: OAuth refresh token (`ARCH-177` forbids releasing refresh tokens).
    RefreshToken,
    /// Forbidden: static long-lived secret (`ARCH-177`).
    LongLivedStaticSecret,
}

impl CredentialKind {
    /// Whether this credential kind is permitted to leave the vault broker (`ARCH-177`).
    #[must_use]
    pub const fn is_releasable(self) -> bool {
        matches!(self, Self::ShortLivedAccessToken | Self::ShortLivedApiKey)
    }
}

/// Errors returned when validating a credential returned by an external vault.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CredentialError {
    /// Header name was empty or contained invalid/control characters.
    #[error("credential header name is invalid")]
    InvalidHeaderName,
    /// Secret value was empty or contained CR/LF/NUL/control characters.
    #[error("credential value is empty or contains forbidden control characters")]
    InvalidSecretValue,
    /// External vault returned a refresh token or long-lived static secret (`ARCH-177`).
    #[error("refresh tokens and long-lived static secrets are never released (ARCH-177)")]
    ForbiddenCredentialKind,
    /// Credential was already expired at release time (`ARCH-177`).
    #[error("credential is already expired")]
    AlreadyExpired,
    /// Credential lifetime exceeded the configured short-lived ceiling (`ARCH-177`).
    #[error("credential lifetime {actual_secs}s exceeds short-lived ceiling of {max_secs}s")]
    LifetimeTooLong {
        /// Actual TTL in seconds.
        actual_secs: u64,
        /// Configured ceiling in seconds.
        max_secs: u64,
    },
}

/// A validated short-lived third-party credential released strictly for egress
/// injection (`PRIN-133`, `ARCH-072`, `ARCH-177`).
///
/// - Zeroizes its secret buffer in memory on `Drop`.
/// - Redacts its secret value in `Debug`.
/// - Implements neither `Display` nor `Serialize`, preventing accidental
///   leakage into logs, receipts or agent-visible tool responses.
pub struct EgressCredential {
    header_name: String,
    header_prefix: String,
    secret: Zeroizing<String>,
    kind: CredentialKind,
    expires_at: UnixMillis,
}

impl fmt::Debug for EgressCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgressCredential")
            .field("header_name", &self.header_name)
            .field("secret", &"<redacted>")
            .field("kind", &self.kind)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl EgressCredential {
    /// Validates and constructs an [`EgressCredential`] (`ARCH-177`).
    ///
    /// # Errors
    /// Returns [`CredentialError`] if `kind` is not releasable (refresh token
    /// or static secret), `header_name` or `secret` contains control/CRLF
    /// characters, `expires_at <= now`, or the lifetime exceeds
    /// `max_ttl.min(MAX_SHORT_LIVED_CREDENTIAL_TTL)`.
    pub fn new(
        header_name: &str,
        header_prefix: &str,
        secret: String,
        kind: CredentialKind,
        expires_at: UnixMillis,
        now: UnixMillis,
        max_ttl: Duration,
    ) -> Result<Self, CredentialError> {
        let secret = Zeroizing::new(secret);
        if !kind.is_releasable() {
            return Err(CredentialError::ForbiddenCredentialKind);
        }
        // RFC 9110 field names are nonempty tokens.
        if header_name.is_empty()
            || !header_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(CredentialError::InvalidHeaderName);
        }
        let lower_name = header_name.to_ascii_lowercase();
        let folded_name = lower_name.replace('_', "-");
        if forbidden_credential_header(&folded_name) {
            return Err(CredentialError::InvalidHeaderName);
        }
        if !header_prefix.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(CredentialError::InvalidHeaderName);
        }
        if secret.len() < MIN_CREDENTIAL_SECRET_LEN || !secret.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(CredentialError::InvalidSecretValue);
        }
        if expires_at.0 <= now.0 {
            return Err(CredentialError::AlreadyExpired);
        }
        let ceiling = max_ttl.min(MAX_SHORT_LIVED_CREDENTIAL_TTL);
        let actual = expires_at.since(now);
        if actual > ceiling {
            return Err(CredentialError::LifetimeTooLong {
                actual_secs: actual.as_secs(),
                max_secs: ceiling.as_secs(),
            });
        }

        Ok(Self {
            header_name: lower_name,
            header_prefix: header_prefix.to_owned(),
            secret,
            kind,
            expires_at,
        })
    }

    /// Lowercase HTTP header name where the egress proxy injects this credential.
    #[must_use]
    pub fn header_name(&self) -> &str {
        &self.header_name
    }

    /// Credential kind (`ShortLivedAccessToken` or `ShortLivedApiKey`).
    #[must_use]
    pub const fn kind(&self) -> CredentialKind {
        self.kind
    }

    /// Expiration timestamp of this short-lived credential.
    #[must_use]
    pub const fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }

    /// Clamps the credential's expiration timestamp so a released credential
    /// never outlives the authorization proof (`DelegationToken` / `CallHandle`)
    /// that authorized its release (`TG-AUD-057`).
    pub(crate) fn clamp_expiry(&mut self, ceiling: UnixMillis) {
        if ceiling.0 < self.expires_at.0 {
            self.expires_at = ceiling;
        }
    }

    /// Formats the outbound HTTP header value exclusively for egress injection
    /// onto the upstream backend request (`ARCH-071`, `ARCH-072`).
    #[must_use]
    pub fn format_egress_header_value(&self) -> String {
        if self.header_prefix.is_empty() {
            self.secret.as_str().to_owned()
        } else {
            format!("{} {}", self.header_prefix, self.secret.as_str())
        }
    }

    /// Formats the outbound HTTP header value wrapped in [`Zeroizing`] so the
    /// formatted credential buffer is wiped from memory on drop (`AG-AUD-032`).
    #[must_use]
    pub fn format_zeroizing_header_value(&self) -> Zeroizing<String> {
        Zeroizing::new(self.format_egress_header_value())
    }

    /// Defense-in-depth egress scrubber (`PRIN-133`, `ARCH-072`, `NTG-SWARM-048`):
    /// if a third-party upstream API echoes the injected credential back in a
    /// response body or error message — raw, RFC 3986 percent-encoded,
    /// JSON-escaped, or RFC 4648 Base64-encoded — scrubs every occurrence in a
    /// single left-to-right pass before any byte is delivered to the agent.
    #[must_use]
    pub fn scrub_agent_visible_text(&self, text: &str) -> String {
        const PLACEHOLDER: &str = "[REDACTED_BROKERED_CREDENTIAL]";
        if self.secret.is_empty() || text.is_empty() {
            return text.to_owned();
        }
        let needles = scrub_needles(self.secret.as_str());
        let mut cursor = 0usize;
        let mut out: Option<String> = None;

        while cursor < text.len() {
            let tail = text.get(cursor..).unwrap_or("");
            let mut best: Option<(usize, usize)> = None;
            for needle in &needles {
                if let Some(rel) = tail.find(needle.as_str()) {
                    let replace_longer = match best {
                        None => true,
                        Some((best_rel, best_len)) => {
                            rel < best_rel || (rel == best_rel && needle.len() > best_len)
                        }
                    };
                    if replace_longer {
                        best = Some((rel, needle.len()));
                    }
                }
            }
            let Some((rel, matched_len)) = best else {
                break;
            };
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(tail.get(..rel).unwrap_or(""));
            buf.push_str(PLACEHOLDER);
            cursor = cursor.saturating_add(rel).saturating_add(matched_len);
        }

        match out {
            Some(mut buf) => {
                buf.push_str(text.get(cursor..).unwrap_or(""));
                buf
            }
            None => text.to_owned(),
        }
    }

    /// Internal clone used ONLY inside the vault broker for bounded model-route
    /// lease continuation (`DEP-122`). Not part of the public API so callers
    /// cannot accidentally duplicate raw secret material.
    pub(crate) fn clone_for_model_lease(&self, capped_expiry: UnixMillis) -> Self {
        Self {
            header_name: self.header_name.clone(),
            header_prefix: self.header_prefix.clone(),
            secret: self.secret.clone(),
            kind: self.kind,
            expires_at: capped_expiry,
        }
    }
}

fn scrub_needles(raw: &str) -> Vec<Zeroizing<String>> {
    let mut candidates: Vec<Zeroizing<String>> = Vec::with_capacity(10);
    let mut push_unique = |val: String| {
        if !val.is_empty() && !candidates.iter().any(|existing| existing.as_str() == val) {
            candidates.push(Zeroizing::new(val));
        }
    };
    push_unique(raw.to_owned());
    push_unique(percent_encode(raw, false));
    push_unique(percent_encode(raw, true));
    push_unique(json_escape(raw, false, false));
    push_unique(json_escape(raw, true, false));
    push_unique(json_escape(raw, false, true));
    push_unique(json_escape(raw, true, true));
    push_unique(encode_base64(raw.as_bytes(), false, true));
    push_unique(encode_base64(raw.as_bytes(), false, false));
    push_unique(encode_base64(raw.as_bytes(), true, true));
    push_unique(encode_base64(raw.as_bytes(), true, false));
    candidates
}

fn percent_encode(raw: &str, uppercase: bool) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let table = if uppercase { HEX_UPPER } else { HEX_LOWER };
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            let hi = usize::from(byte >> 4);
            let lo = usize::from(byte & 0x0F);
            out.push(char::from(table.get(hi).copied().unwrap_or(b'0')));
            out.push(char::from(table.get(lo).copied().unwrap_or(b'0')));
        }
    }
    out
}

fn json_escape(raw: &str, escape_slash: bool, escape_html: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' if escape_slash => out.push_str("\\/"),
            '<' if escape_html => out.push_str("\\u003c"),
            '>' if escape_html => out.push_str("\\u003e"),
            '&' if escape_html => out.push_str("\\u0026"),
            other => out.push(other),
        }
    }
    out
}

fn encode_base64(bytes: &[u8], url_safe: bool, padded: bool) -> String {
    const STD_ALPHA: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL_ALPHA: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let alpha = if url_safe { URL_ALPHA } else { STD_ALPHA };
    let mut out = String::with_capacity(
        bytes
            .len()
            .saturating_div(3)
            .saturating_add(1)
            .saturating_mul(4),
    );
    for chunk in bytes.chunks(3) {
        match *chunk {
            [b0, b1, b2] => {
                let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
                for shift in [18u8, 12, 6, 0] {
                    let idx = usize::try_from((n >> shift) & 0x3F).unwrap_or(0);
                    out.push(char::from(alpha.get(idx).copied().unwrap_or(b'A')));
                }
            }
            [b0, b1] => {
                let n = (u32::from(b0) << 16) | (u32::from(b1) << 8);
                for shift in [18u8, 12, 6] {
                    let idx = usize::try_from((n >> shift) & 0x3F).unwrap_or(0);
                    out.push(char::from(alpha.get(idx).copied().unwrap_or(b'A')));
                }
                if padded {
                    out.push('=');
                }
            }
            [b0] => {
                let n = u32::from(b0) << 16;
                for shift in [18u8, 12] {
                    let idx = usize::try_from((n >> shift) & 0x3F).unwrap_or(0);
                    out.push(char::from(alpha.get(idx).copied().unwrap_or(b'A')));
                }
                if padded {
                    out.push_str("==");
                }
            }
            _ => {}
        }
    }
    out
}

fn forbidden_credential_header(folded_lower: &str) -> bool {
    matches!(
        folded_lower,
        "host"
            | "content-length"
            | "transfer-encoding"
            | "te"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "upgrade"
            | "trailer"
            | "signature"
            | "signature-input"
            | "content-digest"
            | "baggage"
            | "traceparent"
            | "tracestate"
            | "forwarded"
    ) || folded_lower.starts_with("x-tatarus-")
        || folded_lower.starts_with("x-forwarded-")
        || folded_lower.starts_with("x-envoy-")
        || folded_lower.starts_with("mcp-")
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: UnixMillis = UnixMillis(1_800_000_000_000);

    #[test]
    fn rejects_refresh_tokens_expired_overlong_and_crlf_and_redacts_debug() {
        assert!(matches!(
            EgressCredential::new(
                "authorization",
                "Bearer",
                "rt_secret".to_owned(),
                CredentialKind::RefreshToken,
                T0.plus(Duration::from_secs(60)),
                T0,
                DEFAULT_MAX_CREDENTIAL_TTL,
            ),
            Err(CredentialError::ForbiddenCredentialKind)
        ));

        assert!(matches!(
            EgressCredential::new(
                "authorization",
                "Bearer",
                "long_lived".to_owned(),
                CredentialKind::ShortLivedAccessToken,
                T0.plus(Duration::from_secs(3_600)),
                T0,
                DEFAULT_MAX_CREDENTIAL_TTL,
            ),
            Err(CredentialError::LifetimeTooLong { .. })
        ));

        assert!(matches!(
            EgressCredential::new(
                "authorization",
                "Bearer",
                "bad\r\nX-Inject: 1".to_owned(),
                CredentialKind::ShortLivedAccessToken,
                T0.plus(Duration::from_secs(60)),
                T0,
                DEFAULT_MAX_CREDENTIAL_TTL,
            ),
            Err(CredentialError::InvalidSecretValue)
        ));

        let cred = EgressCredential::new(
            "Authorization",
            "Bearer",
            "canary_tok_987654321".to_owned(),
            CredentialKind::ShortLivedAccessToken,
            T0.plus(Duration::from_secs(60)),
            T0,
            DEFAULT_MAX_CREDENTIAL_TTL,
        )
        .unwrap();
        let dbg = format!("{cred:?}");
        assert!(!dbg.contains("canary_tok_987654321"));
        assert!(dbg.contains("<redacted>"));
        assert_eq!(
            cred.scrub_agent_visible_text("upstream echoed canary_tok_987654321 in error"),
            "upstream echoed [REDACTED_BROKERED_CREDENTIAL] in error"
        );

        // Reject degenerate short secrets (< MIN_CREDENTIAL_SECRET_LEN).
        for short in ["a", "12345"] {
            assert_eq!(
                EgressCredential::new(
                    "authorization",
                    "Bearer",
                    short.to_owned(),
                    CredentialKind::ShortLivedAccessToken,
                    T0.plus(Duration::from_secs(60)),
                    T0,
                    DEFAULT_MAX_CREDENTIAL_TTL,
                )
                .unwrap_err(),
                CredentialError::InvalidSecretValue
            );
        }

        // Scrub percent-encoded, JSON-escaped, and Base64-encoded echoes without double-scrubbing.
        let tricky = EgressCredential::new(
            "x-api-key",
            "",
            "sec+ret/\"<tag>&\\9".to_owned(),
            CredentialKind::ShortLivedApiKey,
            T0.plus(Duration::from_secs(60)),
            T0,
            DEFAULT_MAX_CREDENTIAL_TTL,
        )
        .unwrap();
        let raw_echo = "raw=sec+ret/\"<tag>&\\9";
        let pct_lower = "pct=sec%2bret%2f%22%3ctag%3e%26%5c9";
        let pct_upper = "pctu=sec%2Bret%2F%22%3Ctag%3E%26%5C9";
        let json_std = "json=\"sec+ret/\\\"<tag>&\\\\9\"";
        let json_slash = "jsons=\"sec+ret\\/\\\"<tag>&\\\\9\"";
        let json_go = "jsong=\"sec+ret/\\\"\\u003ctag\\u003e\\u0026\\\\9\"";
        let b64_std = format!(
            "b64={}",
            encode_base64(tricky.secret.as_bytes(), false, true)
        );
        let b64_url = format!(
            "b64u={}",
            encode_base64(tricky.secret.as_bytes(), true, false)
        );
        for sample in [
            raw_echo, pct_lower, pct_upper, json_std, json_slash, json_go, &b64_std, &b64_url,
        ] {
            let scrubbed = tricky.scrub_agent_visible_text(sample);
            assert!(
                scrubbed.contains("[REDACTED_BROKERED_CREDENTIAL]"),
                "missed encoded echo in scrubbed sample"
            );
            assert!(
                !scrubbed.contains("ret") && !scrubbed.contains("c2Vj"),
                "leak survived scrubbing"
            );
        }

        // Secret matching a substring of the redaction sentinel does not double-redact.
        let sentinel_sub = EgressCredential::new(
            "x-api-key",
            "",
            "BROKER".to_owned(),
            CredentialKind::ShortLivedApiKey,
            T0.plus(Duration::from_secs(60)),
            T0,
            DEFAULT_MAX_CREDENTIAL_TTL,
        )
        .unwrap();
        assert_eq!(
            sentinel_sub.scrub_agent_visible_text("leaked BROKER and QlJPS0VS ok"),
            "leaked [REDACTED_BROKERED_CREDENTIAL] and [REDACTED_BROKERED_CREDENTIAL] ok"
        );
    }
}
