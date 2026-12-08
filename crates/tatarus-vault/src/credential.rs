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
        if secret.len() < MIN_SECRET_LEN || !secret.bytes().all(|b| b.is_ascii_graphic()) {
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

    /// Defense-in-depth egress scrubber (`PRIN-133`, `ARCH-072`): if a
    /// third-party upstream API echoes the injected credential back verbatim or
    /// in JSON-escaped, URL-percent-encoded, HTML-entity, or Base64 form, scrubs
    /// every occurrence before any byte is delivered to the agent.
    #[must_use]
    pub fn scrub_agent_visible_text(&self, text: &str) -> String {
        scrub_secret_variants(text, self.secret.as_str(), "[REDACTED_BROKERED_CREDENTIAL]")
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

/// Minimum allowed length (in bytes) of a brokered secret (`MIN_SECRET_LEN = 8`),
/// blocking weak 1-character secrets and preventing false-positive scrubbing.
pub const MIN_SECRET_LEN: usize = 8;

/// Compatibility alias for [`MIN_SECRET_LEN`].
pub const MIN_CREDENTIAL_SECRET_LEN: usize = MIN_SECRET_LEN;

/// Scrubs verbatim, JSON-escaped, URL-percent-encoded (upper/lower), HTML-entity,
/// and Base64 (standard & URL-safe, padded & unpadded) representations of `secret`,
/// plus a decoded-text fallback catching mixed `\u00XX` / `%XX` / HTML obfuscation.
///
/// Matches are collected strictly against the original `text` and merged before a
/// single output pass so inserted `replacement` placeholders are never re-scanned
/// (preventing placeholder corruption or exponential expansion when `secret` is a
/// substring of `replacement`).
///
/// Every secret-derived candidate needle and matched decode buffer is wrapped in
/// [`Zeroizing`], and span allocation is deferred until a decoded match is
/// actually detected so benign responses incur zero span-table amplification.
pub(crate) fn scrub_secret_variants(text: &str, secret: &str, replacement: &str) -> String {
    if secret.is_empty() || text.is_empty() {
        return text.to_owned();
    }

    let raw_candidates = [
        Zeroizing::new(secret.to_owned()),
        Zeroizing::new(json_escape_inner(secret)),
        Zeroizing::new(percent_encode_non_unreserved(secret, true)),
        Zeroizing::new(percent_encode_non_unreserved(secret, false)),
        Zeroizing::new(percent_encode_all(secret, true)),
        Zeroizing::new(percent_encode_all(secret, false)),
        Zeroizing::new(html_escape(secret)),
        Zeroizing::new(base64_encode(secret.as_bytes(), false, true)),
        Zeroizing::new(base64_encode(secret.as_bytes(), false, false)),
        Zeroizing::new(base64_encode(secret.as_bytes(), true, true)),
        Zeroizing::new(base64_encode(secret.as_bytes(), true, false)),
    ];
    let mut candidates: Vec<Zeroizing<String>> = Vec::with_capacity(raw_candidates.len());
    for candidate in raw_candidates {
        if !candidate.is_empty() && !candidates.iter().any(|c| c.as_str() == candidate.as_str()) {
            candidates.push(candidate);
        }
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for needle in &candidates {
        for (start, matched) in text.match_indices(needle.as_str()) {
            let end = start.saturating_add(matched.len());
            if start < end {
                ranges.push((start, end));
            }
        }
    }

    // Fallback: only decode escapes when `text` actually contains an escape introducer
    // (`%`, `\`, or `&`), and compute the 16x source-span map ONLY when a decoded
    // occurrence of `secret` is actually found (eliminating 34x benign-path amplification).
    if has_escape_introducer(text) {
        let decoded_once = Zeroizing::new(decode_common_escapes(text));
        if decoded_once.contains(secret) {
            drop(decoded_once);
            let (decoded, spans) = decode_common_escapes_with_spans(text);
            let decoded = Zeroizing::new(decoded);
            let mut found_decoded_span = false;
            let mut cursor = 0_usize;
            while let Some(rel) = decoded.get(cursor..).and_then(|s| s.find(secret)) {
                let m_start = cursor.saturating_add(rel);
                let m_end = m_start.saturating_add(secret.len());
                if let (Some(&(src_start, _)), Some(&(_, src_end))) =
                    (spans.get(m_start), spans.get(m_end.saturating_sub(1)))
                    && src_start < src_end
                    && text.is_char_boundary(src_start)
                    && text.is_char_boundary(src_end)
                {
                    ranges.push((src_start, src_end));
                    found_decoded_span = true;
                }
                cursor = m_end;
            }
            if !found_decoded_span {
                return replacement.to_owned();
            }
        } else if ranges.is_empty() && has_escape_introducer(&decoded_once) {
            // Also fail closed on double-encoded escapes in the untouched text.
            let decoded_twice = Zeroizing::new(decode_common_escapes(&decoded_once));
            if decoded_twice.contains(secret) {
                return replacement.to_owned();
            }
        }
    }

    if ranges.is_empty() {
        return text.to_owned();
    }

    // Sort and merge strictly overlapping spans so overlapping candidate encodings
    // (e.g., padded and unpadded base64) collapse to one replacement while adjacent
    // distinct occurrences remain distinct.
    ranges.sort_unstable_by_key(|&(start, end)| (start, std::cmp::Reverse(end)));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some((_, prev_end)) = merged.last_mut()
            && start < *prev_end
        {
            *prev_end = (*prev_end).max(end);
        } else {
            merged.push((start, end));
        }
    }

    let mut rebuilt = String::with_capacity(text.len());
    let mut pos = 0_usize;
    for (start, end) in merged {
        if let Some(prefix) = text.get(pos..start) {
            if untouched_slice_reveals_secret(prefix, secret) {
                return replacement.to_owned();
            }
            rebuilt.push_str(prefix);
            rebuilt.push_str(replacement);
            pos = end;
        }
    }
    if let Some(tail) = text.get(pos..) {
        if untouched_slice_reveals_secret(tail, secret) {
            return replacement.to_owned();
        }
        rebuilt.push_str(tail);
    }
    rebuilt
}

fn has_escape_introducer(text: &str) -> bool {
    text.as_bytes()
        .iter()
        .any(|&b| matches!(b, b'%' | b'\\' | b'&'))
}

fn untouched_slice_reveals_secret(slice: &str, secret: &str) -> bool {
    if slice.is_empty() {
        return false;
    }
    if slice.contains(secret) {
        return true;
    }
    if !has_escape_introducer(slice) {
        return false;
    }
    let once = Zeroizing::new(decode_common_escapes(slice));
    if once.contains(secret) {
        return true;
    }
    if !has_escape_introducer(&once) {
        return false;
    }
    let twice = Zeroizing::new(decode_common_escapes(&once));
    twice.contains(secret)
}

fn json_escape_inner(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_mul(2));
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' => out.push_str("\\/"),
            _ => out.push(ch),
        }
    }
    out
}

fn percent_encode_non_unreserved(s: &str, upper: bool) -> String {
    let mut out = String::with_capacity(s.len().saturating_mul(3));
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            push_pct(&mut out, b, upper);
        }
    }
    out
}

fn percent_encode_all(s: &str, upper: bool) -> String {
    let mut out = String::with_capacity(s.len().saturating_mul(3));
    for b in s.bytes() {
        push_pct(&mut out, b, upper);
    }
    out
}

fn push_pct(out: &mut String, b: u8, upper: bool) {
    let hex = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    out.push('%');
    if let Some(&hi) = hex.get(usize::from(b >> 4)) {
        out.push(char::from(hi));
    }
    if let Some(&lo) = hex.get(usize::from(b & 0x0f)) {
        out.push(char::from(lo));
    }
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_mul(6));
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn base64_encode(input: &[u8], url_safe: bool, pad: bool) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let table = if url_safe { URL } else { STD };
    let mut out = String::with_capacity(
        input
            .len()
            .saturating_mul(4)
            .saturating_div(3)
            .saturating_add(4),
    );
    let (chunks, rem) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        for shift in [18_u32, 12, 6, 0] {
            if let Some(&ch) = table.get(usize::try_from((n >> shift) & 0x3f).unwrap_or(0)) {
                out.push(char::from(ch));
            }
        }
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            for shift in [18_u32, 12] {
                if let Some(&ch) = table.get(usize::try_from((n >> shift) & 0x3f).unwrap_or(0)) {
                    out.push(char::from(ch));
                }
            }
            if pad {
                out.push_str("==");
            }
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            for shift in [18_u32, 12, 6] {
                if let Some(&ch) = table.get(usize::try_from((n >> shift) & 0x3f).unwrap_or(0)) {
                    out.push(char::from(ch));
                }
            }
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }
    out
}

const HTML_ENTITIES: [(&[u8], char); 8] = [
    (b"&amp;", '&'),
    (b"&lt;", '<'),
    (b"&gt;", '>'),
    (b"&quot;", '"'),
    (b"&apos;", '\''),
    (b"&#39;", '\''),
    (b"&#x27;", '\''),
    (b"&#X27;", '\''),
];

fn decode_next_escape(bytes: &[u8], i: usize) -> Option<(char, usize)> {
    let &b = bytes.get(i)?;
    if b == b'&'
        && let Some(rest) = bytes.get(i..)
        && let Some((pat, ch)) = HTML_ENTITIES.iter().find(|(pat, _)| rest.starts_with(pat))
    {
        return Some((*ch, i.saturating_add(pat.len())));
    }
    if b == b'\\'
        && let Some(&next) = bytes.get(i.saturating_add(1))
    {
        match next {
            b'"' | b'\\' | b'/' => return Some((char::from(next), i.saturating_add(2))),
            b'u' => {
                if let Some(hex_slice) = bytes.get(i.saturating_add(2)..i.saturating_add(6))
                    && hex_slice.iter().all(u8::is_ascii_hexdigit)
                    && let Ok(hex_str) = std::str::from_utf8(hex_slice)
                    && let Ok(code) = u32::from_str_radix(hex_str, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    return Some((ch, i.saturating_add(6)));
                }
            }
            _ => {}
        }
    } else if b == b'%'
        && let Some(hex_slice) = bytes.get(i.saturating_add(1)..i.saturating_add(3))
        && hex_slice.iter().all(u8::is_ascii_hexdigit)
        && let Ok(hex_str) = std::str::from_utf8(hex_slice)
        && let Ok(val) = u8::from_str_radix(hex_str, 16)
        && (val.is_ascii_graphic() || val == b' ')
    {
        return Some((char::from(val), i.saturating_add(3)));
    }
    None
}

fn decode_common_escapes(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if let Some((ch, end)) = decode_next_escape(bytes, i) {
            out.push(ch);
            i = end;
            continue;
        }
        if let Some(ch) = text.get(i..).and_then(|rest| rest.chars().next()) {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn decode_common_escapes_with_spans(text: &str) -> (String, Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if let Some((ch, end)) = decode_next_escape(bytes, i) {
            out.push(ch);
            for _ in 0..ch.len_utf8() {
                spans.push((i, end));
            }
            i = end;
            continue;
        }
        if let Some(ch) = text.get(i..).and_then(|rest| rest.chars().next()) {
            let len = ch.len_utf8();
            let end = i.saturating_add(len);
            out.push(ch);
            for _ in 0..len {
                spans.push((i, end));
            }
            i = end;
        } else {
            break;
        }
    }
    (out, spans)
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
    fn rejects_refresh_tokens_expired_overlong_short_secrets_and_crlf_and_redacts_debug() {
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

        // Short secrets below MIN_SECRET_LEN (including 7-byte boundary) are rejected.
        for short in ["", "a", "123456", "1234567"] {
            assert!(matches!(
                EgressCredential::new(
                    "authorization",
                    "Bearer",
                    short.to_owned(),
                    CredentialKind::ShortLivedAccessToken,
                    T0.plus(Duration::from_secs(60)),
                    T0,
                    DEFAULT_MAX_CREDENTIAL_TTL,
                ),
                Err(CredentialError::InvalidSecretValue)
            ));
        }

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
    }

    #[test]
    fn egress_credential_scrubs_percent_json_go_html_and_base64_encodings() {
        let secret = "sk/a&b<c>\"'9876";
        let cred = EgressCredential::new(
            "authorization",
            "Bearer",
            secret.to_owned(),
            CredentialKind::ShortLivedApiKey,
            T0.plus(Duration::from_secs(60)),
            T0,
            DEFAULT_MAX_CREDENTIAL_TTL,
        )
        .unwrap();
        let pct_upper = percent_encode_non_unreserved(secret, true);
        let pct_lower = percent_encode_non_unreserved(secret, false);
        let json_slash = json_escape_inner(secret);
        let json_go = "sk/a\\u0026b\\u003cc\\u003e\\\"'9876";
        let html = html_escape(secret);
        let b64_std = base64_encode(secret.as_bytes(), false, true);
        let b64_url = base64_encode(secret.as_bytes(), true, false);

        for (label, encoded) in [
            ("pct_upper", pct_upper.as_str()),
            ("pct_lower", pct_lower.as_str()),
            ("json_slash", json_slash.as_str()),
            ("json_go", json_go),
            ("html", html.as_str()),
            ("b64_std", b64_std.as_str()),
            ("b64_url", b64_url.as_str()),
        ] {
            let out = cred.scrub_agent_visible_text(&format!("echo:{encoded}:end"));
            assert_eq!(
                out, "echo:[REDACTED_BROKERED_CREDENTIAL]:end",
                "encoding {label} leaked"
            );
        }
        // Signed hex escapes (`\u+041`, `%+A`) must not be decoded as valid hex.
        assert_eq!(decode_common_escapes("\\u+041%+A"), "\\u+041%+A");
    }

    #[test]
    fn scrub_secret_variants_never_rescans_inserted_replacement_placeholder() {
        // Secrets that are substrings of the replacement marker (length >= MIN_SECRET_LEN)
        // must be redacted once in place without re-scanning the inserted marker,
        // without exponential growth, and without clobbering surrounding text.
        for (case_idx, marker_substr) in ["REDACTED", "CREDENTIAL", "BROKERED_CREDENTIAL"]
            .iter()
            .enumerate()
        {
            let out = scrub_secret_variants(
                &format!("before {marker_substr} middle {marker_substr} after"),
                marker_substr,
                "[REDACTED_BROKERED_CREDENTIAL]",
            );
            assert_eq!(
                out,
                "before [REDACTED_BROKERED_CREDENTIAL] middle [REDACTED_BROKERED_CREDENTIAL] after",
                "case index {case_idx} must not trigger placeholder re-scan"
            );
        }
    }

    #[test]
    fn scrub_secret_variants_handles_padded_base64_percent_space_and_double_escapes() {
        // Overlapping padded & unpadded base64 must merge to one marker with no stray `=` padding.
        let secret = "a/b&c 1234"; // 10 bytes -> padded base64 ends with "=="
        let padded = base64_encode(secret.as_bytes(), false, true);
        assert!(padded.ends_with("=="));
        assert_eq!(
            scrub_secret_variants(&format!("b64={padded}!"), secret, "[REDACTED]"),
            "b64=[REDACTED]!"
        );

        // Mixed escape including %20 space must decode and redact in place.
        assert_eq!(
            scrub_secret_variants("mixed=a%2Fb&amp;c%20\\u0031234 ok", secret, "[REDACTED]"),
            "mixed=[REDACTED] ok"
        );

        // Double-encoded escape fails closed cleanly.
        assert_eq!(
            scrub_secret_variants("dbl=a%252Fb%2526c%25201234", secret, "[REDACTED]"),
            "[REDACTED]"
        );
    }
}
