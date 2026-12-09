//! Cryptographic message signatures on partner routes (`RMP-055`).
//!
//! The RFC 9421 profile covers `@method`, `@target-uri` and `content-digest`.
//! The signed parameters bind creation, expiry, a nonce and a partner-scoped
//! key identifier. The signature label is `sig1`.
//!
//! Inbound partner messages are verified against pinned [`PublicKey`] material
//! (algorithm chosen strictly from the trusted key, never from untrusted
//! headers), checked against an explicit clock window, and deduplicated in a
//! bounded replay cache keyed by the SHA-256 digest of `(partner_id, nonce,
//! signing_input)`—never raw signature bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::freshness::FreshnessPolicy;
use tatarus_core::{KeyId, Sha256Digest, UnixMillis};
use tatarus_crypto::{
    PublicKey, SignError, SignatureError, Signer, b64_decode_strict, b64_encode, sha256,
};
use thiserror::Error;

use crate::origin::PinnedOrigin;

// A fixed, ordered profile permits both peers to reconstruct the exact signature base.
const COVERED: &str = r#"("@method" "@target-uri" "content-digest")"#;

/// Maximum validity lifetime of a signed partner message (60 seconds).
pub const DEFAULT_MAX_SIGNATURE_TTL: Duration = Duration::from_secs(60);

/// Default maximum tolerated forward clock skew (30 seconds): the skew of
/// [`FreshnessPolicy::OUTSIDE_PARTY`], the one rule for a clock outside the
/// cluster (CR-18). A configured skew is capped at
/// [`FreshnessPolicy::MAX_SKEW_AHEAD`].
pub const DEFAULT_MAX_CLOCK_SKEW: Duration = FreshnessPolicy::OUTSIDE_PARTY_MAX_SKEW_AHEAD;

/// Default bounded replay-cache capacity.
pub const DEFAULT_REPLAY_CACHE_CAPACITY: usize = 16_384;

/// Errors returned while signing or verifying a partner-route message (`RMP-055`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PartnerSignatureError {
    /// Underlying cryptographic signing failed.
    #[error("partner message signing failed: {0}")]
    Sign(#[from] SignError),
    /// Required signature envelope was absent on an inbound partner route.
    #[error("partner message signature is missing")]
    MissingSignature,
    /// Partner identifier, method, path or nonce failed validation.
    #[error("partner message metadata is malformed")]
    MalformedMetadata,
    /// No trusted pinned key exists for `(partner_id, key_id)`.
    #[error("partner key is unknown or untrusted")]
    UnknownPartnerKey,
    /// Signature bytes could not be decoded or failed cryptographic verification.
    #[error("partner message signature failed verification")]
    InvalidSignature,
    /// Message signature timestamps are inverted, exceed max TTL, or are outside clock skew.
    #[error("partner message signature is expired or outside allowed validity window")]
    ExpiredOrSkewed,
    /// Request body digest does not match the signed body digest.
    #[error("partner message body digest mismatch")]
    BodyDigestMismatch,
    /// Message was replayed within its validity window.
    #[error("partner message replay detected")]
    ReplayDetected,
    /// Bounded replay cache is full of live unexpired entries (fail closed).
    #[error("partner replay cache saturated")]
    ReplayCacheFull,
    /// Single partner exceeded its per-partner share of the replay cache (`F104-6`).
    #[error("partner exceeded per-partner replay cache quota")]
    PartnerReplayQuotaExceeded,
}

/// Wire-level cryptographic signature envelope attached to partner-route messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartnerMessageSignature {
    /// Partner identifier owning the signing key.
    pub partner_id: String,
    /// Key identifier bound to a pinned [`PublicKey`] in the partner keyring.
    pub key_id: KeyId,
    /// Creation timestamp (ms since Unix epoch).
    pub created_at: UnixMillis,
    /// Expiration timestamp (ms since Unix epoch).
    pub expires_at: UnixMillis,
    /// Unique per-message nonce (ASCII printable, 16..=128 bytes).
    pub nonce: String,
    /// SHA-256 digest of the exact message body bytes.
    pub body_digest: Sha256Digest,
    /// Standard padded Base64 of the 64-byte Ed25519 or ES256 fixed signature.
    pub signature_b64: String,
}

/// Canonical components of a partner-route HTTP request covered by [`PartnerMessageSignature`].
#[derive(Debug, Clone)]
pub struct PartnerMessage<'a> {
    /// HTTP method as transmitted (RFC 9110 methods are case-sensitive).
    pub method: &'a str,
    /// Canonical destination [`PinnedOrigin`].
    pub origin: &'a PinnedOrigin,
    /// Request path and optional query string starting with `'/'`.
    pub path_and_query: &'a str,
    /// Exact raw message body bytes.
    pub body: &'a [u8],
}

/// Verified inbound partner message proof returned strictly after cryptographic,
/// timestamp, body-digest and anti-replay verification succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPartnerMessage {
    /// Authenticated partner identifier.
    pub partner_id: String,
    /// Authenticated signing key identifier.
    pub key_id: KeyId,
    /// Verified SHA-256 digest of the message body.
    pub body_digest: Sha256Digest,
    /// Replay-deduplication digest (SHA-256 of framed partner, nonce, transcript).
    pub transcript_digest: Sha256Digest,
}

/// Pinned public keys for trusted partners, keyed by `(partner_id, key_id)`.
#[derive(Debug, Clone, Default)]
pub struct PartnerKeyRing {
    keys: BTreeMap<(String, KeyId), PublicKey>,
}

impl PartnerKeyRing {
    /// Creates an empty partner keyring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins a trusted [`PublicKey`] for `partner_id`.
    pub fn insert(&mut self, partner_id: impl Into<String>, key: PublicKey) {
        let kid = key.key_id().clone();
        self.keys.insert((partner_id.into(), kid), key);
    }

    /// Revokes a specific partner key so future messages signed by it are rejected.
    pub fn revoke(&mut self, partner_id: &str, key_id: &KeyId) -> bool {
        self.keys
            .remove(&(partner_id.to_owned(), key_id.clone()))
            .is_some()
    }

    /// Looks up a pinned [`PublicKey`] by `(partner_id, key_id)`.
    #[must_use]
    pub fn get(&self, partner_id: &str, key_id: &KeyId) -> Option<&PublicKey> {
        self.keys.get(&(partner_id.to_owned(), key_id.clone()))
    }
}

/// Validates the method and origin-form request target before routing or signing.
pub(crate) fn valid_request_target(method: &str, target: &str) -> bool {
    http::Method::from_bytes(method.as_bytes()).is_ok()
        && target.starts_with('/')
        && !target.starts_with("//")
        && !target.contains(['\\', '#'])
        && target.len() <= 4_096
        && target.bytes().all(|b| b.is_ascii_graphic())
        && http::uri::PathAndQuery::try_from(target).is_ok()
}

impl PartnerMessageSignature {
    fn signature_params(&self) -> String {
        format!(
            r#"{COVERED};created={};expires={};nonce="{}";keyid="{}/{}""#,
            self.created_at.0.div_euclid(1000),
            self.expires_at.0.div_euclid(1000),
            self.nonce,
            self.partner_id,
            self.key_id.as_str(),
        )
    }

    fn content_digest(&self) -> String {
        format!("sha-256=:{}:", b64_encode(self.body_digest.as_bytes()))
    }

    fn validate_metadata(&self) -> Result<(), PartnerSignatureError> {
        let valid_id = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        if self.partner_id.is_empty()
            || self.partner_id.len() > 128
            || !self.partner_id.bytes().all(valid_id)
            || !(16..=128).contains(&self.nonce.len())
            || !self.nonce.bytes().all(valid_id)
            || [self.created_at, self.expires_at].iter().any(|time| {
                time.0 < 0
                    || time.0.rem_euclid(1000) != 0
                    || time.0.div_euclid(1000) > 999_999_999_999_999
            })
        {
            return Err(PartnerSignatureError::MalformedMetadata);
        }
        Ok(())
    }

    fn signing_input(&self, msg: &PartnerMessage<'_>) -> Result<String, PartnerSignatureError> {
        self.validate_metadata()?;
        if !valid_request_target(msg.method, msg.path_and_query) {
            return Err(PartnerSignatureError::MalformedMetadata);
        }
        Ok(format!(
            "\"@method\": {}\n\"@target-uri\": {}{}\n\"content-digest\": {}\n\"@signature-params\": {}",
            msg.method,
            msg.origin,
            msg.path_and_query,
            self.content_digest(),
            self.signature_params()
        ))
    }

    /// The three wire fields for this single-signature RFC 9421 profile.
    #[must_use]
    pub fn headers(&self) -> [(String, String); 3] {
        [
            ("content-digest".into(), self.content_digest()),
            (
                "signature-input".into(),
                format!("sig1={}", self.signature_params()),
            ),
            ("signature".into(), format!("sig1=:{}:", self.signature_b64)),
        ]
    }

    /// Reads the single-signature profile emitted by [`Self::headers`].
    ///
    /// # Errors
    /// Missing, duplicate, noncanonical or malformed fields are refused.
    pub fn from_headers(headers: &[(String, String)]) -> Result<Self, PartnerSignatureError> {
        let malformed = PartnerSignatureError::MalformedMetadata;
        let field = |name: &str| {
            let mut found = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
            let value = &found
                .next()
                .ok_or(PartnerSignatureError::MissingSignature)?
                .1;
            if found.next().is_some() || value.len() > 1024 {
                return Err(PartnerSignatureError::MalformedMetadata);
            }
            Ok(value.as_str())
        };
        let input = field("signature-input")?;
        let parts = input
            .strip_prefix("sig1=")
            .and_then(|s| s.strip_prefix(COVERED))
            .and_then(|s| s.strip_prefix(";created="))
            .ok_or(malformed.clone())?;
        let (created, parts) = parts.split_once(";expires=").ok_or(malformed.clone())?;
        let (expires, parts) = parts.split_once(";nonce=\"").ok_or(malformed.clone())?;
        let (nonce, key) = parts.split_once("\";keyid=\"").ok_or(malformed.clone())?;
        let (partner, key_id) = key
            .strip_suffix('"')
            .and_then(|k| k.split_once('/'))
            .ok_or(malformed.clone())?;
        let time = |text: &str| {
            text.parse::<i64>()
                .ok()
                .and_then(|sec| sec.checked_mul(1000))
                .map(UnixMillis)
                .ok_or(PartnerSignatureError::MalformedMetadata)
        };
        let digest = field("content-digest")?
            .strip_prefix("sha-256=:")
            .and_then(|value| value.strip_suffix(':'))
            .ok_or(malformed.clone())?;
        let body_digest = b64_decode_strict(digest)
            .ok()
            .and_then(|b| b.try_into().ok())
            .map(Sha256Digest::from_bytes)
            .ok_or(malformed.clone())?;
        let sig = field("signature")?
            .strip_prefix("sig1=:")
            .and_then(|value| value.strip_suffix(':'))
            .ok_or(malformed.clone())?;
        let result = Self {
            partner_id: partner.to_owned(),
            key_id: KeyId::parse(key_id).map_err(|_| malformed.clone())?,
            created_at: time(created)?,
            expires_at: time(expires)?,
            nonce: nonce.to_owned(),
            body_digest,
            signature_b64: sig.to_owned(),
        };
        result.validate_metadata()?;
        if b64_decode_strict(sig).map_err(|_| malformed.clone())?.len() != 64 {
            return Err(malformed);
        }
        // A different serialization of the input has a different signature base.
        if input != format!("sig1={}", result.signature_params()) {
            return Err(malformed);
        }
        Ok(result)
    }
}

/// Signs an outgoing partner-route HTTP request (`RMP-055`).
///
/// # Errors
/// Returns [`PartnerSignatureError`] if metadata is malformed, `ttl` is zero or
/// exceeds [`DEFAULT_MAX_SIGNATURE_TTL`], or signing fails.
pub fn sign_partner_message(
    signer: &dyn Signer,
    partner_id: &str,
    msg: &PartnerMessage<'_>,
    nonce: &str,
    now: UnixMillis,
    ttl: Duration,
) -> Result<PartnerMessageSignature, PartnerSignatureError> {
    if ttl.as_secs() == 0 || ttl > DEFAULT_MAX_SIGNATURE_TTL {
        return Err(PartnerSignatureError::ExpiredOrSkewed);
    }
    let created_at = UnixMillis(now.0.saturating_sub(now.0.rem_euclid(1000)));
    let expires_at = created_at.plus(Duration::from_secs(ttl.as_secs()));
    let mut result = PartnerMessageSignature {
        partner_id: partner_id.to_owned(),
        key_id: signer.key_id().clone(),
        created_at,
        expires_at,
        nonce: nonce.to_owned(),
        body_digest: sha256(msg.body),
        signature_b64: String::new(),
    };
    result.signature_b64 = b64_encode(&signer.sign(result.signing_input(msg)?.as_bytes())?);
    Ok(result)
}

/// Verifier for inbound partner-route messages with explicit clock checks and
/// bounded per-partner + global replay protection (`RMP-055`, `F104-6`).
#[derive(Debug, Clone)]
pub struct PartnerMessageVerifier {
    max_ttl: Duration,
    freshness: FreshnessPolicy,
    replay_capacity: usize,
    max_per_partner: usize,
    replay_expiry: BTreeSet<(UnixMillis, Sha256Digest)>,
    replay_seen: BTreeMap<Sha256Digest, (UnixMillis, String)>,
    partner_counts: BTreeMap<String, usize>,
}

impl Default for PartnerMessageVerifier {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_SIGNATURE_TTL,
            DEFAULT_MAX_CLOCK_SKEW,
            DEFAULT_REPLAY_CACHE_CAPACITY,
        )
    }
}

impl PartnerMessageVerifier {
    /// Creates a verifier with explicit TTL, clock-skew and replay-cache limits.
    ///
    /// Like `max_ttl`, which is capped at [`DEFAULT_MAX_SIGNATURE_TTL`],
    /// `max_clock_skew` is capped at [`FreshnessPolicy::MAX_SKEW_AHEAD`], so
    /// no configuration can accept a message created hours in the future.
    /// Expiry gets no leeway.
    ///
    /// By default, when `replay_capacity >= 4`, any single partner is capped at
    /// `replay_capacity / 2` live replay entries so no single partner can
    /// saturate the shared cache and starve other partners (`F104-6`). Call
    /// [`Self::with_max_entries_per_partner`] to configure a tighter quota.
    #[must_use]
    pub fn new(max_ttl: Duration, max_clock_skew: Duration, replay_capacity: usize) -> Self {
        let cap = replay_capacity.max(1);
        let default_per_partner = if cap >= 4 { cap / 2 } else { cap };
        Self {
            max_ttl: max_ttl.min(DEFAULT_MAX_SIGNATURE_TTL),
            // Within the cap the policy always builds; were the cap ever
            // lowered below a clamped value, the one-second default is
            // stricter and the verifier fails closed.
            freshness: FreshnessPolicy::new(
                max_clock_skew.min(FreshnessPolicy::MAX_SKEW_AHEAD),
                Duration::ZERO,
            )
            .unwrap_or(FreshnessPolicy::DEFAULT),
            replay_capacity: cap,
            max_per_partner: default_per_partner,
            replay_expiry: BTreeSet::new(),
            replay_seen: BTreeMap::new(),
            partner_counts: BTreeMap::new(),
        }
    }

    /// Sets an explicit maximum number of live replay-cache entries any single
    /// `partner_id` may hold concurrently (`F104-6`), clamped to
    /// `1..=self.replay_capacity`.
    #[must_use]
    pub fn with_max_entries_per_partner(mut self, max_per_partner: usize) -> Self {
        self.max_per_partner = max_per_partner.max(1).min(self.replay_capacity);
        self
    }

    /// The clock rule a message's `created` and `expires` are judged by.
    #[must_use]
    pub fn freshness(&self) -> FreshnessPolicy {
        self.freshness
    }

    fn decrement_partner_count(&mut self, partner_id: &str) {
        let mut remove = false;
        if let Some(count) = self.partner_counts.get_mut(partner_id) {
            *count = count.saturating_sub(1);
            remove = *count == 0;
        }
        if remove {
            self.partner_counts.remove(partner_id);
        }
    }

    /// Evicts entries whose `expires_at <= now` in earliest-expiry order from the replay cache.
    fn evict_expired(&mut self, now: UnixMillis) {
        while let Some(&(exp, digest)) = self.replay_expiry.first() {
            if exp.0 <= now.0 {
                let _ = self.replay_expiry.remove(&(exp, digest));
                let matched_partner = self
                    .replay_seen
                    .get(&digest)
                    .filter(|(seen_exp, _)| *seen_exp == exp)
                    .map(|(_, partner)| partner.clone());
                if let Some(partner) = matched_partner {
                    let _ = self.replay_seen.remove(&digest);
                    self.decrement_partner_count(&partner);
                }
            } else {
                break;
            }
        }
    }

    /// Verifies an inbound partner message (`RMP-055`).
    ///
    /// Refuses missing signatures, unknown/revoked keys, body tampering,
    /// expired or skewed timestamps, cryptographic failures, per-partner quota
    /// saturation, and replays.
    ///
    /// # Errors
    /// Returns [`PartnerSignatureError`] on any validation or verification failure.
    pub fn verify(
        &mut self,
        msg: &PartnerMessage<'_>,
        signature: Option<&PartnerMessageSignature>,
        keyring: &PartnerKeyRing,
        now: UnixMillis,
    ) -> Result<VerifiedPartnerMessage, PartnerSignatureError> {
        let Some(sig) = signature else {
            return Err(PartnerSignatureError::MissingSignature);
        };

        // 1. Validate timestamp window against explicit clock.
        if sig.expires_at.0 <= sig.created_at.0 {
            return Err(PartnerSignatureError::ExpiredOrSkewed);
        }
        let declared_ttl = sig.expires_at.since(sig.created_at);
        if declared_ttl > self.max_ttl {
            return Err(PartnerSignatureError::ExpiredOrSkewed);
        }
        if self.freshness.is_not_yet_valid(sig.created_at, now) {
            return Err(PartnerSignatureError::ExpiredOrSkewed);
        }
        if self.freshness.is_expired(sig.expires_at, now) {
            return Err(PartnerSignatureError::ExpiredOrSkewed);
        }

        // 2. Verify exact body digest before signature check.
        let actual_body_digest = sha256(msg.body);
        if actual_body_digest != sig.body_digest {
            return Err(PartnerSignatureError::BodyDigestMismatch);
        }

        // 3. Look up pinned partner public key (algorithm chosen strictly from key).
        let Some(public_key) = keyring.get(&sig.partner_id, &sig.key_id) else {
            return Err(PartnerSignatureError::UnknownPartnerKey);
        };

        // 4. Reconstruct canonical transcript and verify cryptographic signature.
        let transcript = sig.signing_input(msg)?;
        let raw_sig = b64_decode_strict(&sig.signature_b64)
            .map_err(|_| PartnerSignatureError::InvalidSignature)?;
        public_key.verify(transcript.as_bytes(), &raw_sig).map_err(
            |e: SignatureError| match e {
                SignatureError::InvalidLength
                | SignatureError::WrongAlgorithm
                | SignatureError::Invalid => PartnerSignatureError::InvalidSignature,
            },
        )?;

        // 5. Anti-replay keyed on SHA-256 of transcript (never malleable signature bytes).
        let transcript_digest = sha256(transcript.as_bytes());
        self.evict_expired(now);
        if let Some((prev_exp, _)) = self.replay_seen.get(&transcript_digest)
            && prev_exp.0 > now.0
        {
            return Err(PartnerSignatureError::ReplayDetected);
        }
        let current_for_partner = self
            .partner_counts
            .get(&sig.partner_id)
            .copied()
            .unwrap_or(0);
        if current_for_partner >= self.max_per_partner {
            return Err(PartnerSignatureError::PartnerReplayQuotaExceeded);
        }
        if self.replay_seen.len() >= self.replay_capacity {
            return Err(PartnerSignatureError::ReplayCacheFull);
        }
        if let Some((old_exp, old_partner)) = self
            .replay_seen
            .insert(transcript_digest, (sig.expires_at, sig.partner_id.clone()))
        {
            let _ = self.replay_expiry.remove(&(old_exp, transcript_digest));
            self.decrement_partner_count(&old_partner);
        }
        let count = self
            .partner_counts
            .entry(sig.partner_id.clone())
            .or_insert(0);
        *count = count.saturating_add(1);
        self.replay_expiry
            .insert((sig.expires_at, transcript_digest));

        Ok(VerifiedPartnerMessage {
            partner_id: sig.partner_id.clone(),
            key_id: sig.key_id.clone(),
            body_digest: actual_body_digest,
            transcript_digest,
        })
    }
}
