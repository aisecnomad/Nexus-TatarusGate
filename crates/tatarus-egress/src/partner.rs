//! Cryptographic message signatures on partner routes (`RMP-055`).
//!
//! Outgoing requests on a partner route are signed over a domain-separated,
//! length-framed canonical transcript covering the sender partner ID, key ID,
//! HTTP method, canonical [`PinnedOrigin`], path+query, creation and expiry
//! timestamps, replay nonce, and SHA-256 digest of the exact request body.
//!
//! Inbound partner messages are verified against pinned [`PublicKey`] material
//! (algorithm chosen strictly from the trusted key, never from untrusted
//! headers), checked against an explicit clock window, and deduplicated in a
//! bounded replay cache keyed by the SHA-256 digest of `(partner_id, nonce,
//! signing_input)`—never raw signature bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{KeyId, Sha256Digest, UnixMillis};
use tatarus_crypto::{
    PublicKey, SignError, SignatureError, Signer, b64url_decode_strict, b64url_encode,
    frame_fields, sha256,
};
use thiserror::Error;

use crate::origin::PinnedOrigin;

/// Explicit domain separator for partner-route HTTP message signatures (`RMP-055`).
pub const PARTNER_SIGNATURE_DOMAIN: &[u8] = b"tatarus.partner.message.sig.v1";

/// Default maximum validity lifetime of a signed partner message (5 minutes).
pub const DEFAULT_MAX_SIGNATURE_TTL: Duration = Duration::from_secs(300);

/// Default maximum tolerated forward clock skew (30 seconds).
pub const DEFAULT_MAX_CLOCK_SKEW: Duration = Duration::from_secs(30);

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
    /// Base64url (unpadded) 64-byte Ed25519 or ES256 fixed signature.
    pub signature_b64: String,
}

/// Canonical components of a partner-route HTTP request covered by [`PartnerMessageSignature`].
#[derive(Debug, Clone)]
pub struct PartnerMessage<'a> {
    /// HTTP method (normalized uppercase ASCII, e.g. `"POST"`).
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

/// Computes the length-framed canonical signing transcript (`RMP-055`).
fn build_signing_transcript(
    partner_id: &str,
    key_id: &KeyId,
    msg: &PartnerMessage<'_>,
    created_at: UnixMillis,
    expires_at: UnixMillis,
    nonce: &str,
    body_digest: Sha256Digest,
) -> Result<Vec<u8>, PartnerSignatureError> {
    if partner_id.is_empty()
        || partner_id.len() > 128
        || partner_id.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(PartnerSignatureError::MalformedMetadata);
    }
    if msg.method.is_empty()
        || msg.method.len() > 16
        || !msg.method.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return Err(PartnerSignatureError::MalformedMetadata);
    }
    if !msg.path_and_query.starts_with('/')
        || msg.path_and_query.len() > 4_096
        || msg.path_and_query.bytes().any(|b| b < 0x21 || b == 0x7F)
    {
        return Err(PartnerSignatureError::MalformedMetadata);
    }
    if nonce.len() < 16
        || nonce.len() > 128
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PartnerSignatureError::MalformedMetadata);
    }

    let method_upper = msg.method.to_ascii_uppercase();
    let origin_str = msg.origin.canonical_string();
    let created_be = created_at.0.to_be_bytes();
    let expires_be = expires_at.0.to_be_bytes();

    Ok(frame_fields(&[
        PARTNER_SIGNATURE_DOMAIN,
        partner_id.as_bytes(),
        key_id.as_str().as_bytes(),
        method_upper.as_bytes(),
        origin_str.as_bytes(),
        msg.path_and_query.as_bytes(),
        &created_be,
        &expires_be,
        nonce.as_bytes(),
        body_digest.as_bytes(),
    ]))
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
    if ttl.is_zero() || ttl > DEFAULT_MAX_SIGNATURE_TTL {
        return Err(PartnerSignatureError::ExpiredOrSkewed);
    }
    let expires_at = now.plus(ttl);
    let body_digest = sha256(msg.body);
    let key_id = signer.key_id().clone();
    let transcript = build_signing_transcript(
        partner_id,
        &key_id,
        msg,
        now,
        expires_at,
        nonce,
        body_digest,
    )?;
    let sig_bytes = signer.sign(&transcript)?;

    Ok(PartnerMessageSignature {
        partner_id: partner_id.to_owned(),
        key_id,
        created_at: now,
        expires_at,
        nonce: nonce.to_owned(),
        body_digest,
        signature_b64: b64url_encode(&sig_bytes),
    })
}

/// Verifier for inbound partner-route messages with explicit clock checks and
/// bounded replay protection (`RMP-055`).
#[derive(Debug, Clone)]
pub struct PartnerMessageVerifier {
    max_ttl: Duration,
    max_clock_skew: Duration,
    replay_capacity: usize,
    replay_expiry: BTreeSet<(UnixMillis, Sha256Digest)>,
    replay_seen: BTreeMap<Sha256Digest, UnixMillis>,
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
    #[must_use]
    pub fn new(max_ttl: Duration, max_clock_skew: Duration, replay_capacity: usize) -> Self {
        Self {
            max_ttl,
            max_clock_skew,
            replay_capacity: replay_capacity.max(1),
            replay_expiry: BTreeSet::new(),
            replay_seen: BTreeMap::new(),
        }
    }

    /// Evicts entries whose `expires_at <= now` in earliest-expiry order from the replay cache.
    fn evict_expired(&mut self, now: UnixMillis) {
        while let Some(&(exp, digest)) = self.replay_expiry.first() {
            if exp.0 <= now.0 {
                let _ = self.replay_expiry.remove(&(exp, digest));
                if self.replay_seen.get(&digest).copied() == Some(exp) {
                    let _ = self.replay_seen.remove(&digest);
                }
            } else {
                break;
            }
        }
    }

    /// Verifies an inbound partner message (`RMP-055`).
    ///
    /// Refuses missing signatures, unknown/revoked keys, body tampering,
    /// expired or skewed timestamps, cryptographic failures, and replays.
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
        if sig.created_at.0 > now.plus(self.max_clock_skew).0 {
            return Err(PartnerSignatureError::ExpiredOrSkewed);
        }
        if now.0 >= sig.expires_at.0 {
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
        let transcript = build_signing_transcript(
            &sig.partner_id,
            &sig.key_id,
            msg,
            sig.created_at,
            sig.expires_at,
            &sig.nonce,
            sig.body_digest,
        )?;
        let raw_sig = b64url_decode_strict(&sig.signature_b64)
            .map_err(|_| PartnerSignatureError::InvalidSignature)?;
        public_key
            .verify(&transcript, &raw_sig)
            .map_err(|e: SignatureError| match e {
                SignatureError::InvalidLength
                | SignatureError::WrongAlgorithm
                | SignatureError::Invalid => PartnerSignatureError::InvalidSignature,
            })?;

        // 5. Anti-replay keyed on SHA-256 of transcript (never malleable signature bytes).
        let transcript_digest = sha256(&transcript);
        self.evict_expired(now);
        if let Some(prev_exp) = self.replay_seen.get(&transcript_digest)
            && prev_exp.0 > now.0
        {
            return Err(PartnerSignatureError::ReplayDetected);
        }
        if self.replay_seen.len() >= self.replay_capacity {
            return Err(PartnerSignatureError::ReplayCacheFull);
        }
        if let Some(old_exp) = self.replay_seen.insert(transcript_digest, sig.expires_at) {
            let _ = self.replay_expiry.remove(&(old_exp, transcript_digest));
        }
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
