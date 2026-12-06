//! Keyed entry codes and public compare codes (`ADR 0012`, `APR-066..APR-076`).
//!
//! Two distinct, domain-separated 8-character Crockford Base32 codes exist so
//! that compare mode can never leak information about the Token Service's
//! secret entry-code key (`APR-Q3`):
//!
//! - [`EntryCode`]: 40 bits of `HMAC-SHA-256` over `H` under a per-tenant,
//!   per-UTC-day key held exclusively by the Token Service. Sent only in the
//!   independent notice channel and **never** placed on the signing page.
//! - [`CompareCode`]: 40 bits of `SHA-256` over a domain-separated framing of
//!   `H`. Displayed on both the signing page and the notice when policy permits
//!   `CodeMode::Compare`.

use std::fmt;

use tatarus_core::{ActionClass, ActionClasses, Effect, Namespace, Sha256Digest};
use tatarus_crypto::{
    HmacKey, Secret, constant_time_eq, frame_fields, hkdf_sha256_secret, hmac_sha256_fields, sha256,
};
use tatarus_policy::{ApproverCount, CodeMode};

use crate::ApprovalError;
use crate::ticket::HoldingRule;

/// Crockford Base32 alphabet (excludes `I`, `L`, `O`, `U` to avoid visual/oral ambiguity).
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Fixed length of confirmation codes in characters (40 bits).
pub const CODE_CHARS: usize = 8;

const KEY_DERIVE_DOMAIN: &[u8] = b"tatarusgate/approval-entry-key/v1";
const ENTRY_CODE_DOMAIN: &[u8] = b"tatarusgate/approval-entry-code/v1";
const COMPARE_CODE_DOMAIN: &[u8] = b"tatarusgate/approval-compare-code/v1";

/// Secret 8-character keyed confirmation code delivered only via the independent notice.
///
/// `Debug` redacts the code so it never leaks into logs or traces, and
/// `Serialize` is intentionally omitted so it cannot be serialized onto a
/// signing page payload by mistake (`APR-067`).
#[derive(Clone, PartialEq, Eq)]
pub struct EntryCode(String);

impl EntryCode {
    /// Exposes the 8-character code string for out-of-band notice delivery.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for EntryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EntryCode(<redacted>)")
    }
}

/// Public 8-character code derived deterministically from `H` for `CodeMode::Compare`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CompareCode(String);

impl CompareCode {
    /// Computes the compare-mode code for `h`.
    #[must_use]
    pub fn for_digest(h: &Sha256Digest) -> Self {
        let framed = frame_fields(&[COMPARE_CODE_DOMAIN, h.as_bytes()]);
        let digest = sha256(&framed);
        Self(encode_top_40_bits(digest.as_bytes()))
    }

    /// Returns the 8-character Crockford Base32 representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CompareCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Per-tenant, per-UTC-day HMAC key held only by the Token Service (`APR-066`).
#[derive(Debug)]
pub struct EntryCodeKey {
    key: HmacKey,
}

impl EntryCodeKey {
    /// Builds an entry-code key directly from a 32-byte [`Secret`].
    #[must_use]
    pub fn from_secret(secret: &Secret<32>) -> Self {
        Self {
            key: HmacKey::from_secret(secret),
        }
    }

    /// Derives a tenant- and UTC-day-scoped [`EntryCodeKey`] from a master secret
    /// using HKDF-SHA-256 over length-prefixed `(tenant, utc_day)` fields.
    ///
    /// Exposure of one tenant-day key reveals nothing about any other tenant or day.
    ///
    /// # Errors
    /// Returns [`ApprovalError::Crypto`] if HKDF fails.
    pub fn derive(
        master: &Secret<32>,
        tenant: &Namespace,
        utc_day: u64,
    ) -> Result<Self, ApprovalError> {
        let day_bytes = utc_day.to_be_bytes();
        let tenant_bytes = tenant.as_str().as_bytes();
        let mut salt = Vec::with_capacity(tenant_bytes.len().saturating_add(day_bytes.len()));
        salt.extend_from_slice(tenant_bytes);
        salt.extend_from_slice(&day_bytes);
        let info = frame_fields(&[KEY_DERIVE_DOMAIN, tenant_bytes, &day_bytes]);
        let derived = hkdf_sha256_secret::<32>(master.expose_secret(), &salt, &[&info])
            .map_err(|_| ApprovalError::Crypto)?;
        Ok(Self::from_secret(&derived))
    }

    /// Computes the 8-character [`EntryCode`] for request digest `h`.
    #[must_use]
    pub fn code_for(&self, h: &Sha256Digest) -> EntryCode {
        let tag = hmac_sha256_fields(&self.key, &[ENTRY_CODE_DOMAIN, h.as_bytes()]);
        EntryCode(encode_top_40_bits(&tag))
    }

    /// Verifies an approver-typed code against `h` in constant time (`APR-068`).
    ///
    /// Normalizes human formatting (strips spaces and ASCII hyphens, maps
    /// lowercase to uppercase, and maps `O -> 0` and `I`/`L -> 1` per Crockford
    /// Base32; `U` and any non-alphabet character are rejected).
    #[must_use]
    pub fn verify(&self, h: &Sha256Digest, typed: &str) -> bool {
        let Some(normalized) = normalize_crockford(typed) else {
            return false;
        };
        let expected = self.code_for(h);
        constant_time_eq(&normalized, expected.0.as_bytes())
    }
}

/// Computes the effective [`CodeMode`] for a held call (`APR-073..APR-076`).
///
/// The platform floor unconditionally upgrades to [`CodeMode::Entry`] when:
/// 1. `classes` includes [`ActionClass::FinancialTransaction`],
/// 2. `effect` is [`Effect::Destructive`],
/// 3. any holding rule requires [`ApproverCount::Two`], or
/// 4. any holding rule requests [`CodeMode::Entry`].
#[must_use]
pub fn effective_code_mode(
    classes: &ActionClasses,
    effect: Effect,
    holds: &[HoldingRule],
) -> CodeMode {
    let floor_requires_entry = classes.contains(ActionClass::FinancialTransaction)
        || matches!(effect, Effect::Destructive)
        || holds
            .iter()
            .any(|h| h.approver_count == ApproverCount::Two || h.code_mode == CodeMode::Entry);
    if floor_requires_entry {
        CodeMode::Entry
    } else {
        CodeMode::Compare
    }
}

fn encode_top_40_bits(bytes: &[u8]) -> String {
    let mut bits: u64 = 0;
    for &b in bytes.iter().take(5) {
        bits = (bits << 8) | u64::from(b);
    }
    let mut out = String::with_capacity(CODE_CHARS);
    for idx in (0..CODE_CHARS).rev() {
        let shift = u32::try_from(idx.saturating_mul(5)).unwrap_or(0);
        let five_bits = usize::try_from((bits >> shift) & 0x1f).unwrap_or(0);
        let ch = CROCKFORD_ALPHABET.get(five_bits).copied().unwrap_or(b'0');
        out.push(char::from(ch));
    }
    out
}

fn normalize_crockford(typed: &str) -> Option<[u8; CODE_CHARS]> {
    // Bound raw input length before scanning so a megabyte string is rejected O(1).
    if typed.len() > 32 {
        return None;
    }
    let mut out = [0_u8; CODE_CHARS];
    let mut count: usize = 0;
    for ch in typed.chars() {
        if ch == '-' || ch == ' ' {
            continue;
        }
        if !ch.is_ascii() {
            return None;
        }
        let mapped = match ch.to_ascii_uppercase() {
            'O' => b'0',
            'I' | 'L' => b'1',
            other => u8::try_from(other).ok()?,
        };
        if !CROCKFORD_ALPHABET.contains(&mapped) {
            return None;
        }
        let slot = out.get_mut(count)?;
        *slot = mapped;
        count = count.saturating_add(1);
    }
    (count == CODE_CHARS).then_some(out)
}
