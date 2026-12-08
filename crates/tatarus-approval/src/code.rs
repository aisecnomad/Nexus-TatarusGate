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
use std::time::Duration;

use tatarus_core::{ActionClass, ActionClasses, Effect, Namespace, Sha256Digest, UnixMillis};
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

/// Number of milliseconds in one UTC day (`86_400_000`).
pub const MS_PER_UTC_DAY: i64 = 86_400_000;

/// Default post-midnight grace window (`24 hours`, matching [`crate::MAX_ASYNC_TTL`])
/// during which a previous-day [`EntryCodeKey`] remains valid for tickets created before midnight.
pub const DEFAULT_CROSS_MIDNIGHT_GRACE: Duration = Duration::from_secs(24 * 60 * 60);

const KEY_DERIVE_DOMAIN: &[u8] = b"tatarusgate/approval-entry-key/v1";
const ENTRY_CODE_DOMAIN: &[u8] = b"tatarusgate/approval-entry-code/v1";
const COMPARE_CODE_DOMAIN: &[u8] = b"tatarusgate/approval-compare-code/v1";

/// Computes the zero-based UTC day index (`unix_ms / 86_400_000`) for a timestamp.
#[must_use]
pub fn utc_day_for(ts: UnixMillis) -> u64 {
    u64::try_from(ts.as_millis().max(0).div_euclid(MS_PER_UTC_DAY)).unwrap_or(0)
}

/// Computes the elapsed [`Duration`] since `00:00:00.000 UTC` on `ts`'s UTC day.
#[must_use]
pub fn duration_since_utc_midnight(ts: UnixMillis) -> Duration {
    let ms = u64::try_from(ts.as_millis().max(0).rem_euclid(MS_PER_UTC_DAY)).unwrap_or(0);
    Duration::from_millis(ms)
}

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

#[derive(Debug)]
struct PreviousDayKey {
    utc_day: u64,
    key: HmacKey,
    grace_window: Duration,
}

/// Per-tenant, per-UTC-day HMAC key held only by the Token Service (`APR-066`),
/// optionally carrying a previous-day key for the UTC-midnight grace window (`AG-AUD-058`).
#[derive(Debug)]
pub struct EntryCodeKey {
    key: HmacKey,
    tenant: Option<Namespace>,
    utc_day: Option<u64>,
    previous_day: Option<PreviousDayKey>,
}

impl EntryCodeKey {
    /// Builds an unscoped entry-code key directly from a 32-byte [`Secret`].
    #[must_use]
    pub fn from_secret(secret: &Secret<32>) -> Self {
        Self {
            key: HmacKey::from_secret(secret),
            tenant: None,
            utc_day: None,
            previous_day: None,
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
        let key = derive_hmac_key(master, tenant, utc_day)?;
        Ok(Self {
            key,
            tenant: Some(tenant.clone()),
            utc_day: Some(utc_day),
            previous_day: None,
        })
    }

    /// Derives a tenant- and UTC-day-scoped [`EntryCodeKey`] for the UTC day of `at`.
    ///
    /// # Errors
    /// Returns [`ApprovalError::Crypto`] if HKDF fails.
    pub fn derive_for_timestamp(
        master: &Secret<32>,
        tenant: &Namespace,
        at: UnixMillis,
    ) -> Result<Self, ApprovalError> {
        Self::derive(master, tenant, utc_day_for(at))
    }

    /// Derives an [`EntryCodeKey`] for `utc_day` carrying `utc_day - 1` as a
    /// cross-midnight grace-window fallback (`DEFAULT_CROSS_MIDNIGHT_GRACE`, `AG-AUD-058`).
    ///
    /// # Errors
    /// Returns [`ApprovalError::Crypto`] if HKDF fails.
    pub fn derive_with_previous_day(
        master: &Secret<32>,
        tenant: &Namespace,
        utc_day: u64,
    ) -> Result<Self, ApprovalError> {
        let mut current = Self::derive(master, tenant, utc_day)?;
        if let Some(prev_day) = utc_day.checked_sub(1) {
            let prev_key = derive_hmac_key(master, tenant, prev_day)?;
            current.previous_day = Some(PreviousDayKey {
                utc_day: prev_day,
                key: prev_key,
                grace_window: DEFAULT_CROSS_MIDNIGHT_GRACE,
            });
        }
        Ok(current)
    }

    /// Derives an [`EntryCodeKey`] for `now`'s UTC day and attaches the previous-day
    /// grace key iff `duration_since_utc_midnight(now) < grace_window` (`AG-AUD-058`).
    ///
    /// # Errors
    /// Returns [`ApprovalError::Crypto`] if HKDF fails.
    pub fn derive_for_timestamp_with_grace(
        master: &Secret<32>,
        tenant: &Namespace,
        now: UnixMillis,
        grace_window: Duration,
    ) -> Result<Self, ApprovalError> {
        let utc_day = utc_day_for(now);
        let mut current = Self::derive(master, tenant, utc_day)?;
        if duration_since_utc_midnight(now) < grace_window
            && let Some(prev_day) = utc_day.checked_sub(1)
        {
            let prev_key = derive_hmac_key(master, tenant, prev_day)?;
            current.previous_day = Some(PreviousDayKey {
                utc_day: prev_day,
                key: prev_key,
                grace_window,
            });
        }
        Ok(current)
    }

    /// Attaches a previous-day [`EntryCodeKey`] for cross-midnight grace validation (`AG-AUD-058`).
    ///
    /// # Errors
    /// Returns [`ApprovalError::Invalid`] if tenants differ, if `previous` is not
    /// for `self.utc_day - 1`, or if `grace_window` is zero or exceeds [`DEFAULT_CROSS_MIDNIGHT_GRACE`].
    pub fn with_previous_day(
        mut self,
        previous: Self,
        grace_window: Duration,
    ) -> Result<Self, ApprovalError> {
        if grace_window.is_zero() || grace_window > DEFAULT_CROSS_MIDNIGHT_GRACE {
            return Err(ApprovalError::Invalid(
                "cross-midnight grace_window must be non-zero and at most 24 hours",
            ));
        }
        if let (Some(cur_tenant), Some(prev_tenant)) = (&self.tenant, &previous.tenant)
            && cur_tenant != prev_tenant
        {
            return Err(ApprovalError::Invalid(
                "previous-day EntryCodeKey belongs to a different tenant",
            ));
        }
        let prev_day = match (self.utc_day, previous.utc_day) {
            (Some(cur_day), Some(prev_day)) => {
                if prev_day.checked_add(1) != Some(cur_day) {
                    return Err(ApprovalError::Invalid(
                        "previous-day EntryCodeKey must precede current key by one UTC day",
                    ));
                }
                prev_day
            }
            (Some(cur_day), None) => cur_day
                .checked_sub(1)
                .ok_or(ApprovalError::Invalid("utc_day 0 has no previous UTC day"))?,
            (None, Some(prev_day)) => prev_day,
            (None, None) => {
                return Err(ApprovalError::Invalid(
                    "previous-day grace requires at least one UTC-day-scoped key",
                ));
            }
        };
        self.previous_day = Some(PreviousDayKey {
            utc_day: prev_day,
            key: previous.key,
            grace_window,
        });
        Ok(self)
    }

    /// Tenant scope bound at derivation time, or `None` for [`Self::from_secret`].
    #[must_use]
    pub const fn tenant(&self) -> Option<&Namespace> {
        self.tenant.as_ref()
    }

    /// UTC day index bound at derivation time, or `None` for [`Self::from_secret`].
    #[must_use]
    pub const fn utc_day(&self) -> Option<u64> {
        self.utc_day
    }

    /// Previous UTC day index attached for cross-midnight grace validation, if any.
    #[must_use]
    pub fn previous_utc_day(&self) -> Option<u64> {
        self.previous_day.as_ref().map(|prev| prev.utc_day)
    }

    /// Computes the 8-character [`EntryCode`] for request digest `h`.
    #[must_use]
    pub fn code_for(&self, h: &Sha256Digest) -> EntryCode {
        code_for_hmac(&self.key, h)
    }

    /// Computes the 8-character [`EntryCode`] for a ticket created on `ticket_created_utc_day`,
    /// selecting the attached previous-day key when `ticket_created_utc_day` matches it.
    #[must_use]
    pub fn code_for_ticket(&self, h: &Sha256Digest, ticket_created_utc_day: u64) -> EntryCode {
        if let Some(prev) = &self.previous_day
            && ticket_created_utc_day == prev.utc_day
        {
            return code_for_hmac(&prev.key, h);
        }
        self.code_for(h)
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
        if verify_hmac_normalized(&self.key, h, &normalized) {
            return true;
        }
        if let Some(prev) = &self.previous_day {
            return verify_hmac_normalized(&prev.key, h, &normalized);
        }
        false
    }

    /// Verifies `typed` against `h`, enforcing the cross-midnight grace window
    /// against `ticket_created_utc_day` and `now` (`AG-AUD-058`).
    ///
    /// The previous-day fallback key (when attached) is accepted **only** when
    /// the ticket was created on `prev.utc_day`, `now` falls on `prev.utc_day + 1`,
    /// and `duration_since_utc_midnight(now) < grace_window`.
    #[must_use]
    pub fn verify_at(
        &self,
        h: &Sha256Digest,
        typed: &str,
        ticket_created_utc_day: u64,
        now: UnixMillis,
    ) -> bool {
        let Some(normalized) = normalize_crockford(typed) else {
            return false;
        };
        if let Some(prev) = &self.previous_day
            && ticket_created_utc_day == prev.utc_day
            && utc_day_for(now) == prev.utc_day.saturating_add(1)
            && duration_since_utc_midnight(now) < prev.grace_window
            && verify_hmac_normalized(&prev.key, h, &normalized)
        {
            return true;
        }
        verify_hmac_normalized(&self.key, h, &normalized)
    }
}

fn derive_hmac_key(
    master: &Secret<32>,
    tenant: &Namespace,
    utc_day: u64,
) -> Result<HmacKey, ApprovalError> {
    let day_bytes = utc_day.to_be_bytes();
    let tenant_bytes = tenant.as_str().as_bytes();
    let mut salt = Vec::with_capacity(tenant_bytes.len().saturating_add(day_bytes.len()));
    salt.extend_from_slice(tenant_bytes);
    salt.extend_from_slice(&day_bytes);
    let info = frame_fields(&[KEY_DERIVE_DOMAIN, tenant_bytes, &day_bytes]);
    let derived = hkdf_sha256_secret::<32>(master.expose_secret(), &salt, &[&info])
        .map_err(|_| ApprovalError::Crypto)?;
    Ok(HmacKey::from_secret(&derived))
}

fn code_for_hmac(key: &HmacKey, h: &Sha256Digest) -> EntryCode {
    let tag = hmac_sha256_fields(key, &[ENTRY_CODE_DOMAIN, h.as_bytes()]);
    EntryCode(encode_top_40_bits(&tag))
}

fn verify_hmac_normalized(key: &HmacKey, h: &Sha256Digest, normalized: &[u8; CODE_CHARS]) -> bool {
    let expected = code_for_hmac(key, h);
    constant_time_eq(normalized, expected.0.as_bytes())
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
