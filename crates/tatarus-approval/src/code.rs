//! Keyed entry codes (spec: *Human approval*, "Trust measures", code entry).
//!
//! The Token Service sends the code through an independent notice channel
//! that neither the Approval Broker nor the Approval Verifier controls. The
//! signing page never shows it, so the approver must type it, and the Token
//! Service accepts an assertion only with the code for the same `H`. A lying
//! page therefore cannot get a request approved that differs from the one in
//! the notice. The code is 8 Crockford base32 characters (40 bits) of
//! HMAC-SHA-256 over `H`, under a key derived per tenant per day that only
//! the Token Service holds; exposure of one day's key voids that day's codes.

use std::fmt;

use tatarus_crypto::{KeyPurpose, KeyedHasher, MasterKey, Sha256Digest, constant_time_eq};

use crate::ApprovalError;

/// Crockford base32: no I, L, O or U, so codes survive being read aloud.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_LEN: usize = 8;
const LABEL: &[u8] = b"tatarusgate/approval-entry-code/v1";

/// An 8-character entry code.
#[derive(Clone, PartialEq, Eq)]
pub struct EntryCode(String);

impl EntryCode {
    /// The code as shown in the notice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EntryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for EntryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Codes are secrets until used; keep them out of logs.
        f.write_str("EntryCode(<redacted>)")
    }
}

/// The per-tenant, per-day entry-code key (Token Service only).
#[derive(Debug)]
pub struct EntryCodeKey {
    key: KeyedHasher,
}

impl EntryCodeKey {
    /// Derives the key for `tenant` on UTC day `day`.
    ///
    /// # Errors
    /// [`ApprovalError::Crypto`].
    pub fn derive(master: &MasterKey, tenant: &str, day: u64) -> Result<Self, ApprovalError> {
        master
            .derive(KeyPurpose::ApprovalCode, tenant, day)
            .map(|key| Self { key })
            .map_err(|_| ApprovalError::Crypto)
    }

    /// The code for `h`.
    #[must_use]
    pub fn code(&self, h: &Sha256Digest) -> EntryCode {
        let tag = self.key.tag_fields(&[LABEL, &h.0]);
        // First 40 bits of the tag, as eight 5-bit groups.
        let mut bits: u64 = 0;
        for byte in tag.iter().take(5) {
            bits = (bits << 8) | u64::from(*byte);
        }
        let code = (0..CODE_LEN)
            .rev()
            .map(|i| {
                let shift = u32::try_from(i.saturating_mul(5)).unwrap_or(0);
                let index = usize::try_from((bits >> shift) & 0x1f).unwrap_or(0);
                char::from(ALPHABET.get(index).copied().unwrap_or(b'0'))
            })
            .collect();
        EntryCode(code)
    }

    /// Checks a typed code in constant time. Input is case-insensitive,
    /// ignores spaces and hyphens, and reads O as 0 and I or L as 1.
    #[must_use]
    pub fn verify(&self, h: &Sha256Digest, typed: &str) -> bool {
        let Some(normalised) = normalise(typed) else {
            return false;
        };
        constant_time_eq(normalised.as_bytes(), self.code(h).0.as_bytes())
    }
}

fn normalise(typed: &str) -> Option<String> {
    let out: String = typed
        .chars()
        .filter(|c| *c != '-' && *c != ' ')
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect();
    let valid = out.len() == CODE_LEN && out.bytes().all(|b| ALPHABET.contains(&b));
    valid.then_some(out)
}
