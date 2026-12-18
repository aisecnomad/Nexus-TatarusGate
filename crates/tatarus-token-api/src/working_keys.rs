//! Verification of the public certificates returned by the pinned token endpoint.

use std::collections::BTreeSet;

use tatarus_core::{SpiffeId, UnixMillis};
use tatarus_crypto::SignatureAlgorithm;
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::{TrustRoots, WorkingKeyClass, verify_key_certificate};

/// Why a refreshed certificate set cannot replace the currently held set.
#[derive(Debug, thiserror::Error)]
pub enum WorkingKeysError {
    /// The endpoint returned no certificates, or more than a verifier can pin.
    #[error("working-certificate set is empty or exceeds 64 entries")]
    Size,
    /// None of the returned certificates is currently valid for this service.
    #[error("no current token-signing certificate verifies for the pinned service")]
    NoVerifiedKey,
}

/// Retains only current, root-certified token keys for the exact pinned service.
///
/// This function confers no trust on the transport or its other response fields.
/// Call it with independently loaded roots and the configured SPIFFE identity,
/// after fetching from the authenticated endpoint. Superseded expired certificates
/// may appear in its grace list; they are ignored, never installed. At least one
/// verified key is required, and duplicate keys consume no additional slots.
///
/// # Errors
/// Returns [`WorkingKeysError`] for an oversized or entirely unusable set.
pub fn verified_working_certificates(
    certificates: Vec<Envelope>,
    roots: &TrustRoots,
    service: &SpiffeId,
    now: UnixMillis,
) -> Result<Vec<Envelope>, WorkingKeysError> {
    if certificates.is_empty() || certificates.len() > 64 {
        return Err(WorkingKeysError::Size);
    }
    let mut seen = BTreeSet::new();
    let mut verified = Vec::new();
    for envelope in certificates {
        if let Ok(certificate) =
            verify_key_certificate(&envelope, roots, WorkingKeyClass::TokenSigning, now)
            && certificate.subject() == service
            && certificate.public_key().algorithm() == SignatureAlgorithm::Es256
            && seen.insert(certificate.key_id())
        {
            verified.push(envelope);
        }
    }
    if verified.is_empty() {
        return Err(WorkingKeysError::NoVerifiedKey);
    }
    Ok(verified)
}
