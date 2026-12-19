//! Security decisions at the signed inventory and discovery boundaries.
//!
//! Inventory evidence authenticates facts. Only the verified Registry and
//! platform policy grant authority. Discovery starts in audit mode and may
//! emit a bounded, short-lived hold only for independently attested workloads.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

pub mod admission;
pub mod discovery;
pub mod inventory;
pub mod provenance;
pub mod review;

use tatarus_canon::{Limits, parse_as};
use tatarus_core::{KeyId, UnixMillis};
use tatarus_crypto::{PublicKey, dsse};

/// Trusted configuration maps producer-specific key IDs to public keys and roles.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningPin {
    /// Key identifier used by the producer in the DSSE envelope.
    pub key_id: KeyId,
    /// Pinned public key held in security-owned configuration.
    pub key: PublicKey,
    /// Inclusive start of the key's deployment validity window.
    pub valid_from: UnixMillis,
    /// Exclusive end of the key's deployment validity window.
    pub valid_until: UnixMillis,
}

/// Refusals shared by the two signed format consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    /// The signed bytes violate the declared format or its bounds.
    #[error("governance evidence format refused")]
    Format,
    /// The envelope could not be authenticated under the configured pin.
    #[error("governance evidence signature refused")]
    Signature,
    /// Evidence is outside the pinned tenant, scope, identity or lifetime.
    #[error("governance evidence outside its authority or lifetime")]
    Scope,
    /// The attestation does not match the subject bytes or named facts.
    #[error("governance evidence subject mismatch")]
    Subject,
}

const MAX_ENVELOPE: usize = 512 * 1024;
const MAX_PAYLOAD: usize = 256 * 1024;

fn verify_envelope(
    encoded: &[u8],
    pin: &SigningPin,
    payload_type: &str,
    now: UnixMillis,
) -> Result<dsse::VerifiedEnvelope, EvidenceError> {
    if now < pin.valid_from || now >= pin.valid_until {
        return Err(EvidenceError::Scope);
    }
    let envelope: dsse::Envelope = parse_as(encoded, &Limits::new(MAX_ENVELOPE, 12, 128))
        .map_err(|_| EvidenceError::Format)?;
    if envelope.payload_type != payload_type {
        return Err(EvidenceError::Format);
    }
    dsse::verify(
        &envelope,
        &|key_id| (key_id == &pin.key_id).then(|| pin.key.clone()),
        MAX_PAYLOAD,
    )
    .map_err(|_| EvidenceError::Signature)
}
