//! Ceremony records and attestations.

use serde::{Deserialize, Serialize};
use tatarus_core::{KeyId, UnixMillis};

use crate::participant::Participant;

/// The public portion of a generated key pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedKeyPair {
    public_key_bytes: Vec<u8>,
    key_id: KeyId,
    algorithm: String,
}

impl GeneratedKeyPair {
    /// Creates a new generated key pair record.
    pub(crate) fn new(public_key_bytes: Vec<u8>, key_id: KeyId) -> Self {
        Self {
            public_key_bytes,
            key_id,
            algorithm: "Ed25519".to_owned(),
        }
    }

    /// The raw public key bytes.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    /// The key ID (JWK thumbprint).
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// The algorithm name.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }
}

/// A signed attestation of a key ceremony.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CeremonyRecord {
    ceremony_id: String,
    generated_at: UnixMillis,
    purpose: String,
    environment: String,
    participants: Vec<Participant>,
    generated_key: GeneratedKeyPair,
}

impl CeremonyRecord {
    /// Creates a new ceremony record.
    pub(crate) fn new(
        ceremony_id: String,
        generated_at: UnixMillis,
        purpose: String,
        environment: String,
        participants: Vec<Participant>,
        generated_key: GeneratedKeyPair,
    ) -> Self {
        Self {
            ceremony_id,
            generated_at,
            purpose,
            environment,
            participants,
            generated_key,
        }
    }

    /// The unique ceremony identifier.
    #[must_use]
    pub fn ceremony_id(&self) -> &str {
        &self.ceremony_id
    }

    /// When the key was generated.
    #[must_use]
    pub fn generated_at(&self) -> UnixMillis {
        self.generated_at
    }

    /// The purpose of the generated key.
    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    /// The environment description.
    #[must_use]
    pub fn environment(&self) -> &str {
        &self.environment
    }

    /// The ceremony participants.
    #[must_use]
    pub fn participants(&self) -> &[Participant] {
        &self.participants
    }

    /// The generated key's public portion.
    #[must_use]
    pub fn generated_key(&self) -> &GeneratedKeyPair {
        &self.generated_key
    }
}

/// A single signature on a ceremony attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationSignature {
    signer_key_id: KeyId,
    signature: Vec<u8>,
}

impl AttestationSignature {
    /// Creates a new signature entry.
    pub(crate) fn new(signer_key_id: KeyId, signature: Vec<u8>) -> Self {
        Self { signer_key_id, signature }
    }

    /// The signer's key ID.
    #[must_use]
    pub fn signer_key_id(&self) -> &KeyId {
        &self.signer_key_id
    }

    /// The raw signature bytes.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// A DSSE-style envelope wrapping a ceremony record with multiple signatures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CeremonyAttestation {
    envelope_type: String,
    record: CeremonyRecord,
    signatures: Vec<AttestationSignature>,
}

impl CeremonyAttestation {
    /// Creates a new attestation.
    pub(crate) fn new(
        record: CeremonyRecord,
        signatures: Vec<AttestationSignature>,
    ) -> Self {
        Self {
            envelope_type: "application/vnd.tatarus.ceremony+json".to_owned(),
            record,
            signatures,
        }
    }

    /// The envelope type URI.
    #[must_use]
    pub fn envelope_type(&self) -> &str {
        &self.envelope_type
    }

    /// The ceremony record.
    #[must_use]
    pub fn record(&self) -> &CeremonyRecord {
        &self.record
    }

    /// The signatures on this attestation.
    #[must_use]
    pub fn signatures(&self) -> &[AttestationSignature] {
        &self.signatures
    }
}
