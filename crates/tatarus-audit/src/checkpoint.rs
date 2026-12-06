//! Signed checkpoints over the audit ledger's Merkle tree.
//!
//! A [`Checkpoint`] is a snapshot of the tree state: its size and root hash,
//! plus a timestamp. The signer is the node's audit key (an Ed25519 key
//! certified by the deployment's trust roots). A [`VerifiedCheckpoint`] is
//! produced only by verifying a checkpoint's DSSE envelope, so code that holds
//! one has proof that a known key signed this exact tree state.

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::{self, DsseError, Envelope};

/// The DSSE payload type for checkpoints.
const PAYLOAD_TYPE: &str = "application/vnd.tatarusgate.checkpoint.v1+json";

/// The largest checkpoint payload a verifier reads, in bytes. A checkpoint is
/// a small fixed-shape JSON document, so 4 KiB is generous.
const MAX_CHECKPOINT_BYTES: usize = 4096;

/// Why a checkpoint could not be signed or verified.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckpointError {
    /// The canonical JSON payload could not be produced.
    #[error("checkpoint serialization failed: {0}")]
    Serialize(String),
    /// The DSSE envelope could not be signed or did not verify.
    #[error(transparent)]
    Dsse(#[from] DsseError),
    /// The envelope's payload type is not the checkpoint type.
    #[error("the envelope has another payload type than expected")]
    PayloadType,
    /// The checkpoint payload could not be parsed.
    #[error("checkpoint deserialization failed: {0}")]
    Deserialize(String),
}

/// A snapshot of the Merkle tree state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// The number of leaves in the tree at the time of the checkpoint.
    pub tree_size: u64,
    /// The root hash of the tree at `tree_size`.
    pub root_hash: Sha256Digest,
    /// When the checkpoint was created (milliseconds since the Unix epoch).
    pub timestamp: UnixMillis,
}

impl Checkpoint {
    /// Signs this checkpoint as a DSSE envelope.
    ///
    /// The payload is the checkpoint serialized as JSON (the canonical form
    /// is used so that the bytes are deterministic). The signer is typically
    /// the node's audit key.
    ///
    /// # Errors
    /// Returns [`CheckpointError`] when serialization or signing fails.
    pub fn sign(&self, signer: &dyn Signer) -> Result<Envelope, CheckpointError> {
        let payload =
            serde_json::to_vec(self).map_err(|e| CheckpointError::Serialize(e.to_string()))?;
        Ok(dsse::sign(PAYLOAD_TYPE, &payload, &[signer])?)
    }
}

/// A checkpoint whose DSSE signature was verified.
///
/// A value of this type exists only as the result of [`VerifiedCheckpoint::verify`],
/// so code that holds one cannot have skipped the signature check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    checkpoint: Checkpoint,
}

impl VerifiedCheckpoint {
    /// Verifies a checkpoint envelope against a known public key.
    ///
    /// `resolve` maps a key identifier to the public key the caller trusts.
    /// The checkpoint's payload type must be the expected one, and at least
    /// one signature must verify.
    ///
    /// # Errors
    /// Returns [`CheckpointError`] when the payload type is wrong, when no
    /// signature verifies, or when the payload cannot be deserialized.
    pub fn verify(
        envelope: &Envelope,
        resolve: &dyn Fn(&tatarus_core::KeyId) -> Option<tatarus_crypto::PublicKey>,
    ) -> Result<Self, CheckpointError> {
        if envelope.payload_type != PAYLOAD_TYPE {
            return Err(CheckpointError::PayloadType);
        }
        let verified = dsse::verify(envelope, resolve, MAX_CHECKPOINT_BYTES)?;
        let checkpoint: Checkpoint = serde_json::from_slice(verified.payload())
            .map_err(|e| CheckpointError::Deserialize(e.to_string()))?;
        Ok(Self { checkpoint })
    }

    /// The verified tree size.
    #[must_use]
    pub fn tree_size(&self) -> u64 {
        self.checkpoint.tree_size
    }

    /// The verified root hash.
    #[must_use]
    pub fn root_hash(&self) -> &Sha256Digest {
        &self.checkpoint.root_hash
    }

    /// The verified timestamp.
    #[must_use]
    pub fn timestamp(&self) -> UnixMillis {
        self.checkpoint.timestamp
    }

    /// The inner checkpoint.
    #[must_use]
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }
}

#[cfg(test)]
mod tests {
    use tatarus_crypto::sig::{SignatureAlgorithm, SigningKey};
    use tatarus_crypto::{PublicKey, sha256};

    use super::*;

    fn test_key() -> SigningKey {
        SigningKey::generate(SignatureAlgorithm::Ed25519).expect("key generation")
    }

    fn resolver(key: &SigningKey) -> impl Fn(&tatarus_core::KeyId) -> Option<PublicKey> + use<> {
        let public = key.public_key();
        let kid = key.key_id();
        move |id: &tatarus_core::KeyId| (id == &kid).then(|| public.clone())
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let key = test_key();
        let checkpoint = Checkpoint {
            tree_size: 42,
            root_hash: sha256(b"test root"),
            timestamp: UnixMillis(1_800_000_000_000),
        };
        let envelope = checkpoint.sign(&key).expect("signing");
        let verified = VerifiedCheckpoint::verify(&envelope, &resolver(&key)).expect("verify");
        assert_eq!(verified.tree_size(), 42);
        assert_eq!(*verified.root_hash(), sha256(b"test root"));
        assert_eq!(verified.timestamp(), UnixMillis(1_800_000_000_000));
        assert_eq!(*verified.checkpoint(), checkpoint);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let signing_key = test_key();
        let other_key = test_key();
        let checkpoint = Checkpoint {
            tree_size: 1,
            root_hash: sha256(b"root"),
            timestamp: UnixMillis(0),
        };
        let envelope = checkpoint.sign(&signing_key).expect("signing");
        let result = VerifiedCheckpoint::verify(&envelope, &resolver(&other_key));
        assert!(matches!(result, Err(CheckpointError::Dsse(_))));
    }

    #[test]
    fn wrong_payload_type_is_rejected() {
        let key = test_key();
        let payload = br#"{"tree_size":1,"root_hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","timestamp":0}"#;
        let envelope =
            dsse::sign("application/vnd.wrong.type", payload, &[&key]).expect("signing");
        let result = VerifiedCheckpoint::verify(&envelope, &resolver(&key));
        assert!(matches!(result, Err(CheckpointError::PayloadType)));
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let key = test_key();
        let checkpoint = Checkpoint {
            tree_size: 10,
            root_hash: sha256(b"root"),
            timestamp: UnixMillis(1000),
        };
        let mut envelope = checkpoint.sign(&key).expect("signing");
        // Flip a byte in the payload.
        if let Some(byte) = envelope.payload.first_mut() {
            *byte ^= 0x01;
        }
        let result = VerifiedCheckpoint::verify(&envelope, &resolver(&key));
        assert!(matches!(result, Err(CheckpointError::Dsse(_))));
    }

    #[test]
    fn checkpoint_survives_json_round_trip() {
        let key = test_key();
        let checkpoint = Checkpoint {
            tree_size: 100,
            root_hash: sha256(b"big tree"),
            timestamp: UnixMillis(1_800_000_000_000),
        };
        let envelope = checkpoint.sign(&key).expect("signing");
        let json = serde_json::to_string(&envelope).expect("serialize envelope");
        let parsed: Envelope = serde_json::from_str(&json).expect("parse envelope");
        let verified = VerifiedCheckpoint::verify(&parsed, &resolver(&key)).expect("verify");
        assert_eq!(verified.tree_size(), 100);
    }

    #[test]
    fn es256_key_works_too() {
        let key = SigningKey::generate(SignatureAlgorithm::Es256).expect("key generation");
        let checkpoint = Checkpoint {
            tree_size: 5,
            root_hash: sha256(b"es256"),
            timestamp: UnixMillis(500),
        };
        let envelope = checkpoint.sign(&key).expect("signing");
        let verified = VerifiedCheckpoint::verify(&envelope, &resolver(&key)).expect("verify");
        assert_eq!(verified.tree_size(), 5);
    }
}
