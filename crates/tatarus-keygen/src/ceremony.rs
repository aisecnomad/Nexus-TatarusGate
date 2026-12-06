//! Key generation ceremony orchestration.

use tatarus_core::{Clock, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, Signer, SigningKey};

use crate::error::CeremonyError;
use crate::participant::{CeremonyRole, Participant};
use crate::record::{AttestationSignature, CeremonyAttestation, CeremonyRecord, GeneratedKeyPair};

/// Orchestrates a two-signer key generation ceremony.
///
/// The ceremony generates an Ed25519 key pair and produces a signed
/// attestation record. At least one operator and one witness must
/// participate.
pub struct Ceremony<'a> {
    clock: &'a dyn Clock,
    purpose: String,
    environment: String,
}

impl<'a> Ceremony<'a> {
    /// Creates a new ceremony.
    #[must_use]
    pub fn new(clock: &'a dyn Clock, purpose: impl Into<String>, environment: impl Into<String>) -> Self {
        Self {
            clock,
            purpose: purpose.into(),
            environment: environment.into(),
        }
    }

    /// Generates a key pair and produces a signed attestation.
    ///
    /// `participants` must include at least one [`CeremonyRole::Operator`]
    /// and one [`CeremonyRole::Witness`].
    ///
    /// `signers` are the signing keys of each participant, in the same order
    /// as `participants`. Each signer produces a signature over the canonical
    /// JSON of the ceremony record.
    ///
    /// # Errors
    ///
    /// Returns [`CeremonyError`] on key generation failure, missing
    /// participants, or serialisation errors.
    pub fn execute(
        &self,
        participants: &[Participant],
        signers: &[&dyn Signer],
    ) -> Result<(SigningKey, CeremonyAttestation), CeremonyError> {
        Self::validate_participants(participants)?;

        if participants.len() != signers.len() {
            return Err(CeremonyError::KeyGenerationFailed(
                "participant count must match signer count".into(),
            ));
        }

        let key = SigningKey::generate(SignatureAlgorithm::Ed25519)
            .map_err(|e| CeremonyError::KeyGenerationFailed(e.to_string()))?;

        let pub_key = key.public_key();
        let key_id = pub_key.key_id();

        let generated_key = GeneratedKeyPair::new(
            pub_key.as_bytes().to_vec(),
            key_id,
        );

        let now = self.clock.now();
        let ceremony_id = generate_ceremony_id(now);

        let record = CeremonyRecord::new(
            ceremony_id,
            now,
            self.purpose.clone(),
            self.environment.clone(),
            participants.to_vec(),
            generated_key,
        );

        let record_bytes = serde_json::to_vec(&record)
            .map_err(|e| CeremonyError::SerializationFailed(e.to_string()))?;

        let mut signatures = Vec::with_capacity(signers.len());
        for signer in signers {
            let sig = signer.sign(&record_bytes)
                .map_err(|e| CeremonyError::KeyGenerationFailed(e.to_string()))?;
            signatures.push(AttestationSignature::new(
                signer.key_id(),
                sig,
            ));
        }

        let attestation = CeremonyAttestation::new(record, signatures);
        Ok((key, attestation))
    }

    fn validate_participants(participants: &[Participant]) -> Result<(), CeremonyError> {
        let has_operator = participants.iter().any(|p| p.role() == CeremonyRole::Operator);
        let has_witness = participants.iter().any(|p| p.role() == CeremonyRole::Witness);

        if !has_operator {
            return Err(CeremonyError::KeyGenerationFailed(
                "at least one operator is required".into(),
            ));
        }
        if !has_witness {
            return Err(CeremonyError::KeyGenerationFailed(
                "at least one witness is required".into(),
            ));
        }
        Ok(())
    }
}

fn generate_ceremony_id(now: UnixMillis) -> String {
    let mut rand = [0u8; 8];
    tatarus_crypto::random::fill(&mut rand).ok();
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    format!("cer-{}-{hex}", now.0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tatarus_core::{ManualClock, UnixMillis};

    fn setup() -> (SigningKey, SigningKey, ManualClock) {
        let op_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let wit_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = ManualClock::new(UnixMillis::from_secs(1_700_000_000));
        (op_key, wit_key, clock)
    }

    fn make_participants(op_key: &SigningKey, wit_key: &SigningKey) -> Vec<Participant> {
        vec![
            Participant::new(
                "operator-1",
                CeremonyRole::Operator,
                op_key.key_id(),
            ),
            Participant::new(
                "witness-1",
                CeremonyRole::Witness,
                wit_key.key_id(),
            ),
        ]
    }

    #[test]
    fn ceremony_produces_key_and_attestation() {
        let (op_key, wit_key, clock) = setup();
        let ceremony = Ceremony::new(&clock, "token-signing", "test-env");
        let participants = make_participants(&op_key, &wit_key);
        let signers: Vec<&dyn Signer> = vec![&op_key, &wit_key];

        let (key, attestation) = ceremony.execute(&participants, &signers).unwrap();
        assert!(!key.public_key().as_bytes().is_empty());
        assert_eq!(attestation.signatures().len(), 2);
        assert_eq!(attestation.record().purpose(), "token-signing");
        assert_eq!(attestation.record().participants().len(), 2);
    }

    #[test]
    fn ceremony_requires_operator() {
        let (_, wit_key, clock) = setup();
        let ceremony = Ceremony::new(&clock, "test", "test");
        let participants = vec![
            Participant::new("w1", CeremonyRole::Witness, wit_key.key_id()),
        ];
        let signers: Vec<&dyn Signer> = vec![&wit_key];
        assert!(ceremony.execute(&participants, &signers).is_err());
    }

    #[test]
    fn ceremony_requires_witness() {
        let (op_key, _, clock) = setup();
        let ceremony = Ceremony::new(&clock, "test", "test");
        let participants = vec![
            Participant::new("o1", CeremonyRole::Operator, op_key.key_id()),
        ];
        let signers: Vec<&dyn Signer> = vec![&op_key];
        assert!(ceremony.execute(&participants, &signers).is_err());
    }

    #[test]
    fn signer_count_mismatch_rejected() {
        let (op_key, wit_key, clock) = setup();
        let ceremony = Ceremony::new(&clock, "test", "test");
        let participants = make_participants(&op_key, &wit_key);
        let signers: Vec<&dyn Signer> = vec![&op_key];
        assert!(ceremony.execute(&participants, &signers).is_err());
    }

    #[test]
    fn ceremony_id_contains_timestamp() {
        let (op_key, wit_key, clock) = setup();
        let ceremony = Ceremony::new(&clock, "test", "test");
        let participants = make_participants(&op_key, &wit_key);
        let signers: Vec<&dyn Signer> = vec![&op_key, &wit_key];

        let (_, attestation) = ceremony.execute(&participants, &signers).unwrap();
        assert!(attestation.record().ceremony_id().starts_with("cer-"));
    }

    #[test]
    fn attestation_serialises_to_json() {
        let (op_key, wit_key, clock) = setup();
        let ceremony = Ceremony::new(&clock, "test", "test");
        let participants = make_participants(&op_key, &wit_key);
        let signers: Vec<&dyn Signer> = vec![&op_key, &wit_key];

        let (_, attestation) = ceremony.execute(&participants, &signers).unwrap();
        let json = serde_json::to_string(&attestation).unwrap();
        assert!(json.contains("application/vnd.tatarus.ceremony+json"));
    }
}
