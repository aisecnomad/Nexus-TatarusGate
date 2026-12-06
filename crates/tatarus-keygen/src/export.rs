//! Key export and ceremony record serialization.

use tatarus_crypto::{PublicKey, SignatureAlgorithm, b64url_encode};

use crate::error::CeremonyError;
use crate::record::CeremonyAttestation;

/// Exports an Ed25519 public key as a JWK JSON string.
///
/// The returned JWK follows RFC 7517 and RFC 8037 (OKP key type).
///
/// # Errors
///
/// Returns [`CeremonyError::KeyGenerationFailed`] if the bytes are not a
/// valid Ed25519 public key.
pub fn public_key_to_jwk(public_key_bytes: &[u8]) -> Result<String, CeremonyError> {
    let key = PublicKey::from_bytes(SignatureAlgorithm::Ed25519, public_key_bytes)
        .map_err(|e| CeremonyError::KeyGenerationFailed(e.to_string()))?;
    Ok(key.to_jwk())
}

/// Exports an Ed25519 public key as a JWK JSON string with additional
/// metadata fields (`kid`, `use`, `alg`).
///
/// # Errors
///
/// Returns [`CeremonyError::KeyGenerationFailed`] if the bytes are not a
/// valid Ed25519 public key.
pub fn public_key_to_full_jwk(
    public_key_bytes: &[u8],
    key_id: &str,
) -> Result<String, CeremonyError> {
    let key = PublicKey::from_bytes(SignatureAlgorithm::Ed25519, public_key_bytes)
        .map_err(|e| CeremonyError::KeyGenerationFailed(e.to_string()))?;

    let x = b64url_encode(key.as_bytes());
    Ok(format!(
        r#"{{"alg":"Ed25519","crv":"Ed25519","kid":"{key_id}","kty":"OKP","use":"sig","x":"{x}"}}"#,
    ))
}

/// Serializes a ceremony attestation to JSON.
///
/// # Errors
///
/// Returns [`CeremonyError::SerializationFailed`] on serialisation failure.
pub fn attestation_to_json(attestation: &CeremonyAttestation) -> Result<String, CeremonyError> {
    serde_json::to_string_pretty(attestation)
        .map_err(|e| CeremonyError::SerializationFailed(e.to_string()))
}

/// Serializes a ceremony attestation to compact JSON (no whitespace).
///
/// # Errors
///
/// Returns [`CeremonyError::SerializationFailed`] on serialisation failure.
pub fn attestation_to_compact_json(
    attestation: &CeremonyAttestation,
) -> Result<String, CeremonyError> {
    serde_json::to_string(attestation)
        .map_err(|e| CeremonyError::SerializationFailed(e.to_string()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tatarus_core::{ManualClock, UnixMillis};
    use tatarus_crypto::{SignatureAlgorithm, Signer, SigningKey};

    use super::*;
    use crate::ceremony::Ceremony;
    use crate::participant::{CeremonyRole, Participant};

    fn run_ceremony() -> (SigningKey, CeremonyAttestation) {
        let op = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let wit = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = ManualClock::new(UnixMillis::from_secs(1_700_000_000));
        let ceremony = Ceremony::new(&clock, "test-purpose", "test-env");
        let participants = vec![
            Participant::new("op", CeremonyRole::Operator, op.key_id()),
            Participant::new("wit", CeremonyRole::Witness, wit.key_id()),
        ];
        let signers: Vec<&dyn Signer> = vec![&op, &wit];
        ceremony.execute(&participants, &signers).unwrap()
    }

    #[test]
    fn jwk_export_produces_valid_okp_key() {
        let (key, _) = run_ceremony();
        let jwk = public_key_to_jwk(key.public_key().as_bytes()).unwrap();
        assert!(jwk.contains(r#""kty":"OKP""#));
        assert!(jwk.contains(r#""crv":"Ed25519""#));
        assert!(jwk.contains(r#""x":"#));
    }

    #[test]
    fn full_jwk_includes_metadata() {
        let (key, _) = run_ceremony();
        let kid = key.public_key().key_id();
        let jwk = public_key_to_full_jwk(key.public_key().as_bytes(), kid.as_str()).unwrap();
        assert!(jwk.contains(r#""alg":"Ed25519""#));
        assert!(jwk.contains(r#""use":"sig""#));
        assert!(jwk.contains(&format!(r#""kid":"{}""#, kid.as_str())));
    }

    #[test]
    fn invalid_key_bytes_rejected() {
        assert!(public_key_to_jwk(&[0u8; 31]).is_err());
        assert!(public_key_to_jwk(&[0u8; 33]).is_err());
    }

    #[test]
    fn attestation_serialises_round_trip() {
        let (_, attestation) = run_ceremony();
        let json = attestation_to_json(&attestation).unwrap();
        let parsed: CeremonyAttestation = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.record().purpose(), attestation.record().purpose());
        assert_eq!(parsed.signatures().len(), attestation.signatures().len());
    }

    #[test]
    fn compact_json_has_no_whitespace_in_keys() {
        let (_, attestation) = run_ceremony();
        let json = attestation_to_compact_json(&attestation).unwrap();
        assert!(!json.contains("  "));
        assert!(json.contains(r#""envelope_type":"#));
    }
}
