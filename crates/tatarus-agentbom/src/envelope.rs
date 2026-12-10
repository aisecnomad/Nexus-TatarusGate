//! DSSE envelope parsing for in-toto attestations.
//!
//! An AgentBOM is transported as a DSSE envelope wrapping an in-toto
//! statement. The statement's predicate contains the CycloneDX 1.7
//! document. This module validates the envelope structure without
//! verifying signatures (that is the controller's job).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The expected payload type for an in-toto statement.
pub const INTOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// The in-toto statement type for CycloneDX.
pub const CYCLONEDX_PREDICATE_TYPE: &str =
    "https://cyclonedx.org/bom/v1.7";

/// A DSSE envelope carrying an in-toto statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// The payload type (must be `application/vnd.in-toto+json`).
    #[serde(rename = "payloadType")]
    payload_type: String,
    /// Base64-encoded payload (the in-toto statement JSON).
    payload: String,
    /// Signatures over the PAE-encoded payload.
    signatures: Vec<EnvelopeSignature>,
}

/// A signature in a DSSE envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeSignature {
    /// The key ID of the signer.
    #[serde(rename = "keyid", default)]
    key_id: Option<String>,
    /// Base64-encoded signature bytes.
    sig: String,
}

impl EnvelopeSignature {
    /// The key ID, if present.
    #[must_use]
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    /// The raw signature bytes (base64-encoded).
    #[must_use]
    pub fn sig(&self) -> &str {
        &self.sig
    }
}

/// Errors from envelope parsing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    /// The payload type is not in-toto.
    #[error("unexpected payload type: expected {INTOTO_PAYLOAD_TYPE}, got {0}")]
    WrongPayloadType(String),
    /// No signatures are present.
    #[error("envelope has no signatures")]
    NoSignatures,
    /// The payload is not valid base64.
    #[error("payload is not valid base64")]
    InvalidBase64,
    /// The decoded payload is not valid JSON.
    #[error("payload is not valid JSON")]
    InvalidJson,
    /// The in-toto statement is missing the predicate type.
    #[error("in-toto statement missing predicateType")]
    MissingPredicateType,
    /// The predicate type is not CycloneDX.
    #[error("unexpected predicate type: expected {CYCLONEDX_PREDICATE_TYPE}, got {0}")]
    WrongPredicateType(String),
    /// The predicate is missing.
    #[error("in-toto statement missing predicate")]
    MissingPredicate,
}

impl Envelope {
    /// Parses a DSSE envelope from JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`EnvelopeError`] when the structure is invalid.
    pub fn from_json(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        let env: Self = serde_json::from_slice(bytes)
            .map_err(|_| EnvelopeError::InvalidJson)?;
        env.validate()?;
        Ok(env)
    }

    fn validate(&self) -> Result<(), EnvelopeError> {
        if self.payload_type != INTOTO_PAYLOAD_TYPE {
            return Err(EnvelopeError::WrongPayloadType(self.payload_type.clone()));
        }
        if self.signatures.is_empty() {
            return Err(EnvelopeError::NoSignatures);
        }
        Ok(())
    }

    /// The payload type.
    #[must_use]
    pub fn payload_type(&self) -> &str {
        &self.payload_type
    }

    /// The number of signatures.
    #[must_use]
    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// Decodes the payload and extracts the CycloneDX predicate.
    ///
    /// This validates the in-toto statement structure but does NOT
    /// verify signatures — signature verification is the controller's
    /// responsibility.
    ///
    /// # Errors
    ///
    /// Returns [`EnvelopeError`] when the payload cannot be decoded or
    /// the in-toto structure is invalid.
    pub fn extract_predicate(&self) -> Result<Value, EnvelopeError> {
        use base64::Engine as _;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&self.payload)
            .map_err(|_| EnvelopeError::InvalidBase64)?;
        let statement: Value =
            serde_json::from_slice(&decoded).map_err(|_| EnvelopeError::InvalidJson)?;
        let pred_type = statement
            .get("predicateType")
            .and_then(Value::as_str)
            .ok_or(EnvelopeError::MissingPredicateType)?;
        if pred_type != CYCLONEDX_PREDICATE_TYPE {
            return Err(EnvelopeError::WrongPredicateType(pred_type.to_string()));
        }
        statement
            .get("predicate")
            .cloned()
            .ok_or(EnvelopeError::MissingPredicate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_statement(pred_type: &str) -> String {
        serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": pred_type,
            "subject": [],
            "predicate": {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "components": []
            }
        })
        .to_string()
    }

    fn encode_b64(s: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
    }

    fn valid_envelope_json() -> Vec<u8> {
        let statement = make_statement(CYCLONEDX_PREDICATE_TYPE);
        serde_json::to_vec(&serde_json::json!({
            "payloadType": INTOTO_PAYLOAD_TYPE,
            "payload": encode_b64(&statement),
            "signatures": [{"keyid": "key-1", "sig": "AAAA"}],
        }))
        .expect("json")
    }

    #[test]
    fn valid_envelope_parses() {
        let env = Envelope::from_json(&valid_envelope_json()).expect("valid");
        assert_eq!(env.payload_type(), INTOTO_PAYLOAD_TYPE);
        assert_eq!(env.signature_count(), 1);
    }

    #[test]
    fn wrong_payload_type_is_rejected() {
        let json = serde_json::to_vec(&serde_json::json!({
            "payloadType": "text/plain",
            "payload": encode_b64("{}"),
            "signatures": [{"sig": "AA"}],
        }))
        .expect("json");
        let err = Envelope::from_json(&json).unwrap_err();
        assert!(matches!(err, EnvelopeError::WrongPayloadType(_)));
    }

    #[test]
    fn no_signatures_is_rejected() {
        let json = serde_json::to_vec(&serde_json::json!({
            "payloadType": INTOTO_PAYLOAD_TYPE,
            "payload": encode_b64("{}"),
            "signatures": [],
        }))
        .expect("json");
        let err = Envelope::from_json(&json).unwrap_err();
        assert_eq!(err, EnvelopeError::NoSignatures);
    }

    #[test]
    fn extract_predicate_returns_cyclonedx() {
        let env = Envelope::from_json(&valid_envelope_json()).expect("valid");
        let predicate = env.extract_predicate().expect("predicate");
        assert_eq!(predicate["bomFormat"], "CycloneDX");
        assert_eq!(predicate["specVersion"], "1.7");
    }

    #[test]
    fn wrong_predicate_type_is_rejected() {
        let statement = make_statement("https://example.com/wrong");
        let json = serde_json::to_vec(&serde_json::json!({
            "payloadType": INTOTO_PAYLOAD_TYPE,
            "payload": encode_b64(&statement),
            "signatures": [{"sig": "AA"}],
        }))
        .expect("json");
        let env = Envelope::from_json(&json).expect("valid envelope");
        let err = env.extract_predicate().unwrap_err();
        assert!(matches!(err, EnvelopeError::WrongPredicateType(_)));
    }

    #[test]
    fn invalid_base64_is_rejected() {
        let json = serde_json::to_vec(&serde_json::json!({
            "payloadType": INTOTO_PAYLOAD_TYPE,
            "payload": "not!valid!base64!!!",
            "signatures": [{"sig": "AA"}],
        }))
        .expect("json");
        let env = Envelope::from_json(&json).expect("valid envelope");
        let err = env.extract_predicate().unwrap_err();
        assert_eq!(err, EnvelopeError::InvalidBase64);
    }

    // --- Adversarial tests ---

    #[test]
    fn empty_signatures_is_rejected() {
        let json = serde_json::to_vec(&serde_json::json!({
            "payloadType": INTOTO_PAYLOAD_TYPE,
            "payload": encode_b64("{}"),
            "signatures": [],
        }))
        .expect("json");
        let err = Envelope::from_json(&json).unwrap_err();
        assert_eq!(err, EnvelopeError::NoSignatures);
    }

    #[test]
    fn multiple_signatures_accepted() {
        let statement = make_statement(CYCLONEDX_PREDICATE_TYPE);
        let json = serde_json::to_vec(&serde_json::json!({
            "payloadType": INTOTO_PAYLOAD_TYPE,
            "payload": encode_b64(&statement),
            "signatures": [
                {"keyid": "key-1", "sig": "AAAA"},
                {"keyid": "key-2", "sig": "BBBB"},
                {"sig": "CCCC"},
            ],
        }))
        .expect("json");
        let env = Envelope::from_json(&json).expect("valid");
        assert_eq!(env.signature_count(), 3);
        let predicate = env.extract_predicate().expect("valid predicate");
        assert_eq!(predicate["bomFormat"], "CycloneDX");
    }

    #[test]
    fn missing_predicate_in_statement_is_rejected() {
        let statement = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": CYCLONEDX_PREDICATE_TYPE,
            "subject": [],
        })
        .to_string();
        let json = serde_json::to_vec(&serde_json::json!({
            "payloadType": INTOTO_PAYLOAD_TYPE,
            "payload": encode_b64(&statement),
            "signatures": [{"sig": "AA"}],
        }))
        .expect("json");
        let env = Envelope::from_json(&json).expect("valid envelope");
        let err = env.extract_predicate().unwrap_err();
        assert_eq!(err, EnvelopeError::MissingPredicate);
    }

    #[test]
    fn missing_predicate_type_is_rejected() {
        let statement = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [],
            "predicate": {},
        })
        .to_string();
        let json = serde_json::to_vec(&serde_json::json!({
            "payloadType": INTOTO_PAYLOAD_TYPE,
            "payload": encode_b64(&statement),
            "signatures": [{"sig": "AA"}],
        }))
        .expect("json");
        let env = Envelope::from_json(&json).expect("valid envelope");
        let err = env.extract_predicate().unwrap_err();
        assert_eq!(err, EnvelopeError::MissingPredicateType);
    }

    #[test]
    fn not_json_envelope_is_rejected() {
        let err = Envelope::from_json(b"this is not json").unwrap_err();
        assert_eq!(err, EnvelopeError::InvalidJson);
    }

    #[test]
    fn payload_not_json_is_rejected() {
        let json = serde_json::to_vec(&serde_json::json!({
            "payloadType": INTOTO_PAYLOAD_TYPE,
            "payload": encode_b64("not json at all"),
            "signatures": [{"sig": "AA"}],
        }))
        .expect("json");
        let env = Envelope::from_json(&json).expect("valid envelope");
        let err = env.extract_predicate().unwrap_err();
        assert_eq!(err, EnvelopeError::InvalidJson);
    }
}
