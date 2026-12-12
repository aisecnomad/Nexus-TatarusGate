//! Model pins: which model, which weights and which prompt template a client
//! is talking to, bound together and compared by digest.
//!
//! No model weights are in this repository. A deployment provides the
//! endpoint and the weights, and records them here as a [`ModelPin`]. Every
//! answer from an inference endpoint must echo the pin exactly; an answer that
//! echoes a different pin, or none, is refused, so a verdict from a model
//! other than the one that was measured and admitted never counts.

use serde::{Deserialize, Serialize};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;
use thiserror::Error;

/// The longest `model_id` a pin accepts, in bytes.
pub const MAX_MODEL_ID_BYTES: usize = 128;

/// The longest `model_family` a pin accepts, in bytes.
pub const MAX_MODEL_FAMILY_BYTES: usize = 64;

/// The schema name bound into [`ModelPin::pin_digest`], so a pin digest can
/// never collide with the digest of another document of the same shape.
pub const MODEL_PIN_SCHEMA: &str = "tatarus/model-pin/v1";

/// Why a set of values does not make a [`ModelPin`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PinError {
    /// A name was empty or whitespace only.
    #[error("model pin field `{0}` must not be empty")]
    Empty(&'static str),
    /// A name was longer than its bound.
    #[error("model pin field `{field}` is longer than {max} bytes")]
    TooLong {
        /// The field that was too long.
        field: &'static str,
        /// Its bound, in bytes.
        max: usize,
    },
    /// A name carried a byte outside its alphabet.
    #[error("model pin field `{0}` must be ASCII letters, digits, '_', '-', '.', ':' or '/'")]
    Charset(&'static str),
    /// The pin could not be written in canonical form. Does not happen for
    /// values that passed the other checks; kept so no path panics.
    #[error("model pin could not be encoded canonically")]
    Encode,
}

/// The wire form of a [`ModelPin`]: the four pinned fields, nothing else.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelPinWire {
    model_id: String,
    weights_digest: Sha256Digest,
    prompt_template_digest: Sha256Digest,
    model_family: String,
}

/// The document whose canonical bytes are hashed into the pin digest.
#[derive(Serialize)]
struct Digestible<'a> {
    schema: &'static str,
    model_id: &'a str,
    weights_digest: Sha256Digest,
    prompt_template_digest: Sha256Digest,
    model_family: &'a str,
}

/// A pinned inference model: its identifier, the digest of its weights, the
/// digest of the prompt template it is served with, and its model family.
///
/// A pin is built only through [`ModelPin::new`], which bounds every field,
/// and is deserialised through the same checks. Serialisation writes the four
/// fields and refuses unknown ones on the way back in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ModelPinWire", into = "ModelPinWire")]
pub struct ModelPin {
    model_id: String,
    weights_digest: Sha256Digest,
    prompt_template_digest: Sha256Digest,
    model_family: String,
    digest: Sha256Digest,
}

impl ModelPin {
    /// Builds a pin, bounding each name to its alphabet and length.
    ///
    /// # Errors
    /// Returns [`PinError`] for an empty, over-long or out-of-alphabet name.
    pub fn new(
        model_id: impl Into<String>,
        weights_digest: Sha256Digest,
        prompt_template_digest: Sha256Digest,
        model_family: impl Into<String>,
    ) -> Result<Self, PinError> {
        let model_id = model_id.into();
        let model_family = model_family.into();
        check_name("model_id", &model_id, MAX_MODEL_ID_BYTES)?;
        check_name("model_family", &model_family, MAX_MODEL_FAMILY_BYTES)?;
        let bytes = canonical_bytes_of(&Digestible {
            schema: MODEL_PIN_SCHEMA,
            model_id: &model_id,
            weights_digest,
            prompt_template_digest,
            model_family: &model_family,
        })
        .map_err(|_| PinError::Encode)?;
        let digest = sha256(&bytes);
        Ok(Self {
            model_id,
            weights_digest,
            prompt_template_digest,
            model_family,
            digest,
        })
    }

    /// The model identifier as the deployment names it.
    #[must_use]
    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    /// The SHA-256 digest of the served weights.
    #[must_use]
    pub const fn weights_digest(&self) -> Sha256Digest {
        self.weights_digest
    }

    /// The SHA-256 digest of the prompt template the model is served with.
    #[must_use]
    pub const fn prompt_template_digest(&self) -> Sha256Digest {
        self.prompt_template_digest
    }

    /// The model family, in the vocabulary
    /// [`tatarus_inspection::verify_distinct_model_family`] understands.
    #[must_use]
    pub fn model_family(&self) -> &str {
        &self.model_family
    }

    /// The SHA-256 digest of the pin's canonical JSON form under
    /// [`MODEL_PIN_SCHEMA`]. Equal pins have equal digests; any change to a
    /// field changes the digest.
    #[must_use]
    pub const fn pin_digest(&self) -> Sha256Digest {
        self.digest
    }

    /// Whether `echoed` is exactly this pin. An endpoint's answer counts only
    /// when this holds.
    #[must_use]
    pub fn is_echoed_by(&self, echoed: &Self) -> bool {
        self == echoed
    }
}

impl TryFrom<ModelPinWire> for ModelPin {
    type Error = PinError;

    fn try_from(wire: ModelPinWire) -> Result<Self, Self::Error> {
        Self::new(
            wire.model_id,
            wire.weights_digest,
            wire.prompt_template_digest,
            wire.model_family,
        )
    }
}

impl From<ModelPin> for ModelPinWire {
    fn from(pin: ModelPin) -> Self {
        Self {
            model_id: pin.model_id,
            weights_digest: pin.weights_digest,
            prompt_template_digest: pin.prompt_template_digest,
            model_family: pin.model_family,
        }
    }
}

/// Checks one name against its alphabet and bound.
fn check_name(field: &'static str, value: &str, max: usize) -> Result<(), PinError> {
    if value.trim().is_empty() {
        return Err(PinError::Empty(field));
    }
    if value.len() > max {
        return Err(PinError::TooLong { field, max });
    }
    let in_alphabet =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/');
    if !value.bytes().all(in_alphabet) {
        return Err(PinError::Charset(field));
    }
    Ok(())
}
