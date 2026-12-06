//! Error types for HTTP message signature operations.

use tatarus_crypto::{SignError, SignatureError};

/// An error from signing or verifying an HTTP message signature.
#[derive(Debug, thiserror::Error)]
pub enum HttpSigError {
    /// A required component was not found in the message.
    #[error("missing component: {0}")]
    MissingComponent(String),

    /// The signature base could not be constructed.
    #[error("invalid signature base: {0}")]
    InvalidBase(String),

    /// The cryptographic signing operation failed.
    #[error("signing failed: {0}")]
    SignFailed(#[from] SignError),

    /// The signature did not verify.
    #[error("verification failed: {0}")]
    VerifyFailed(#[from] SignatureError),

    /// The signature has expired (created + expires < now).
    #[error("signature expired")]
    Expired,

    /// The signature's created timestamp is in the future.
    #[error("signature not yet valid")]
    NotYetValid,

    /// The nonce was already seen (replay).
    #[error("nonce replay detected")]
    NonceReplay,

    /// The `Signature-Input` header could not be parsed.
    #[error("malformed signature-input: {0}")]
    MalformedInput(String),

    /// The base64-encoded signature could not be decoded.
    #[error("malformed signature encoding")]
    MalformedSignature,

    /// No signature was present on the message.
    #[error("no signature present")]
    NoSignature,
}
