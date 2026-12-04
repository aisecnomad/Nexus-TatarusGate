//! Signing a Registry file. For tooling and tests: a node verifies, it does not sign.

use tatarus_canon::{EncodeError, canonical_bytes_of};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::{StatementError, sign_statement};

use crate::file::RegistryFile;
use crate::registry::PAYLOAD_TYPE;

/// Why a Registry file could not be signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignRegistryError {
    /// The file cannot be written as canonical JSON, for example because a number is above
    /// 2^53 - 1.
    #[error("the registry cannot be written as canonical JSON: {0}")]
    Encode(#[from] EncodeError),
    /// There is no signer, or too many, or a signer failed.
    #[error("the registry could not be signed: {0}")]
    Sign(#[from] StatementError),
}

/// Signs the canonical bytes of `file` under [`PAYLOAD_TYPE`], one signature for each of
/// `signers`.
///
/// The file is not validated: a reviewer's tool should call
/// [`validate`](crate::validate) first, and a test must be able to sign a file that the
/// loader will refuse. Two different people must sign for the loader to accept it, and
/// signing with two keys of one person does not count.
///
/// To write the envelope to disk, use
/// [`canonical_bytes_of`](tatarus_canon::canonical_bytes_of) on it: that is the form
/// [`Registry::load`](crate::Registry::load) reads.
///
/// # Errors
/// Returns [`SignRegistryError`] when the file cannot be encoded or signed.
pub fn sign_registry(
    file: &RegistryFile,
    signers: &[&dyn Signer],
) -> Result<Envelope, SignRegistryError> {
    let payload = canonical_bytes_of(file)?;
    Ok(sign_statement(PAYLOAD_TYPE, &payload, signers)?)
}
