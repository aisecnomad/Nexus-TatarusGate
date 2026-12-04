//! File-backed revocation journals and signed decision receipts for the Phase 0 rig.

use tatarus_crypto::{SignatureAlgorithm, SigningKey, sig::KeyError};
use zeroize::Zeroizing;

pub mod local_file;
pub mod receipt;
pub mod revocation;
mod signed;

/// Import the 32-byte Ed25519 seed stored by the local CLI.
///
/// The seed is passed to the workspace provider in its RFC 8410 PKCS#8
/// encoding. The caller retains responsibility for clearing the original seed.
///
/// # Errors
/// Returns a key error if the provider refuses the encoded seed.
pub fn signing_key_from_seed(seed: &[u8; 32]) -> Result<SigningKey, KeyError> {
    const ED25519_PKCS8_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let mut document = Zeroizing::new(Vec::with_capacity(48));
    document.extend_from_slice(&ED25519_PKCS8_PREFIX);
    document.extend_from_slice(seed);
    SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, &document)
}
