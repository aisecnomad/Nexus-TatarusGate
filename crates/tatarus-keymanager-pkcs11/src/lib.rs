//! PKCS#11 [`KeyManager`] for Nexus TatarusGate.
//!
//! Root signing keys and derivation masters are generated on the token and
//! marked sensitive and non-extractable. [`Pkcs11KeyManager::open`] refuses a
//! key unless the token also reports that it was generated there
//! (`CKA_LOCAL`), was never extractable or readable (`CKA_NEVER_EXTRACTABLE`,
//! `CKA_ALWAYS_SENSITIVE`) and needs a logged-in session (`CKA_PRIVATE`), so
//! an imported key or one that was once exportable is never reported as held
//! by the token. The adapter never asks the token for private material.
//! Opening a manager signs a test message with each root and caches the
//! corresponding verified public key. For application requests, the same
//! [`AccessPolicy`] as the software store checks the caller's SPIFFE ID
//! before any signing or derivation operation.
//!
//! Custody is [`KeyCustody::Hardware`] only when the slot reports
//! `CKF_HW_SLOT`. SoftHSM and other software tokens report
//! [`KeyCustody::Evaluation`], so high-impact calls stay refused. A missing
//! module, PIN, token or key fails closed; there is no fallback to a file key.
//!
//! [`Pkcs11WalSigner`] uses a separate, already enrolled Ed25519 pair. It
//! requires a hardware slot and hardware EdDSA signing, even in test runs.
//! [`Pkcs11CheckpointKey`] opens only the ledger checkpoint pair and
//! requires a hardware slot with hardware ECDSA signing.
//!
//! [`KeyManager`]: tatarus_crypto::KeyManager
//! [`AccessPolicy`]: tatarus_crypto::AccessPolicy
//! [`KeyCustody::Hardware`]: tatarus_core::KeyCustody::Hardware
//! [`KeyCustody::Evaluation`]: tatarus_core::KeyCustody::Evaluation

#![forbid(unsafe_code)]

mod manager;
mod pin;
mod point;
mod wal;

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_token;

pub use manager::{Pkcs11CheckpointKey, Pkcs11Config, Pkcs11Error, Pkcs11KeyManager};
pub use pin::{PinError, read_pin_file};
pub use wal::{Pkcs11WalConfig, Pkcs11WalSigner};
