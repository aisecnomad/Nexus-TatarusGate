//! PKCS#11 [`KeyManager`] for Nexus TatarusGate.
//!
//! Root signing keys and derivation masters are generated on the token and
//! marked sensitive and non-extractable. The adapter never asks the token for
//! private material. Access control is the same [`AccessPolicy`] the software
//! store uses: one SPIFFE ID per key, checked before the token is touched.
//!
//! Custody is [`KeyCustody::Hardware`] only when the slot reports
//! `CKF_HW_SLOT`. SoftHSM and other software tokens report
//! [`KeyCustody::Evaluation`], so high-impact calls stay refused. A missing
//! module, PIN, token or key fails closed; there is no fallback to a file key.
//!
//! [`KeyManager`]: tatarus_crypto::KeyManager
//! [`AccessPolicy`]: tatarus_crypto::AccessPolicy
//! [`KeyCustody::Hardware`]: tatarus_core::KeyCustody::Hardware
//! [`KeyCustody::Evaluation`]: tatarus_core::KeyCustody::Evaluation

#![forbid(unsafe_code)]

mod low_s;
mod manager;
mod pin;
mod point;

pub use manager::{Pkcs11Config, Pkcs11Error, Pkcs11KeyManager};
pub use pin::{PinError, read_pin_file};
