//! Key custody ceremony tooling for Nexus TatarusGate.
//!
//! Models the two-signer key generation ceremony: generating Ed25519 key
//! pairs, recording ceremony attestations signed by multiple participants,
//! and verifying those attestations.

mod ceremony;
mod error;
pub mod export;
mod participant;
mod record;
mod share;

pub use ceremony::Ceremony;
pub use error::CeremonyError;
pub use export::{attestation_to_compact_json, attestation_to_json, public_key_to_full_jwk, public_key_to_jwk};
pub use participant::{CeremonyRole, Participant};
pub use record::{CeremonyAttestation, CeremonyRecord, GeneratedKeyPair};
pub use share::{KeyPurpose, KeyShare, SplitConfig, reconstruct_secret, split_secret};
