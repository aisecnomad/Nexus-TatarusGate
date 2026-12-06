//! Policy Administration Point for Nexus TatarusGate.
//!
//! This crate is the bridge between signed DSSE envelopes carrying policy
//! bundles and the Cedar policy engine in [`tatarus_policy`]. It verifies
//! signatures, enforces the two-person signing rule, loads the Cedar text,
//! and assembles a [`PolicyStore`](tatarus_policy::PolicyStore).
//!
//! # Signing and verification
//!
//! Every bundle is a DSSE envelope with payload type
//! [`POLICY_BUNDLE`](tatarus_trust::payload_type::POLICY_BUNDLE). The
//! envelope must be signed by at least two distinct people holding the
//! [`PolicySigner`](tatarus_trust::Role::PolicySigner) role in the trust
//! roots. Verification uses [`verify_and_parse`](tatarus_trust::verify_and_parse),
//! which also requires the payload to be RFC 8785 canonical JSON.
//!
//! # Safe rollout
//!
//! Two mechanisms support safe policy changes:
//!
//! - **Shadow evaluation** ([`shadow`]): every request is evaluated against
//!   both the active and the candidate store. The active decision is
//!   authoritative; disagreements are recorded.
//! - **Canary rollout** ([`canary`]): a deterministic fraction of requests
//!   (by transaction hash) is evaluated against the candidate store. The
//!   fraction is advanced in steps, and can be paused or rolled back.
//!
//! # Building bundles
//!
//! [`builder`] validates Cedar text through `tatarus-policy` and wraps the
//! canonical JSON manifest in a signed DSSE envelope. A bundle that would
//! fail lint is never signed.

pub mod builder;
pub mod canary;
pub mod manifest;
pub mod proof;
pub mod shadow;
pub mod store;

#[cfg(test)]
mod tests;

pub use builder::{BuildError, build_floor, build_team};
pub use canary::{CanaryDecision, CanaryPercent, CanaryState, canary_evaluate, selects_candidate};
pub use manifest::{BundleManifest, PublicationRecord};
pub use proof::{
    ProofCase, ProofError, ProofMismatch, ProofOutcome, ProofResult, ProofVerification,
    PublishProof, generate_proof, verify_proof,
};
pub use shadow::{ShadowConfig, ShadowResult, ShadowSummary, shadow_evaluate};
pub use store::{BundleLoadError, BundleStore, VerifiedFloor, VerifiedTeam, load_floor, load_team};
