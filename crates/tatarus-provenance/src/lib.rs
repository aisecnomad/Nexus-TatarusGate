//! Release provenance for Nexus TatarusGate.
//!
//! This crate models SLSA-style build attestations: a signed statement that
//! a specific artifact was produced by a specific builder from specific
//! source materials. The statement is a DSSE envelope whose payload follows
//! a simplified SLSA Provenance v1 schema.
//!
//! # Design rules
//!
//! * **No I/O.** Time comes from callers. Keys come from callers.
//! * **Fail closed.** A missing or invalid attestation is treated as
//!   unverified.
//! * **Independent builders.** The model enforces that the builder identity
//!   differs from the source owner, so a single compromised key cannot
//!   forge both the source and the build.

mod attestation;
mod builder;
mod error;
mod subject;

pub use attestation::{
    BuildAttestation, BuildDefinition, ResolvedDependency, RunDetails, PREDICATE_TYPE,
};
pub use builder::{BuilderId, BuilderType};
pub use error::ProvenanceError;
pub use subject::{ArtifactSubject, DigestSet};
