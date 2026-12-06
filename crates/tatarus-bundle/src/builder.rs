//! Building signed policy bundle envelopes.
//!
//! [`BundleBuilder`] creates the canonical JSON manifest and wraps it in a
//! DSSE envelope signed by the provided signers. The builder validates the
//! Cedar text through `tatarus-policy` before signing, so a malformed
//! bundle is never signed.

use tatarus_canon::canonical_bytes_of;
use tatarus_core::Namespace;
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleSource, BundleVersion, PlatformFloor, PolicySchema, TeamPolicy,
};
use tatarus_trust::{StatementError, payload_type, sign_statement};

use crate::manifest::BundleManifest;

/// Why a bundle could not be built.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// The Cedar text failed lint or load.
    #[error("Cedar bundle refused: {0}")]
    Cedar(#[from] tatarus_policy::LoadError),
    /// The manifest could not be serialized to canonical JSON.
    #[error("canonical JSON encoding failed: {0}")]
    Canonical(#[from] tatarus_canon::EncodeError),
    /// Signing failed.
    #[error("signing failed: {0}")]
    Sign(#[from] StatementError),
}

/// Builds a signed platform floor bundle.
///
/// The Cedar text is loaded through [`PlatformFloor::load`] first, so a
/// bundle that would not load is never signed. The result is a DSSE
/// envelope ready for distribution.
///
/// # Errors
/// Returns [`BuildError`] if the Cedar text fails validation or signing
/// fails.
pub fn build_floor(
    version: BundleVersion,
    policies: &str,
    schema: &PolicySchema,
    signers: &[&dyn Signer],
) -> Result<Envelope, BuildError> {
    let source = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version,
        schema,
        policies,
    };
    let _floor = PlatformFloor::load(&source)?;
    let manifest = BundleManifest {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version,
        owner: "platform".to_owned(),
        policies: policies.to_owned(),
    };
    let canonical = canonical_bytes_of(&manifest)?;
    let envelope = sign_statement(payload_type::POLICY_BUNDLE, &canonical, signers)?;
    Ok(envelope)
}

/// Builds a signed team policy bundle.
///
/// The Cedar text is loaded through [`TeamPolicy::load`] first.
///
/// # Errors
/// Returns [`BuildError`] if the Cedar text fails validation or signing
/// fails.
pub fn build_team(
    namespace: &Namespace,
    version: BundleVersion,
    policies: &str,
    schema: &PolicySchema,
    signers: &[&dyn Signer],
) -> Result<Envelope, BuildError> {
    let source = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version,
        schema,
        policies,
    };
    let _team = TeamPolicy::load(namespace.clone(), &source)?;
    let manifest = BundleManifest {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version,
        owner: namespace.as_str().to_owned(),
        policies: policies.to_owned(),
    };
    let canonical = canonical_bytes_of(&manifest)?;
    let envelope = sign_statement(payload_type::POLICY_BUNDLE, &canonical, signers)?;
    Ok(envelope)
}
