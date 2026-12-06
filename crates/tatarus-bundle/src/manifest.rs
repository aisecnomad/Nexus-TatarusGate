//! The signed payload of a policy bundle envelope.
//!
//! A bundle manifest is the JSON inside the DSSE envelope. It carries the
//! bundle version, annotation semantics version, the owner, and the Cedar
//! policy text. The manifest is always RFC 8785 canonical JSON, so it has
//! exactly one byte representation for signing and verification.

use serde::{Deserialize, Serialize};
use tatarus_policy::BundleVersion;

/// The signed manifest of a policy bundle.
///
/// Carried as the payload of a DSSE envelope with payload type
/// [`POLICY_BUNDLE`](tatarus_trust::payload_type::POLICY_BUNDLE).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    /// The annotation semantics version. Must equal 1 for this library.
    pub annotation_semantics: u32,
    /// The bundle's version number.
    pub version: BundleVersion,
    /// The owner namespace. `"platform"` for the platform floor, otherwise
    /// a team namespace.
    pub owner: String,
    /// The Cedar policy text.
    pub policies: String,
}

/// The signed manifest of a bundle publication record.
///
/// Carried as the payload of a DSSE envelope with payload type
/// [`BUNDLE_PUBLICATION`](tatarus_trust::payload_type::BUNDLE_PUBLICATION).
/// A publication names the bundle it publishes by its payload digest,
/// so the publication itself is a second signed statement that binds
/// the bundle to its place in the freshness timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationRecord {
    /// The SHA-256 hex digest of the bundle manifest's canonical bytes.
    pub bundle_digest: String,
    /// The bundle version being published.
    pub version: BundleVersion,
    /// The owner namespace.
    pub owner: String,
    /// Whether this publication replaces an earlier version.
    pub supersedes: Option<BundleVersion>,
}
