//! Image admission evidence for pinned builders producing SLSA v0.2 statements.
//!
//! The builder key, build type, source and measured assurance level come from
//! security-owned pins. The verifier checks the presented image independently
//! against both the signed native inventory and the build statement.

use std::collections::BTreeMap;

use serde::Deserialize;
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{Namespace, Sha256Digest, SpiffeId, UnixMillis};

use crate::inventory::{PAYLOAD_TYPE, VerifiedInventory};
use crate::{EvidenceError, SigningPin, verify_envelope};

const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v0.1";
const PROVENANCE_TYPE: &str = "https://slsa.dev/provenance/v0.2";

/// Build assurance accepted by security for a pinned builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BuildLevel {
    /// Provenance exists for the build.
    One,
    /// A hosted builder signs provenance.
    Two,
    /// A hardened builder provides signed provenance.
    Three,
}

/// Security policy for one specific builder and source release.
#[derive(Clone, PartialEq, Eq)]
pub struct BuilderPin {
    /// Namespace allowed to use this builder pin.
    pub tenant: Namespace,
    /// Trusted signing key for the builder's DSSE statement.
    pub signer: SigningPin,
    /// Exact builder identifier recognized in the SLSA statement.
    pub builder_id: String,
    /// Build type this pin is qualified to interpret.
    pub build_type: String,
    /// Exact `configSource.uri` of the approved source and ref.
    pub source: String,
    /// Exact `configSource.digest.sha1` of the approved revision.
    pub revision: String,
    /// Exact URI of the source material consumed by the approved build type.
    /// The source material must carry the approved revision.
    pub source_material: String,
    /// Level assigned by policy based on the builder's assurance evidence.
    pub certified_level: BuildLevel,
}

/// Exact workload image a controller is considering serving.
pub struct Candidate<'a> {
    /// Registered workload identity for which the SPIRE selector will be rendered.
    pub identity: &'a SpiffeId,
    /// Exact name expected in the signed provenance subject.
    pub image_name: &'a str,
    /// Content digest of the image and SPIRE image selector.
    pub image_digest: Sha256Digest,
    /// Lowest build level accepted by the namespace.
    pub minimum_level: BuildLevel,
}

/// Facts a controller can use when materializing an image selector or a receipt.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedImage {
    image: Sha256Digest,
    identity: SpiffeId,
    inventory: Sha256Digest,
}

impl VerifiedImage {
    /// Render only this image digest in the workload identity registration.
    #[must_use]
    pub const fn image_digest(&self) -> Sha256Digest {
        self.image
    }

    /// Workload identity bound to that image.
    #[must_use]
    pub const fn identity(&self) -> &SpiffeId {
        &self.identity
    }

    /// Digest of the native inventory backing the identity and image pair.
    #[must_use]
    pub const fn inventory_digest(&self) -> Sha256Digest {
        self.inventory
    }
}

/// Enforces the conjunction of reviewed inventory and pinned build provenance.
///
/// # Errors
/// Refuses unsupported attestations, wrong signers, sources, builders, subjects,
/// identities or image digests, and insufficient configured build assurance.
pub fn authorize_image(
    inventory: &VerifiedInventory,
    candidate: &Candidate<'_>,
    provenance: &[u8],
    pin: &BuilderPin,
    now: UnixMillis,
) -> Result<VerifiedImage, EvidenceError> {
    if inventory.tenant() != &pin.tenant || pin.certified_level < candidate.minimum_level {
        return Err(EvidenceError::Scope);
    }
    inventory.check_workload(candidate.identity, candidate.image_digest, now)?;
    check_builder(candidate, provenance, pin, now)?;
    Ok(VerifiedImage {
        image: candidate.image_digest,
        identity: candidate.identity.clone(),
        inventory: inventory.digest(),
    })
}

pub(crate) fn check_builder(
    candidate: &Candidate<'_>,
    provenance: &[u8],
    pin: &BuilderPin,
    now: UnixMillis,
) -> Result<(), EvidenceError> {
    if candidate.identity.namespace().as_ref() != Some(&pin.tenant)
        || pin.certified_level < candidate.minimum_level
    {
        return Err(EvidenceError::Scope);
    }
    if pin.builder_id.is_empty()
        || pin.build_type.is_empty()
        || pin.source.is_empty()
        || pin.source_material.is_empty()
        || candidate.image_name.is_empty()
        || !revision_is_sha1(&pin.revision)
    {
        return Err(EvidenceError::Format);
    }
    let verified = verify_envelope(provenance, &pin.signer, PAYLOAD_TYPE, now)?;
    let statement: Statement = parse_as(
        verified.payload(),
        &Limits::new(crate::MAX_PAYLOAD, 32, 20_000),
    )
    .map_err(|_| EvidenceError::Format)?;
    if statement.statement_type != STATEMENT_TYPE || statement.predicate_type != PROVENANCE_TYPE {
        return Err(EvidenceError::Format);
    }
    let mut subjects = statement
        .subject
        .iter()
        .filter(|subject| subject.name == candidate.image_name);
    let subject = subjects.next().ok_or(EvidenceError::Subject)?;
    if subject.digest.sha256 != candidate.image_digest || subjects.next().is_some() {
        return Err(EvidenceError::Subject);
    }
    let predicate = statement.predicate;
    let source = predicate.invocation.source;
    if predicate.builder.id != pin.builder_id
        || predicate.build_type != pin.build_type
        || source.uri != pin.source
        || source.digest.sha1 != pin.revision
    {
        return Err(EvidenceError::Subject);
    }
    let mut materials = predicate
        .materials
        .iter()
        .filter(|material| material.uri.as_deref() == Some(pin.source_material.as_str()));
    let material = materials.next().ok_or(EvidenceError::Subject)?;
    if material.digest.get("sha1") != Some(&pin.revision) || materials.next().is_some() {
        return Err(EvidenceError::Subject);
    }
    Ok(())
}

fn revision_is_sha1(revision: &str) -> bool {
    revision.len() == 40
        && revision
            .bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    #[serde(rename = "_type")]
    statement_type: String,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    subject: Vec<Subject>,
    predicate: Predicate,
}

#[derive(Deserialize)]
struct Subject {
    name: String,
    digest: ImageDigest,
}

#[derive(Deserialize)]
struct ImageDigest {
    sha256: Sha256Digest,
}

#[derive(Deserialize)]
struct Predicate {
    #[serde(rename = "buildType")]
    build_type: String,
    builder: Builder,
    invocation: Invocation,
    #[serde(default)]
    materials: Vec<Material>,
}

#[derive(Deserialize)]
struct Material {
    uri: Option<String>,
    #[serde(default)]
    digest: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Builder {
    id: String,
}

#[derive(Deserialize)]
struct Invocation {
    #[serde(rename = "configSource")]
    source: Source,
}

#[derive(Deserialize)]
struct Source {
    uri: String,
    digest: SourceDigest,
}

#[derive(Deserialize)]
struct SourceDigest {
    sha1: String,
}
