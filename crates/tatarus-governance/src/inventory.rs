//! Native Nexus-Symbiote AgentBOM verification and compilation of inventory facts.
//!
//! A CycloneDX view can be useful for interchange. The admission input is the
//! exact, signed native file so the projection cannot hide authoritative fields.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, Value, parse_as};
use tatarus_core::{Namespace, Sha256Digest, SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::sha256;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{EvidenceError, SigningPin, verify_envelope};

/// DSSE type for the in-toto Statement used by Nexus-Symbiote.
pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const STATEMENT: &str = "https://in-toto.io/Statement/v1";
const PREDICATE: &str = "https://github.com/Hunzee-VC/Nexus-Symbiote/attestation/inventory/v1";
const NATIVE_FORMAT: &str = "nexus-symbiote-aibom";
const CONTENT_PROFILE: &str = "nexus-symbiote/inventory-content/v1";
const INVENTORY_LIMITS: Limits = Limits::new(4 * 1024 * 1024, 48, 200_000);
const MAX_SIGNING_CLOCK_SKEW: Duration = Duration::from_secs(300);

/// Namespace and attestation key assigned to one inventory producer by policy.
pub struct InventoryPin {
    /// The only namespace this configured producer may attest.
    pub tenant: Namespace,
    /// Trusted workload identity domain for the assigned namespace.
    pub trust_domain: TrustDomain,
    /// Trusted inventory signing key and lifetime.
    pub signer: SigningPin,
    /// Maximum age of a signed inventory at compilation and admission.
    pub max_age: Duration,
    /// Registry-owned source revision required for reviewed admission.
    /// An absent pin permits inventory indexing only.
    pub reviewed_revision: Option<String>,
}

/// A compiled component that can be indexed or shown to reviewers.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ComponentFact {
    /// Stable reference inside the native inventory.
    pub reference: String,
    /// Producer's type for the component.
    pub component_type: String,
}

/// Named facts backed by a verified native inventory. No policy grants are emitted.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct VerifiedInventory {
    tenant: Namespace,
    #[serde(serialize_with = "serialize_prefixed")]
    sha256: Sha256Digest,
    /// Producer-declared normalized digest, authenticated by the signature.
    content_digest: String,
    reviewed: bool,
    #[serde(skip)]
    revision_bound: bool,
    #[serde(skip)]
    valid_from: UnixMillis,
    #[serde(skip)]
    pub(crate) valid_until: UnixMillis,
    components: BTreeMap<String, ComponentFact>,
    #[serde(skip)]
    workloads: BTreeMap<SpiffeId, Sha256Digest>,
}

impl VerifiedInventory {
    /// Namespace to which the signer was bound.
    #[must_use]
    pub const fn tenant(&self) -> &Namespace {
        &self.tenant
    }

    /// SHA-256 of the exact file bytes, used to pin the native subject.
    #[must_use]
    pub const fn digest(&self) -> Sha256Digest {
        self.sha256
    }

    /// The sorted component index. Security grant requests remain in the signed source document.
    #[must_use]
    pub const fn components(&self) -> &BTreeMap<String, ComponentFact> {
        &self.components
    }

    /// Checks an image and identity pair before it can be considered for admission.
    ///
    /// # Errors
    /// Refuses an expired review, an unpinned source revision, or an image
    /// and identity pair outside this inventory and tenant.
    pub fn check_workload(
        &self,
        identity: &SpiffeId,
        image: Sha256Digest,
        now: UnixMillis,
    ) -> Result<(), EvidenceError> {
        if now < self.valid_from || now >= self.valid_until {
            return Err(EvidenceError::Scope);
        }
        if !self.reviewed
            || !self.revision_bound
            || identity.namespace().as_ref() != Some(&self.tenant)
            || self.workloads.get(identity) != Some(&image)
        {
            return Err(EvidenceError::Subject);
        }
        Ok(())
    }
}

/// Authenticates the captured in-toto format and compiles identity and image facts.
///
/// The producer names workload pairs in the component's `properties` object
/// using `tatarusgate.workload_spiffe_id` and `tatarusgate.image_digest`. A
/// static inventory without these fields can be indexed for review. It will
/// never satisfy [`VerifiedInventory::check_workload`].
///
/// # Errors
/// Refuses unsigned, altered, mis-scoped, unsupported or malformed evidence.
pub fn compile(
    native: &[u8],
    envelope: &[u8],
    expected_name: &str,
    tenant: &Namespace,
    pin: &InventoryPin,
    now: UnixMillis,
) -> Result<VerifiedInventory, EvidenceError> {
    if tenant != &pin.tenant {
        return Err(EvidenceError::Scope);
    }
    if native.len() > INVENTORY_LIMITS.max_bytes || !portable_basename(expected_name) {
        return Err(EvidenceError::Format);
    }
    let signed = verify_envelope(envelope, &pin.signer, PAYLOAD_TYPE, now)?;
    let statement: Statement = parse_as(signed.payload(), &Limits::new(32_768, 16, 256))
        .map_err(|_| EvidenceError::Format)?;
    let sha256 = sha256(native);
    let [subject] = statement.subject.as_slice() else {
        return Err(EvidenceError::Subject);
    };
    if subject.name != expected_name || subject.digest.sha256 != sha256 {
        return Err(EvidenceError::Subject);
    }
    let predicate = statement.predicate;
    if statement.statement_type != STATEMENT
        || statement.predicate_type != PREDICATE
        || predicate.version != "1"
        || !matches!(predicate.purpose.as_str(), "generated" | "reviewed")
        || predicate.subject_format != NATIVE_FORMAT
        || predicate.content_profile != CONTENT_PROFILE
    {
        return Err(EvidenceError::Format);
    }
    Sha256Digest::from_prefixed(&predicate.content_digest).map_err(|_| EvidenceError::Format)?;
    let signed_at = parse_signed_at(&predicate.signed_at)?;
    let valid_from = signed_at
        .minus(MAX_SIGNING_CLOCK_SKEW)
        .max(pin.signer.valid_from);
    let valid_until = signed_at.plus(pin.max_age).min(pin.signer.valid_until);
    if pin.max_age.is_zero()
        || signed_at < pin.signer.valid_from
        || signed_at >= pin.signer.valid_until
        || now < valid_from
        || now >= valid_until
    {
        return Err(EvidenceError::Scope);
    }
    let reviewed = predicate.purpose == "reviewed";
    let revision = predicate.source_revision.as_deref();
    if revision.is_some_and(|value| !full_revision(value))
        || pin
            .reviewed_revision
            .as_deref()
            .is_some_and(|value| !full_revision(value))
    {
        return Err(EvidenceError::Format);
    }
    let revision_bound = reviewed && pin.reviewed_revision.is_some();
    if revision_bound && pin.reviewed_revision.as_deref() != revision {
        return Err(EvidenceError::Subject);
    }
    let inventory: NativeInventory =
        parse_as(native, &INVENTORY_LIMITS).map_err(|_| EvidenceError::Format)?;
    if inventory.metadata.spec_version != "1.1.0"
        || predicate.spec_version != inventory.metadata.spec_version
    {
        return Err(EvidenceError::Format);
    }

    let mut components = BTreeMap::new();
    let mut workloads = BTreeMap::new();
    for component in inventory.components {
        if !bounded_visible_ascii(&component.bom_ref, 256)
            || !bounded_visible_ascii(&component.component_type, 64)
        {
            return Err(EvidenceError::Format);
        }
        if let Some((id, image)) = workload(&component.properties)? {
            if !matches!(component.component_type.as_str(), "agent" | "mcp-server") {
                return Err(EvidenceError::Format);
            }
            if id.namespace().as_ref() != Some(tenant)
                || id.trust_domain() != pin.trust_domain.as_str()
                || workloads.insert(id, image).is_some()
            {
                return Err(EvidenceError::Scope);
            }
        }
        let fact = ComponentFact {
            reference: component.bom_ref.clone(),
            component_type: component.component_type,
        };
        if components.insert(component.bom_ref, fact).is_some() {
            return Err(EvidenceError::Format);
        }
    }
    if inventory.dependencies.iter().any(|edge| {
        !components.contains_key(&edge.source_ref) || !components.contains_key(&edge.target_ref)
    }) {
        return Err(EvidenceError::Format);
    }
    Ok(VerifiedInventory {
        tenant: tenant.clone(),
        sha256,
        content_digest: predicate.content_digest,
        reviewed,
        revision_bound,
        valid_from,
        valid_until,
        components,
        workloads,
    })
}

fn parse_signed_at(timestamp: &str) -> Result<UnixMillis, EvidenceError> {
    let parsed = OffsetDateTime::parse(timestamp, &Rfc3339).map_err(|_| EvidenceError::Format)?;
    let millis = parsed.unix_timestamp_nanos().div_euclid(1_000_000);
    i64::try_from(millis)
        .map(UnixMillis)
        .map_err(|_| EvidenceError::Format)
}

fn full_revision(revision: &str) -> bool {
    matches!(revision.len(), 40 | 64)
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn bounded_visible_ascii(text: &str, max_bytes: usize) -> bool {
    !text.is_empty() && text.len() <= max_bytes && text.bytes().all(|byte| byte.is_ascii_graphic())
}

fn portable_basename(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 256
        && text != "."
        && text != ".."
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn workload(
    properties: &BTreeMap<String, Value>,
) -> Result<Option<(SpiffeId, Sha256Digest)>, EvidenceError> {
    match (
        properties.get("tatarusgate.workload_spiffe_id"),
        properties.get("tatarusgate.image_digest"),
    ) {
        (None, None) => Ok(None),
        (Some(Value::String(id)), Some(Value::String(image))) => {
            let id = SpiffeId::parse(id).map_err(|_| EvidenceError::Format)?;
            let image = Sha256Digest::from_prefixed(image).map_err(|_| EvidenceError::Format)?;
            Ok(Some((id, image)))
        }
        _ => Err(EvidenceError::Format),
    }
}

fn serialize_prefixed<S: serde::Serializer>(
    digest: &Sha256Digest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&digest.to_prefixed())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    #[serde(rename = "_type")]
    statement_type: String,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    subject: Vec<StatementSubject>,
    predicate: Predicate,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatementSubject {
    name: String,
    digest: SubjectDigest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubjectDigest {
    sha256: Sha256Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Predicate {
    version: String,
    purpose: String,
    signed_at: String,
    source_revision: Option<String>,
    subject_format: String,
    #[serde(default)]
    spec_version: String,
    #[serde(default)]
    content_profile: String,
    #[serde(default)]
    content_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeInventory {
    metadata: NativeMetadata,
    components: Vec<NativeComponent>,
    dependencies: Vec<NativeDependency>,
}

#[derive(Deserialize)]
struct NativeMetadata {
    spec_version: String,
}

#[derive(Deserialize)]
struct NativeComponent {
    bom_ref: String,
    component_type: String,
    #[serde(default)]
    properties: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct NativeDependency {
    source_ref: String,
    target_ref: String,
}
