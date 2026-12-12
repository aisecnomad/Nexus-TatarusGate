//! Short-lived, signed evidence for the Go Registry and xDS promotion guard.

use std::time::Duration;

use serde::Serialize;
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{BackendName, Sha256Digest, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, Signer, dsse};

use crate::EvidenceError;
use crate::inventory::{InventoryPin, compile};
use crate::provenance::{BuilderPin, Candidate, check_builder};

/// Domain separation from both the Registry envelope and the underlying attestations.
pub const REVIEW_TYPE: &str = "application/vnd.tatarusgate.registry.workload-review.v1+json";

/// Resolved by the trusted publisher from one independently verified Registry
/// payload and security-owned policy. Never deserialize this from the uploader.
pub struct Binding<'a> {
    /// Digest of the complete signed Registry payload, excluding its DSSE wrapper.
    pub registry: Sha256Digest,
    /// Backend in that exact snapshot.
    pub backend: &'a BackendName,
    /// Pinned workload identity, image and minimum build level.
    pub candidate: &'a Candidate<'a>,
    /// Independent builder and source policy.
    pub builder: &'a BuilderPin,
    /// Native document name required in the in-toto subject.
    pub filename: &'a str,
    /// Independent inventory authority for the same source revision.
    pub inventory: &'a InventoryPin,
}

#[derive(Serialize)]
struct Review<'a> {
    registry: String,
    namespace: &'a str,
    backend: &'a str,
    issued_at: String,
    expires_at: String,
    result: &'static str,
}

impl Binding<'_> {
    /// Evaluate the builder even in inventory audit mode. The resulting DSSE
    /// statement is evidence only. It cannot choose the controller's rollout
    /// mode, Registry reviewers or discovery scope.
    ///
    /// # Errors
    /// Invalid policy bindings and signing failures produce no statement.
    /// Invalid submissions produce signed, payload-free negative evidence.
    pub fn review(
        &self,
        native: &[u8],
        inventory_signature: &[u8],
        provenance: &[u8],
        now: UnixMillis,
        signer: &dyn Signer,
    ) -> Result<Vec<u8>, EvidenceError> {
        if self.builder.tenant != self.inventory.tenant
            || self.candidate.identity.namespace().as_ref() != Some(&self.builder.tenant)
            || self.inventory.reviewed_revision.as_ref() != Some(&self.builder.revision)
            || signer.algorithm() != SignatureAlgorithm::Ed25519
        {
            return Err(EvidenceError::Scope);
        }
        let mut expires = now
            .plus(Duration::from_secs(60))
            .min(self.builder.signer.valid_until);
        let result = if check_builder(self.candidate, provenance, self.builder, now).is_err() {
            "builder_refused"
        } else if let Ok(verified) = compile(
            native,
            inventory_signature,
            self.filename,
            &self.builder.tenant,
            self.inventory,
            now,
        )
        .and_then(|verified| {
            verified.check_workload(self.candidate.identity, self.candidate.image_digest, now)?;
            Ok(verified)
        }) {
            expires = expires.min(verified.valid_until);
            "verified"
        } else {
            "inventory_refused"
        };
        if expires <= now {
            return Err(EvidenceError::Scope);
        }
        let payload = canonical_bytes_of(&Review {
            registry: self.registry.to_hex(),
            namespace: self.builder.tenant.as_str(),
            backend: self.backend.as_str(),
            issued_at: now.to_rfc3339(),
            expires_at: expires.to_rfc3339(),
            result,
        })
        .map_err(|_| EvidenceError::Format)?;
        let envelope =
            dsse::sign(REVIEW_TYPE, &payload, &[signer]).map_err(|_| EvidenceError::Signature)?;
        canonical_bytes_of(&envelope).map_err(|_| EvidenceError::Format)
    }
}
