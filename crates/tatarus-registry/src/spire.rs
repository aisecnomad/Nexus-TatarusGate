//! SPIRE workload registration emission bound to each entry's OCI image digest
//! (`SUP-047`, `SUP-048`, `RMP-051`).
//!
//! Every approved workload-track entry (agent or backend) carries an OCI image
//! digest (`sha256:<64 hex>`), which is emitted as a SPIRE selector so SPIRE
//! only issues SVIDs to containers running the exact approved digest.
//! `remote_saas_mcp` entries have no workload identity (`SUP-048`) and are
//! never emitted as SPIRE registrations.

use serde::{Deserialize, Serialize};
use tatarus_core::{BackendName, Sha256Digest, SpiffeId};

use crate::error::EntryKind;

/// SPIRE selector prefix binding a workload registration to its OCI image digest (`SUP-047`).
pub const IMAGE_DIGEST_SELECTOR_PREFIX: &str = "k8s:pod-image-digest:";

/// A SPIRE workload registration derived from a verified Registry workload entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpireRegistration {
    /// Whether this registration is for an agent or a backend.
    pub entry_kind: EntryKind,
    /// Registry entry name.
    pub entry_name: BackendName,
    /// SPIFFE ID bound by this registration.
    pub spiffe_id: SpiffeId,
    /// Pinned OCI image SHA-256 digest (`SUP-047`).
    pub image_digest: Sha256Digest,
    /// SPIRE workload attestation selectors, guaranteed to contain the image
    /// digest selector (`k8s:pod-image-digest:sha256:<hex>`).
    pub selectors: Vec<String>,
}

impl SpireRegistration {
    /// Builds a SPIRE registration for a workload entry with an approved image digest.
    #[must_use]
    pub(crate) fn for_workload(
        entry_kind: EntryKind,
        entry_name: BackendName,
        spiffe_id: SpiffeId,
        image_digest: Sha256Digest,
    ) -> Self {
        let mut selectors = Vec::with_capacity(2);
        if let Some(ns) = spiffe_id.namespace() {
            selectors.push(format!("k8s:ns:{}", ns.as_str()));
        }
        selectors.push(format!(
            "{IMAGE_DIGEST_SELECTOR_PREFIX}{}",
            image_digest.to_prefixed()
        ));
        Self {
            entry_kind,
            entry_name,
            spiffe_id,
            image_digest,
            selectors,
        }
    }

    /// Returns the exact image-digest selector string for this registration.
    #[must_use]
    pub fn image_digest_selector(&self) -> String {
        format!(
            "{IMAGE_DIGEST_SELECTOR_PREFIX}{}",
            self.image_digest.to_prefixed()
        )
    }
}

/// Why a SPIRE registration could not be emitted for a workload entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpireRegistrationError {
    /// The workload entry does not record an OCI image digest (`SUP-047`, `RMP-051`).
    #[error("{kind} {name} lacks an OCI image digest required for SPIRE registration")]
    MissingImageDigest {
        /// Workload entry kind.
        kind: EntryKind,
        /// Workload entry name.
        name: String,
    },
    /// No workload-track entry exists for the requested SPIFFE ID (including
    /// `remote_saas_mcp` servers, which never have SPIFFE identities).
    #[error("no workload entry registered for SPIFFE ID {spiffe_id}")]
    UnknownWorkload {
        /// Requested SPIFFE ID.
        spiffe_id: String,
    },
    /// The entry's review date has elapsed so new deployments and upgrades are
    /// blocked or the entry is quarantined (`MED-023`, `MED-026`, `MED-027`).
    #[error("{kind} {name} review has lapsed; deployments and upgrades are blocked")]
    DeploymentBlockedByReview {
        /// Workload entry kind.
        kind: EntryKind,
        /// Workload entry name.
        name: String,
    },
}
