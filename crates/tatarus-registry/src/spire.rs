//! SPIRE workload registration emission bound to each entry's OCI image
//! repository and digest (`SUP-047`, `SUP-048`, `RMP-051`, `TG-AUD-032`).
//!
//! Every approved workload-track entry (agent or backend) carries a validated
//! OCI [`ImageRepository`] and an OCI image digest (`sha256:<64 hex>`), which
//! are emitted using the official SPIRE Kubernetes workload attestor selector
//! `k8s:container-image:<repository>@sha256:<hex>` so SPIRE only issues SVIDs
//! to containers running the exact approved image digest (preventing sidecar
//! SVID theft across containers in the same pod).
//! `remote_saas_mcp` entries have no workload identity (`SUP-048`) and are
//! never emitted as SPIRE registrations.

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::{BackendName, Sha256Digest, SpiffeId};

use crate::error::EntryKind;

/// Maximum byte length of a validated OCI [`ImageRepository`].
pub const MAX_IMAGE_REPOSITORY_LEN: usize = 255;

/// SPIRE selector prefix binding a workload registration to its Kubernetes ServiceAccount (`TG-AUD-069`).
pub const SERVICE_ACCOUNT_SELECTOR_PREFIX: &str = "k8s:sa:";

/// Official SPIRE `k8s` workload attestor selector prefix binding a registration
/// to the attesting container's exact OCI image reference (`SUP-047`, `TG-AUD-032`).
///
/// Format: `k8s:container-image:<repository>@sha256:<64 lowercase hex>`.
pub const CONTAINER_IMAGE_SELECTOR_PREFIX: &str = "k8s:container-image:";

/// Why an OCI container image repository string was rejected (`TG-AUD-032`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImageRepositoryError {
    /// Empty or exceeds [`MAX_IMAGE_REPOSITORY_LEN`] bytes.
    #[error("OCI image repository must be 1..={MAX_IMAGE_REPOSITORY_LEN} bytes")]
    InvalidLength,
    /// Contains whitespace, control, non-ASCII, digest (`@`), query/fragment, or tag characters.
    #[error("OCI image repository contains forbidden characters, a mutable tag, or a digest")]
    ForbiddenCharacters,
    /// Contains an empty, dot-traversal (`.` / `..`), or malformed registry/path segment.
    #[error("OCI image repository contains an invalid registry host or path segment")]
    InvalidSegment,
}

/// Validated OCI container image repository (without mutable `:tag` or `@digest`)
/// used to construct canonical digest-pinned SPIRE `k8s:container-image:` selectors
/// (`SUP-047`, `TG-AUD-032`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ImageRepository(String);

impl ImageRepository {
    /// Parses and validates an OCI image repository (e.g. `ghcr.io/org/planner`
    /// or `registry.corp.example:5000/finance/ledger`), rejecting mutable `:tag`
    /// suffixes, embedded `@digest` suffixes, traversal segments, and control/whitespace
    /// characters.
    ///
    /// # Errors
    /// Returns [`ImageRepositoryError`] if `raw` is not a valid canonical OCI
    /// image repository.
    pub fn parse(raw: &str) -> Result<Self, ImageRepositoryError> {
        if raw.is_empty() || raw.len() > MAX_IMAGE_REPOSITORY_LEN {
            return Err(ImageRepositoryError::InvalidLength);
        }
        if raw.bytes().any(|b| {
            b <= 0x20 || b >= 0x7F || matches!(b, b'@' | b'?' | b'#' | b'\\' | b'[' | b']')
        }) {
            return Err(ImageRepositoryError::ForbiddenCharacters);
        }

        let segments: Vec<&str> = raw.split('/').collect();
        if segments.is_empty() || segments.len() > 16 || segments.iter().any(|s| s.is_empty()) {
            return Err(ImageRepositoryError::InvalidSegment);
        }

        let first = *segments
            .first()
            .ok_or(ImageRepositoryError::InvalidSegment)?;
        let path_start = if segments.len() >= 2
            && (first.contains('.') || first.contains(':') || first == "localhost")
        {
            validate_registry_host(first)?;
            1
        } else {
            // Single-segment or no-registry-host repository MUST NOT carry a `:tag`.
            if first.contains(':') {
                return Err(ImageRepositoryError::ForbiddenCharacters);
            }
            0
        };

        let path_segments = segments
            .get(path_start..)
            .ok_or(ImageRepositoryError::InvalidSegment)?;
        if path_segments.is_empty() {
            return Err(ImageRepositoryError::InvalidSegment);
        }
        for seg in path_segments {
            validate_path_segment(seg)?;
        }

        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated OCI repository string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ImageRepository {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ImageRepository {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn validate_registry_host(segment: &str) -> Result<(), ImageRepositoryError> {
    let (host, port_opt) = match segment.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (segment, None),
    };
    if host.is_empty() || host.contains(':') {
        return Err(ImageRepositoryError::InvalidSegment);
    }
    if let Some(port_str) = port_opt {
        if port_str.is_empty()
            || port_str.len() > 5
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.starts_with('0')
        {
            return Err(ImageRepositoryError::InvalidSegment);
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| ImageRepositoryError::InvalidSegment)?;
        if port == 0 {
            return Err(ImageRepositoryError::InvalidSegment);
        }
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(ImageRepositoryError::InvalidSegment);
        }
    }
    Ok(())
}

fn validate_path_segment(seg: &str) -> Result<(), ImageRepositoryError> {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
        return Err(ImageRepositoryError::ForbiddenCharacters);
    }
    let bytes = seg.as_bytes();
    let first = bytes.first().copied().unwrap_or(0);
    let last = bytes.last().copied().unwrap_or(0);
    if !(first.is_ascii_lowercase() || first.is_ascii_digit())
        || !(last.is_ascii_lowercase() || last.is_ascii_digit())
    {
        return Err(ImageRepositoryError::InvalidSegment);
    }
    let mut prev_sep = false;
    let mut underscore_run: usize = 0;
    for &b in bytes {
        if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_sep = false;
            underscore_run = 0;
        } else if b == b'_' {
            underscore_run = underscore_run.saturating_add(1);
            if underscore_run > 2 || (prev_sep && underscore_run == 1) {
                return Err(ImageRepositoryError::InvalidSegment);
            }
            prev_sep = true;
        } else if b == b'.' {
            if prev_sep {
                return Err(ImageRepositoryError::InvalidSegment);
            }
            prev_sep = true;
            underscore_run = 0;
        } else if b == b'-' {
            if prev_sep && underscore_run > 0 {
                return Err(ImageRepositoryError::InvalidSegment);
            }
            prev_sep = false;
            underscore_run = 0;
        } else {
            return Err(ImageRepositoryError::InvalidSegment);
        }
    }
    Ok(())
}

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
    /// Pinned OCI image repository (`SUP-047`, `TG-AUD-032`).
    pub image_repository: ImageRepository,
    /// Pinned OCI image SHA-256 digest (`SUP-047`).
    pub image_digest: Sha256Digest,
    /// SPIRE workload attestation selectors, guaranteed to contain `k8s:ns:<ns>`,
    /// `k8s:sa:<sa>`, and `k8s:container-image:<repository>@sha256:<hex>`.
    pub selectors: Vec<String>,
}

impl SpireRegistration {
    /// Builds a SPIRE registration for a workload entry with an approved OCI image
    /// repository and digest.
    ///
    /// Fails closed if `spiffe_id` does not have the canonical Kubernetes
    /// `/ns/<namespace>/sa/<service-account>` path shape, preventing cross-ServiceAccount
    /// SVID impersonation by pods sharing a base image in the same namespace (`TG-AUD-069`).
    pub(crate) fn for_workload(
        entry_kind: EntryKind,
        entry_name: BackendName,
        spiffe_id: SpiffeId,
        image_repository: ImageRepository,
        image_digest: Sha256Digest,
    ) -> Result<Self, SpireRegistrationError> {
        let (Some(ns), Some(sa)) = (spiffe_id.namespace(), spiffe_id.service_account()) else {
            return Err(SpireRegistrationError::InvalidWorkloadSpiffePath {
                kind: entry_kind,
                name: entry_name.as_str().to_owned(),
                spiffe_id: spiffe_id.as_str().to_owned(),
            });
        };
        let selectors = vec![
            format!("k8s:ns:{}", ns.as_str()),
            format!("{SERVICE_ACCOUNT_SELECTOR_PREFIX}{sa}"),
            format!(
                "{CONTAINER_IMAGE_SELECTOR_PREFIX}{}@{}",
                image_repository.as_str(),
                image_digest.to_prefixed()
            ),
        ];
        Ok(Self {
            entry_kind,
            entry_name,
            spiffe_id,
            image_repository,
            image_digest,
            selectors,
        })
    }

    /// Returns the exact official SPIRE `k8s:container-image:<repo>@sha256:<hex>`
    /// selector string for this registration (`SUP-047`, `TG-AUD-032`).
    #[must_use]
    pub fn container_image_selector(&self) -> String {
        format!(
            "{CONTAINER_IMAGE_SELECTOR_PREFIX}{}@{}",
            self.image_repository.as_str(),
            self.image_digest.to_prefixed()
        )
    }
}

/// Why a SPIRE registration could not be emitted for a workload entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpireRegistrationError {
    /// The workload entry does not record an OCI image repository (`SUP-047`, `TG-AUD-032`).
    #[error(
        "{kind} {name} lacks an OCI image repository required for SPIRE container-image registration"
    )]
    MissingImageRepository {
        /// Workload entry kind.
        kind: EntryKind,
        /// Workload entry name.
        name: String,
    },
    /// The workload entry does not record an OCI image digest (`SUP-047`, `RMP-051`).
    #[error("{kind} {name} lacks an OCI image digest required for SPIRE registration")]
    MissingImageDigest {
        /// Workload entry kind.
        kind: EntryKind,
        /// Workload entry name.
        name: String,
    },
    /// The workload entry's SPIFFE ID does not carry `/ns/<ns>/sa/<sa>` (`TG-AUD-069`).
    #[error("{kind} {name} SPIFFE ID {spiffe_id} lacks /ns/<namespace>/sa/<service-account>")]
    InvalidWorkloadSpiffePath {
        /// Workload entry kind.
        kind: EntryKind,
        /// Workload entry name.
        name: String,
        /// Rejected SPIFFE ID.
        spiffe_id: String,
    },
    /// No workload-track entry exists for the requested SPIFFE ID (including
    /// `remote_saas_mcp` servers, which never have SPIFFE identities).
    #[error("no workload entry registered for SPIFFE ID {spiffe_id}")]
    UnknownWorkload {
        /// Requested SPIFFE ID.
        spiffe_id: String,
    },
    /// The entry's review date has elapsed (or no review schedule is recorded)
    /// so new deployments and upgrades are blocked or the entry is quarantined
    /// (`MED-023`, `MED-026`, `MED-027`).
    #[error("{kind} {name} review has lapsed; deployments and upgrades are blocked")]
    DeploymentBlockedByReview {
        /// Workload entry kind.
        kind: EntryKind,
        /// Workload entry name.
        name: String,
    },
}
