//! The `remote_saas_mcp` admission track (`SUP-044`, `SUP-046`, `SUP-048`,
//! `SUP-050`, `SUP-051`, `SUP-052`, `RMP-051`).
//!
//! Covers third-party-hosted MCP servers only:
//! - Identified by a pinned HTTPS origin and a pinned TLS public key (SPKI
//!   SHA-256) and/or a pinned HTTPS OAuth issuer (`SUP-046`, `SUP-048`).
//! - Holds **no** SPIFFE workload identity (`SUP-048`), and is never emitted in
//!   SPIRE registrations.
//! - Trust tier is strictly **Tier 2 or Tier 3** (`SUP-050`); Tier 0 and Tier 1
//!   grants are refused at validation and load time, and unrecorded reads fail
//!   closed to Tier 3.
//! - Every tool response is labelled [`DataZone::Zone3`] (`SUP-051`), and every
//!   delegation tree involving the server starts tainted (`SUP-052`).

use serde::{Deserialize, Serialize};
use tatarus_core::{
    BackendName, DataZone, Namespace, ResourceUri, RevocationCheck, Sha256Digest, TrustTier,
    UnixMillis,
};

use crate::backend::ToolEntry;
use crate::pin::Pin;
use crate::review::{ReviewPolicy, ReviewStatus};

/// A third-party-hosted MCP server admitted on the `remote_saas_mcp` track.
///
/// Unlike [`BackendEntry`](crate::BackendEntry), this type has **no**
/// `spiffe_id` field (`SUP-048`) and no `image_digest` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteSaasMcpEntry {
    /// Unique entry name (shares the namespace with agents, edges, and backends).
    pub name: BackendName,
    /// Tenant namespace owning this remote integration.
    pub namespace: Namespace,
    /// Pinned HTTPS origin (`https://<dns-name>[:<port>]`) with no path, query,
    /// fragment, userinfo, or IP literal (`SUP-046`).
    pub origin: String,
    /// Audience URI for tokens or egress binding; must match `origin`.
    pub resource: ResourceUri,
    /// Pinned TLS server SubjectPublicKeyInfo SHA-256 digest (`SUP-046`).
    /// At least one of `pinned_tls_spki_sha256` or `pinned_oauth_issuer` must be set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_tls_spki_sha256: Option<Sha256Digest>,
    /// Pinned HTTPS OAuth issuer URI (`SUP-046`).
    /// At least one of `pinned_tls_spki_sha256` or `pinned_oauth_issuer` must be set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_oauth_issuer: Option<ResourceUri>,
    /// Trust tier granted by reviewers; must be Tier 2 or Tier 3 (`SUP-050`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trust_tier: Option<TrustTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revocation_check: Option<RevocationCheck>,
    /// Optional `rfc8785-jcs-v2` pin of the server's instruction block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions_pin: Option<Pin>,
    /// Optional review schedule for gradual expiry (`MED-021..MED-027`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<ReviewPolicy>,
    /// Pinned tools exposed by the hosted MCP server.
    pub tools: Vec<ToolEntry>,
}

impl RemoteSaasMcpEntry {
    /// Creates a new `remote_saas_mcp` entry with no trust tier recorded (which
    /// reads as Tier 3, untrusted) and no pins yet attached.
    #[must_use]
    pub fn new(
        name: BackendName,
        namespace: Namespace,
        origin: impl Into<String>,
        resource: ResourceUri,
    ) -> Self {
        Self {
            name,
            namespace,
            origin: origin.into(),
            resource,
            pinned_tls_spki_sha256: None,
            pinned_oauth_issuer: None,
            trust_tier: None,
            revocation_check: None,
            instructions_pin: None,
            review: None,
            tools: Vec::new(),
        }
    }

    /// Records whether the hosted server checks the revocation list in order with its
    /// commit.
    #[must_use]
    pub const fn with_revocation_check(mut self, check: RevocationCheck) -> Self {
        self.revocation_check = Some(check);
        self
    }

    /// Whether the hosted server checks the revocation list in order with its commit. An
    /// entry that records nothing orders no check.
    #[must_use]
    pub fn revocation_check(&self) -> RevocationCheck {
        RevocationCheck::from_recorded(self.revocation_check)
    }

    /// Sets the pinned TLS SPKI SHA-256 digest (`SUP-046`).
    #[must_use]
    pub const fn with_pinned_tls_spki_sha256(mut self, digest: Sha256Digest) -> Self {
        self.pinned_tls_spki_sha256 = Some(digest);
        self
    }

    /// Sets the pinned HTTPS OAuth issuer (`SUP-046`).
    #[must_use]
    pub fn with_pinned_oauth_issuer(mut self, issuer: ResourceUri) -> Self {
        self.pinned_oauth_issuer = Some(issuer);
        self
    }

    /// Sets the trust tier. Validation refuses Tier 0 and Tier 1 (`SUP-050`).
    #[must_use]
    pub const fn with_trust_tier(mut self, tier: TrustTier) -> Self {
        self.trust_tier = Some(tier);
        self
    }

    /// Attaches a review schedule (`MED-021..MED-027`).
    #[must_use]
    pub fn with_review(mut self, review: ReviewPolicy) -> Self {
        self.review = Some(review);
        self
    }

    /// Returns the raw recorded trust tier, for validation checks.
    #[must_use]
    pub(crate) const fn recorded_trust_tier(&self) -> Option<TrustTier> {
        self.trust_tier
    }

    /// Effective trust tier (`SUP-050`): Tier 2 or Tier 3 only. Any unrecorded
    /// or internal (Tier 0/1) value fails closed to [`TrustTier::UNTRUSTED`]
    /// (Tier 3).
    #[must_use]
    pub fn trust_tier(&self) -> TrustTier {
        match self.trust_tier {
            Some(tier) if !tier.is_internal() => tier,
            Some(_) | None => TrustTier::UNTRUSTED,
        }
    }

    /// Effective output zone for any tool on a `remote_saas_mcp` server
    /// (`SUP-051`): always [`DataZone::Zone3`].
    #[must_use]
    pub const fn effective_output_zone(&self, _tool: &ToolEntry) -> DataZone {
        DataZone::Zone3
    }

    /// Every delegation tree involving a `remote_saas_mcp` server starts
    /// tainted (`SUP-052`).
    #[must_use]
    pub const fn starts_tainted(&self) -> bool {
        true
    }

    /// A `remote_saas_mcp` server never holds a SPIFFE workload identity (`SUP-048`).
    #[must_use]
    pub const fn has_workload_identity(&self) -> bool {
        false
    }

    /// Evaluates this entry's review status at `now` (`MED-021..MED-027`).
    ///
    /// Third-party `remote_saas_mcp` entries that omit `review` fail closed to
    /// [`ReviewStatus::Quarantined`] (`Grok-5`, `TG-AUD-101`).
    #[must_use]
    pub fn review_status(&self, now: UnixMillis) -> ReviewStatus {
        match &self.review {
            Some(policy) => policy.evaluate(self.trust_tier(), now),
            None => ReviewStatus::Quarantined,
        }
    }
}
