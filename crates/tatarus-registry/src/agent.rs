//! Agents and the edges that start trees for them.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::limits::delegation::{
    CALLS_PER_TREE, HOPS_CEILING, HOPS_DEFAULT, ROOTS_PER_USER_HOUR, SELF_STARTED_ROOTS_PER_HOUR,
    TAINT_WINDOW,
};
use tatarus_core::{
    AutonomyLevel, BackendName, PersonId, ResourceUri, ScopeName, Sha256Digest, SpiffeId,
    TrustTier, UnixMillis,
};

use crate::isolation::StateIsolation;
use crate::review::{ReviewPolicy, ReviewStatus};

/// The most an agent may ever hold at one backend: a typed grant of scopes.
///
/// Architecture specification, "Delegation", exchange rule 12: a scope means something
/// only at its audience, so a grant names the backend and the scopes together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// The backend the scopes are scopes of.
    pub backend: BackendName,
    /// The scopes of that backend.
    pub scopes: Vec<ScopeName>,
}

/// An agent: a workload that reasons and may call tools and other agents.
///
/// A grant that can be absent from the file is private and is read only through an
/// accessor that applies the dangerous default of `tatarus-core`, so that no caller
/// can read an unrecorded grant as if it had been recorded. The same holds for the two
/// numbers that have a ceiling or a floor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentEntry {
    /// The name of the entry. It is the `client_id` in tokens.
    pub name: BackendName,
    /// The identity pinned on the agent's connections.
    pub spiffe_id: SpiffeId,
    /// The audience of tokens sent to this agent.
    pub resource: ResourceUri,
    /// The person accountable for the agent. The owner may not approve its calls
    /// (Architecture specification, "Delegation", exchange rule 11).
    pub owner: PersonId,
    /// Optional OCI container image repository (without tag or digest) paired with
    /// [`Self::image_digest`] for SPIRE `k8s:container-image:` registration (`SUP-047`, `TG-AUD-032`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_repository: Option<crate::spire::ImageRepository>,
    /// Optional OCI container image SHA-256 digest bound into the agent's SPIRE
    /// registration (`SUP-047`, `RMP-051`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<Sha256Digest>,
    /// Optional review schedule governing gradual expiry (`MED-021..MED-027`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<ReviewPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trust_tier: Option<TrustTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    autonomy_level: Option<AutonomyLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state_isolation: Option<StateIsolation>,
    /// Whether the agent may start a root with no parent. Such an agent serves no tree
    /// that a user started (exchange rule 10).
    pub scheduled: bool,
    hop_budget: u8,
    /// How many calls one tree may make through this agent.
    pub calls_per_txn: u32,
    /// How many roots the agent may start for itself in an hour.
    pub roots_per_hour: u32,
    taint_window_secs: u64,
    /// The most the agent may ever hold, backend by backend.
    pub grants: Vec<Grant>,
    /// The agent entries this agent may delegate to.
    pub may_delegate_to: Vec<BackendName>,
}

impl AgentEntry {
    /// An entry with the platform defaults for every number and nothing recorded for
    /// the trust tier, the autonomy level and the state isolation, which therefore read
    /// as tier 3, L1 and `shared_mutable`. No grants and no delegation targets.
    #[must_use]
    pub fn new(
        name: BackendName,
        spiffe_id: SpiffeId,
        resource: ResourceUri,
        owner: PersonId,
    ) -> Self {
        Self {
            name,
            spiffe_id,
            resource,
            owner,
            image_repository: None,
            image_digest: None,
            review: None,
            trust_tier: None,
            autonomy_level: None,
            state_isolation: None,
            scheduled: false,
            hop_budget: HOPS_DEFAULT,
            calls_per_txn: CALLS_PER_TREE,
            roots_per_hour: SELF_STARTED_ROOTS_PER_HOUR,
            taint_window_secs: TAINT_WINDOW.as_secs(),
            grants: Vec::new(),
            may_delegate_to: Vec::new(),
        }
    }

    /// Records the OCI image repository bound into SPIRE registration (`SUP-047`, `TG-AUD-032`).
    #[must_use]
    pub fn with_image_repository(mut self, repository: crate::spire::ImageRepository) -> Self {
        self.image_repository = Some(repository);
        self
    }

    /// Records both the OCI image repository and digest bound into SPIRE registration (`SUP-047`, `TG-AUD-032`).
    #[must_use]
    pub fn with_image(
        mut self,
        repository: crate::spire::ImageRepository,
        digest: Sha256Digest,
    ) -> Self {
        self.image_repository = Some(repository);
        self.image_digest = Some(digest);
        self
    }

    /// Records the OCI image digest bound into SPIRE registration (`SUP-047`, `RMP-051`).
    #[must_use]
    pub const fn with_image_digest(mut self, digest: Sha256Digest) -> Self {
        self.image_digest = Some(digest);
        self
    }

    /// Records the review schedule (`MED-021..MED-027`).
    #[must_use]
    pub fn with_review(mut self, review: ReviewPolicy) -> Self {
        self.review = Some(review);
        self
    }

    /// Evaluates this agent's gradual review expiry stage at `now`.
    ///
    /// An entry that omits `review` fails closed (`Unknown means dangerous`):
    /// Trust Tier 3 (`UNTRUSTED`) entries are [`ReviewStatus::Quarantined`], and
    /// Tier 0–2 entries have new deployments/upgrades blocked
    /// ([`ReviewStatus::DeploymentsBlocked`]).
    #[must_use]
    pub fn review_status(&self, now: UnixMillis) -> ReviewStatus {
        let tier = self.trust_tier();
        match &self.review {
            Some(policy) => policy.evaluate(tier, now),
            None if tier == TrustTier::UNTRUSTED => ReviewStatus::Quarantined,
            None => ReviewStatus::DeploymentsBlocked,
        }
    }

    /// Records the trust tier.
    #[must_use]
    pub fn with_trust_tier(mut self, tier: TrustTier) -> Self {
        self.trust_tier = Some(tier);
        self
    }

    /// Records the autonomy level.
    #[must_use]
    pub fn with_autonomy_level(mut self, level: AutonomyLevel) -> Self {
        self.autonomy_level = Some(level);
        self
    }

    /// Records the state isolation.
    #[must_use]
    pub fn with_state_isolation(mut self, isolation: StateIsolation) -> Self {
        self.state_isolation = Some(isolation);
        self
    }

    /// Records the hop budget. A value above the ceiling is refused when the file is
    /// loaded.
    #[must_use]
    pub fn with_hop_budget(mut self, hops: u8) -> Self {
        self.hop_budget = hops;
        self
    }

    /// Records the taint window in seconds. A value below the platform baseline is
    /// refused when the file is loaded.
    #[must_use]
    pub fn with_taint_window_secs(mut self, secs: u64) -> Self {
        self.taint_window_secs = secs;
        self
    }

    /// The trust tier. An entry that records none is tier 3, untrusted.
    #[must_use]
    pub fn trust_tier(&self) -> TrustTier {
        TrustTier::from_recorded(self.trust_tier)
    }

    /// The autonomy level. An entry that records none is L1, which may use read-only
    /// tools only.
    #[must_use]
    pub fn autonomy_level(&self) -> AutonomyLevel {
        AutonomyLevel::from_recorded(self.autonomy_level)
    }

    /// What the workload keeps between requests. An entry that declares none is
    /// `shared_mutable`.
    #[must_use]
    pub fn state_isolation(&self) -> StateIsolation {
        StateIsolation::from_recorded(self.state_isolation)
    }

    /// How many delegations to other agents a tree may make through this agent: the
    /// recorded budget, and never more than the platform ceiling. A file that records
    /// more is refused at load, so the limit here is a second line.
    #[must_use]
    pub fn hop_budget(&self) -> u8 {
        self.hop_budget.min(HOPS_CEILING)
    }

    /// How long a taint window lasts on an instance of this workload: the recorded
    /// window, and never less than the platform baseline. An entry may lengthen the
    /// window and never shorten it (Architecture specification, "Roots and state
    /// isolation").
    #[must_use]
    pub fn taint_window(&self) -> Duration {
        Duration::from_secs(self.taint_window_secs).max(TAINT_WINDOW)
    }

    /// The hop budget as the file records it, for the load check.
    pub(crate) fn recorded_hop_budget(&self) -> u8 {
        self.hop_budget
    }

    /// The taint window as the file records it, for the load check.
    pub(crate) fn recorded_taint_window_secs(&self) -> u64 {
        self.taint_window_secs
    }
}

/// An edge: the enforcement point that starts a tree for a user's request.
///
/// An edge is not an agent. It holds no grants and it is never a callee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeEntry {
    /// The name of the entry.
    pub name: BackendName,
    /// The identity the edge's connections present.
    pub spiffe_id: SpiffeId,
    /// The identity provider whose users the edge may open roots for.
    pub issuer: String,
    /// The identity-provider client IDs the edge serves.
    pub client_ids: Vec<String>,
    /// The agent entries the edge may open a root toward.
    pub may_start: Vec<BackendName>,
    /// How many roots the edge may start in an hour for one user.
    pub roots_per_user_hour: u32,
}

impl EdgeEntry {
    /// An entry that serves no client and may start no root, with the platform's
    /// default rate.
    #[must_use]
    pub fn new(name: BackendName, spiffe_id: SpiffeId, issuer: impl Into<String>) -> Self {
        Self {
            name,
            spiffe_id,
            issuer: issuer.into(),
            client_ids: Vec::new(),
            may_start: Vec::new(),
            roots_per_user_hour: ROOTS_PER_USER_HOUR,
        }
    }
}
