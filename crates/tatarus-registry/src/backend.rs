//! Backends (tool servers), their tools and the routes that reach them.

use serde::{Deserialize, Serialize};
use tatarus_canon::Value;
use tatarus_core::{
    ActionClass, ActionClasses, BackendName, DataZone, Effect, Namespace, PostKillExecution,
    ResourceUri, RevocationCheck, RouteId, ScopeName, SpiffeId, TaintFlags, ToolName, TrustTier,
};

use crate::pin::Pin;

/// The taint labels of a source: what reading from the tool raises on the tree.
///
/// A member that is absent reads as set. A tool whose labels are not recorded is a
/// source of both kinds, because the alternative is a tree that stays clean after
/// reading content nobody reviewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLabels {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    untrusted_content: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sensitive_data: Option<bool>,
}

impl SourceLabels {
    /// Labels that record both members.
    #[must_use]
    pub const fn new(untrusted_content: bool, sensitive_data: bool) -> Self {
        Self {
            untrusted_content: Some(untrusted_content),
            sensitive_data: Some(sensitive_data),
        }
    }

    /// The flags that reading from the tool raises. A member that is not recorded is set.
    #[must_use]
    pub const fn flags(&self) -> TaintFlags {
        TaintFlags {
            untrusted_content: match self.untrusted_content {
                Some(recorded) => recorded,
                None => true,
            },
            sensitive_data: match self.sensitive_data {
                Some(recorded) => recorded,
                None => true,
            },
        }
    }
}

/// A cumulative limit on one argument of a tool: the Token Service keeps the running
/// total and reserves against it when it mints (Architecture specification, "High-impact
/// actions", "Limits are cumulative").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CumulativeLimit {
    /// The argument whose values are summed.
    pub argument: String,
    /// The length of the window the sum is kept over, in seconds. Never zero in a loaded
    /// file: a window of no length would reset the total at every call.
    pub window_secs: u64,
    /// The ceiling of the sum, in minor units (cents for a currency).
    pub max_minor_units: u64,
}

/// A tool of a backend, as the reviewers approved it.
///
/// Policy reads what is recorded here and never what the server says about itself
/// (Architecture specification, "Authorization and policy", "Tool servers do not describe
/// their own risk"). Whatever the file does not record reads as the most dangerous value:
/// every high-impact class, destructive, not idempotent, a source of untrusted and of
/// sensitive content, Zone 3, and not to take effect after a kill. The raw members are
/// private so that no caller can read one without its default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolEntry {
    /// The tool's name, as the server declares it.
    pub name: ToolName,
    /// The approved definition, as `tools/list` serves it. What a model sees is
    /// [`pinned_members`](crate::pin::pinned_members) of this, never the server's live text.
    pub definition: Value,
    /// The pin of the definition. A loaded file has a pin that equals the digest of the
    /// stored definition.
    pub pin: Pin,
    /// The scope that covers the tool at its backend. A tool is in exactly one scope.
    pub scope: ScopeName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    action_classes: Option<Vec<ActionClass>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    effect: Option<Effect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_labels: Option<SourceLabels>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_zone: Option<DataZone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    idempotent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    batched_reads: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    post_kill_execution: Option<PostKillExecution>,
    /// Record identifier that requires both task membership and relationship checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_argument: Option<String>,
    /// The argument that carries the idempotency key, where the tool takes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key_argument: Option<String>,
    /// A read-only tool of the same backend that says what became of an idempotency key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_tool: Option<ToolName>,
    /// A same-backend write tool that may reverse this additive effect. Naming
    /// one alone never establishes practical reversibility; evidence is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_tool: Option<ToolName>,
    /// Evidence that the named undo was exercised for both approved tool
    /// definitions, exact backend image, and review cycle. Missing or stale
    /// evidence leaves the write irreversible. An external sink cannot be recalled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_evidence: Option<UndoEvidence>,
    /// A read-only tool of the same backend that previews what this tool would change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_tool: Option<ToolName>,
    /// What the entry says about a preview where it names no preview tool: `Some(true)`
    /// when the server implements the `x-tatarus-preview` capability, `Some(false)` when
    /// the entry declares that no preview exists, `None` when it says nothing. "No preview
    /// is stated, never implied" (Architecture specification, "Preview and change control").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_supported: Option<bool>,
    /// Whether the backend commits with the expected preview digest and fails the write
    /// when the digest no longer matches.
    pub backend_enforces_preview_digest: bool,
    /// The cumulative limit on one argument, where the tool has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cumulative_limit: Option<CumulativeLimit>,
}

impl ToolEntry {
    /// An entry that records nothing about the tool's risk: it reads as in every
    /// high-impact class, destructive, not idempotent, a source of both taint flags,
    /// Zone 3, and not to take effect after a kill. A caller records what the reviewers
    /// approved with the `with_*` methods.
    #[must_use]
    pub fn new(name: ToolName, definition: Value, pin: Pin, scope: ScopeName) -> Self {
        Self {
            name,
            definition,
            pin,
            scope,
            action_classes: None,
            effect: None,
            source_labels: None,
            output_zone: None,
            idempotent: None,
            batched_reads: None,
            post_kill_execution: None,
            record_argument: None,
            idempotency_key_argument: None,
            status_tool: None,
            undo_tool: None,
            undo_evidence: None,
            preview_tool: None,
            preview_supported: None,
            backend_enforces_preview_digest: false,
            cumulative_limit: None,
        }
    }

    /// Records the action classes.
    #[must_use]
    pub fn with_action_classes(mut self, classes: Vec<ActionClass>) -> Self {
        self.action_classes = Some(classes);
        self
    }

    /// Records the effect.
    #[must_use]
    pub fn with_effect(mut self, effect: Effect) -> Self {
        self.effect = Some(effect);
        self
    }

    /// Records the taint labels.
    #[must_use]
    pub fn with_source_labels(mut self, labels: SourceLabels) -> Self {
        self.source_labels = Some(labels);
        self
    }

    /// Records the zone of the content the tool returns.
    #[must_use]
    pub fn with_output_zone(mut self, zone: DataZone) -> Self {
        self.output_zone = Some(zone);
        self
    }

    /// Records whether the tool is idempotent.
    #[must_use]
    pub fn with_idempotent(mut self, idempotent: bool) -> Self {
        self.idempotent = Some(idempotent);
        self
    }

    /// Requests the bounded read profile for this tool in the signed Registry.
    /// Validation refuses the opt-in outside the internal read pilot.
    #[must_use]
    pub fn with_batched_reads(mut self) -> Self {
        self.batched_reads = Some(true);
        self
    }

    /// Whether reviewers opted into the fixed read profile. An omitted
    /// declaration always selects the ordinary behaviour limits.
    #[must_use]
    pub fn batched_reads(&self) -> bool {
        self.batched_reads.unwrap_or(false)
    }

    /// Records whether a call the backend accepted before a kill may take effect after it.
    #[must_use]
    pub fn with_post_kill_execution(mut self, execution: PostKillExecution) -> Self {
        self.post_kill_execution = Some(execution);
        self
    }

    /// The action classes. A tool that records none, or an empty list, is in every
    /// high-impact class and carries the safeguards of each (Architecture specification,
    /// "High-impact actions").
    #[must_use]
    pub fn action_classes(&self) -> ActionClasses {
        ActionClasses::from_recorded(self.action_classes.as_deref())
    }

    /// The effect. A tool that records none is destructive.
    #[must_use]
    pub fn effect(&self) -> Effect {
        Effect::from_recorded(self.effect)
    }

    /// What reading from the tool raises on the tree. Whatever is not recorded is set.
    #[must_use]
    pub fn source_labels(&self) -> TaintFlags {
        self.source_labels
            .as_ref()
            .map_or(TaintFlags::ALL, SourceLabels::flags)
    }

    /// The zone of the content the tool returns. A tool that records none returns Zone 3,
    /// which may be read and never obeyed.
    #[must_use]
    pub fn output_zone(&self) -> DataZone {
        DataZone::from_recorded(self.output_zone)
    }

    /// Whether a call may be repeated. A tool that records nothing is not idempotent, so
    /// the gateway never retries it.
    #[must_use]
    pub fn idempotent(&self) -> bool {
        self.idempotent.unwrap_or(false)
    }

    /// Whether a call the backend accepted before a kill may take effect after it. A tool
    /// that records nothing may not: a kill stops the platform from issuing authority, and
    /// only the reviewers can say that an effect it does not reach is acceptable
    /// (Architecture specification, "Measuring the kill", "At the resource").
    #[must_use]
    pub fn post_kill_execution(&self) -> PostKillExecution {
        PostKillExecution::from_recorded(self.post_kill_execution)
    }

    /// Conservative context-free classification. A remote server cannot prove
    /// backend-image-bound reversibility, so all additive writes are treated as
    /// irreversible there. An external sink is irreversible even if its effect
    /// was incorrectly declared read-only.
    #[must_use]
    pub fn is_irreversible(&self) -> bool {
        self.effect().is_write()
            || self
                .action_classes()
                .contains(ActionClass::FinancialTransaction)
            || self.action_classes().contains(ActionClass::ExternalSink)
    }

    /// Classification using independently reviewed, release-bound reversal
    /// evidence. A mere “undo” name, stale report, or external sink never lowers it.
    #[must_use]
    pub fn is_irreversible_at(
        &self,
        backend: &BackendEntry,
        now: tatarus_core::UnixMillis,
    ) -> bool {
        if self.effect() == Effect::Destructive
            || self
                .action_classes()
                .contains(ActionClass::FinancialTransaction)
            || self.action_classes().contains(ActionClass::ExternalSink)
        {
            return true;
        }
        if self.effect() == Effect::ReadOnly {
            return false;
        }
        let Some(evidence) = &self.undo_evidence else {
            return true;
        };
        let undo_pin_matches = self
            .undo_tool
            .as_ref()
            .and_then(|name| backend.tools.iter().find(|tool| &tool.name == name))
            .is_some_and(|undo| undo.pin == evidence.undo_pin);
        !undo_pin_matches
            || backend.image_repository.is_none()
            || self.pin != evidence.forward_pin
            || backend.image_digest.as_ref() != Some(&evidence.image_digest)
            || backend.review.as_ref().map(|r| r.review_due_at) != Some(evidence.review_due_at)
            || now >= evidence.review_due_at
    }
}

/// Reviewer-signed report of practical undo behavior for an additive tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoEvidence {
    /// Digest of the tested forward-and-undo conformance report.
    pub conformance_report: tatarus_core::Sha256Digest,
    /// Exact approved definition of the forward tool tested in the report.
    pub forward_pin: Pin,
    /// Exact approved definition of the undo tool tested in the report.
    pub undo_pin: Pin,
    /// Exact backend image on which the test was performed.
    pub image_digest: tatarus_core::Sha256Digest,
    /// Review cycle on which the reversal was evaluated.
    pub review_due_at: tatarus_core::UnixMillis,
}

/// Commit-time assurances verified by reviewers against a particular backend image
/// and review cycle. The report digest identifies evidence; the backend must still
/// independently perform these checks at commit. A Registry declaration is not a
/// substitute for a backend-side verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitAuthorization {
    /// Backend checks a sender-bound token and independently verifies the complete
    /// human authorization, rather than trusting the token issuer's claim alone.
    pub verifies_approval: bool,
    /// Backend rejects a changed approved resource version at commit.
    pub checks_version: bool,
    /// Backend atomically records the operation ID and consumes the single-use
    /// approval digest with its effect. Deduplicating only the operation ID does
    /// not stop a compromised issuer from replaying one approval under a new ID.
    pub records_operation_and_approval: bool,
    /// Digest of the concrete negative-case conformance report reviewed by signers.
    pub conformance_report: tatarus_core::Sha256Digest,
    /// OCI image digest against which the report was run. Any new release requires
    /// a new report and signed Registry entry.
    pub image_digest: tatarus_core::Sha256Digest,
    /// Review deadline against which the report was accepted. Renewing the review
    /// requires a new report in the signed Registry entry.
    pub review_due_at: tatarus_core::UnixMillis,
}

/// A backend: a tool server, reached over a pinned identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendEntry {
    /// The name of the entry.
    pub name: BackendName,
    /// The tenant the backend belongs to. It equals the namespace of its SPIFFE ID.
    pub namespace: Namespace,
    /// The identity pinned on the TLS connection to the backend.
    pub spiffe_id: SpiffeId,
    /// The host and port to connect to, as `host:port` with a DNS name for the host.
    pub address: String,
    /// The audience of tokens for the backend.
    pub resource: ResourceUri,
    /// Optional OCI container image repository (without tag or digest) paired with
    /// [`Self::image_digest`] for SPIRE `k8s:container-image:` registration (`SUP-047`, `TG-AUD-032`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_repository: Option<crate::spire::ImageRepository>,
    /// Optional OCI container image SHA-256 digest bound into the backend's SPIRE
    /// registration (`SUP-047`, `RMP-051`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<tatarus_core::Sha256Digest>,
    /// Optional review schedule governing gradual expiry (`MED-021..MED-027`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<crate::review::ReviewPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agentic: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trust_tier: Option<TrustTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revocation_check: Option<RevocationCheck>,
    /// Reviewer-signed claims about independent commit-time checks, with report and
    /// release binding. Missing claims are never interpreted as support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commit_authorization: Option<CommitAuthorization>,
    /// The pin of the server's instruction block, where it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions_pin: Option<Pin>,
    /// The tools of the backend.
    pub tools: Vec<ToolEntry>,
}

impl BackendEntry {
    /// An entry with no tools and nothing recorded for `agentic`, the trust tier and the
    /// revocation check, which read as agentic, tier 3 and no check ordered with the
    /// commit.
    #[must_use]
    pub fn new(
        name: BackendName,
        namespace: Namespace,
        spiffe_id: SpiffeId,
        address: impl Into<String>,
        resource: ResourceUri,
    ) -> Self {
        Self {
            name,
            namespace,
            spiffe_id,
            address: address.into(),
            resource,
            image_repository: None,
            image_digest: None,
            review: None,
            agentic: None,
            trust_tier: None,
            revocation_check: None,
            commit_authorization: None,
            instructions_pin: None,
            tools: Vec::new(),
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
        digest: tatarus_core::Sha256Digest,
    ) -> Self {
        self.image_repository = Some(repository);
        self.image_digest = Some(digest);
        self
    }

    /// Records the OCI image digest bound into SPIRE registration (`SUP-047`, `RMP-051`).
    #[must_use]
    pub const fn with_image_digest(mut self, digest: tatarus_core::Sha256Digest) -> Self {
        self.image_digest = Some(digest);
        self
    }

    /// Records the review schedule (`MED-021..MED-027`).
    #[must_use]
    pub fn with_review(mut self, review: crate::review::ReviewPolicy) -> Self {
        self.review = Some(review);
        self
    }

    /// Evaluates this backend's gradual review expiry stage at `now`.
    ///
    /// An entry that omits `review` fails closed (`Unknown means dangerous`):
    /// Trust Tier 3 (`UNTRUSTED`) entries are [`crate::review::ReviewStatus::Quarantined`],
    /// and Tier 0–2 entries have new deployments/upgrades blocked
    /// ([`crate::review::ReviewStatus::DeploymentsBlocked`]).
    #[must_use]
    pub fn review_status(&self, now: tatarus_core::UnixMillis) -> crate::review::ReviewStatus {
        let tier = self.trust_tier();
        match &self.review {
            Some(policy) => policy.evaluate(tier, now),
            None if tier == TrustTier::UNTRUSTED => crate::review::ReviewStatus::Quarantined,
            None => crate::review::ReviewStatus::DeploymentsBlocked,
        }
    }

    /// Records whether the server calls a model or an agent itself.
    #[must_use]
    pub fn with_agentic(mut self, agentic: bool) -> Self {
        self.agentic = Some(agentic);
        self
    }

    /// Records the trust tier.
    #[must_use]
    pub fn with_trust_tier(mut self, tier: TrustTier) -> Self {
        self.trust_tier = Some(tier);
        self
    }

    /// Whether the server calls a model or an agent itself, so that calling it spends a
    /// hop. An entry that records nothing is agentic: the declaration "cannot be skipped
    /// quietly" (Architecture specification, "Delegation", "What spends a hop").
    #[must_use]
    pub fn agentic(&self) -> bool {
        self.agentic.unwrap_or(true)
    }

    /// The trust tier. An entry that records none is tier 3, untrusted.
    #[must_use]
    pub fn trust_tier(&self) -> TrustTier {
        TrustTier::from_recorded(self.trust_tier)
    }

    /// Records whether the backend checks the revocation list in order with its commit.
    #[must_use]
    pub fn with_revocation_check(mut self, check: RevocationCheck) -> Self {
        self.revocation_check = Some(check);
        self
    }

    /// Whether the backend checks the revocation list in order with its commit. An entry
    /// that records nothing orders no check: a check the reviewers did not accept is not
    /// relied on to stop an effect after a kill.
    #[must_use]
    pub fn revocation_check(&self) -> RevocationCheck {
        RevocationCheck::from_recorded(self.revocation_check)
    }

    /// Records the reviewed commit-time assurances.
    #[must_use]
    pub fn with_commit_authorization(mut self, commitment: CommitAuthorization) -> Self {
        self.commit_authorization = Some(commitment);
        self
    }

    /// Removes the signed commitment, returning the entry to its pre-review state.
    #[must_use]
    pub fn without_commit_authorization(mut self) -> Self {
        self.commit_authorization = None;
        self
    }

    /// The signed commitment, if one was reviewed. Callers must also compare its
    /// image, review deadline, and ordered revocation check before relying on it.
    #[must_use]
    pub fn commit_authorization(&self) -> Option<&CommitAuthorization> {
        self.commit_authorization.as_ref()
    }
}

/// The signed route profile. An absent member reads as highest assurance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceProfile {
    /// Read-only and reversible effects only.
    Standard,
    /// Irreversible effects require independent backend commit-time checks.
    Highest,
}

/// The most calls in the detector's 10 second window that a route may allow.
pub const ROUTE_MAX_CALLS_PER_WINDOW: u32 = 100;
/// The most consecutive calls to one tool that a route may allow.
pub const ROUTE_MAX_CONSECUTIVE_SAME_TOOL: u32 = 100;
/// The most identical calls in one delegation tree that a route may allow.
pub const ROUTE_MAX_IDENTICAL_CALLS: u32 = 10;
/// The most calls in flight for one delegation tree that a route may allow.
pub const ROUTE_MAX_CONCURRENT_CALLS: u32 = 32;

/// A route's own behaviour thresholds, signed with the Registry.
///
/// Each member stands for one threshold of the behaviour detector, for calls
/// that arrive on the route. An absent member keeps the value of the profile
/// that would otherwise apply. The 10 second window and the 200 call budget of
/// a delegation tree are not route settings.
///
/// A member may raise a threshold only for a call to a tool that already
/// opted into [`ToolEntry::batched_reads`]. For every other call it can only
/// lower one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteBehaviour {
    /// Calls in any 10 second window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls_per_window: Option<u32>,
    /// Consecutive calls to the same tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_consecutive_same_tool: Option<u32>,
    /// Calls with the same tool and arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_identical_calls: Option<u32>,
    /// Calls in flight at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_calls: Option<u32>,
}

/// A route of an enforcement point to a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteEntry {
    /// The name of the route.
    pub id: RouteId,
    /// The tenant of the route. It equals the namespace of the backend it reaches.
    pub namespace: Namespace,
    /// The backend the route reaches.
    pub backend: BackendName,
    /// Whether calls on the route are answered later, through a ticket.
    pub asynchronous: bool,
    /// The route's own rate limit. `None` means the route has none of its own, and the
    /// platform's limits still apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_per_minute: Option<u32>,
    /// A missing declaration is highest assurance; standard never admits an
    /// irreversible tool, even if the backend has all four commitments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    assurance_profile: Option<AssuranceProfile>,
    /// The route's behaviour thresholds. `None` keeps the detector's profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    behaviour: Option<RouteBehaviour>,
}

impl RouteEntry {
    /// Constructs a route whose undeclared profile reads as highest assurance.
    #[must_use]
    pub fn new(
        id: RouteId,
        namespace: Namespace,
        backend: BackendName,
        asynchronous: bool,
    ) -> Self {
        Self {
            id,
            namespace,
            backend,
            asynchronous,
            rate_per_minute: None,
            assurance_profile: None,
            behaviour: None,
        }
    }

    /// Records the route's behaviour thresholds.
    #[must_use]
    pub fn with_behaviour(mut self, behaviour: RouteBehaviour) -> Self {
        self.behaviour = Some(behaviour);
        self
    }

    /// The route's behaviour thresholds, when it signed any.
    #[must_use]
    pub const fn behaviour(&self) -> Option<RouteBehaviour> {
        self.behaviour
    }

    /// Records a reviewer-approved profile. Standard still prohibits every
    /// irreversible tool; it is never an accepted-risk escape hatch.
    #[must_use]
    pub fn with_assurance_profile(mut self, profile: AssuranceProfile) -> Self {
        self.assurance_profile = Some(profile);
        self
    }

    /// Signed profile, defaulting to the restrictive value.
    #[must_use]
    pub fn assurance_profile(&self) -> AssuranceProfile {
        self.assurance_profile.unwrap_or(AssuranceProfile::Highest)
    }
}
