//! Shadow evaluation, staged canary rollout with automatic rollback, fleet
//! `annotationSemantics` qualification, and the 15-minute rollout freshness window
//! (`POL-134..135`, `POL-138`, `POL-141..142`, `MODE-162`, `MODE-165..170`,
//! `MODE-181..182`, `RMP-052`).

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use tatarus_core::UnixMillis;
use tatarus_policy::{BundleVersion, DecisionInput, PolicyStore, evaluate};

use crate::proofs::OutcomeSummary;

/// Proposed fleet rollout window (`15 minutes = 900_000 ms`, `MODE-166`).
pub const ROLLOUT_WINDOW_MS: u64 = 15 * 60 * 1_000;

/// Half of the rollout window (`7.5 minutes = 450_000 ms`) at which lag alerts fire (`MODE-167`).
pub const ROLLOUT_ALERT_HALF_WINDOW_MS: u64 = ROLLOUT_WINDOW_MS / 2;

/// Default `Retry-After` seconds returned with `503` when an Engine's bundle exceeds [`ROLLOUT_WINDOW_MS`].
pub const DEFAULT_STALE_BUNDLE_RETRY_AFTER_SECS: u32 = 5;

/// One recorded traffic item replayed during shadow evaluation (`POL-138`) or scenario gating (`POL-054`).
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    /// Stable identifier of the recorded call.
    pub request_id: String,
    /// Verified decision input captured or constructed for replay.
    pub input: DecisionInput,
}

/// One request whose decision changed between `baseline` and `candidate` (`POL-138`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionDiff {
    /// Identifier of the recorded request.
    pub request_id: String,
    /// Decision produced by the baseline store.
    pub baseline: OutcomeSummary,
    /// Decision produced by the candidate store (recorded only, never enforced in shadow).
    pub candidate: OutcomeSummary,
}

/// Result of replaying a corpus of [`RecordedRequest`]s against baseline and candidate stores (`POL-138`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowReport {
    /// Total number of requests evaluated.
    pub total_requests: usize,
    /// Exact ordered list of requests whose outcome changed (`baseline != candidate`).
    pub diffs: Vec<DecisionDiff>,
}

/// Evaluates `corpus` against both `baseline` and `candidate` without enforcing `candidate` (`POL-138`, `RMP-052`),
/// listing every request whose decision (allow, deny reason/rule, or required approvals) would change.
#[must_use]
pub fn shadow_evaluate(
    baseline: &PolicyStore,
    candidate: &PolicyStore,
    corpus: &[RecordedRequest],
) -> ShadowReport {
    let mut diffs = Vec::new();
    for item in corpus {
        let base_summary = OutcomeSummary::from_decision(&evaluate(baseline, &item.input));
        let cand_summary = OutcomeSummary::from_decision(&evaluate(candidate, &item.input));
        if base_summary != cand_summary {
            diffs.push(DecisionDiff {
                request_id: item.request_id.clone(),
                baseline: base_summary,
                candidate: cand_summary,
            });
        }
    }
    ShadowReport {
        total_requests: corpus.len(),
        diffs,
    }
}

/// Telemetry counters over a baseline or canary observation window (`POL-135`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficWindow {
    /// Total decisions evaluated in the window.
    pub total_requests: u64,
    /// Count of `Deny` decisions (excluding `policy_error`).
    pub denials: u64,
    /// Count of `Deny` decisions whose reason is `policy_error`.
    pub policy_errors: u64,
}

impl TrafficWindow {
    /// Denial rate in basis points (`0..=10_000`), using rounded-up integer arithmetic.
    #[must_use]
    pub fn denial_bps(self) -> u64 {
        rate_bps(self.denials, self.total_requests)
    }

    /// `policy_error` rate in basis points (`0..=10_000`).
    #[must_use]
    pub fn error_bps(self) -> u64 {
        rate_bps(self.policy_errors, self.total_requests)
    }
}

fn rate_bps(numerator: u64, denominator: u64) -> u64 {
    if denominator == 0 {
        return 0;
    }
    let scaled = u128::from(numerator).saturating_mul(10_000);
    let den = u128::from(denominator);
    let rounded = scaled
        .saturating_add(den.saturating_sub(1))
        .checked_div(den)
        .unwrap_or(0);
    u64::try_from(rounded).unwrap_or(10_000).min(10_000)
}

/// Thresholds governing automatic canary qualification vs automatic rollback (`POL-135`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanaryThresholds {
    /// Minimum requests that must be observed on the canary before it can pass.
    pub min_canary_requests: u64,
    /// Maximum allowed increase in denial rate (basis points) over baseline before auto-rollback.
    pub max_denial_jump_bps: u64,
    /// Maximum allowed increase in `policy_error` rate (basis points) over baseline before auto-rollback.
    pub max_error_jump_bps: u64,
}

impl Default for CanaryThresholds {
    fn default() -> Self {
        Self {
            min_canary_requests: 100,
            max_denial_jump_bps: 500, // +5.00%
            max_error_jump_bps: 50,   // +0.50%
        }
    }
}

/// Outcome of evaluating a canary window (`POL-135`, `POL-141`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryOutcome {
    /// Canary passed and the candidate may now be published (`POL-141`).
    Passed,
    /// Canary has not yet observed `min_canary_requests` (and has not tripped rollback).
    InsufficientTraffic {
        /// Observed canary request count.
        observed: u64,
        /// Required minimum request count.
        required: u64,
    },
    /// Denials or `policy_error`s jumped; the pipeline automatically rolled back to `reverted_to` (`POL-135`).
    AutoRolledBack {
        /// Previous good version retained on the fleet.
        reverted_to: BundleVersion,
        /// Cause of automatic rollback.
        cause: String,
    },
}

/// Monotonic rollout stages enforced by [`RolloutPipeline`] (`POL-134`, `POL-141`, `MODE-168`, `MODE-170`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloutStage {
    /// Candidate registered; no stage completed yet.
    Staged,
    /// Stage 1 (`POL-134`): Static lint completed without fatal errors.
    Linted,
    /// Stage 2 (`POL-134`): Publish-time proofs (`POL-060..064`) passed.
    Proved,
    /// Stage 3 (`POL-134`): Recorded unit/scenario tests passed.
    ScenariosPassed,
    /// Stage 4 (`POL-134`, `POL-138`): Live/recorded shadow evaluation completed.
    ShadowEvaluated {
        /// Number of decisions that differed from baseline.
        diff_count: usize,
    },
    /// Stage 5a (`POL-134`): Canary is actively enforcing on canary nodes only (`RMP-052`).
    CanaryRunning,
    /// Stage 5b (`POL-141`): Canary passed health thresholds; ready for fleet publication.
    CanaryPassed,
    /// Stage 6 (`MODE-168`, `MODE-170`): Published and named in the freshness timestamp.
    Published {
        /// Publication timestamp recorded in the freshness stream (`MODE-162`).
        published_at: UnixMillis,
    },
    /// Automatically rolled back to `reverted_to` after canary failure (`POL-135`).
    RolledBack {
        /// Retained good bundle version.
        reverted_to: BundleVersion,
        /// Recorded rollback cause.
        cause: String,
    },
    /// Halted at an earlier stage before publication.
    Aborted {
        /// Reason the candidate was stopped.
        reason: String,
    },
}

/// Reported capability and version state of one Engine in the fleet (`MODE-156`, `MODE-167`, `MODE-169`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineNodeStatus {
    /// Stable Engine node identifier.
    pub node_id: String,
    /// Bundle version currently running on the Engine (`MODE-156`).
    pub running_version: BundleVersion,
    /// Maximum `annotationSemantics` version implemented by this Engine (`MODE-169`).
    pub supported_annotation_semantics: u32,
}

/// Bundle fields carried inside each 1-second freshness timestamp (`MODE-162`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreshnessTimestampBundle {
    /// Monotonic revocation list sequence number (`MODE-162`).
    pub newest_revocation_list: u64,
    /// Newest published policy bundle version (`MODE-162`, `MODE-168`).
    pub newest_bundle_version: BundleVersion,
    /// Exact publication time of `newest_bundle_version` (`MODE-162`, `MODE-166`).
    pub bundle_published_at: UnixMillis,
}

/// Durable publication record maintained by the controller/Revocation timestamp issuer (`MODE-168`, `MODE-181`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedBundleRecord {
    /// Published bundle version.
    pub version: BundleVersion,
    /// Publication time carried in every subsequent freshness timestamp (`MODE-162`, `MODE-181`).
    pub published_at: UnixMillis,
    /// Whether this publication was an immediate rollback (`MODE-170`).
    pub is_rollback: bool,
}

/// Why a rollout transition or publication was refused (`POL-134`, `POL-141`, `MODE-168`, `MODE-169`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RolloutError {
    /// Candidate attempted to skip a required stage or run out of order (`POL-134`, `POL-141`).
    #[error("cannot run `{attempted}` while candidate is in stage `{current:?}`")]
    StageOrderViolation {
        /// Stage transition attempted.
        attempted: &'static str,
        /// Current stage of the candidate.
        current: RolloutStage,
    },
    /// Candidate version is not strictly higher than the currently published version (`POL-140`).
    #[error("candidate version {candidate} must exceed published version {published}")]
    CandidateVersionNotHigher {
        /// Candidate bundle version.
        candidate: BundleVersion,
        /// Currently published bundle version.
        published: BundleVersion,
    },
    /// `MODE-169`: One or more fleet Engines do not implement the candidate's `annotationSemantics`.
    #[error(
        "cannot publish bundle with annotationSemantics {required}; unsupported on engine(s): {}",
        .lagging_nodes.join(", ")
    )]
    UnsupportedSemanticsOnNodes {
        /// Required semantics version.
        required: u32,
        /// Fleet Engine node IDs that do not yet implement `required`.
        lagging_nodes: Vec<String>,
    },
    /// `MODE-169` / `NTG-SWARM-026`: Cannot qualify `annotationSemantics` against an empty fleet list.
    #[error("cannot publish bundle against an empty engine fleet inventory")]
    EmptyFleet,
    /// `F105-4` / `AG-AUD-006`: DSSE policy bundle verification failed when staging a signed bundle.
    #[error("signed bundle verification failed: {0}")]
    BundleVerification(String),
    /// `AG-AUD-006`: Unverified `stage_candidate(..., is_rollback: true)` refused when strict verified rollbacks are required.
    #[error(
        "rollback candidates must be staged via stage_verified_bundle with a two-signer platform envelope"
    )]
    UnverifiedRollbackRejected,
    /// `CCA-038`: A rollback candidate's policy content digest does not match any previously published bundle.
    #[error(
        "rollback candidate policy content was never previously published in this rollout pipeline"
    )]
    RollbackContentNotPreviouslyPublished,
    /// `CCA-042`: Canary thresholds or observed traffic window are invalid (e.g. `min_canary_requests == 0` or `denials > total_requests`).
    #[error("invalid canary configuration or traffic window: {0}")]
    InvalidCanaryInput(&'static str),
}

/// Staged policy rollout state machine (`POL-134..135`, `POL-141`, `MODE-168..170`, `MODE-181`).
///
/// Guarantees that:
/// 1. Normal candidates traverse `Staged -> Linted -> Proved -> ScenariosPassed -> ShadowEvaluated -> CanaryRunning -> CanaryPassed -> Published` in exact order (`POL-134`).
/// 2. No un-canaried or failed-canary candidate is ever named in [`Self::freshness_bundle_fields`] (`POL-141`, `MODE-168`).
/// 3. Verified rollback bundles (`is_rollback = true`) pass full schema/policy/confinement proofs, match a previously published content digest whenever published history is tracked (`CCA-038`), and publish without waiting for a canary (`MODE-170`).
/// 4. While administration is idle or down, [`Self::freshness_bundle_fields`] continues naming `last_published` (`MODE-181`).
///
/// Note on canary scope (`CCA-042`): [`Self::evaluate_canary`] guards against **over-restriction**
/// (denial-rate and `policy_error` spikes). Protection against **under-restriction** (floor
/// weakening) is enforced at publish-proof time by [`crate::proofs::prove_platform_bundle`].
#[derive(Debug, Clone)]
pub struct RolloutPipeline {
    last_published: PublishedBundleRecord,
    published_content_digests: std::collections::BTreeSet<tatarus_core::Sha256Digest>,
    require_published_rollback_history: bool,
    candidate_version: Option<BundleVersion>,
    candidate_semantics: u32,
    candidate_is_rollback: bool,
    candidate_verified_rollback: bool,
    candidate_content_digest: Option<tatarus_core::Sha256Digest>,
    require_verified_rollbacks: bool,
    stage: Option<RolloutStage>,
    stage_log: Vec<&'static str>,
}

impl RolloutPipeline {
    /// Initializes a [`RolloutPipeline`] anchored at an initial published bundle.
    #[must_use]
    pub const fn new(initial_version: BundleVersion, initial_published_at: UnixMillis) -> Self {
        Self {
            last_published: PublishedBundleRecord {
                version: initial_version,
                published_at: initial_published_at,
                is_rollback: false,
            },
            published_content_digests: std::collections::BTreeSet::new(),
            require_published_rollback_history: false,
            candidate_version: None,
            candidate_semantics: 1,
            candidate_is_rollback: false,
            candidate_verified_rollback: false,
            candidate_content_digest: None,
            require_verified_rollbacks: false,
            stage: None,
            stage_log: Vec::new(),
        }
    }

    /// Configures whether rollback candidates (`is_rollback == true`) MUST be staged
    /// through [`Self::stage_verified_bundle`] (two-signer platform DSSE verification)
    /// rather than raw [`Self::stage_candidate`] (`AG-AUD-006`).
    #[must_use]
    pub const fn with_require_verified_rollbacks(mut self, require: bool) -> Self {
        self.require_verified_rollbacks = require;
        self
    }

    /// Configures whether every rollback candidate MUST match the policy content digest
    /// (`policy_schema`, `floor_cedar`, `teams`) of a bundle previously recorded in this
    /// pipeline's published history (`CCA-038`).
    #[must_use]
    pub const fn with_require_published_rollback_history(mut self, require: bool) -> Self {
        self.require_published_rollback_history = require;
        self
    }

    /// Records the canonical policy content digest of a previously published platform
    /// bundle so future rollback candidates can be verified against it (`CCA-038`).
    pub fn record_published_content_digest(&mut self, digest: tatarus_core::Sha256Digest) {
        self.published_content_digests.insert(digest);
    }

    /// Computes the version-independent canonical policy content digest of a
    /// [`crate::bundle::PolicyBundleDocument`] (`CCA-038`).
    ///
    /// # Errors
    /// Returns [`RolloutError::BundleVerification`] if `doc` is not a platform bundle
    /// or cannot be canonically encoded.
    pub fn platform_content_digest(
        doc: &crate::bundle::PolicyBundleDocument,
    ) -> Result<tatarus_core::Sha256Digest, RolloutError> {
        let crate::bundle::PolicyBundleKind::Platform {
            floor_cedar, teams, ..
        } = &doc.kind
        else {
            return Err(RolloutError::BundleVerification(
                "content digest requires a platform policy bundle".to_owned(),
            ));
        };
        #[derive(serde::Serialize)]
        struct PlatformContent<'a> {
            trust_domain: &'a tatarus_core::TrustDomain,
            annotation_semantics: u32,
            policy_schema: &'a str,
            floor_cedar: &'a str,
            teams: &'a [crate::bundle::TeamBundleEntry],
        }
        let payload = PlatformContent {
            trust_domain: &doc.trust_domain,
            annotation_semantics: doc.annotation_semantics,
            policy_schema: &doc.policy_schema,
            floor_cedar,
            teams,
        };
        let bytes = tatarus_canon::canonical_bytes_of(&payload)
            .map_err(|e| RolloutError::BundleVerification(e.to_string()))?;
        Ok(tatarus_crypto::sha256(&bytes))
    }

    /// Currently published bundle named in freshness timestamps (`MODE-168`, `MODE-181`).
    #[must_use]
    pub const fn last_published(&self) -> &PublishedBundleRecord {
        &self.last_published
    }

    /// Current stage of the in-flight candidate, if any.
    #[must_use]
    pub const fn candidate_stage(&self) -> Option<&RolloutStage> {
        self.stage.as_ref()
    }

    /// Ordered audit log of stages completed by the current candidate (`POL-134`).
    #[must_use]
    pub fn stage_log(&self) -> &[&'static str] {
        &self.stage_log
    }

    /// Emits the three fields signed into each 1-second freshness timestamp (`MODE-162`, `MODE-168`, `MODE-181`).
    #[must_use]
    pub const fn freshness_bundle_fields(
        &self,
        newest_revocation_list: u64,
    ) -> FreshnessTimestampBundle {
        FreshnessTimestampBundle {
            newest_revocation_list,
            newest_bundle_version: self.last_published.version,
            bundle_published_at: self.last_published.published_at,
        }
    }

    /// Cryptographically verifies a signed DSSE **platform** policy bundle against `roots`,
    /// proves its schema, platform floor, and team confinement rules (`CCA-038`), verifies
    /// rollback content against previously published history whenever history tracking is
    /// enabled, and stages it (`F105-4`, `AG-AUD-006`).
    ///
    /// Rejects single-signer [`crate::bundle::PolicyBundleKind::Team`] bundles so a team
    /// signer can never stage a fleet rollout or bypass canary via `is_rollback: true`.
    ///
    /// # Errors
    /// Returns [`RolloutError::BundleVerification`] on DSSE/signer/schema/proof failure or if
    /// the envelope is not a platform bundle,
    /// [`RolloutError::RollbackContentNotPreviouslyPublished`] if a rollback bundle carries
    /// uncanaried policy content while published history is tracked, or
    /// [`RolloutError::CandidateVersionNotHigher`] if `doc.version <= last_published.version`.
    pub fn stage_verified_bundle(
        &mut self,
        envelope: &tatarus_crypto::dsse::Envelope,
        roots: &tatarus_trust::TrustRoots,
        as_of: UnixMillis,
    ) -> Result<crate::bundle::PolicyBundleDocument, RolloutError> {
        let (doc, verified) = crate::bundle::verify_policy_bundle_envelope(envelope, roots, as_of)
            .map_err(|e| RolloutError::BundleVerification(e.to_string()))?;
        let crate::bundle::PolicyBundleKind::Platform {
            ref floor_cedar,
            ref teams,
            ..
        } = doc.kind
        else {
            return Err(RolloutError::BundleVerification(
                "fleet rollout requires a two-signer platform policy bundle, not a team bundle"
                    .to_owned(),
            ));
        };

        // CCA-038: Always verify policy schema, platform floor, and team confinement
        // proofs on staged bundles — including rollback bundles — before allowing
        // immediate publication!
        let parsed_schema = tatarus_policy::PolicySchema::parse(&doc.policy_schema)
            .map_err(|e| RolloutError::BundleVerification(e.to_string()))?;
        let team_pairs: Vec<(tatarus_core::Namespace, String)> = teams
            .iter()
            .map(|t| (t.namespace.clone(), t.cedar.clone()))
            .collect();
        let empty_inventory = crate::proofs::TeamInventory::default();
        let _ = crate::proofs::prove_platform_bundle(&crate::proofs::PlatformProofInput {
            trust_domain: &doc.trust_domain,
            version: BundleVersion(doc.version),
            schema: &parsed_schema,
            floor_cedar,
            teams: &team_pairs,
            previous_floor: None,
            floor_exceptions: &[],
            distinct_signer_count: verified.signers().len(),
            inventory: &empty_inventory,
            recorded_corpus: &[],
        })
        .map_err(|e| RolloutError::BundleVerification(e.to_string()))?;

        let content_digest = Self::platform_content_digest(&doc)?;
        if doc.is_rollback
            && (self.require_published_rollback_history
                || !self.published_content_digests.is_empty())
            && !self.published_content_digests.contains(&content_digest)
        {
            return Err(RolloutError::RollbackContentNotPreviouslyPublished);
        }

        self.stage_candidate_inner(
            BundleVersion(doc.version),
            doc.annotation_semantics,
            doc.is_rollback,
            doc.is_rollback,
            Some(content_digest),
        )?;
        Ok(doc)
    }

    /// Registers a new candidate bundle version for staged rollout (`POL-134`).
    ///
    /// Prefer [`Self::stage_verified_bundle`] whenever a DSSE envelope is available so
    /// `is_rollback` is derived directly from the two-signer platform document (`MODE-170`).
    ///
    /// # Errors
    /// Returns [`RolloutError::UnverifiedRollbackRejected`] if `is_rollback` is `true` while
    /// [`Self::with_require_verified_rollbacks`] or [`Self::with_require_published_rollback_history`]
    /// is enabled, or [`RolloutError::CandidateVersionNotHigher`] if
    /// `version <= last_published.version`.
    pub fn stage_candidate(
        &mut self,
        version: BundleVersion,
        annotation_semantics: u32,
        is_rollback: bool,
    ) -> Result<(), RolloutError> {
        if (self.require_verified_rollbacks || self.require_published_rollback_history)
            && is_rollback
        {
            return Err(RolloutError::UnverifiedRollbackRejected);
        }
        self.stage_candidate_inner(version, annotation_semantics, is_rollback, false, None)
    }

    fn stage_candidate_inner(
        &mut self,
        version: BundleVersion,
        annotation_semantics: u32,
        is_rollback: bool,
        verified_rollback: bool,
        content_digest: Option<tatarus_core::Sha256Digest>,
    ) -> Result<(), RolloutError> {
        if version <= self.last_published.version {
            return Err(RolloutError::CandidateVersionNotHigher {
                candidate: version,
                published: self.last_published.version,
            });
        }
        self.candidate_version = Some(version);
        self.candidate_semantics = annotation_semantics;
        self.candidate_is_rollback = is_rollback;
        self.candidate_verified_rollback = verified_rollback;
        self.candidate_content_digest = content_digest;
        self.stage = Some(RolloutStage::Staged);
        self.stage_log.clear();
        Ok(())
    }

    /// Records passing static lint (`Stage 1`, `POL-134`).
    ///
    /// # Errors
    /// Returns [`RolloutError::StageOrderViolation`] unless the candidate is in [`RolloutStage::Staged`].
    pub fn record_lint_passed(&mut self) -> Result<(), RolloutError> {
        self.expect_stage(&RolloutStage::Staged, "lint")?;
        self.stage = Some(RolloutStage::Linted);
        self.stage_log.push("lint");
        Ok(())
    }

    /// Records passing publish-time proofs (`Stage 2`, `POL-134`).
    ///
    /// # Errors
    /// Returns [`RolloutError::StageOrderViolation`] unless the candidate is in [`RolloutStage::Linted`].
    pub fn record_proofs_passed(&mut self) -> Result<(), RolloutError> {
        self.expect_stage(&RolloutStage::Linted, "proofs")?;
        self.stage = Some(RolloutStage::Proved);
        self.stage_log.push("proofs");
        Ok(())
    }

    /// Records passing unit/scenario tests over recorded requests (`Stage 3`, `POL-134`).
    ///
    /// # Errors
    /// Returns [`RolloutError::StageOrderViolation`] unless the candidate is in [`RolloutStage::Proved`].
    pub fn record_scenarios_passed(&mut self) -> Result<(), RolloutError> {
        self.expect_stage(&RolloutStage::Proved, "unit_tests")?;
        self.stage = Some(RolloutStage::ScenariosPassed);
        self.stage_log.push("unit_tests");
        Ok(())
    }

    /// Runs shadow evaluation (`Stage 4`, `POL-134`, `POL-138`) without enforcing `candidate`.
    ///
    /// # Errors
    /// Returns [`RolloutError::StageOrderViolation`] unless [`Self::record_scenarios_passed`] ran.
    pub fn run_shadow_stage(
        &mut self,
        baseline: &PolicyStore,
        candidate: &PolicyStore,
        corpus: &[RecordedRequest],
    ) -> Result<ShadowReport, RolloutError> {
        self.expect_stage(&RolloutStage::ScenariosPassed, "shadow_evaluation")?;
        let report = shadow_evaluate(baseline, candidate, corpus);
        self.stage = Some(RolloutStage::ShadowEvaluated {
            diff_count: report.diffs.len(),
        });
        self.stage_log.push("shadow_evaluation");
        Ok(report)
    }

    /// Starts canary enforcement on canary nodes only (`Stage 5a`, `POL-134`, `RMP-052`).
    ///
    /// # Errors
    /// Returns [`RolloutError::StageOrderViolation`] unless shadow evaluation completed.
    pub fn start_canary(&mut self) -> Result<(), RolloutError> {
        match &self.stage {
            Some(RolloutStage::ShadowEvaluated { .. }) => {
                self.stage = Some(RolloutStage::CanaryRunning);
                self.stage_log.push("canary_started");
                Ok(())
            }
            other => Err(RolloutError::StageOrderViolation {
                attempted: "canary_started",
                current: other.clone().unwrap_or(RolloutStage::Staged),
            }),
        }
    }

    /// Evaluates canary traffic against baseline (`POL-135`, `POL-141`, `CCA-042`).
    ///
    /// - Rejects `thresholds.min_canary_requests == 0` and malformed telemetry where
    ///   `denials > total_requests` or `policy_errors > total_requests` (`CCA-042`).
    /// - `policy_error` jumps trigger immediate automatic rollback (`total_requests >= 1`).
    /// - Denial-rate jumps trigger early automatic rollback once a minimum statistical
    ///   floor (`min(min_canary_requests, 10).max(1)`) has been observed so a single
    ///   legitimate denial on request #1 (`1/1 = 10_000 bps`) cannot DoS rollouts (`NTG-SWARM-026`).
    /// - Guards against over-restriction / error spikes; under-restriction is prevented
    ///   at proof time by [`crate::proofs::prove_platform_bundle`].
    ///
    /// # Errors
    /// Returns [`RolloutError::StageOrderViolation`] unless [`RolloutStage::CanaryRunning`],
    /// or [`RolloutError::InvalidCanaryInput`] if thresholds or traffic counts are invalid.
    pub fn evaluate_canary(
        &mut self,
        baseline: TrafficWindow,
        canary: TrafficWindow,
        thresholds: CanaryThresholds,
    ) -> Result<CanaryOutcome, RolloutError> {
        self.expect_stage(&RolloutStage::CanaryRunning, "canary_evaluate")?;

        if thresholds.min_canary_requests == 0 {
            return Err(RolloutError::InvalidCanaryInput(
                "min_canary_requests must be at least 1",
            ));
        }
        if baseline.denials > baseline.total_requests
            || baseline.policy_errors > baseline.total_requests
            || canary.denials > canary.total_requests
            || canary.policy_errors > canary.total_requests
        {
            return Err(RolloutError::InvalidCanaryInput(
                "denials and policy_errors must not exceed total_requests",
            ));
        }

        if canary.total_requests > 0 {
            let max_error = baseline
                .error_bps()
                .saturating_add(thresholds.max_error_jump_bps);
            if canary.error_bps() > max_error {
                let cause = format!(
                    "canary policy_error rate {} bps exceeded baseline {} bps + {} bps",
                    canary.error_bps(),
                    baseline.error_bps(),
                    thresholds.max_error_jump_bps
                );
                let reverted_to = self.last_published.version;
                self.stage = Some(RolloutStage::RolledBack {
                    reverted_to,
                    cause: cause.clone(),
                });
                self.stage_log.push("auto_rollback");
                return Ok(CanaryOutcome::AutoRolledBack { reverted_to, cause });
            }

            let min_denial_samples = thresholds.min_canary_requests.clamp(1, 10);
            if canary.total_requests >= min_denial_samples {
                let max_denial = baseline
                    .denial_bps()
                    .saturating_add(thresholds.max_denial_jump_bps);
                if canary.denial_bps() > max_denial {
                    let cause = format!(
                        "canary denial rate {} bps exceeded baseline {} bps + {} bps",
                        canary.denial_bps(),
                        baseline.denial_bps(),
                        thresholds.max_denial_jump_bps
                    );
                    let reverted_to = self.last_published.version;
                    self.stage = Some(RolloutStage::RolledBack {
                        reverted_to,
                        cause: cause.clone(),
                    });
                    self.stage_log.push("auto_rollback");
                    return Ok(CanaryOutcome::AutoRolledBack { reverted_to, cause });
                }
            }
        }

        if canary.total_requests < thresholds.min_canary_requests {
            return Ok(CanaryOutcome::InsufficientTraffic {
                observed: canary.total_requests,
                required: thresholds.min_canary_requests,
            });
        }

        self.stage = Some(RolloutStage::CanaryPassed);
        self.stage_log.push("canary_passed");
        Ok(CanaryOutcome::Passed)
    }

    /// Aborts the candidate at its current stage, keeping `last_published` active (`POL-134`).
    pub fn abort_candidate(&mut self, reason: impl Into<String>) {
        self.stage = Some(RolloutStage::Aborted {
            reason: reason.into(),
        });
        self.stage_log.push("aborted");
    }

    /// Publishes the candidate bundle (`POL-141`, `MODE-168`, `MODE-169`, `MODE-170`).
    ///
    /// - For normal bundles (`is_rollback == false`), refuses unless [`RolloutStage::CanaryPassed`].
    /// - For signed rollback bundles (`is_rollback == true`), publishes immediately from
    ///   [`RolloutStage::Staged`] (or [`RolloutStage::Proved`]) without waiting for a canary (`MODE-170`).
    /// - Always verifies `fleet` is non-empty and that EVERY fleet Engine supports
    ///   `candidate_semantics` (`MODE-169`, `NTG-SWARM-026`).
    ///
    /// # Errors
    /// Returns [`RolloutError`] if canary has not passed (on non-rollback), if `fleet` is
    /// empty, or if any fleet Engine lacks support for `candidate_semantics`.
    pub fn publish(
        &mut self,
        fleet: &[EngineNodeStatus],
        published_at: UnixMillis,
    ) -> Result<PublishedBundleRecord, RolloutError> {
        let Some(version) = self.candidate_version else {
            return Err(RolloutError::StageOrderViolation {
                attempted: "publish",
                current: RolloutStage::Staged,
            });
        };

        if self.candidate_is_rollback {
            if (self.require_verified_rollbacks || self.require_published_rollback_history)
                && !self.candidate_verified_rollback
            {
                return Err(RolloutError::UnverifiedRollbackRejected);
            }
            if self.require_published_rollback_history
                && !self
                    .candidate_content_digest
                    .is_some_and(|d| self.published_content_digests.contains(&d))
            {
                return Err(RolloutError::RollbackContentNotPreviouslyPublished);
            }
            match &self.stage {
                Some(RolloutStage::Staged | RolloutStage::Linted | RolloutStage::Proved) => {}
                other => {
                    return Err(RolloutError::StageOrderViolation {
                        attempted: "publish_rollback",
                        current: other.clone().unwrap_or(RolloutStage::Staged),
                    });
                }
            }
        } else {
            self.expect_stage(&RolloutStage::CanaryPassed, "publish")?;
        }

        if fleet.is_empty() {
            return Err(RolloutError::EmptyFleet);
        }

        let mut lagging: Vec<String> = fleet
            .iter()
            .filter(|node| node.supported_annotation_semantics < self.candidate_semantics)
            .map(|node| node.node_id.clone())
            .collect();
        lagging.sort();
        lagging.dedup();
        if !lagging.is_empty() {
            return Err(RolloutError::UnsupportedSemanticsOnNodes {
                required: self.candidate_semantics,
                lagging_nodes: lagging,
            });
        }

        let record = PublishedBundleRecord {
            version,
            published_at,
            is_rollback: self.candidate_is_rollback,
        };
        if let Some(digest) = self.candidate_content_digest {
            self.published_content_digests.insert(digest);
        }
        self.last_published = record.clone();
        self.stage = Some(RolloutStage::Published { published_at });
        self.stage_log.push(if self.candidate_is_rollback {
            "published_rollback"
        } else {
            "published"
        });
        Ok(record)
    }

    fn expect_stage(
        &self,
        expected: &RolloutStage,
        attempted: &'static str,
    ) -> Result<(), RolloutError> {
        match &self.stage {
            Some(cur) if cur == expected => Ok(()),
            other => Err(RolloutError::StageOrderViolation {
                attempted,
                current: other.clone().unwrap_or(RolloutStage::Staged),
            }),
        }
    }
}

/// Engine-side freshness state for the published bundle version named in the 1-second
/// freshness timestamp (`POL-142`, `MODE-165..167`, `MODE-181..182`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineBundleFreshness {
    /// Engine is running `>= newest_bundle_version`; all traffic classes may proceed (`MODE-181`).
    Fresh,
    /// Engine is still on an older version, within the first half (`< 7.5 min`) of the rollout window.
    InRolloutWindow {
        /// Elapsed milliseconds since `bundle_published_at`.
        elapsed_ms: u64,
    },
    /// At or past half the rollout window (`7.5 min..=15 min`): serve calls, and fire a lag alert (`MODE-167`).
    LagAlert {
        /// Version the Engine is still running.
        running_version: BundleVersion,
        /// Target version named in the freshness timestamp.
        target_version: BundleVersion,
        /// Elapsed milliseconds since `bundle_published_at`.
        elapsed_ms: u64,
    },
    /// Past the 15-minute rollout window (`> 900_000 ms`): refuse high-impact calls and new
    /// delegations with HTTP `503` + `Retry-After` (`MODE-165`, `MODE-166`, `MODE-182`).
    StaleRestrictHighImpactAndDelegations {
        /// Version the Engine is still running.
        running_version: BundleVersion,
        /// Target version named in the freshness timestamp.
        target_version: BundleVersion,
        /// Elapsed milliseconds since `bundle_published_at`.
        elapsed_ms: u64,
        /// `Retry-After` header value in seconds (`503`).
        retry_after_secs: NonZeroU32,
    },
}

/// Evaluates an Engine's bundle freshness strictly from `timestamp.bundle_published_at`
/// (`MODE-165`, `MODE-166`, `MODE-167`, `MODE-181`, `MODE-182`).
///
/// Elapsed time is counted from `bundle_published_at` in the signed freshness timestamp,
/// NEVER from when the Engine first heard of the new bundle (`MODE-166`).
#[must_use]
pub fn check_engine_bundle_freshness(
    running_version: BundleVersion,
    timestamp: &FreshnessTimestampBundle,
    now: UnixMillis,
) -> EngineBundleFreshness {
    if running_version >= timestamp.newest_bundle_version {
        return EngineBundleFreshness::Fresh;
    }

    let delta_i64 = now
        .as_millis()
        .saturating_sub(timestamp.bundle_published_at.as_millis())
        .max(0);
    let elapsed_ms = u64::try_from(delta_i64).unwrap_or(0);

    if elapsed_ms > ROLLOUT_WINDOW_MS {
        let retry_after_secs =
            NonZeroU32::new(DEFAULT_STALE_BUNDLE_RETRY_AFTER_SECS).unwrap_or(NonZeroU32::MIN);
        EngineBundleFreshness::StaleRestrictHighImpactAndDelegations {
            running_version,
            target_version: timestamp.newest_bundle_version,
            elapsed_ms,
            retry_after_secs,
        }
    } else if elapsed_ms >= ROLLOUT_ALERT_HALF_WINDOW_MS {
        EngineBundleFreshness::LagAlert {
            running_version,
            target_version: timestamp.newest_bundle_version,
            elapsed_ms,
        }
    } else {
        EngineBundleFreshness::InRolloutWindow { elapsed_ms }
    }
}

/// Fleet-level lag alert emitted for each Engine still on an older bundle (`POL-142`, `MODE-167`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetBundleLagAlert {
    /// Lagging Engine node identifier.
    pub node_id: String,
    /// Version currently reported by that Engine.
    pub running_version: BundleVersion,
    /// Published target version.
    pub target_version: BundleVersion,
    /// Whether the node has breached the full 15-minute rollout window (`POL-142`).
    pub window_exceeded: bool,
}

/// Evaluates all Engines in `fleet` against `timestamp` at `now`, returning one alert per
/// Engine at or past `7.5 minutes` (`MODE-167`) or `15 minutes` (`POL-142`).
#[must_use]
pub fn check_fleet_rollout_lag(
    fleet: &[EngineNodeStatus],
    timestamp: &FreshnessTimestampBundle,
    now: UnixMillis,
) -> Vec<FleetBundleLagAlert> {
    let mut alerts = Vec::new();
    for node in fleet {
        match check_engine_bundle_freshness(node.running_version, timestamp, now) {
            EngineBundleFreshness::Fresh | EngineBundleFreshness::InRolloutWindow { .. } => {}
            EngineBundleFreshness::LagAlert {
                running_version,
                target_version,
                ..
            } => {
                alerts.push(FleetBundleLagAlert {
                    node_id: node.node_id.clone(),
                    running_version,
                    target_version,
                    window_exceeded: false,
                });
            }
            EngineBundleFreshness::StaleRestrictHighImpactAndDelegations {
                running_version,
                target_version,
                ..
            } => {
                alerts.push(FleetBundleLagAlert {
                    node_id: node.node_id.clone(),
                    running_version,
                    target_version,
                    window_exceeded: true,
                });
            }
        }
    }
    alerts
}
