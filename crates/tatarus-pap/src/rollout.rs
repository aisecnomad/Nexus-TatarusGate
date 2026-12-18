//! Shadow evaluation, staged canary rollout with automatic rollback, fleet
//! `annotationSemantics` qualification, and the 15-minute rollout freshness window
//! (`POL-134..135`, `POL-138`, `POL-141..142`, `MODE-162`, `MODE-165..170`,
//! `MODE-181..182`, `RMP-052`).

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, TrustDomain, UnixMillis};
use tatarus_policy::{BundleVersion, DecisionInput, PolicyStore, evaluate};

use crate::bundle::{PolicyBundleDocument, PolicyBundleKind, TeamBundleEntry};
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
///
/// The canary detects over-restriction only: it rolls back when the denial or
/// `policy_error` rate rises above baseline. A candidate that is too permissive
/// lowers the denial rate and passes; the publish-time proofs and the shadow
/// diff are what catch a weakened policy (`CCA-042`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanaryThresholds {
    /// Minimum requests that must be observed on the canary before it can pass.
    ///
    /// [`RolloutPipeline::evaluate_canary`] treats `0` as `1`: a canary that saw
    /// no traffic never passes (`CCA-042`).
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
    ///
    /// It means that at least one, and at least `min_canary_requests`, canary
    /// requests showed no rise in denials or `policy_error`s. It does not mean
    /// the candidate denies everything it should (`CCA-042`).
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

/// A freshness statement older than this is not a live feed (`TG-AUD-092`).
/// Five seconds is five missed one-second issuances.
pub const MAX_FRESHNESS_STATEMENT_AGE_MS: u64 = 5_000;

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
    /// When this statement was signed. A frozen feed keeps `bundle_published_at`
    /// and an old `issued_at`.
    pub issued_at: UnixMillis,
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
    /// `CCA-038`: A signed bundle marked `is_rollback` carries policy content that
    /// this pipeline never published, so it is new content and may not skip the canary.
    #[error(
        "rollback bundle version {version} carries policy content this pipeline never published"
    )]
    RollbackContentNotPublished {
        /// Version of the refused rollback bundle.
        version: BundleVersion,
    },
}

/// Staged policy rollout state machine (`POL-134..135`, `POL-141`, `MODE-168..170`, `MODE-181`).
///
/// Guarantees that:
/// 1. Normal candidates traverse `Staged -> Linted -> Proved -> ScenariosPassed -> ShadowEvaluated -> CanaryRunning -> CanaryPassed -> Published` in exact order (`POL-134`).
/// 2. No un-canaried or failed-canary candidate is ever named in [`Self::freshness_bundle_fields`] (`POL-141`, `MODE-168`).
/// 3. Verified rollback bundles (`is_rollback = true`) publish without waiting for a canary (`MODE-170`),
///    once lint and proofs are recorded, and only when their policy content is content this
///    pipeline published before (`CCA-038`).
/// 4. While administration is idle or down, [`Self::freshness_bundle_fields`] continues naming `last_published` (`MODE-181`).
///
/// Candidates enter only through [`Self::stage_verified_bundle`]. The record of
/// published content lives in memory: a pipeline built with [`Self::new`] knows no
/// content, so it refuses every rollback bundle until it has published that content
/// itself. A rollback after the publisher restarts therefore needs that record to
/// be kept elsewhere; this pipeline fails closed without it.
///
/// ```compile_fail,E0624
/// # use tatarus_core::UnixMillis;
/// # use tatarus_pap::RolloutPipeline;
/// # use tatarus_policy::BundleVersion;
/// let mut pipeline = RolloutPipeline::new(BundleVersion(1), UnixMillis(0));
/// // The unchecked path that trusts a bare `is_rollback` is private (`CCA-038`).
/// assert!(pipeline.stage_candidate(BundleVersion(2), 1, true, tatarus_crypto::sha256(b"")).is_ok());
/// ```
#[derive(Debug, Clone)]
pub struct RolloutPipeline {
    last_published: PublishedBundleRecord,
    published_contents: BTreeSet<Sha256Digest>,
    candidate_version: Option<BundleVersion>,
    candidate_semantics: u32,
    candidate_is_rollback: bool,
    candidate_content: Option<Sha256Digest>,
    stage: Option<RolloutStage>,
    stage_log: Vec<&'static str>,
}

/// The policy content of a platform bundle that a rollback re-signs: everything
/// but the version, the `is_rollback` flag and the `floor_exceptions`, which
/// `rollback_platform_bundle` sets afresh (`CCA-038`).
#[derive(Serialize)]
struct PlatformContent<'a> {
    trust_domain: &'a TrustDomain,
    annotation_semantics: u32,
    policy_schema: &'a str,
    floor_cedar: &'a str,
    teams: &'a [TeamBundleEntry],
}

/// SHA-256 over the canonical JSON of a platform bundle's [`PlatformContent`].
fn platform_content_digest(
    doc: &PolicyBundleDocument,
    floor_cedar: &str,
    teams: &[TeamBundleEntry],
) -> Result<Sha256Digest, RolloutError> {
    let bytes = tatarus_canon::canonical_bytes_of(&PlatformContent {
        trust_domain: &doc.trust_domain,
        annotation_semantics: doc.annotation_semantics,
        policy_schema: &doc.policy_schema,
        floor_cedar,
        teams,
    })
    .map_err(|e| RolloutError::BundleVerification(e.to_string()))?;
    Ok(tatarus_crypto::sha256(&bytes))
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
            published_contents: BTreeSet::new(),
            candidate_version: None,
            candidate_semantics: 1,
            candidate_is_rollback: false,
            candidate_content: None,
            stage: None,
            stage_log: Vec::new(),
        }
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
        issued_at: UnixMillis,
    ) -> FreshnessTimestampBundle {
        FreshnessTimestampBundle {
            newest_revocation_list,
            newest_bundle_version: self.last_published.version,
            bundle_published_at: self.last_published.published_at,
            issued_at,
        }
    }

    /// Cryptographically verifies a signed DSSE policy bundle against `roots` and stages it,
    /// deriving `version`, `annotation_semantics`, and `is_rollback` directly from the
    /// two-signer-verified [`crate::bundle::PolicyBundleDocument`] (`F105-4`, `AG-AUD-006`).
    ///
    /// Only a platform bundle rolls out: Engines load nothing else, and team policy
    /// ships inside the platform bundle. A standalone team bundle is refused, so it
    /// can neither advance the rollout's version nor claim a rollback (`CC-SWARM-022`).
    ///
    /// A signature says who wrote a bundle, not that its content was ever published.
    /// A bundle marked `is_rollback` is staged only when its policy content (trust
    /// domain, `annotation_semantics`, policy schema, floor and teams) is content
    /// this pipeline published before; anything else would skip the canary with
    /// new content (`CCA-038`).
    ///
    /// # Errors
    /// Returns [`RolloutError::BundleVerification`] on DSSE/signer/schema failure or a
    /// standalone team bundle, [`RolloutError::RollbackContentNotPublished`] for a
    /// rollback bundle whose content this pipeline never published, or
    /// [`RolloutError::CandidateVersionNotHigher`] if `doc.version <= last_published.version`.
    pub fn stage_verified_bundle(
        &mut self,
        envelope: &tatarus_crypto::dsse::Envelope,
        roots: &tatarus_trust::TrustRoots,
        as_of: UnixMillis,
    ) -> Result<PolicyBundleDocument, RolloutError> {
        let (doc, _) = crate::bundle::verify_policy_bundle_envelope(envelope, roots, as_of)
            .map_err(|e| RolloutError::BundleVerification(e.to_string()))?;
        let PolicyBundleKind::Platform {
            floor_cedar, teams, ..
        } = &doc.kind
        else {
            return Err(RolloutError::BundleVerification(
                crate::bundle::BundleLoadError::ExpectedPlatformBundle.to_string(),
            ));
        };
        let content = platform_content_digest(&doc, floor_cedar, teams)?;
        let version = BundleVersion(doc.version);
        if doc.is_rollback && !self.published_contents.contains(&content) {
            return Err(RolloutError::RollbackContentNotPublished { version });
        }
        self.stage_candidate(version, doc.annotation_semantics, doc.is_rollback, content)?;
        Ok(doc)
    }

    /// Registers a new candidate bundle version for staged rollout (`POL-134`).
    ///
    /// Private: it trusts `is_rollback` and `content` as given, so only
    /// [`Self::stage_verified_bundle`] calls it, with values taken from the
    /// verified document (`CCA-038`, `AG-AUD-006`).
    fn stage_candidate(
        &mut self,
        version: BundleVersion,
        annotation_semantics: u32,
        is_rollback: bool,
        content: Sha256Digest,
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
        self.candidate_content = Some(content);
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
    /// It records only that the caller ran the proofs. The pipeline does not bind
    /// that to the staged content digest, so the caller must run them on the
    /// candidate it staged; [`sign_platform_bundle`](crate::sign_platform_bundle)
    /// runs them on what it signs.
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

    /// Evaluates canary traffic against baseline (`POL-135`, `POL-141`).
    ///
    /// - `policy_error` jumps trigger immediate automatic rollback (`total_requests >= 1`).
    /// - Denial-rate jumps trigger early automatic rollback once a minimum statistical
    ///   floor (`min(min_canary_requests, 10).max(1)`) has been observed so a single
    ///   legitimate denial on request #1 (`1/1 = 10_000 bps`) cannot DoS rollouts (`NTG-SWARM-026`).
    /// - The canary passes only after `max(min_canary_requests, 1)` requests: a
    ///   minimum of `0` does not let a canary with no traffic pass (`CCA-042`).
    ///
    /// Only rises in the denial or `policy_error` rate count, so the canary detects
    /// over-restriction only. A too-permissive candidate passes it (`CCA-042`).
    ///
    /// # Errors
    /// Returns [`RolloutError::StageOrderViolation`] unless [`RolloutStage::CanaryRunning`].
    pub fn evaluate_canary(
        &mut self,
        baseline: TrafficWindow,
        canary: TrafficWindow,
        thresholds: CanaryThresholds,
    ) -> Result<CanaryOutcome, RolloutError> {
        self.expect_stage(&RolloutStage::CanaryRunning, "canary_evaluate")?;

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

        let required = thresholds.min_canary_requests.max(1);
        if canary.total_requests < required {
            return Ok(CanaryOutcome::InsufficientTraffic {
                observed: canary.total_requests,
                required,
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
    /// - For signed rollback bundles (`is_rollback == true`), whose content
    ///   [`Self::stage_verified_bundle`] matched to content published before, publishes from
    ///   [`RolloutStage::Proved`] without waiting for a canary (`MODE-170`): lint and the
    ///   publish-time proofs must have been recorded on the rollback content (`CCA-038`).
    /// - Records the published content, so a later rollback may name it (`CCA-038`).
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
            self.expect_stage(&RolloutStage::Proved, "publish_rollback")?;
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
        self.last_published = record.clone();
        if let Some(content) = self.candidate_content {
            self.published_contents.insert(content);
        }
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

/// Maximum forward clock skew tolerated on a freshness statement (`500 ms`, `MODE-182`).
pub const MAX_FRESHNESS_FUTURE_SKEW_MS: i64 = 500;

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
    let retry_after_secs =
        NonZeroU32::new(DEFAULT_STALE_BUNDLE_RETRY_AFTER_SECS).unwrap_or(NonZeroU32::MIN);
    let raw_statement_delta = now.as_millis().checked_sub(timestamp.issued_at.as_millis());
    // Refuse statements issued too far in the future or whose `bundle_published_at`
    // postdates `issued_at`, and enforce inclusive `>= 5_000 ms` age cutoff.
    if timestamp.bundle_published_at > timestamp.issued_at
        || raw_statement_delta.is_none_or(|delta| delta < -MAX_FRESHNESS_FUTURE_SKEW_MS)
    {
        return EngineBundleFreshness::StaleRestrictHighImpactAndDelegations {
            running_version,
            target_version: timestamp.newest_bundle_version,
            elapsed_ms: u64::MAX,
            retry_after_secs,
        };
    }
    let statement_age = u64::try_from(raw_statement_delta.unwrap_or(0).max(0)).unwrap_or(u64::MAX);
    if statement_age >= MAX_FRESHNESS_STATEMENT_AGE_MS {
        return EngineBundleFreshness::StaleRestrictHighImpactAndDelegations {
            running_version,
            target_version: timestamp.newest_bundle_version,
            elapsed_ms: statement_age,
            retry_after_secs,
        };
    }
    if running_version >= timestamp.newest_bundle_version {
        return EngineBundleFreshness::Fresh;
    }

    let delta_i64 = now
        .as_millis()
        .saturating_sub(timestamp.bundle_published_at.as_millis())
        .max(0);
    let elapsed_ms = u64::try_from(delta_i64).unwrap_or(0);

    if elapsed_ms >= ROLLOUT_WINDOW_MS {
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
