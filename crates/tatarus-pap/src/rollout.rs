//! Staged policy rollout, canary verification, automatic rollback and
//! Engine convergence tracking (`POL-135`, `POL-141`, `POL-142`).
//!
//! Policy changes progress through explicit stages:
//! `Draft -> ShadowEvaluated -> CanaryRunning -> CanaryPassed -> Published`
//! (or `RolledBack`). Publication is refused unless a canary has explicitly
//! passed (`POL-141`), a jump in denials or errors triggers automatic rollback
//! to the last good bundle (`POL-135`), and [`ConvergenceTracker`] verifies
//! that every Engine converges onto the published version within the rollout
//! window (`POL-142`).

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::UnixMillis;
use tatarus_policy::BundleVersion;
use thiserror::Error;

/// Scale for integer rate comparisons: 10,000 basis points = 100.00%.
const BPS_SCALE: u128 = 10_000;

/// Thresholds governing automatic canary pass/fail and rollback (`POL-135`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryThresholds {
    /// Minimum canary samples required before declaring the canary passed.
    pub min_samples: u64,
    /// Maximum allowed increase in denial rate above baseline, in basis points
    /// (e.g. `200` = +2.00%).
    pub max_denial_rate_increase_bps: u32,
    /// Maximum allowed increase in error rate above baseline, in basis points
    /// (e.g. `50` = +0.50%).
    pub max_error_rate_increase_bps: u32,
}

impl Default for CanaryThresholds {
    fn default() -> Self {
        Self {
            min_samples: 100,
            max_denial_rate_increase_bps: 200,
            max_error_rate_increase_bps: 50,
        }
    }
}

/// Request/denial/error counts observed during a baseline or canary window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrafficMetrics {
    /// Total requests evaluated in the observation window.
    pub total_requests: u64,
    /// Total policy denials observed.
    pub denials: u64,
    /// Total policy/evaluation errors observed.
    pub errors: u64,
}

impl TrafficMetrics {
    /// Denial rate in basis points (`0..=10_000`), computed with integer math.
    /// Returns `0` if `total_requests == 0`.
    #[must_use]
    pub fn denial_rate_bps(self) -> u32 {
        rate_bps(self.denials, self.total_requests)
    }

    /// Error rate in basis points (`0..=10_000`), computed with integer math.
    /// Returns `0` if `total_requests == 0`.
    #[must_use]
    pub fn error_rate_bps(self) -> u32 {
        rate_bps(self.errors, self.total_requests)
    }
}

fn rate_bps(numerator: u64, denominator: u64) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let clamped_num = numerator.min(denominator);
    let num = u128::from(clamped_num).saturating_mul(BPS_SCALE);
    let den = u128::from(denominator);
    let bps = num.checked_div(den).unwrap_or(0).min(BPS_SCALE);
    u32::try_from(bps).unwrap_or(10_000)
}

/// Cause recorded when automatic rollback triggers (`POL-135`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RollbackCause {
    /// Denial rate jumped beyond [`CanaryThresholds::max_denial_rate_increase_bps`].
    DenialJump {
        /// Baseline denial rate (bps).
        baseline_bps: u32,
        /// Canary denial rate (bps).
        canary_bps: u32,
        /// Allowed delta (bps).
        max_increase_bps: u32,
    },
    /// Error rate jumped beyond [`CanaryThresholds::max_error_rate_increase_bps`].
    ErrorJump {
        /// Baseline error rate (bps).
        baseline_bps: u32,
        /// Canary error rate (bps).
        canary_bps: u32,
        /// Allowed delta (bps).
        max_increase_bps: u32,
    },
}

/// Lifecycle state of a staged policy rollout (`POL-135`, `POL-141`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloutStage {
    /// Candidate bundle created; shadow evaluation not yet run.
    Draft,
    /// Shadow evaluation completed; canary not yet started.
    ShadowEvaluated,
    /// Canary is collecting traffic metrics.
    CanaryRunning,
    /// Canary met minimum samples with no denial/error jump (`POL-141`).
    CanaryPassed,
    /// Bundle published globally after passing canary (`POL-141`).
    Published {
        /// Time of publication (explicit clock).
        published_at: UnixMillis,
    },
    /// Canary triggered automatic rollback to `restored_version` (`POL-135`).
    RolledBack {
        /// Last good bundle version restored.
        restored_version: BundleVersion,
        /// Recorded cause of the automatic rollback.
        cause: RollbackCause,
    },
}

/// Errors returned by invalid rollout state transitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RolloutError {
    /// Publication attempted before canary passed (`POL-141`).
    #[error("bundle publication refused: canary has not passed (current stage: {stage:?})")]
    CanaryNotPassed {
        /// Current stage of the rollout.
        stage: RolloutStage,
    },
    /// Transition attempted from an incompatible stage.
    #[error("invalid rollout transition from stage {stage:?}")]
    InvalidTransition {
        /// Current stage.
        stage: RolloutStage,
    },
}

/// Result of evaluating one canary telemetry snapshot (`POL-135`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryObservation {
    /// Not enough samples yet, and no threshold breach so far.
    Collecting {
        /// Samples collected so far.
        samples: u64,
        /// Samples required to pass.
        required: u64,
    },
    /// Canary passed all checks and is eligible for publication (`POL-141`).
    Passed,
    /// Canary breached a threshold and rolled back automatically (`POL-135`).
    AutoRolledBack {
        /// Last good bundle version restored.
        restored_version: BundleVersion,
        /// Cause of rollback.
        cause: RollbackCause,
    },
}

/// Stateful rollout controller for one policy bundle change (`POL-135`, `POL-141`).
#[derive(Debug, Clone)]
pub struct StagedRollout {
    last_good_version: BundleVersion,
    candidate_version: BundleVersion,
    thresholds: CanaryThresholds,
    stage: RolloutStage,
}

impl StagedRollout {
    /// Begins a new staged rollout for `candidate_version` replacing
    /// `last_good_version`.
    #[must_use]
    pub const fn new(
        last_good_version: BundleVersion,
        candidate_version: BundleVersion,
        thresholds: CanaryThresholds,
    ) -> Self {
        Self {
            last_good_version,
            candidate_version,
            thresholds,
            stage: RolloutStage::Draft,
        }
    }

    /// Current rollout stage.
    #[must_use]
    pub const fn stage(&self) -> RolloutStage {
        self.stage
    }

    /// Candidate bundle version under rollout.
    #[must_use]
    pub const fn candidate_version(&self) -> BundleVersion {
        self.candidate_version
    }

    /// Last good bundle version restored on rollback.
    #[must_use]
    pub const fn last_good_version(&self) -> BundleVersion {
        self.last_good_version
    }

    /// Records completion of shadow evaluation (`Draft -> ShadowEvaluated`).
    ///
    /// # Errors
    /// Returns [`RolloutError::InvalidTransition`] if not in `Draft`.
    pub fn mark_shadow_evaluated(&mut self) -> Result<(), RolloutError> {
        if self.stage != RolloutStage::Draft {
            return Err(RolloutError::InvalidTransition { stage: self.stage });
        }
        self.stage = RolloutStage::ShadowEvaluated;
        Ok(())
    }

    /// Starts the canary stage (`ShadowEvaluated -> CanaryRunning`).
    ///
    /// # Errors
    /// Returns [`RolloutError::InvalidTransition`] if not in `ShadowEvaluated`.
    pub fn start_canary(&mut self) -> Result<(), RolloutError> {
        if self.stage != RolloutStage::ShadowEvaluated {
            return Err(RolloutError::InvalidTransition { stage: self.stage });
        }
        self.stage = RolloutStage::CanaryRunning;
        Ok(())
    }

    /// Evaluates canary metrics against baseline metrics (`POL-135`).
    ///
    /// Error jumps are checked before denial jumps (and checked even before
    /// `min_samples` is reached whenever `canary.total_requests > 0` so a broken
    /// policy rolls back fast!). When no jump occurs and
    /// `canary.total_requests >= thresholds.min_samples`, transitions to
    /// [`RolloutStage::CanaryPassed`].
    ///
    /// # Errors
    /// Returns [`RolloutError::InvalidTransition`] if not in `CanaryRunning`.
    pub fn observe_canary(
        &mut self,
        baseline: TrafficMetrics,
        canary: TrafficMetrics,
    ) -> Result<CanaryObservation, RolloutError> {
        if self.stage != RolloutStage::CanaryRunning {
            return Err(RolloutError::InvalidTransition { stage: self.stage });
        }

        if canary.total_requests > 0 {
            let base_err = baseline.error_rate_bps();
            let can_err = canary.error_rate_bps();
            if can_err.saturating_sub(base_err) > self.thresholds.max_error_rate_increase_bps {
                let cause = RollbackCause::ErrorJump {
                    baseline_bps: base_err,
                    canary_bps: can_err,
                    max_increase_bps: self.thresholds.max_error_rate_increase_bps,
                };
                self.stage = RolloutStage::RolledBack {
                    restored_version: self.last_good_version,
                    cause,
                };
                return Ok(CanaryObservation::AutoRolledBack {
                    restored_version: self.last_good_version,
                    cause,
                });
            }

            let base_deny = baseline.denial_rate_bps();
            let can_deny = canary.denial_rate_bps();
            if can_deny.saturating_sub(base_deny) > self.thresholds.max_denial_rate_increase_bps {
                let cause = RollbackCause::DenialJump {
                    baseline_bps: base_deny,
                    canary_bps: can_deny,
                    max_increase_bps: self.thresholds.max_denial_rate_increase_bps,
                };
                self.stage = RolloutStage::RolledBack {
                    restored_version: self.last_good_version,
                    cause,
                };
                return Ok(CanaryObservation::AutoRolledBack {
                    restored_version: self.last_good_version,
                    cause,
                });
            }
        }

        if canary.total_requests >= self.thresholds.min_samples {
            self.stage = RolloutStage::CanaryPassed;
            Ok(CanaryObservation::Passed)
        } else {
            Ok(CanaryObservation::Collecting {
                samples: canary.total_requests,
                required: self.thresholds.min_samples,
            })
        }
    }

    /// Publishes the candidate bundle (`POL-141`).
    ///
    /// Refuses unless the canary has explicitly passed.
    ///
    /// # Errors
    /// Returns [`RolloutError::CanaryNotPassed`] for any stage other than
    /// [`RolloutStage::CanaryPassed`].
    pub fn publish(&mut self, now: UnixMillis) -> Result<BundleVersion, RolloutError> {
        if self.stage != RolloutStage::CanaryPassed {
            return Err(RolloutError::CanaryNotPassed { stage: self.stage });
        }
        self.stage = RolloutStage::Published { published_at: now };
        Ok(self.candidate_version)
    }
}

/// Convergence status of all Engines after bundle publication (`POL-142`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConvergenceStatus {
    /// Every registered Engine is running `target_version` (or newer).
    Converged,
    /// Rollout window has not yet elapsed; `pending_engines` are still catching up.
    InProgress {
        /// Engines still reporting a version older than `target_version`.
        pending_engines: Vec<String>,
    },
    /// Rollout window expired with one or more Engines still lagging (`POL-142` alert!).
    LaggingAlert {
        /// Engines that failed to converge within `rollout_window`.
        lagging_engines: Vec<String>,
    },
}

/// Tracks Engine bundle version convergence within the rollout window (`POL-142`).
#[derive(Debug, Clone)]
pub struct ConvergenceTracker {
    target_version: BundleVersion,
    published_at: UnixMillis,
    rollout_window: Duration,
    engines: BTreeMap<String, BundleVersion>,
}

impl ConvergenceTracker {
    /// Creates a convergence tracker for a newly published bundle (`POL-142`).
    #[must_use]
    pub fn new(
        target_version: BundleVersion,
        published_at: UnixMillis,
        rollout_window: Duration,
        engine_ids: impl IntoIterator<Item = (String, BundleVersion)>,
    ) -> Self {
        Self {
            target_version,
            published_at,
            rollout_window,
            engines: engine_ids.into_iter().collect(),
        }
    }

    /// Records the latest bundle version reported by `engine_id`.
    pub fn report_engine_version(&mut self, engine_id: impl Into<String>, version: BundleVersion) {
        self.engines.insert(engine_id.into(), version);
    }

    /// Evaluates convergence as of explicit timestamp `now` (`POL-142`).
    #[must_use]
    pub fn check(&self, now: UnixMillis) -> ConvergenceStatus {
        let lagging: Vec<String> = self
            .engines
            .iter()
            .filter(|(_, ver)| **ver < self.target_version)
            .map(|(id, _)| id.clone())
            .collect();

        if lagging.is_empty() {
            return ConvergenceStatus::Converged;
        }

        let elapsed = now.since(self.published_at);
        if elapsed > self.rollout_window {
            ConvergenceStatus::LaggingAlert {
                lagging_engines: lagging,
            }
        } else {
            ConvergenceStatus::InProgress {
                pending_engines: lagging,
            }
        }
    }
}
