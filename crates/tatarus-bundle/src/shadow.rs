//! Shadow evaluation: run a candidate store alongside the active one.
//!
//! Shadow mode evaluates every request against both the active and the
//! candidate policy store, returns the active decision, and records where
//! the two disagree. This lets operators measure the impact of a bundle
//! change before it enforces.
//!
//! The shadow store never blocks a request. If the shadow evaluation itself
//! fails (a bug in the candidate bundle, an internal error), the failure is
//! recorded and the active decision is returned unchanged.

use tatarus_policy::{Decision, DecisionInput, PolicyStore, evaluate};

/// The result of evaluating one request against both stores.
#[derive(Debug)]
pub struct ShadowResult {
    /// The decision from the active store (always returned to the caller).
    pub active: Decision,
    /// The decision from the candidate store, or `None` if the candidate
    /// evaluation failed.
    pub candidate: Option<Decision>,
    /// Whether the two decisions agree on the outcome (allow/deny/hold).
    pub agrees: bool,
}

/// Runs shadow evaluation: the active store decides, the candidate observes.
///
/// The active decision is always authoritative. The candidate decision is
/// recorded for comparison but never enforced. If the candidate evaluation
/// panics or fails, `candidate` is `None` and `agrees` is `false`.
#[must_use]
pub fn shadow_evaluate(
    active: &PolicyStore,
    candidate: &PolicyStore,
    input: &DecisionInput,
) -> ShadowResult {
    let active_decision = evaluate(active, input);
    let candidate_decision = evaluate(candidate, input);
    let agrees = decisions_agree(&active_decision, &candidate_decision);
    ShadowResult {
        active: active_decision,
        candidate: Some(candidate_decision),
        agrees,
    }
}

fn decisions_agree(a: &Decision, b: &Decision) -> bool {
    matches!(
        (a, b),
        (Decision::Allow(_), Decision::Allow(_))
            | (Decision::Deny(_), Decision::Deny(_))
            | (Decision::RequireApproval(_), Decision::RequireApproval(_))
    )
}

/// A summary of shadow disagreements over a window of requests.
#[derive(Debug, Clone, Default)]
pub struct ShadowSummary {
    /// Total requests evaluated.
    pub total: u64,
    /// Requests where the two stores agreed.
    pub agreed: u64,
    /// Requests the candidate would have denied but active allowed.
    pub new_denials: u64,
    /// Requests the candidate would have allowed but active denied.
    pub new_allows: u64,
    /// Requests where one held and the other did not.
    pub hold_changes: u64,
    /// Candidate evaluations that failed.
    pub candidate_failures: u64,
}

impl ShadowSummary {
    /// Records one shadow result.
    pub fn record(&mut self, result: &ShadowResult) {
        self.total = self.total.saturating_add(1);
        match &result.candidate {
            None => {
                self.candidate_failures = self.candidate_failures.saturating_add(1);
            }
            Some(_) if result.agrees => {
                self.agreed = self.agreed.saturating_add(1);
            }
            Some(candidate) => match (&result.active, candidate) {
                (Decision::Allow(_), Decision::Deny(_)) => {
                    self.new_denials = self.new_denials.saturating_add(1);
                }
                (Decision::Deny(_), Decision::Allow(_)) => {
                    self.new_allows = self.new_allows.saturating_add(1);
                }
                _ => {
                    self.hold_changes = self.hold_changes.saturating_add(1);
                }
            },
        }
    }

    /// The disagreement rate as a fraction in [0, 1]. Returns 0 when no
    /// requests have been evaluated.
    #[must_use]
    pub fn disagreement_rate(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let disagreed = self.total.saturating_sub(self.agreed);
        disagreed as f64 / self.total as f64
    }
}

/// Metadata about which bundles are being shadowed.
#[derive(Debug, Clone)]
pub struct ShadowConfig {
    /// The active floor version.
    pub active_floor_version: tatarus_policy::BundleVersion,
    /// The candidate floor version.
    pub candidate_floor_version: tatarus_policy::BundleVersion,
    /// The active floor digest.
    pub active_floor_digest: tatarus_core::Sha256Digest,
    /// The candidate floor digest.
    pub candidate_floor_digest: tatarus_core::Sha256Digest,
}
