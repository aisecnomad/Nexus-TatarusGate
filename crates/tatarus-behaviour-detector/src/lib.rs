//! Fixed-threshold behavioural anomaly detection for Nexus TatarusGate.
//!
//! The behaviour detector sits between gate 3 (admission) and gate 5 (policy)
//! on the decision path. It enforces deterministic, fixed-threshold limits
//! that do not depend on a model: call frequency, step budgets, loop
//! detection, and tool-repetition ceilings. Every check is fail-closed: a
//! clock or counter that cannot be read denies the request.
//!
//! # Design principles
//!
//! 1. **Deterministic.** Every threshold is a number in a [`Profile`]. No
//!    classifier, no model, no learned parameter. Two engineers reading the
//!    profile agree on what it allows.
//! 2. **Restrict-only.** The detector can deny a request or flag a tree for
//!    review. It can never permit one or weaken a restriction set by policy.
//! 3. **No ambient authority.** The detector reads a [`Clock`] it is given
//!    and counters it is handed. It opens no socket and reads no file.
//! 4. **Bounded work.** Every check is O(1) or O(window) where the window
//!    has a fixed upper bound. No check allocates on the decision path.
//!
//! # What this crate does not do
//!
//! It does not run classifiers, talk to an auditor model, or learn from
//! traffic. Those belong to the inspection pipeline (`tatarus-inspection`).
//! It does not enforce policy (that is `tatarus-policy`) or token lifetime
//! (that is `tatarus-token`). It watches the shape of a tree's behaviour
//! against fixed limits.

mod canary;
mod counters;
mod profile;
mod verdict;

pub use canary::{CanaryOutcome, CanaryProbe, CanaryRecord};
pub use counters::{CallRecord, TreeCounters};
pub use profile::{Profile, ProfileError, DEFAULT_PROFILE};
pub use verdict::{Anomaly, AnomalyKind, Verdict};

use tatarus_core::{Clock, SpiffeId};

/// Checks one call against the tree's counters and the active profile.
///
/// Returns [`Verdict::Pass`] when every threshold holds, or
/// [`Verdict::Deny`] with the first anomaly that broke. The caller must
/// deny the request on any non-pass verdict; this function does not
/// enforce the denial.
///
/// The counters are updated in place: even a denied call is counted, so
/// that a burst of denied calls still advances the frequency window and
/// a retry storm does not reset the detector.
#[must_use]
pub fn check(
    profile: &Profile,
    counters: &mut TreeCounters,
    record: &CallRecord,
    clock: &dyn Clock,
) -> Verdict {
    let now = clock.now();

    // 1. Step budget: has the tree exceeded its lifetime call count?
    if counters.total_calls >= profile.max_calls_per_tree {
        return Verdict::Deny(Anomaly {
            kind: AnomalyKind::StepBudgetExhausted,
            tree: record.tree_id.clone(),
            detail: counters.total_calls,
            threshold: profile.max_calls_per_tree,
        });
    }

    // 2. Call frequency: too many calls in the sliding window?
    counters.record_call(now);
    let recent = counters.calls_in_window(now, profile.frequency_window_ms);
    if recent > profile.max_calls_per_window {
        return Verdict::Deny(Anomaly {
            kind: AnomalyKind::CallFrequencyExceeded,
            tree: record.tree_id.clone(),
            detail: recent,
            threshold: profile.max_calls_per_window,
        });
    }

    // 3. Tool repetition: same tool called too many times in a row?
    let repetitions = counters.record_tool(&record.tool_name);
    if repetitions > profile.max_consecutive_same_tool {
        return Verdict::Deny(Anomaly {
            kind: AnomalyKind::ToolRepetitionExceeded,
            tree: record.tree_id.clone(),
            detail: repetitions,
            threshold: profile.max_consecutive_same_tool,
        });
    }

    // 4. Loop detection: same (tool, argument_digest) pair repeated?
    let loop_count = counters.record_call_signature(&record.call_signature);
    if loop_count > profile.max_identical_calls {
        return Verdict::Deny(Anomaly {
            kind: AnomalyKind::LoopDetected,
            tree: record.tree_id.clone(),
            detail: loop_count,
            threshold: profile.max_identical_calls,
        });
    }

    // 5. Concurrent calls: too many in-flight for this tree?
    if u64::from(counters.in_flight) >= profile.max_concurrent_calls {
        return Verdict::Deny(Anomaly {
            kind: AnomalyKind::ConcurrencyExceeded,
            tree: record.tree_id.clone(),
            detail: counters.in_flight as u64,
            threshold: profile.max_concurrent_calls,
        });
    }
    counters.in_flight = counters.in_flight.saturating_add(1);

    counters.total_calls = counters.total_calls.saturating_add(1);
    Verdict::Pass
}

/// Records that a call has completed, decrementing the in-flight counter.
pub fn complete(counters: &mut TreeCounters) {
    counters.in_flight = counters.in_flight.saturating_sub(1);
}

/// Runs the hourly control canary against the detector.
///
/// The canary sends a synthetic call sequence that must trip each
/// threshold, confirming the detector is not silently broken. Returns
/// [`CanaryOutcome::Healthy`] only when every probe triggered the
/// expected denial.
#[must_use]
pub fn run_canary(
    profile: &Profile,
    canary_identity: &SpiffeId,
    clock: &dyn Clock,
) -> CanaryOutcome {
    canary::run(profile, canary_identity, clock)
}
