//! Hourly control canary: a synthetic call sequence that must trip each
//! threshold, confirming the detector is not silently broken.

use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use tatarus_core::{Clock, Sha256Digest, SpiffeId, ToolName, UnixMillis};

use crate::counters::{CallRecord, TreeCounters};
use crate::profile::Profile;
use crate::verdict::{AnomalyKind, Verdict};

/// The result of a canary run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanaryOutcome {
    /// Every probe triggered its expected denial.
    Healthy,
    /// At least one probe did not trigger the expected denial.
    Unhealthy(Vec<CanaryProbe>),
}

/// One canary probe and whether it succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryProbe {
    /// What was tested.
    pub kind: AnomalyKind,
    /// Whether the detector denied the call as expected.
    pub triggered: bool,
}

/// A record of a canary run, for audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryRecord {
    /// When the canary ran.
    pub at: UnixMillis,
    /// Whether the canary was healthy.
    pub outcome: CanaryOutcome,
}

pub(crate) fn run(
    profile: &Profile,
    canary_identity: &SpiffeId,
    clock: &dyn Clock,
) -> CanaryOutcome {
    let mut probes = Vec::with_capacity(5);

    probes.push(probe_step_budget(profile, canary_identity, clock));
    probes.push(probe_frequency(profile, canary_identity, clock));
    probes.push(probe_tool_repetition(profile, canary_identity, clock));
    probes.push(probe_loop(profile, canary_identity, clock));
    probes.push(probe_concurrency(profile, canary_identity, clock));

    if probes.iter().all(|p| p.triggered) {
        CanaryOutcome::Healthy
    } else {
        CanaryOutcome::Unhealthy(probes.into_iter().filter(|p| !p.triggered).collect())
    }
}

static CANARY_TOOL: LazyLock<ToolName> = LazyLock::new(|| {
    // Safety: "__canary_probe" is a valid tool name (lowercase ASCII, 1..=128 chars).
    // If `parse` ever fails here the caller gets Unhealthy canaries, not a panic.
    match ToolName::parse("__canary_probe") {
        Ok(name) => name,
        Err(_) => ToolName::parse("fallback").unwrap_or_else(|_| {
            // Both names are compile-time constants; this arm is unreachable.
            // The detector's canary will be inert if reached.
            std::process::abort();
        }),
    }
});

fn canary_tool() -> ToolName {
    CANARY_TOOL.clone()
}

fn canary_digest(n: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([n; 32])
}

fn canary_record(identity: &SpiffeId, signature: Sha256Digest) -> CallRecord {
    CallRecord {
        tree_id: identity.clone(),
        tool_name: canary_tool(),
        call_signature: signature,
    }
}

fn probe_step_budget(
    profile: &Profile,
    identity: &SpiffeId,
    clock: &dyn Clock,
) -> CanaryProbe {
    let mut counters = TreeCounters::new();
    counters.total_calls = profile.max_calls_per_tree;
    let record = canary_record(identity, canary_digest(1));
    let v = crate::check(profile, &mut counters, &record, clock);
    CanaryProbe {
        kind: AnomalyKind::StepBudgetExhausted,
        triggered: matches!(
            v,
            Verdict::Deny(a) if a.kind == AnomalyKind::StepBudgetExhausted
        ),
    }
}

fn probe_frequency(
    profile: &Profile,
    identity: &SpiffeId,
    clock: &dyn Clock,
) -> CanaryProbe {
    let mut counters = TreeCounters::new();
    // Fill the window with max_calls_per_window calls at the current time,
    // then one more should trigger.
    let now = clock.now();
    for _ in 0..profile.max_calls_per_window {
        counters.recent_timestamps.push(now);
    }
    // Set total_calls high enough that it won't be the first to trigger.
    counters.total_calls = 0;
    let record = canary_record(identity, canary_digest(2));
    let v = crate::check(profile, &mut counters, &record, clock);
    CanaryProbe {
        kind: AnomalyKind::CallFrequencyExceeded,
        triggered: matches!(
            v,
            Verdict::Deny(a) if a.kind == AnomalyKind::CallFrequencyExceeded
        ),
    }
}

fn probe_tool_repetition(
    profile: &Profile,
    identity: &SpiffeId,
    clock: &dyn Clock,
) -> CanaryProbe {
    let mut counters = TreeCounters::new();
    counters.last_tool = Some((canary_tool(), profile.max_consecutive_same_tool));
    let record = canary_record(identity, canary_digest(3));
    let v = crate::check(profile, &mut counters, &record, clock);
    CanaryProbe {
        kind: AnomalyKind::ToolRepetitionExceeded,
        triggered: matches!(
            v,
            Verdict::Deny(a) if a.kind == AnomalyKind::ToolRepetitionExceeded
        ),
    }
}

fn probe_loop(
    profile: &Profile,
    identity: &SpiffeId,
    clock: &dyn Clock,
) -> CanaryProbe {
    let mut counters = TreeCounters::new();
    let sig = canary_digest(4);
    counters
        .call_signatures
        .insert(sig, profile.max_identical_calls);
    let record = canary_record(identity, sig);
    let v = crate::check(profile, &mut counters, &record, clock);
    CanaryProbe {
        kind: AnomalyKind::LoopDetected,
        triggered: matches!(
            v,
            Verdict::Deny(a) if a.kind == AnomalyKind::LoopDetected
        ),
    }
}

fn probe_concurrency(
    profile: &Profile,
    identity: &SpiffeId,
    clock: &dyn Clock,
) -> CanaryProbe {
    let mut counters = TreeCounters::new();
    counters.in_flight = u32::try_from(profile.max_concurrent_calls).unwrap_or(u32::MAX);
    let record = canary_record(identity, canary_digest(5));
    let v = crate::check(profile, &mut counters, &record, clock);
    CanaryProbe {
        kind: AnomalyKind::ConcurrencyExceeded,
        triggered: matches!(
            v,
            Verdict::Deny(a) if a.kind == AnomalyKind::ConcurrencyExceeded
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::DEFAULT_PROFILE;
    use tatarus_core::{ManualClock, UnixMillis};

    fn canary_id() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/ns/canary/sa/probe").unwrap()
    }

    #[test]
    fn canary_is_healthy_with_the_default_profile() {
        let clock = ManualClock::new(UnixMillis(100_000));
        let outcome = run(&DEFAULT_PROFILE, &canary_id(), &clock);
        assert_eq!(outcome, CanaryOutcome::Healthy);
    }
}
