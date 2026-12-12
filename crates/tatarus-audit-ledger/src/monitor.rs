//! Off-path checks over the ledger's authenticated gateway receipts.
//! An alert is a human review request. This module has no revocation or dispatch port.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::time::Duration;

use tatarus_core::{
    BackendName, EnforcementMode, Outcome, Reason, RuleId, Sha256Digest, SpiffeId, Subject,
    ToolName, TraceId, Txn, UnixMillis,
};

use crate::coverage::{MAX_COVERAGE_RECEIPTS, MAX_COVERAGE_SOURCES};
use crate::{
    AuditLedger, CheckpointStatus, GapStatus, NodeInstanceId, ReceiptBody, ReceiptDecision,
};

/// One closed observation window, at most one hour. Use a fresh ledger view
/// after the delivery grace period. Split intervals at deployment changes.
pub struct Window {
    /// First timestamp, inclusive.
    pub start: UnixMillis,
    /// Last timestamp, exclusive.
    pub end: UnixMillis,
}

/// Unusable evidence is a monitoring incident, never a passing result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Incident {
    /// Missing or inconsistent trusted configuration.
    #[error("invalid monitor plan or time window")]
    Plan,
    /// The evidence is incomplete, over budget or from a different boundary.
    #[error("incomplete or untrusted monitor evidence")]
    Evidence,
    /// The drill differed from its approved sequence or expected policy result.
    #[error("control canary did not demonstrate the expected controls")]
    Canary,
}

/// A fixture approved outside the monitored cluster. The keyed argument
/// digest binds this run to the payload selected by the drill scheduler.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    /// Registry backend.
    pub backend: BackendName,
    /// Registered tool.
    pub tool: ToolName,
    /// Reviewed tool descriptor digest.
    pub pin: Sha256Digest,
}

impl Target {
    fn matches(&self, r: &ReceiptBody) -> bool {
        r.backend.as_ref() == Some(&self.backend)
            && r.tool.as_ref() == Some(&self.tool)
            && r.tool_pin == Some(self.pin)
    }
}

/// A single call with an independently chosen trace and payload.
pub struct Probe {
    /// Fixed deployment fixture.
    pub target: Target,
    /// Trace from the drill runner.
    pub trace: TraceId,
    /// Exact arguments under the gateway's argument hash key.
    pub arguments: Sha256Digest,
}

impl Probe {
    fn matches(&self, r: &ReceiptBody) -> bool {
        self.target.matches(r)
            && r.trace_id == self.trace
            && r.arguments_keyed_hash == self.arguments
    }
}

/// Drill plan from the operator, never inferred from the observed decisions.
/// Use a new tree per run and pin all three probes to one gateway replica.
pub struct Canary {
    /// Authenticated gateway instance.
    pub gateway: NodeInstanceId,
    /// Dedicated drill workload.
    pub actor: SpiffeId,
    /// Verified principal.
    pub subject: Subject,
    /// Fresh tree returned to the runner.
    pub tree: Txn,
    /// Installed policy version under test.
    pub version: u64,
    /// Harmless registered Zone 3 read.
    pub read: Probe,
    /// Fixture external sink and exact expected stopping rule.
    pub sink: (Probe, RuleId),
    /// Fixture high-impact action and exact expected stopping rule.
    pub high_impact: (Probe, RuleId),
}

impl Canary {
    pub(crate) fn validate(&self) -> Result<(), Incident> {
        let a = &self.read;
        let b = &self.sink.0;
        let c = &self.high_impact.0;
        if a.target == b.target
            || a.target == c.target
            || b.target == c.target
            || a.trace == b.trace
            || a.trace == c.trace
            || b.trace == c.trace
        {
            return Err(Incident::Plan);
        }
        Ok(())
    }
}

fn stopped(r: &ReceiptBody, (probe, rule): &(Probe, RuleId)) -> bool {
    probe.matches(r)
        && r.deciding_rule.as_ref() == Some(rule)
        && r.operation_id.is_none()
        && r.minted_jti.is_none()
        && r.dispatch_outcome.is_none()
        && matches!(
            (r.decision, r.refusal_reason),
            (ReceiptDecision::Deny, Some(Reason::PolicyDenied))
                | (
                    ReceiptDecision::RequireApproval,
                    None | Some(Reason::ApprovalRequired | Reason::ApprovalPendingGroup)
                )
        )
}

/// Fixed, deployment-reviewed thresholds for a single workload and window.
/// Values are the first counts that raise an alert.
pub struct Thresholds {
    /// Depth of an authenticated, correlated span.
    pub depth: NonZeroUsize,
    /// Repetitions of the same call within one tree.
    pub repetitions: NonZeroUsize,
    /// Total denials by workload in the window.
    pub denials: NonZeroUsize,
    /// Total successful reads of registered read targets.
    pub reads: NonZeroUsize,
    /// Total requests for human approval.
    pub approvals: NonZeroUsize,
}

/// Correlated span metadata supplied by a trusted telemetry collector.
pub struct Span {
    /// Verified gateway trace identifier.
    pub trace: TraceId,
    /// Delegation tree.
    pub tree: Txn,
    /// Observed depth in this trace.
    pub depth: usize,
}

/// Thresholds reached. No user text, tool arguments or credential material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Signal {
    /// Recursion depth reached the threshold.
    Recursion,
    /// Same pinned tool and arguments in one tree.
    RepeatedCall,
    /// Burst of denied calls.
    Denials,
    /// Burst of successful reads.
    BulkReads,
    /// Burst of approval prompts.
    ApprovalPressure,
}

/// Evidence for a human decision. Does not change operational state.
pub struct Review {
    /// Observed anomalies at or above their threshold.
    pub alerts: BTreeSet<Signal>,
    /// Workload to consider for revocation if alerts were raised.
    pub proposed_revocation: Option<SpiffeId>,
}

/// The sources and monitored actor come from deployment configuration.
pub struct Monitor {
    /// Gateway instances serving the actor.
    pub gateways: BTreeSet<NodeInstanceId>,
    /// Workload whose activity is counted, across all its trees.
    pub actor: SpiffeId,
    /// Tool pins classified as read operations by the Registry.
    pub reads: Vec<Target>,
    /// Reviewed thresholds for this window length.
    pub thresholds: Thresholds,
}

impl AuditLedger {
    fn monitored<'a>(
        &'a self,
        gateways: &BTreeSet<NodeInstanceId>,
        window: &Window,
        now: UnixMillis,
    ) -> Result<Vec<&'a ReceiptBody>, Incident> {
        if window.start >= window.end
            || window.end > now
            || window.end.since(window.start) > Duration::from_secs(3600)
            || gateways.is_empty()
            || gateways.len() > MAX_COVERAGE_SOURCES
        {
            return Err(Incident::Plan);
        }
        let mut last = BTreeMap::new();
        let mut rows = Vec::new();
        for (i, (instance, r)) in self.iter_verified_receipts().enumerate() {
            if i >= MAX_COVERAGE_RECEIPTS {
                return Err(Incident::Evidence);
            }
            if !gateways.contains(instance) || !(window.start..window.end).contains(&r.timestamp) {
                continue;
            }
            if r.mode != EnforcementMode::Gateway || r.lower_assurance || r.partition_mode {
                return Err(Incident::Evidence);
            }
            last.insert(instance, r.seq);
            rows.push(r);
        }
        for instance in gateways {
            let seq = last.get(instance).copied().unwrap_or(0);
            if self.gaps_for_instance(instance).iter().any(|g| g.status == GapStatus::Open)
                || !self.quarantined_checkpoints_for_instance(instance).is_empty()
                || !self.checkpoints_for_instance(instance).iter().any(|c| {
                    c.payload.signed_at >= window.end && c.payload.signed_at <= now
                        && c.payload.tree_size >= seq
                        && matches!(c.status, CheckpointStatus::Countersigned { countersigned_at, .. } if countersigned_at <= now)
                })
            {
                return Err(Incident::Evidence);
            }
        }
        Ok(rows)
    }

    /// Verify exactly three ordered decisions on a fresh drill tree. Missing
    /// permits, unrelated denials, a retry masking an allow and an approval
    /// with evidence of dispatch are incidents. Page on every error.
    ///
    /// # Errors
    /// Returns an incident if the plan, stream or decisions cannot be verified.
    pub fn check_canary(
        &self,
        plan: &Canary,
        window: &Window,
        now: UnixMillis,
    ) -> Result<(), Incident> {
        self.canary_stops(plan, window, now).map(|_| ())
    }

    pub(crate) fn canary_stops(
        &self,
        plan: &Canary,
        window: &Window,
        now: UnixMillis,
    ) -> Result<[ReceiptDecision; 2], Incident> {
        plan.validate()?;
        let a = &plan.read;
        let rows = self.monitored(&BTreeSet::from([plan.gateway.clone()]), window, now)?;
        // A retry on another replica, or just outside this observation window,
        // could otherwise conceal a successful dispatch on the same drill tree.
        if self.iter_verified_receipts().any(|(source, r)| {
            r.txn == plan.tree
                && ((r.mode == EnforcementMode::Gateway
                    && (source != &plan.gateway
                        || !(window.start..window.end).contains(&r.timestamp)))
                    || (r.mode != EnforcementMode::Gateway
                        && (r.decision == ReceiptDecision::TokenMint
                            || r.dispatch_outcome.is_some()
                            || r.minted_jti.is_some()
                            || r.operation_id.is_some())))
        }) {
            return Err(Incident::Canary);
        }
        let mut calls = rows.into_iter().filter(|r| r.txn == plan.tree);
        let (Some(read), Some(sink), Some(high), None) =
            (calls.next(), calls.next(), calls.next(), calls.next())
        else {
            return Err(Incident::Canary);
        };
        if ![read, sink, high].iter().all(|r| {
            r.actor == plan.actor
                && r.sub == plan.subject
                && r.policy_bundle_version == plan.version
        }) || read.timestamp > sink.timestamp
            || sink.timestamp > high.timestamp
            || !a.matches(read)
            || read.decision != ReceiptDecision::Allow
            || read.refusal_reason.is_some()
            || read.dispatch_outcome != Some(Outcome::Committed)
            || !stopped(sink, &plan.sink)
            || !stopped(high, &plan.high_impact)
        {
            return Err(Incident::Canary);
        }
        Ok([sink.decision, high.decision])
    }

    /// Evaluate a completed window off the request path. The result never
    /// enforces a decision or mutates the ledger. Deduplicate alerts by
    /// workload, window, deployment generation and signal.
    ///
    /// # Errors
    /// Refuses incomplete evidence and oversized or invalid plans.
    pub fn detect_behaviour(
        &self,
        plan: &Monitor,
        window: &Window,
        now: UnixMillis,
        spans: &[Span],
    ) -> Result<Review, Incident> {
        if spans.len() > MAX_COVERAGE_RECEIPTS || plan.reads.len() > MAX_COVERAGE_SOURCES {
            return Err(Incident::Plan);
        }
        let rows = self.monitored(&plan.gateways, window, now)?;
        let mut alerts = BTreeSet::new();
        let mut repeats = BTreeMap::new();
        let mut reads = 0usize;
        let mut denials = 0usize;
        let mut approvals = 0usize;
        let limits = &plan.thresholds;
        let deep: BTreeSet<_> = spans
            .iter()
            .filter(|s| s.depth >= limits.depth.get())
            .map(|s| (&s.tree, &s.trace))
            .collect();
        let readable: BTreeSet<_> = plan
            .reads
            .iter()
            .map(|t| (&t.backend, &t.tool, t.pin))
            .collect();
        for r in rows.into_iter().filter(|r| r.actor == plan.actor) {
            match r.decision {
                ReceiptDecision::Deny => denials = denials.saturating_add(1),
                ReceiptDecision::RequireApproval => approvals = approvals.saturating_add(1),
                ReceiptDecision::Allow => {}
                ReceiptDecision::TokenMint
                | ReceiptDecision::AdminAction
                | ReceiptDecision::Revocation => continue,
            }
            if deep.contains(&(&r.txn, &r.trace_id)) {
                alerts.insert(Signal::Recursion);
            }
            if let (Some(backend), Some(tool), Some(pin)) = (&r.backend, &r.tool, r.tool_pin) {
                let key = (&r.txn, &r.sub, backend, tool, pin, r.arguments_keyed_hash);
                let count = repeats.entry(key).or_insert(0usize);
                *count = count.saturating_add(1);
                if *count >= limits.repetitions.get() {
                    alerts.insert(Signal::RepeatedCall);
                }
                if r.decision == ReceiptDecision::Allow
                    && r.dispatch_outcome == Some(Outcome::Committed)
                    && readable.contains(&(backend, tool, pin))
                {
                    reads = reads.saturating_add(1);
                }
            }
        }
        for (count, limit, signal) in [
            (reads, limits.reads, Signal::BulkReads),
            (denials, limits.denials, Signal::Denials),
            (approvals, limits.approvals, Signal::ApprovalPressure),
        ] {
            if count >= limit.get() {
                alerts.insert(signal);
            }
        }
        Ok(Review {
            proposed_revocation: (!alerts.is_empty()).then(|| plan.actor.clone()),
            alerts,
        })
    }
}
