//! Coverage of an agent's gateway traffic by authenticated observer receipts.
//!
//! The operator supplies the actor and deployment assignments from authenticated
//! configuration. A receipt cannot assign its own producer to a trusted role.
//! Calls use the same keyed argument-hash domain at both producers. Hook session
//! coverage is a separate correlation level because a tool event and an LLM
//! request describe different calls. Neither level establishes that a cooperative
//! producer told the truth. Run after the receipt delivery grace period and retain
//! the report with the deployment assignment and the ledger evidence pack.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use tatarus_core::{
    BackendName, EnforcementMode, Sha256Digest, SpiffeId, Subject, ToolName, TraceId, Txn,
    UnixMillis,
};

use crate::{
    AuditLedger, CheckpointStatus, GapStatus, NodeInstanceId, ReceiptBody, ReceiptDecision,
};

/// Maximum number of independent observer groups in one reconciliation.
pub const MAX_COVERAGE_GROUPS: usize = 16;
/// Maximum number of assigned producer replicas in one reconciliation.
pub const MAX_COVERAGE_SOURCES: usize = 1024;
/// Maximum number of stored receipts a single reconciliation may inspect.
pub const MAX_COVERAGE_RECEIPTS: usize = 100_000;

/// Which event identity an observer is required to cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageCorrelation {
    /// The same delegation tree, principal and actor, for hook-session coverage.
    Session,
    /// The session, trace, backend, tool, pin and keyed argument digest. Matching
    /// consumes one observer receipt for each gateway receipt, preserving retries.
    Call,
}

/// A group of interchangeable replicas observing the same agent.
#[derive(Debug, Clone)]
pub struct CoverageObserver {
    /// Deployment-attested node and pod identities authorized for this role.
    pub instances: BTreeSet<NodeInstanceId>,
    /// Mode established by the deployment record.
    pub mode: EnforcementMode,
    /// Session or exact-call correlation to perform.
    pub correlation: CoverageCorrelation,
}

/// Validated deployment assignment for one actor. Rebuild this plan when the
/// deployment changes, and split report windows at those changes.
#[derive(Debug, Clone)]
pub struct CoveragePlan {
    actor: SpiffeId,
    gateways: BTreeSet<NodeInstanceId>,
    observers: Vec<CoverageObserver>,
    route: Option<(BackendName, Option<ToolName>)>,
}

impl CoveragePlan {
    /// Builds a plan from trusted deployment configuration. Producers must be
    /// assigned exactly one role. Each group must have at least one replica.
    ///
    /// # Errors
    /// Refuses empty, overlapping or oversized assignments and gateway-mode
    /// observers, which would allow gateway traffic to attest to its own coverage.
    pub fn new(
        actor: SpiffeId,
        gateways: BTreeSet<NodeInstanceId>,
        observers: Vec<CoverageObserver>,
    ) -> Result<Self, CoverageError> {
        if gateways.is_empty()
            || gateways.len() > MAX_COVERAGE_SOURCES
            || observers.is_empty()
            || observers.len() > MAX_COVERAGE_GROUPS
        {
            return Err(CoverageError::InvalidPlan);
        }
        let mut sources = gateways.clone();
        for observer in &observers {
            if observer.instances.is_empty()
                || sources.len().saturating_add(observer.instances.len()) > MAX_COVERAGE_SOURCES
                || observer.mode == EnforcementMode::Gateway
            {
                return Err(CoverageError::InvalidPlan);
            }
            for instance in &observer.instances {
                if !sources.insert(instance.clone()) {
                    return Err(CoverageError::InvalidPlan);
                }
            }
        }
        Ok(Self {
            actor,
            gateways,
            observers,
            route: None,
        })
    }

    /// Limits gateway traffic to the configured model or tool route. Hook
    /// session evidence may name local tools. Exact-call observations are
    /// filtered to this same route.
    #[must_use]
    pub fn for_route(mut self, backend: BackendName, tool: Option<ToolName>) -> Self {
        self.route = Some((backend, tool));
        self
    }

    fn matches_route(&self, receipt: &ReceiptBody) -> bool {
        self.route.as_ref().is_none_or(|(backend, tool)| {
            receipt.backend.as_ref() == Some(backend) && receipt.tool == *tool
        })
    }
}

/// Stable location of an authenticated receipt, without content or argument data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageReceipt {
    /// Authenticated producer and pod.
    pub instance: NodeInstanceId,
    /// Sequence within that producer's chain.
    pub sequence: u64,
}

impl From<&ReceiptBody> for CoverageReceipt {
    fn from(receipt: &ReceiptBody) -> Self {
        Self {
            instance: receipt.instance_id(),
            sequence: receipt.seq,
        }
    }
}

/// A missing or contradictory source prevents a complete report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageStreamProblem {
    /// No verified checkpoint covers the window and its last relevant receipt.
    Uncheckpointed,
    /// The source has an unresolved receipt gap through the end of the window.
    OpenGap,
    /// A checkpoint in or before the window was quarantined.
    QuarantinedCheckpoint,
    /// A signed receipt claims a different mode from its deployment assignment,
    /// or overstates the assurance of a cooperative mode.
    InvalidMode,
    /// An unassigned producer claims to observe the configured actor.
    UnassignedProducer,
}

/// Source problem recorded with the precise producer identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageStreamFinding {
    /// Producer implicated in the finding.
    pub instance: NodeInstanceId,
    /// Reason its evidence is incomplete or unusable.
    pub problem: CoverageStreamProblem,
}

/// Coverage measured for one observer group in the plan's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserverCoverage {
    /// Correlation used to compute the counts.
    pub correlation: CoverageCorrelation,
    /// Number of gateway receipts with matching observer evidence.
    pub matched_gateway_calls: usize,
    /// Every gateway receipt without a match at the selected correlation level.
    pub missing: Vec<CoverageReceipt>,
    /// Observer call receipts with no gateway match. For session correlation,
    /// all events in a gateway-observed session are matched together.
    pub unmatched: Vec<CoverageReceipt>,
}

/// Reconciliation result for one actor and an inclusive time window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageReport {
    /// Inclusive first timestamp.
    pub window_start: UnixMillis,
    /// Inclusive last timestamp.
    pub window_end: UnixMillis,
    /// Gateway activity receipts considered, including denied and held calls.
    pub gateway_calls: usize,
    /// One entry per observer group, in the plan's order.
    pub observers: Vec<ObserverCoverage>,
    /// Integrity and deployment-assignment problems affecting the report.
    pub stream_findings: Vec<CoverageStreamFinding>,
}

impl CoverageReport {
    /// Whether a nonempty window reconciled at every requested level with
    /// checkpointed sources and no unresolved evidence problem.
    #[must_use]
    pub fn is_reconciled(&self) -> bool {
        self.gateway_calls > 0
            && self.stream_findings.is_empty()
            && self
                .observers
                .iter()
                .all(|observer| observer.missing.is_empty() && observer.unmatched.is_empty())
    }
}

/// A reconciliation which cannot produce a bounded, meaningful report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CoverageError {
    /// Deployment assignments are empty, contradictory or too large.
    #[error("invalid coverage deployment assignment")]
    InvalidPlan,
    /// A current or historical audit key is enrolled in more than one role.
    #[error("coverage producers share an audit key across roles")]
    SharedAuditKey,
    /// Start is after end, or the window has not finished yet.
    #[error("invalid coverage time window")]
    InvalidWindow,
    /// The ledger view exceeds the bounded scan budget. Use a smaller retained
    /// ledger view. A partial scan is never returned as successful coverage.
    #[error("coverage receipt scan limit exceeded")]
    ReceiptLimit,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct SessionKey<'a> {
    txn: &'a Txn,
    subject: &'a Subject,
    actor: &'a SpiffeId,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct CallKey<'a> {
    session: SessionKey<'a>,
    trace: &'a TraceId,
    backend: &'a Option<BackendName>,
    tool: &'a Option<ToolName>,
    pin: &'a Option<Sha256Digest>,
    arguments: &'a Sha256Digest,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum CorrelationKey<'a> {
    Session(SessionKey<'a>),
    Call(CallKey<'a>),
}

fn key(receipt: &ReceiptBody, correlation: CoverageCorrelation) -> CorrelationKey<'_> {
    let session = SessionKey {
        txn: &receipt.txn,
        subject: &receipt.sub,
        actor: &receipt.actor,
    };
    match correlation {
        CoverageCorrelation::Session => CorrelationKey::Session(session),
        CoverageCorrelation::Call => CorrelationKey::Call(CallKey {
            session,
            trace: &receipt.trace_id,
            backend: &receipt.backend,
            tool: &receipt.tool,
            pin: &receipt.tool_pin,
            arguments: &receipt.arguments_keyed_hash,
        }),
    }
}

fn activity(receipt: &ReceiptBody) -> bool {
    matches!(
        receipt.decision,
        ReceiptDecision::Allow | ReceiptDecision::Deny | ReceiptDecision::RequireApproval
    )
}

fn compare(
    gateways: &[&ReceiptBody],
    observations: &[&ReceiptBody],
    correlation: CoverageCorrelation,
) -> ObserverCoverage {
    let mut available: BTreeMap<_, VecDeque<_>> = BTreeMap::new();
    for receipt in observations {
        available
            .entry(key(receipt, correlation))
            .or_default()
            .push_back(*receipt);
    }
    let mut matched_sessions = BTreeSet::new();
    let mut result = ObserverCoverage {
        correlation,
        matched_gateway_calls: 0,
        missing: Vec::new(),
        unmatched: Vec::new(),
    };
    for receipt in gateways {
        let identity = key(receipt, correlation);
        let matched = match correlation {
            CoverageCorrelation::Call => available
                .get_mut(&identity)
                .and_then(VecDeque::pop_front)
                .is_some(),
            CoverageCorrelation::Session => {
                let found = available.contains_key(&identity);
                if found {
                    matched_sessions.insert(identity);
                }
                found
            }
        };
        if matched {
            result.matched_gateway_calls = result.matched_gateway_calls.saturating_add(1);
        } else {
            result.missing.push(CoverageReceipt::from(*receipt));
        }
    }
    for (identity, receipts) in available {
        if !matched_sessions.contains(&identity) {
            result
                .unmatched
                .extend(receipts.into_iter().map(CoverageReceipt::from));
        }
    }
    result
}

impl AuditLedger {
    /// Reconciles ledger-authenticated traffic for an actor against trusted
    /// deployment assignments, preserving exact-call multiplicity. All sources
    /// require a countersigned checkpoint through the inclusive window end.
    /// Historical gaps and quarantines are retained conservatively as findings.
    /// Run after the deployment's delivery grace period and rerun after recovery.
    ///
    /// # Errors
    /// Refuses unfinished or reversed windows and more than
    /// [`MAX_COVERAGE_RECEIPTS`] stored receipts, including out-of-window records.
    pub fn reconcile_coverage(
        &self,
        plan: &CoveragePlan,
        window_start: UnixMillis,
        window_end: UnixMillis,
        now: UnixMillis,
    ) -> Result<CoverageReport, CoverageError> {
        if window_start > window_end || window_end > now {
            return Err(CoverageError::InvalidWindow);
        }
        let mut audit_keys = self.enrolled_audit_keys(&plan.gateways);
        for observer in &plan.observers {
            let observer_keys = self.enrolled_audit_keys(&observer.instances);
            if !audit_keys.is_disjoint(&observer_keys) {
                return Err(CoverageError::SharedAuditKey);
            }
            audit_keys.extend(observer_keys);
        }
        let mut assigned: BTreeMap<&NodeInstanceId, EnforcementMode> = plan
            .gateways
            .iter()
            .map(|instance| (instance, EnforcementMode::Gateway))
            .collect();
        for observer in &plan.observers {
            assigned.extend(
                observer
                    .instances
                    .iter()
                    .map(|instance| (instance, observer.mode)),
            );
        }
        let mut receipts_by_source: BTreeMap<&NodeInstanceId, Vec<&ReceiptBody>> = BTreeMap::new();
        let mut last_sequences: BTreeMap<&NodeInstanceId, u64> = BTreeMap::new();
        let mut findings = Vec::new();
        let mut bad_sources = BTreeSet::new();
        for (index, (instance, receipt)) in self.iter_verified_receipts().enumerate() {
            if index >= MAX_COVERAGE_RECEIPTS {
                return Err(CoverageError::ReceiptLimit);
            }
            if receipt.timestamp < window_start || receipt.timestamp > window_end {
                continue;
            }
            if assigned.contains_key(instance) {
                last_sequences
                    .entry(instance)
                    .and_modify(|seq| *seq = (*seq).max(receipt.seq))
                    .or_insert(receipt.seq);
            }
            if receipt.actor != plan.actor || !activity(receipt) {
                continue;
            }
            let expected_mode = assigned.get(instance);
            let problem = match expected_mode {
                None => Some(CoverageStreamProblem::UnassignedProducer),
                Some(mode)
                    if *mode != receipt.mode
                        || (!mode.is_boundary() && !receipt.lower_assurance) =>
                {
                    Some(CoverageStreamProblem::InvalidMode)
                }
                Some(_) => None,
            };
            if let Some(problem) = problem {
                if bad_sources.insert(instance.clone()) {
                    findings.push(CoverageStreamFinding {
                        instance: instance.clone(),
                        problem,
                    });
                }
                continue;
            }
            let needs_route = plan.gateways.contains(instance)
                || plan.observers.iter().any(|observer| {
                    observer.correlation == CoverageCorrelation::Call
                        && observer.instances.contains(instance)
                });
            if needs_route && !plan.matches_route(receipt) {
                continue;
            }
            receipts_by_source
                .entry(instance)
                .or_default()
                .push(receipt);
        }
        for instance in assigned.keys() {
            let last_seq = last_sequences.get(instance).copied().unwrap_or(0);
            let checkpointed = self.checkpoints_for_instance(instance).iter().any(|checkpoint| {
                checkpoint.payload.signed_at >= window_end
                    && checkpoint.payload.signed_at <= now
                    && checkpoint.payload.tree_size >= last_seq
                    && matches!(checkpoint.status, CheckpointStatus::Countersigned { countersigned_at, .. } if countersigned_at <= now)
            });
            if !checkpointed {
                findings.push(CoverageStreamFinding {
                    instance: (*instance).clone(),
                    problem: CoverageStreamProblem::Uncheckpointed,
                });
            }
            if self
                .gaps_for_instance(instance)
                .iter()
                .any(|gap| gap.detected_at <= window_end && gap.status == GapStatus::Open)
            {
                findings.push(CoverageStreamFinding {
                    instance: (*instance).clone(),
                    problem: CoverageStreamProblem::OpenGap,
                });
            }
            if self
                .quarantined_checkpoints_for_instance(instance)
                .iter()
                .any(|checkpoint| checkpoint.checkpoint.received_at <= window_end)
            {
                findings.push(CoverageStreamFinding {
                    instance: (*instance).clone(),
                    problem: CoverageStreamProblem::QuarantinedCheckpoint,
                });
            }
        }
        let gateways: Vec<_> = plan
            .gateways
            .iter()
            .filter_map(|source| receipts_by_source.get(source))
            .flatten()
            .copied()
            .collect();
        let observers = plan
            .observers
            .iter()
            .map(|observer| {
                let receipts: Vec<_> = observer
                    .instances
                    .iter()
                    .filter_map(|source| receipts_by_source.get(source))
                    .flatten()
                    .copied()
                    .collect();
                compare(&gateways, &receipts, observer.correlation)
            })
            .collect();
        Ok(CoverageReport {
            window_start,
            window_end,
            gateway_calls: gateways.len(),
            observers,
            stream_findings: findings,
        })
    }
}
