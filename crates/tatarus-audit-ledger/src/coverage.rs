//! Reconciles verified gateway model traffic with independently produced mode
//! receipts for an operator-selected workload and time window (`MODE-146`).

use std::collections::BTreeSet;

use tatarus_core::{
    BackendName, EnforcementMode, SpiffeId, Subject, ToolName, TraceId, Txn, UnixMillis,
};

use crate::{AuditLedger, ReceiptBody, ReceiptDecision};

/// Expected evidence for a workload that uses the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageMode {
    /// An independently signed hook decision in the verified delegation session.
    ToolHook,
    /// An independently signed boundary-sidecar decision on the same request trace.
    BoundarySidecar,
}

/// Trusted deployment inputs supplied by the Audit Ledger operator.
pub struct CoverageScope<'a> {
    /// Exact agent workload assigned to these receipt writers and model route.
    pub actor: &'a SpiffeId,
    /// Trusted gateway writers for this route.
    pub gateway_nodes: &'a BTreeSet<SpiffeId>,
    /// Trusted hook or boundary-sidecar writers assigned to this workload.
    pub evidence_nodes: &'a BTreeSet<SpiffeId>,
    /// Model route backend from the enrolled configuration.
    pub model_backend: &'a BackendName,
    /// Exact tool label on the gateway route. Use `None` for a model route
    /// whose gateway receipts carry no tool name.
    pub model_tool: Option<&'a ToolName>,
    /// Evidence expected for this scope.
    pub mode: CoverageMode,
    /// Inclusive observation start.
    pub start: UnixMillis,
    /// Exclusive observation end.
    pub end: UnixMillis,
}

/// A gateway observation with no corresponding evidence in the supplied window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageGap {
    /// Verified delegation identifier from the gateway receipt.
    pub txn: Txn,
    /// Trace identifier for a boundary-sidecar observation.
    pub trace_id: Option<TraceId>,
}

/// Evidence counts and gaps for one configured workload, route and mode.
///
/// These are observations over received receipts. Check independent collection
/// and countersigned checkpoints before drawing a deployment-wide conclusion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageReport {
    /// Distinct observed gateway sessions for hooks or request traces for sidecars.
    pub observed: usize,
    /// Gateway observations with matching independent receipts.
    pub matched: usize,
    /// Gateway observations with missing evidence.
    pub gaps: Vec<CoverageGap>,
}

/// Invalid trusted inputs supplied to coverage reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("coverage requires a valid window and independent gateway and evidence audit keys")]
pub struct CoverageError;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Observation<'a> {
    txn: &'a Txn,
    subject: &'a Subject,
    trace_id: Option<&'a TraceId>,
}

fn model_route(scope: &CoverageScope<'_>, receipt: &ReceiptBody) -> bool {
    receipt.backend.as_ref() == Some(scope.model_backend)
        && receipt.tool.as_ref() == scope.model_tool
}

impl AuditLedger {
    /// Reconciles model receipts with hook or sidecar decisions from their
    /// independently configured writers. Actor, subject and delegation must
    /// agree. Sidecar evidence also matches the configured model route and trace.
    ///
    /// # Errors
    /// Rejects invalid windows, missing writer assignments and overlapping
    /// writer identities or enrolled audit keys.
    pub fn reconcile_coverage(
        &self,
        scope: &CoverageScope<'_>,
    ) -> Result<CoverageReport, CoverageError> {
        if scope.start >= scope.end
            || scope.gateway_nodes.is_empty()
            || scope.evidence_nodes.is_empty()
            || !scope.gateway_nodes.is_disjoint(scope.evidence_nodes)
            || !self
                .enrolled_audit_keys(scope.gateway_nodes)
                .is_disjoint(&self.enrolled_audit_keys(scope.evidence_nodes))
        {
            return Err(CoverageError);
        }

        let mut gateway = BTreeSet::new();
        let mut evidence = BTreeSet::new();
        for (instance, receipt) in self.iter_verified_receipts() {
            if &receipt.actor != scope.actor
                || receipt.timestamp < scope.start
                || receipt.timestamp >= scope.end
                || !matches!(
                    receipt.decision,
                    ReceiptDecision::Allow
                        | ReceiptDecision::Deny
                        | ReceiptDecision::RequireApproval
                )
            {
                continue;
            }

            let route_matches = model_route(scope, receipt);
            let observation = Observation {
                txn: &receipt.txn,
                subject: &receipt.sub,
                trace_id: match scope.mode {
                    CoverageMode::ToolHook => None,
                    CoverageMode::BoundarySidecar => Some(&receipt.trace_id),
                },
            };
            if scope.gateway_nodes.contains(&instance.node_id)
                && receipt.mode == EnforcementMode::Gateway
                && !receipt.lower_assurance
                && route_matches
            {
                gateway.insert(observation);
            } else if scope.evidence_nodes.contains(&instance.node_id)
                && match scope.mode {
                    CoverageMode::ToolHook => {
                        receipt.mode == EnforcementMode::ToolHook && receipt.lower_assurance
                    }
                    CoverageMode::BoundarySidecar => {
                        receipt.mode == EnforcementMode::BoundarySidecar
                            && !receipt.lower_assurance
                            && route_matches
                    }
                }
            {
                evidence.insert(observation);
            }
        }

        let gaps: Vec<_> = gateway
            .difference(&evidence)
            .map(|observation| CoverageGap {
                txn: observation.txn.clone(),
                trace_id: observation.trace_id.cloned(),
            })
            .collect();
        Ok(CoverageReport {
            observed: gateway.len(),
            matched: gateway.len().saturating_sub(gaps.len()),
            gaps,
        })
    }
}
