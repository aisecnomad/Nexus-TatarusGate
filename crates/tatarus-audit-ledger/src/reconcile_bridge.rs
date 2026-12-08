//! Three-way completeness reconciliation across Audit Ledger receipts, Token Service mints,
//! and Receipt WAL dispatch intents (`OBS-051`, `OBS-076..081`).
//!
//! Delegates operation-keyed joins directly to [`tatarus_wal::reconcile()`] ("one library
//! reconciles") and extends completeness checking to non-dispatch
//! [`tatarus_wal::statement::MintRecord`]s (`Jti` join against
//! [`AuditLedger::recorded_minted_jtis`], `OBS-076`, `OBS-078`, `OBS-079`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_core::{Jti, OperationId, Outcome, Sha256Digest, UnixMillis};
use tatarus_wal::reconcile::{
    Finding, FindingKind, RECEIPT_GRACE, ReceiptSummary, UnverifiedRecord, VerifiedRecords,
    reconcile, reconcile_with_policy,
};
use tatarus_wal::{VerifiedRecord, WalAccess, WalRecord};

use crate::chain::{AuditLedger, ReceiptBody, ReceiptDecision};

/// Structured alert classes raised by Audit Ledger completeness reconciliation (`OBS-078..081`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAlertKind {
    /// `OBS-078`: A token in the Token Service mint log has no matching request / dispatch intent.
    TokenWithoutMatchingRequest,
    /// `OBS-079`: A committed dispatch or settled mint has no receipt in the Audit Ledger.
    RequestWithoutReceipt,
    /// `OBS-080` & `OBS-051`: A dispatch intent has no closing outcome past its deadline + grace.
    IntentWithoutOutcome,
    /// `OBS-081`: A WAL record (such as a dispatch intent) failed cryptographic signature/chain verification.
    InvalidRecordSignature,
    /// A WAL integrity finding without a dedicated alert classification.
    StructuralDiscrepancy,
}

/// Actionable operator alert produced by [`reconcile_ledger_and_wal`] (`OBS-076..081`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuditAlert {
    /// Alert classification.
    pub kind: AuditAlertKind,
    /// Joined [`OperationId`], when the discrepancy concerns a dispatched operation.
    pub operation_id: Option<OperationId>,
    /// Joined token [`Jti`], when the discrepancy concerns a specific mint record.
    pub jti: Option<Jti>,
    /// Digests of the WAL records implicated in the alert.
    pub wal_record_digests: Vec<Sha256Digest>,
    /// Human-readable operator summary (contains zero secret or argument material).
    pub summary: &'static str,
}

/// Complete reconciliation report joining [`AuditLedger`] receipts with Receipt WAL / Mint records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerReconciliationReport {
    /// Raw [`tatarus_wal::Finding`]s from [`reconcile`].
    pub wal_findings: Vec<Finding>,
    /// Structured [`AuditAlert`]s (`OBS-078..081`).
    pub alerts: Vec<AuditAlert>,
}

impl LedgerReconciliationReport {
    /// Returns `true` when zero discrepancies or unverified records were found.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.wal_findings.is_empty() && self.alerts.is_empty()
    }
}

/// Verifies raw [`WalRecord`]s via `verify_record`, partitions verified vs [`UnverifiedRecord`]s,
/// and reconciles them against `ledger` at timestamp `now` (`OBS-051`, `OBS-076..081`).
///
/// For end-to-end enforcement of writer statement-kind authority (rejecting e.g. an Engine key
/// forging a `MintRecord` or `ApprovalUse` in a compromised replica or union reader,
/// `CC-SWARM-025`), prefer [`reconcile_ledger_and_wal_with_policy`].
pub fn reconcile_ledger_and_wal<F>(
    ledger: &AuditLedger,
    raw_wal_records: &[WalRecord],
    mut verify_record: F,
    now: UnixMillis,
) -> LedgerReconciliationReport
where
    F: FnMut(&WalRecord) -> Result<VerifiedRecord, tatarus_wal::RecordError>,
{
    let mut verified_list = Vec::with_capacity(raw_wal_records.len());
    let mut unverified_list = Vec::new();

    for raw in raw_wal_records {
        match verify_record(raw) {
            Ok(v) => verified_list.push(v),
            Err(err) => unverified_list.push(UnverifiedRecord::new(raw, err)),
        }
    }

    reconcile_verified_records(
        ledger,
        &VerifiedRecords::from_verified(verified_list),
        &unverified_list,
        now,
    )
}

/// Verifies raw [`WalRecord`]s via `verify_record`, enforces `access` statement-kind write
/// authority end-to-end (`CC-SWARM-025`), and reconciles them against `ledger` at `now`.
///
/// Any record whose certified signing workload is not permitted by `access` to write that
/// statement kind is excluded from the join and reported as `InvalidRecordSignature` /
/// `FindingKind::UnverifiedRecord`, preventing forged mints or approval uses from masking
/// `HighImpactWithoutMint` or `ApprovedWithoutApprovalUse`.
pub fn reconcile_ledger_and_wal_with_policy<F>(
    ledger: &AuditLedger,
    raw_wal_records: &[WalRecord],
    access: &WalAccess,
    mut verify_record: F,
    now: UnixMillis,
) -> LedgerReconciliationReport
where
    F: FnMut(&WalRecord) -> Result<VerifiedRecord, tatarus_wal::RecordError>,
{
    let mut verified_list = Vec::with_capacity(raw_wal_records.len());
    let mut unverified_list = Vec::new();

    for raw in raw_wal_records {
        match verify_record(raw) {
            Ok(v) => match v.check_access(access) {
                Ok(()) => verified_list.push(v),
                Err(err) => unverified_list.push(UnverifiedRecord::new(raw, err)),
            },
            Err(err) => unverified_list.push(UnverifiedRecord::new(raw, err)),
        }
    }

    let (verified_records, policy_rejected) =
        VerifiedRecords::from_verified_with_policy(verified_list, access);
    unverified_list.extend(policy_rejected);

    reconcile_verified_records_with_policy(ledger, &verified_records, &unverified_list, access, now)
}

fn is_valid_execution_receipt(receipt: &ReceiptBody) -> bool {
    receipt.decision == ReceiptDecision::Allow
        && matches!(receipt.dispatch_outcome, None | Some(Outcome::Committed))
}

/// Pure completeness reconciliation over already-partitioned [`VerifiedRecords`] and
/// [`UnverifiedRecord`]s, additionally enforcing `access` statement-kind authority
/// (`CC-SWARM-025`).
#[must_use]
pub fn reconcile_verified_records_with_policy(
    ledger: &AuditLedger,
    verified: &VerifiedRecords,
    unverified: &[UnverifiedRecord],
    access: &WalAccess,
    now: UnixMillis,
) -> LedgerReconciliationReport {
    use tatarus_wal::StatementKind;

    let mut filtered = VerifiedRecords::default();
    let mut extra_unverified = Vec::new();
    for r in &verified.intents {
        if access.may_write(r.subject(), StatementKind::DispatchIntent) {
            filtered.intents.push(r.clone());
        } else {
            extra_unverified.push(r.digest());
        }
    }
    for r in &verified.outcomes {
        if access.may_write(r.subject(), StatementKind::DispatchOutcome) {
            filtered.outcomes.push(r.clone());
        } else {
            extra_unverified.push(r.digest());
        }
    }
    for r in &verified.mints {
        if access.may_write(r.subject(), StatementKind::MintRecord) {
            filtered.mints.push(r.clone());
        } else {
            extra_unverified.push(r.digest());
        }
    }
    for r in &verified.approval_uses {
        if access.may_write(r.subject(), StatementKind::ApprovalUse) {
            filtered.approval_uses.push(r.clone());
        } else {
            extra_unverified.push(r.digest());
        }
    }
    for r in &verified.revocations {
        if access.may_write(r.subject(), StatementKind::RevocationAccepted) {
            filtered.revocations.push(r.clone());
        } else {
            extra_unverified.push(r.digest());
        }
    }

    let wal_findings = reconcile_with_policy(
        &verified.intents,
        &verified.outcomes,
        &verified.mints,
        &verified.approval_uses,
        &ReceiptSummary::new(collect_valid_execution_ops(ledger, &filtered)),
        unverified,
        access,
        now,
    );
    let mut report = reconcile_verified_records_inner(ledger, &filtered, wal_findings, now);
    // Ensure any policy-rejected revocation digest (which `reconcile_with_policy` skips)
    // is still surfaced as an `InvalidRecordSignature` alert.
    for digest in extra_unverified {
        let already = report
            .alerts
            .iter()
            .any(|a| a.wal_record_digests.contains(&digest));
        if !already {
            report.alerts.push(AuditAlert {
                kind: AuditAlertKind::InvalidRecordSignature,
                operation_id: None,
                jti: None,
                wal_record_digests: vec![digest],
                summary: FindingKind::UnverifiedRecord.summary(),
            });
        }
    }
    report.alerts.sort();
    report.alerts.dedup();
    report
}

fn collect_valid_execution_ops(
    ledger: &AuditLedger,
    verified: &VerifiedRecords,
) -> BTreeSet<OperationId> {
    let mut intents_by_op: BTreeMap<&OperationId, Vec<_>> = BTreeMap::new();
    for attested in &verified.intents {
        intents_by_op
            .entry(&attested.statement().operation_id)
            .or_default()
            .push(attested);
    }
    let mut valid_execution_ops: BTreeSet<OperationId> = BTreeSet::new();
    for (inst, r) in ledger.verified_receipts_with_instance() {
        if let Some(op_id) = &r.operation_id {
            let intent_ok = intents_by_op.get(op_id).is_some_and(|intents| {
                intents.iter().any(|attested| {
                    let i = attested.statement();
                    inst.node_id == i.node
                        && r.node_id == i.node
                        && r.txn == i.txn
                        && r.sub == i.sub
                        && r.actor == i.actor
                })
            });
            if is_valid_execution_receipt(r) && intent_ok {
                valid_execution_ops.insert(op_id.clone());
            }
        }
    }
    valid_execution_ops
}

/// Pure completeness reconciliation over already-partitioned [`VerifiedRecords`] and [`UnverifiedRecord`]s.
#[must_use]
pub fn reconcile_verified_records(
    ledger: &AuditLedger,
    verified: &VerifiedRecords,
    unverified: &[UnverifiedRecord],
    now: UnixMillis,
) -> LedgerReconciliationReport {
    let summary = ReceiptSummary::new(collect_valid_execution_ops(ledger, verified));
    let wal_findings = reconcile(
        &verified.intents,
        &verified.outcomes,
        &verified.mints,
        &verified.approval_uses,
        &summary,
        unverified,
        now,
    );
    reconcile_verified_records_inner(ledger, verified, wal_findings, now)
}

fn reconcile_verified_records_inner(
    ledger: &AuditLedger,
    verified: &VerifiedRecords,
    wal_findings: Vec<Finding>,
    now: UnixMillis,
) -> LedgerReconciliationReport {
    let mut intents_by_op: BTreeMap<&OperationId, Vec<_>> = BTreeMap::new();
    for attested in &verified.intents {
        intents_by_op
            .entry(&attested.statement().operation_id)
            .or_default()
            .push(attested);
    }

    let receipts = ledger.verified_receipts_with_instance();
    let mut receipts_by_op: BTreeMap<
        &OperationId,
        Vec<(&crate::chain::NodeInstanceId, &ReceiptBody)>,
    > = BTreeMap::new();
    let mut receipts_by_jti: BTreeMap<&Jti, Vec<(&crate::chain::NodeInstanceId, &ReceiptBody)>> =
        BTreeMap::new();

    for (inst, r) in &receipts {
        if let Some(op_id) = &r.operation_id {
            receipts_by_op.entry(op_id).or_default().push((*inst, *r));
        }
        if let Some(jti) = &r.minted_jti {
            receipts_by_jti.entry(jti).or_default().push((*inst, *r));
        }
    }

    let mut alerts = Vec::new();
    for finding in &wal_findings {
        // Dedicated alert classes have one-to-one WAL mappings. Every other finding
        // still raises an alert and retains its precise WAL summary and record digests.
        let alert_kind = [
            (
                FindingKind::MintWithoutIntent,
                AuditAlertKind::TokenWithoutMatchingRequest,
            ),
            (
                FindingKind::CommittedWithoutReceipt,
                AuditAlertKind::RequestWithoutReceipt,
            ),
            (
                FindingKind::IntentWithoutOutcome,
                AuditAlertKind::IntentWithoutOutcome,
            ),
            (
                FindingKind::UnverifiedRecord,
                AuditAlertKind::InvalidRecordSignature,
            ),
        ]
        .into_iter()
        .find_map(|(kind, alert)| (kind == finding.kind).then_some(alert))
        .unwrap_or(AuditAlertKind::StructuralDiscrepancy);
        alerts.push(AuditAlert {
            kind: alert_kind,
            operation_id: finding.operation_id.clone(),
            jti: None,
            wal_record_digests: finding.records.clone(),
            summary: finding.kind.summary(),
        });
    }

    let mut outcomes_by_op: BTreeMap<&OperationId, Vec<_>> = BTreeMap::new();
    for attested in &verified.outcomes {
        outcomes_by_op
            .entry(&attested.statement().operation_id)
            .or_default()
            .push(attested);
    }

    let mut mints_by_op: BTreeMap<&OperationId, BTreeSet<&Jti>> = BTreeMap::new();
    let mut mint_nodes_by_op: BTreeMap<&OperationId, BTreeSet<&tatarus_core::SpiffeId>> =
        BTreeMap::new();
    let mut mints_by_jti: BTreeMap<&Jti, Vec<_>> = BTreeMap::new();
    for attested_mint in &verified.mints {
        let mint = attested_mint.statement();
        mints_by_jti
            .entry(&mint.jti)
            .or_default()
            .push(attested_mint);
        if let Some(op_id) = &mint.operation_id {
            mints_by_op.entry(op_id).or_default().insert(&mint.jti);
            mint_nodes_by_op
                .entry(op_id)
                .or_default()
                .insert(&mint.node);
        }
        let settled = now >= mint.time.plus(RECEIPT_GRACE);
        match &mint.operation_id {
            None => {
                let has_mint_receipt = receipts_by_jti.get(&mint.jti).is_some_and(|rs| {
                    rs.iter().any(|(inst, r)| {
                        inst.node_id == mint.node
                            && r.node_id == mint.node
                            && matches!(
                                r.decision,
                                ReceiptDecision::TokenMint | ReceiptDecision::Allow
                            )
                            && r.txn == mint.txn
                            && r.sub == mint.sub
                            && r.actor == mint.actor
                    })
                });
                if settled && !has_mint_receipt {
                    alerts.push(AuditAlert {
                        kind: AuditAlertKind::TokenWithoutMatchingRequest,
                        operation_id: None,
                        jti: Some(mint.jti.clone()),
                        wal_record_digests: vec![attested_mint.digest()],
                        summary: "A minted token has no matching request or mint receipt in the Audit Ledger.",
                    });
                }
            }
            Some(op_id) => {
                let intent_nodes: BTreeSet<&tatarus_core::SpiffeId> = intents_by_op
                    .get(op_id)
                    .map(|list| list.iter().map(|a| &a.statement().node).collect())
                    .unwrap_or_default();
                // Check that once settled, a valid matching receipt from the issuing node exists.
                let matched_via_op = receipts_by_op.get(op_id).is_some_and(|rs| {
                    rs.iter().any(|(inst, r)| {
                        intent_nodes.contains(&inst.node_id)
                            && r.node_id == inst.node_id
                            && is_valid_execution_receipt(r)
                            && r.txn == mint.txn
                            && r.sub == mint.sub
                            && r.actor == mint.actor
                            && r.minted_jti.as_ref().is_none_or(|j| j == &mint.jti)
                    })
                });
                let matched_via_jti = receipts_by_jti.get(&mint.jti).is_some_and(|rs| {
                    rs.iter().any(|(inst, r)| {
                        let issuer_ok = match r.decision {
                            ReceiptDecision::Allow => intent_nodes.contains(&inst.node_id),
                            ReceiptDecision::TokenMint => inst.node_id == mint.node,
                            ReceiptDecision::Deny
                            | ReceiptDecision::RequireApproval
                            | ReceiptDecision::Revocation
                            | ReceiptDecision::AdminAction => false,
                        };
                        issuer_ok
                            && r.node_id == inst.node_id
                            && r.operation_id.as_ref() == Some(op_id)
                            && r.txn == mint.txn
                            && r.sub == mint.sub
                            && r.actor == mint.actor
                    })
                });
                if intents_by_op.contains_key(op_id)
                    && settled
                    && !matched_via_op
                    && !matched_via_jti
                {
                    let already_flagged = alerts.iter().any(|a| {
                        a.kind == AuditAlertKind::RequestWithoutReceipt
                            && a.operation_id.as_ref() == Some(op_id)
                    });
                    if !already_flagged {
                        alerts.push(AuditAlert {
                            kind: AuditAlertKind::RequestWithoutReceipt,
                            operation_id: Some(op_id.clone()),
                            jti: Some(mint.jti.clone()),
                            wal_record_digests: vec![attested_mint.digest()],
                            summary: "A request attested by the mint log and dispatch intent has no matching receipt in the Audit Ledger.",
                        });
                    }
                }
            }
        }
    }

    // Reverse and field-level consistency pass over every AuditLedger receipt naming an `operation_id`.
    for (op_id, op_receipts) in &receipts_by_op {
        let Some(op_intents) = intents_by_op.get(op_id) else {
            alerts.push(AuditAlert {
                kind: AuditAlertKind::StructuralDiscrepancy,
                operation_id: Some((*op_id).clone()),
                jti: None,
                wal_record_digests: Vec::new(),
                summary: "A receipt in the Audit Ledger names an operation ID with no dispatch intent in the Receipt WAL.",
            });
            continue;
        };

        let op_outcomes = outcomes_by_op.get(op_id);
        let op_mints = mints_by_op.get(op_id);
        let op_mint_nodes = mint_nodes_by_op.get(op_id);
        let mut op_digests: Vec<Sha256Digest> = op_intents.iter().map(|a| a.digest()).collect();
        if let Some(outcomes) = op_outcomes {
            op_digests.extend(outcomes.iter().map(|a| a.digest()));
        }
        op_digests.sort();
        op_digests.dedup();

        for (inst, receipt) in op_receipts {
            let decision_ok = receipt.decision == ReceiptDecision::Allow
                || (receipt.decision == ReceiptDecision::TokenMint
                    && receipt.minted_jti.is_some()
                    && receipt.dispatch_outcome.is_none());
            let intent_match = op_intents.iter().any(|attested| {
                let i = attested.statement();
                let issuer_matches = match receipt.decision {
                    ReceiptDecision::TokenMint => {
                        op_mint_nodes.is_some_and(|nodes| nodes.contains(&inst.node_id))
                    }
                    ReceiptDecision::Allow
                    | ReceiptDecision::Deny
                    | ReceiptDecision::RequireApproval
                    | ReceiptDecision::Revocation
                    | ReceiptDecision::AdminAction => inst.node_id == i.node,
                };
                issuer_matches
                    && receipt.node_id == inst.node_id
                    && receipt.txn == i.txn
                    && receipt.sub == i.sub
                    && receipt.actor == i.actor
            });
            let outcome_match = match (receipt.dispatch_outcome, op_outcomes) {
                (Some(r_out), Some(outcomes)) => outcomes
                    .iter()
                    .filter(|o| o.statement().resolved_by.is_none())
                    .all(|o| o.statement().outcome == r_out),
                _ => true,
            };
            let jti_match = match &receipt.minted_jti {
                Some(rjti) => op_mints.is_some_and(|set| set.contains(rjti)),
                None => true,
            };

            if !decision_ok || !intent_match || !outcome_match || !jti_match {
                alerts.push(AuditAlert {
                    kind: AuditAlertKind::StructuralDiscrepancy,
                    operation_id: Some((*op_id).clone()),
                    jti: receipt.minted_jti.clone(),
                    wal_record_digests: op_digests.clone(),
                    summary: "An Audit Ledger receipt disagrees with the Receipt WAL intent, outcome, or minted token for its operation.",
                });
            }
        }
    }

    // Check every `minted_jti` recorded in the Audit Ledger against verified WAL `MintRecord`s.
    for (jti, jti_receipts) in &receipts_by_jti {
        let Some(wal_mints) = mints_by_jti.get(jti) else {
            for (_inst, receipt) in jti_receipts {
                alerts.push(AuditAlert {
                    kind: AuditAlertKind::StructuralDiscrepancy,
                    operation_id: receipt.operation_id.clone(),
                    jti: Some((*jti).clone()),
                    wal_record_digests: Vec::new(),
                    summary: "An Audit Ledger receipt names a minted_jti with no matching MintRecord in the Receipt WAL.",
                });
            }
            continue;
        };

        let mut mint_digests: Vec<Sha256Digest> = wal_mints.iter().map(|a| a.digest()).collect();
        mint_digests.sort();
        mint_digests.dedup();

        for (inst, receipt) in jti_receipts {
            let matches_mint = wal_mints.iter().any(|attested| {
                let m = attested.statement();
                let issuer_ok = match (&m.operation_id, receipt.decision) {
                    (None, _) | (_, ReceiptDecision::TokenMint) => inst.node_id == m.node,
                    (Some(op_id), ReceiptDecision::Allow) => {
                        intents_by_op.get(op_id).is_some_and(|list| {
                            list.iter().any(|i| i.statement().node == inst.node_id)
                        })
                    }
                    _ => false,
                };
                issuer_ok
                    && receipt.node_id == inst.node_id
                    && receipt.txn == m.txn
                    && receipt.sub == m.sub
                    && receipt.actor == m.actor
                    && receipt.operation_id == m.operation_id
            });
            if !matches_mint {
                alerts.push(AuditAlert {
                    kind: AuditAlertKind::StructuralDiscrepancy,
                    operation_id: receipt.operation_id.clone(),
                    jti: Some((*jti).clone()),
                    wal_record_digests: mint_digests.clone(),
                    summary: "An Audit Ledger receipt disagrees with the WAL MintRecord for its minted_jti.",
                });
            }
        }
    }

    alerts.sort();
    alerts.dedup();

    LedgerReconciliationReport {
        wal_findings,
        alerts,
    }
}
