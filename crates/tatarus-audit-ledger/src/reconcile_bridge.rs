//! Three-way completeness reconciliation across Audit Ledger receipts, Token Service mints,
//! and Receipt WAL dispatch intents (`OBS-051`, `OBS-076..081`).
//!
//! Delegates operation-keyed joins directly to [`tatarus_wal::reconcile()`] ("one library
//! reconciles") and extends completeness checking to non-dispatch
//! [`tatarus_wal::statement::MintRecord`]s (`Jti` join against
//! [`AuditLedger::recorded_minted_jtis`], `OBS-076`, `OBS-078`, `OBS-079`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tatarus_core::{Jti, OperationId, Sha256Digest, UnixMillis};
use tatarus_wal::reconcile::{
    Finding, FindingKind, RECEIPT_GRACE, ReceiptSummary, UnverifiedRecord, VerifiedRecords,
    reconcile,
};
use tatarus_wal::{VerifiedRecord, WalRecord};

use crate::chain::AuditLedger;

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

/// Pure completeness reconciliation over already-partitioned [`VerifiedRecords`] and [`UnverifiedRecord`]s.
#[must_use]
pub fn reconcile_verified_records(
    ledger: &AuditLedger,
    verified: &VerifiedRecords,
    unverified: &[UnverifiedRecord],
    now: UnixMillis,
) -> LedgerReconciliationReport {
    let receipt_ops = ledger.recorded_operation_ids();
    let receipt_jtis = ledger.recorded_minted_jtis();
    let summary = ReceiptSummary::new(receipt_ops.iter().cloned());

    let wal_findings = reconcile(
        &verified.intents,
        &verified.outcomes,
        &verified.mints,
        &verified.approval_uses,
        &summary,
        unverified,
        now,
    );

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

    // Also reconcile every MintRecord against AuditLedger receipts (`OBS-076`, `OBS-078`, `OBS-079`):
    // - If a MintRecord has `operation_id: None` (e.g. a non-dispatch renewal/exchange) and no receipt
    //   in the Audit Ledger carries its `jti` after `RECEIPT_GRACE`, raise `TokenWithoutMatchingRequest`!
    // - If a Receipt in the Audit Ledger records a dispatched `operation_id` that has NO `DispatchIntent`
    //   in the WAL (`OBS-077` reverse direction), raise `StructuralDiscrepancy`!
    let intent_ops: BTreeSet<&OperationId> = verified
        .intents
        .iter()
        .map(|a| &a.statement().operation_id)
        .collect();

    for attested_mint in &verified.mints {
        let mint = attested_mint.statement();
        let settled = now >= mint.time.plus(RECEIPT_GRACE);
        match &mint.operation_id {
            None => {
                if settled && !receipt_jtis.contains(&mint.jti) {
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
                // If an intent exists (so `MintWithoutIntent` did not fire), check that once settled,
                // a receipt exists for either the operation or the minted `jti` (`OBS-076`, `OBS-079`).
                if intent_ops.contains(op_id)
                    && settled
                    && !receipt_ops.contains(op_id)
                    && !receipt_jtis.contains(&mint.jti)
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
                            summary: "A request attested by the mint log and dispatch intent has no receipt in the Audit Ledger.",
                        });
                    }
                }
            }
        }
    }

    for op_id in &receipt_ops {
        if !intent_ops.contains(op_id) {
            alerts.push(AuditAlert {
                kind: AuditAlertKind::StructuralDiscrepancy,
                operation_id: Some(op_id.clone()),
                jti: None,
                wal_record_digests: Vec::new(),
                summary: "A receipt in the Audit Ledger names an operation ID with no dispatch intent in the Receipt WAL.",
            });
        }
    }

    alerts.sort();
    alerts.dedup();

    LedgerReconciliationReport {
        wal_findings,
        alerts,
    }
}
