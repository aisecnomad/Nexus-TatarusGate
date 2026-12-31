//! Three-way completeness reconciliation across Audit Ledger receipts, Token Service mints,
//! and Receipt WAL dispatch intents (`OBS-051`, `OBS-076..081`).
//!
//! Delegates operation-keyed joins directly to [`VerifiedRecords::reconcile`] ("one library
//! reconciles") and extends completeness checking to non-dispatch
//! [`tatarus_wal::statement::MintRecord`]s (`Jti` join against
//! [`AuditLedger::recorded_minted_jtis`], `OBS-076`, `OBS-078`, `OBS-079`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_core::limits::audit::INTENT_WITHOUT_OUTCOME_AFTER;
use tatarus_core::{Jti, OperationId, Outcome, Sha256Digest, UnixMillis};
use tatarus_wal::reconcile::{
    Attested, Finding, FindingKind, RECEIPT_GRACE, ReceiptSummary, UnverifiedRecord,
    VerifiedRecords,
};
use tatarus_wal::statement::{DispatchIntent, DispatchOutcome};
use tatarus_wal::{ReplicaUnion, VerifiedRecord, WalAccess, WalRecord, Writer};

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
    /// `OBS-081`: A WAL record (such as a dispatch intent) failed cryptographic signature/chain
    /// verification, or was signed by a workload that may not write that kind of record.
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
    /// Raw [`tatarus_wal::Finding`]s from [`VerifiedRecords::reconcile`].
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
/// `writers` is the grant of each kind of statement to the workload that may write it: the
/// one the WAL replicas are configured with. The ledger applies it again to the key that
/// signed each record and does not rely on a replica having applied it. A record with a
/// good signature from a workload that has no grant for its kind (a mint record or an
/// approval use signed by an enforcement point, say) is reported with the records that did
/// not verify (`OBS-081`) and is never joined, so it cannot stand in for a record that is
/// missing.
pub fn reconcile_ledger_and_wal<F>(
    ledger: &AuditLedger,
    raw_wal_records: &[WalRecord],
    writers: &WalAccess,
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

    let (verified, not_granted) = VerifiedRecords::from_verified(verified_list, writers);
    unverified_list.extend(not_granted);

    reconcile_verified_records(ledger, &verified, &unverified_list, now)
}

/// Reconcile a complete authenticated replica scan, including rejected copies.
/// An invalid copy still generates an alert if another replica has a valid one.
#[must_use]
pub fn reconcile_replica_union(
    ledger: &AuditLedger,
    union: &ReplicaUnion,
    now: UnixMillis,
) -> LedgerReconciliationReport {
    reconcile_verified_records(ledger, union.records(), union.unverified(), now)
}

// The same workload can run on several pods. Only the dispatching instance
// can account for an operation. A dispatched call always has a pinned tool.
fn matches_dispatch(
    writer: &Writer,
    receipt: &ReceiptBody,
    attested: &Attested<DispatchIntent>,
) -> bool {
    let intent = attested.statement();
    writer == attested.writer()
        && receipt.txn == intent.txn
        && receipt.sub == intent.sub
        && receipt.actor == intent.actor
        && receipt.backend.as_ref() == Some(&intent.backend)
        && receipt.tool.as_ref() == Some(&intent.tool)
        && receipt.tool_pin == Some(intent.tool_pin)
        && (!intent.high_impact || receipt.dispatch_outcome.is_some())
}

fn is_valid_execution_receipt(receipt: &ReceiptBody) -> bool {
    receipt.decision == ReceiptDecision::Allow
        && matches!(receipt.dispatch_outcome, None | Some(Outcome::Committed))
}

/// Whether a receipt's `dispatch_outcome` agrees with the Receipt WAL's authoritative
/// outcome for its operation. An empty set of outcomes never agrees by default.
///
/// The receipt and the WAL outcome that closes the intent are both written by the
/// instance that dispatched the call, and both say how the dispatch ended. The
/// authority is chosen in this order:
///
/// 1. The outcomes with no `resolved_by` that `writer` signed: how the dispatch ended.
///    The receipt must equal every one of them. An outcome signed by another instance
///    closes nothing on the WAL side either, so it cannot vouch for this receipt.
/// 2. Failing those, the resolutions that settle the operation (any outcome but
///    `unknown`), by a person or by `writer`. The dispatch-ended outcome can be lost
///    for good when its journal sets it aside as undeliverable, and a person then
///    decides. A receipt of `unknown` is what such a resolution settles; any other
///    receipt must equal every settling resolution.
/// 3. Failing both, the WAL holds nothing to compare with. The outcome is delivered
///    from a durable journal and may trail the receipt, so this agrees only while an
///    intent `writer` signed is still inside the window after which the WAL itself
///    reports it as an intent without outcome (`OBS-080`,
///    [`INTENT_WITHOUT_OUTCOME_AFTER`]). Past it, the receipt names an outcome the WAL
///    does not hold.
fn outcome_agrees(
    writer: &Writer,
    receipt_outcome: Outcome,
    intents: &[&Attested<DispatchIntent>],
    outcomes: Option<&[&Attested<DispatchOutcome>]>,
    now: UnixMillis,
) -> bool {
    let outcomes = outcomes.unwrap_or_default();
    let mut ended = outcomes
        .iter()
        .filter(|o| o.statement().resolved_by.is_none() && o.writer() == writer)
        .map(|o| o.statement().outcome)
        .peekable();
    if ended.peek().is_some() {
        return ended.all(|o| o == receipt_outcome);
    }
    let mut settled = outcomes
        .iter()
        .filter(|o| {
            let s = o.statement();
            s.resolved_by.is_some()
                && s.outcome != Outcome::Unknown
                && (s.is_persons_decision() || o.writer() == writer)
        })
        .map(|o| o.statement().outcome)
        .peekable();
    if settled.peek().is_some() {
        return receipt_outcome == Outcome::Unknown || settled.all(|o| o == receipt_outcome);
    }
    intents.iter().any(|i| {
        i.writer() == writer
            && now
                < i.statement()
                    .call_deadline
                    .plus(INTENT_WITHOUT_OUTCOME_AFTER)
    })
}

/// Pure completeness reconciliation over already-partitioned [`VerifiedRecords`] and [`UnverifiedRecord`]s.
#[must_use]
pub fn reconcile_verified_records(
    ledger: &AuditLedger,
    verified: &VerifiedRecords,
    unverified: &[UnverifiedRecord],
    now: UnixMillis,
) -> LedgerReconciliationReport {
    let mut intents_by_op: BTreeMap<&OperationId, Vec<_>> = BTreeMap::new();
    for attested in &verified.intents {
        intents_by_op
            .entry(&attested.statement().operation_id)
            .or_default()
            .push(attested);
    }

    let receipts = ledger.verified_receipts_with_writer();
    let mut receipts_by_op: BTreeMap<&OperationId, Vec<(&Writer, &ReceiptBody)>> = BTreeMap::new();
    let mut receipts_by_jti: BTreeMap<&Jti, Vec<(&Writer, &ReceiptBody)>> = BTreeMap::new();
    let mut valid_execution_ops: BTreeSet<OperationId> = BTreeSet::new();

    for (inst, r) in receipts {
        if let Some(op_id) = &r.operation_id {
            receipts_by_op.entry(op_id).or_default().push((inst, r));
            let intent_ok = intents_by_op.get(op_id).is_some_and(|intents| {
                intents
                    .iter()
                    .any(|attested| matches_dispatch(inst, r, attested))
            });
            if is_valid_execution_receipt(r) && intent_ok {
                valid_execution_ops.insert(op_id.clone());
            }
        }
        if let Some(jti) = &r.minted_jti {
            receipts_by_jti.entry(jti).or_default().push((inst, r));
        }
    }

    let summary = ReceiptSummary::new(valid_execution_ops.iter().cloned());

    let wal_findings = verified.reconcile(&summary, unverified, now);

    let mut alerts = Vec::new();
    // Index both WAL findings and later mint-only alerts. Rescanning the
    // growing alert list for each mint is quadratic after a receipt outage.
    let mut missing_receipts = BTreeSet::new();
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
        if alert_kind == AuditAlertKind::RequestWithoutReceipt
            && let Some(operation) = &finding.operation_id
        {
            missing_receipts.insert(operation);
        }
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
    let mut mints_by_jti: BTreeMap<&Jti, Vec<_>> = BTreeMap::new();
    for attested_mint in &verified.mints {
        let mint = attested_mint.statement();
        mints_by_jti
            .entry(&mint.jti)
            .or_default()
            .push(attested_mint);
        if let Some(op_id) = &mint.operation_id {
            mints_by_op.entry(op_id).or_default().insert(&mint.jti);
        }
        let settled = now >= mint.time.plus(RECEIPT_GRACE);
        match &mint.operation_id {
            None => {
                let has_mint_receipt = receipts_by_jti.get(&mint.jti).is_some_and(|rs| {
                    rs.iter().any(|(inst, r)| {
                        *inst == attested_mint.writer()
                            && r.operation_id.is_none()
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
                let matched = receipts_by_op.get(op_id).is_some_and(|rs| {
                    rs.iter().any(|(writer, r)| {
                        let issuer_ok = match r.decision {
                            ReceiptDecision::Allow => {
                                intents_by_op.get(op_id).is_some_and(|list| {
                                    list.iter().any(|i| matches_dispatch(writer, r, i))
                                }) && (is_valid_execution_receipt(r) || r.minted_jti.is_some())
                            }
                            ReceiptDecision::TokenMint => {
                                *writer == attested_mint.writer()
                                    && r.dispatch_outcome.is_none()
                                    && r.minted_jti.is_some()
                            }
                            ReceiptDecision::Deny
                            | ReceiptDecision::RequireApproval
                            | ReceiptDecision::Revocation
                            | ReceiptDecision::AdminAction => false,
                        };
                        issuer_ok
                            && r.minted_jti.as_ref().is_none_or(|j| j == &mint.jti)
                            && r.txn == mint.txn
                            && r.sub == mint.sub
                            && r.actor == mint.actor
                    })
                });
                if intents_by_op.contains_key(op_id)
                    && settled
                    && !matched
                    && missing_receipts.insert(op_id)
                {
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
                if receipt.decision == ReceiptDecision::TokenMint {
                    // The mint receipt's writer is checked against the exact
                    // JTI below, not against the dispatching gateway.
                    receipt.txn == i.txn && receipt.sub == i.sub && receipt.actor == i.actor
                } else {
                    matches_dispatch(inst, receipt, attested)
                }
            });
            let outcome_match = match receipt.dispatch_outcome {
                Some(r_out) => {
                    outcome_agrees(inst, r_out, op_intents, op_outcomes.map(Vec::as_slice), now)
                }
                None => true,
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
                    (_, ReceiptDecision::TokenMint) | (None, ReceiptDecision::Allow) => {
                        *inst == attested.writer()
                    }
                    (Some(op_id), ReceiptDecision::Allow) => {
                        intents_by_op.get(op_id).is_some_and(|list| {
                            list.iter().any(|i| matches_dispatch(inst, receipt, i))
                        })
                    }
                    _ => false,
                };
                issuer_ok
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
