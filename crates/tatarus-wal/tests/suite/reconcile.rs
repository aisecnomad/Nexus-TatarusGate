//! Reconciliation: one test for each finding, the boundaries of the rules
//! that depend on time, and a clean run.

use std::time::Duration;

use tatarus_core::limits::audit::INTENT_WITHOUT_OUTCOME_AFTER;
use tatarus_core::{KeyCustody, OperationId, Outcome, Sha256Digest, UnixMillis};
use tatarus_crypto::{Signer, dsse};
use tatarus_wal::reconcile::RECEIPT_GRACE;
use tatarus_wal::statement::{DispatchIntent, payload_type};
use tatarus_wal::{
    Finding, FindingKind, ReceiptSummary, Statement, UnverifiedRecord, VerifiedRecord, WalRecord,
    reconcile,
};

use crate::common::{
    NOW, Node, Pki, approval_use, approved_mint, engine, high_impact_intent, intent, key_id, mint,
    op, outcome, revocation, sorted, token_service,
};

/// Every call in these tests is written at [`NOW`] and must end a minute
/// later, so an intent is reported without an outcome from this time on.
fn overdue() -> UnixMillis {
    NOW.plus(Duration::from_secs(60))
        .plus(INTENT_WITHOUT_OUTCOME_AFTER)
}

struct World {
    pki: Pki,
    engine: Node,
    tokens: Node,
}

fn world() -> World {
    let pki = Pki::new(KeyCustody::Hardware);
    let engine = pki.node(&engine());
    let tokens = pki.node(&token_service());
    World {
        pki,
        engine,
        tokens,
    }
}

impl World {
    fn intent(&self, n: u8) -> VerifiedRecord {
        self.pki
            .verified(&self.engine, &Statement::Intent(intent(&engine(), n, NOW)))
    }

    fn high_impact_intent(&self, n: u8) -> VerifiedRecord {
        self.pki.verified(
            &self.engine,
            &Statement::Intent(high_impact_intent(&engine(), n, NOW)),
        )
    }

    fn outcome(&self, n: u8, result: Outcome, at: UnixMillis) -> VerifiedRecord {
        self.pki.verified(
            &self.engine,
            &Statement::Outcome(outcome(&engine(), n, at, result)),
        )
    }

    fn mint(&self, token: u8, operation: Option<u8>) -> VerifiedRecord {
        self.pki.verified(
            &self.tokens,
            &Statement::Mint(mint(&token_service(), token, operation, NOW)),
        )
    }

    fn approved_mint(&self, token: u8, operation: u8) -> VerifiedRecord {
        self.pki.verified(
            &self.tokens,
            &Statement::Mint(approved_mint(&token_service(), token, operation, NOW)),
        )
    }

    fn approval(&self, n: u8, at: UnixMillis) -> VerifiedRecord {
        self.pki.verified(
            &self.tokens,
            &Statement::ApprovalUse(approval_use(n, at, key_id())),
        )
    }
}

fn run(
    records: Vec<VerifiedRecord>,
    receipts: &ReceiptSummary,
    unverified: &[UnverifiedRecord],
    now: UnixMillis,
) -> Vec<Finding> {
    let records = sorted(records);
    reconcile(
        &records.intents,
        &records.outcomes,
        &records.mints,
        &records.approval_uses,
        receipts,
        unverified,
        now,
    )
}

fn no_receipts() -> ReceiptSummary {
    ReceiptSummary::default()
}

fn receipts(operations: &[u8]) -> ReceiptSummary {
    ReceiptSummary::new(operations.iter().copied().map(op))
}

fn kinds(findings: &[Finding]) -> Vec<FindingKind> {
    findings.iter().map(|f| f.kind).collect()
}

fn digests(records: &[&VerifiedRecord]) -> Vec<Sha256Digest> {
    let mut digests: Vec<Sha256Digest> = records.iter().map(|r| r.digest()).collect();
    digests.sort();
    digests
}

// ---- A clean run ----------------------------------------------------------

#[test]
fn records_that_agree_with_each_other_give_no_findings() {
    let w = world();
    let late = overdue().plus(Duration::from_secs(3_600));
    let committed_at = NOW.plus(Duration::from_secs(2));
    let records = vec![
        // A high-impact call, approved, minted for, committed, with a receipt.
        w.high_impact_intent(1),
        w.approved_mint(1, 1),
        w.approval(1, NOW),
        w.outcome(1, Outcome::Committed, committed_at),
        // A call the backend rejected.
        w.intent(2),
        w.outcome(2, Outcome::Rejected, committed_at),
        // A high-impact call that never left the node: no mint is expected.
        w.high_impact_intent(3),
        w.outcome(3, Outcome::NotSent, committed_at),
        // A token that is not for a dispatch.
        w.mint(9, None),
        // A kill. It joins to nothing.
        w.pki
            .verified(&w.tokens, &Statement::RevocationAccepted(revocation(NOW))),
    ];
    assert_eq!(
        run(records, &receipts(&[1]), &[], late),
        Vec::<Finding>::new()
    );
}

#[test]
fn nothing_at_all_gives_no_findings() {
    assert!(run(Vec::new(), &no_receipts(), &[], NOW).is_empty());
}

// ---- Intent without outcome ----------------------------------------------

#[test]
fn an_intent_with_no_outcome_five_minutes_after_its_deadline_is_reported() {
    let w = world();
    let intent = w.intent(1);
    let findings = run(vec![intent.clone()], &no_receipts(), &[], overdue());
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::IntentWithoutOutcome,
            operation_id: Some(op(1)),
            records: vec![intent.digest()],
        }]
    );
}

#[test]
fn an_intent_is_not_reported_before_five_minutes_after_its_deadline() {
    let w = world();
    let just_before = overdue().minus(Duration::from_millis(1));
    assert!(run(vec![w.intent(1)], &no_receipts(), &[], just_before).is_empty());
    // Not even after the call deadline itself: the call may still be running.
    let at_deadline = NOW.plus(Duration::from_secs(60));
    assert!(run(vec![w.intent(1)], &no_receipts(), &[], at_deadline).is_empty());
}

#[test]
fn an_intent_with_an_outcome_of_any_kind_is_not_reported() {
    let w = world();
    for result in [
        Outcome::Committed,
        Outcome::Rejected,
        Outcome::NotSent,
        Outcome::Unknown,
    ] {
        let records = vec![w.intent(1), w.outcome(1, result, NOW)];
        let findings = run(records, &receipts(&[1]), &[], overdue());
        assert!(
            !kinds(&findings).contains(&FindingKind::IntentWithoutOutcome),
            "{result:?}"
        );
    }
}

#[test]
fn an_intent_with_no_outcome_is_unknown_and_not_a_failure() {
    assert_eq!(
        FindingKind::IntentWithoutOutcome.close_as(),
        Some(Outcome::Unknown)
    );
}

// ---- Outcome without intent ----------------------------------------------

#[test]
fn an_outcome_with_no_intent_is_reported() {
    let w = world();
    let outcome = w.outcome(2, Outcome::Rejected, NOW);
    let findings = run(vec![outcome.clone()], &no_receipts(), &[], NOW);
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::OutcomeWithoutIntent,
            operation_id: Some(op(2)),
            records: vec![outcome.digest()],
        }]
    );
}

#[test]
fn an_intent_for_another_operation_does_not_explain_an_outcome() {
    let w = world();
    let findings = run(
        vec![w.intent(1), w.outcome(2, Outcome::Rejected, NOW)],
        &no_receipts(),
        &[],
        NOW,
    );
    assert_eq!(kinds(&findings), vec![FindingKind::OutcomeWithoutIntent]);
    assert_eq!(findings[0].operation_id, Some(op(2)));
}

// ---- Mint without intent --------------------------------------------------

#[test]
fn a_mint_for_an_operation_with_no_intent_is_reported() {
    let w = world();
    let mint = w.mint(3, Some(3));
    let findings = run(vec![mint.clone()], &no_receipts(), &[], NOW);
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::MintWithoutIntent,
            operation_id: Some(op(3)),
            records: vec![mint.digest()],
        }]
    );
}

#[test]
fn a_mint_that_names_no_operation_is_not_joined() {
    let w = world();
    assert!(run(vec![w.mint(3, None)], &no_receipts(), &[], overdue()).is_empty());
}

#[test]
fn a_mint_with_an_intent_is_not_reported() {
    let w = world();
    let findings = run(
        vec![w.intent(3), w.mint(3, Some(3))],
        &no_receipts(),
        &[],
        NOW,
    );
    assert!(findings.is_empty());
}

// ---- High-impact without mint --------------------------------------------

#[test]
fn a_high_impact_intent_that_left_the_node_with_no_mint_is_reported() {
    let w = world();
    for result in [Outcome::Committed, Outcome::Rejected, Outcome::Unknown] {
        let intent = w.high_impact_intent(4);
        let outcome = w.outcome(4, result, NOW);
        let approval = w.approval(4, NOW);
        let findings = run(
            vec![intent.clone(), approval, outcome.clone()],
            &receipts(&[4]),
            &[],
            NOW,
        );
        assert_eq!(
            findings,
            vec![Finding {
                kind: FindingKind::HighImpactWithoutMint,
                operation_id: Some(op(4)),
                records: digests(&[&intent, &outcome]),
            }],
            "{result:?}"
        );
    }
}

#[test]
fn a_high_impact_intent_is_not_reported_when_it_has_a_mint_or_never_left_the_node() {
    let w = world();
    let with_mint = run(
        vec![
            w.high_impact_intent(4),
            w.approved_mint(1, 4),
            w.approval(4, NOW),
            w.outcome(4, Outcome::Committed, NOW),
        ],
        &receipts(&[4]),
        &[],
        NOW,
    );
    assert!(with_mint.is_empty());

    let not_sent = run(
        vec![w.high_impact_intent(4), w.outcome(4, Outcome::NotSent, NOW)],
        &no_receipts(),
        &[],
        NOW,
    );
    assert!(not_sent.is_empty());

    // No outcome yet is not an outcome other than not_sent.
    let pending = run(vec![w.high_impact_intent(4)], &no_receipts(), &[], NOW);
    assert!(pending.is_empty());

    // A call that is not high-impact needs no mint record.
    let low = run(
        vec![w.intent(4), w.outcome(4, Outcome::Committed, NOW)],
        &receipts(&[4]),
        &[],
        NOW,
    );
    assert!(low.is_empty());
}

#[test]
fn a_mint_for_another_operation_is_not_this_operations_mint() {
    let w = world();
    let findings = run(
        vec![
            w.high_impact_intent(4),
            w.approval(4, NOW),
            w.mint(1, Some(5)),
            w.outcome(4, Outcome::Committed, NOW),
        ],
        &receipts(&[4]),
        &[],
        NOW,
    );
    assert!(kinds(&findings).contains(&FindingKind::HighImpactWithoutMint));
    assert!(kinds(&findings).contains(&FindingKind::MintWithoutIntent));
}

// ---- Approval use without outcome ----------------------------------------

#[test]
fn an_approval_use_that_never_reached_an_outcome_is_reported_to_be_closed_as_unknown() {
    let w = world();
    let intent = w.high_impact_intent(5);
    let approval = w.approval(5, NOW);
    let findings = run(
        vec![intent.clone(), w.approved_mint(1, 5), approval.clone()],
        &no_receipts(),
        &[],
        overdue(),
    );
    assert!(findings.contains(&Finding {
        kind: FindingKind::ApprovalUseWithoutOutcome,
        operation_id: Some(op(5)),
        records: vec![approval.digest()],
    }));
    assert_eq!(
        FindingKind::ApprovalUseWithoutOutcome.close_as(),
        Some(Outcome::Unknown)
    );
}

#[test]
fn an_approval_use_is_not_reported_while_the_call_may_still_be_running() {
    let w = world();
    let records = vec![
        w.high_impact_intent(5),
        w.approved_mint(1, 5),
        w.approval(5, NOW),
    ];
    let findings = run(
        records,
        &no_receipts(),
        &[],
        overdue().minus(Duration::from_millis(1)),
    );
    assert!(findings.is_empty());
}

#[test]
fn an_approval_use_with_an_outcome_is_not_reported() {
    let w = world();
    let records = vec![
        w.high_impact_intent(5),
        w.approved_mint(1, 5),
        w.approval(5, NOW),
        w.outcome(5, Outcome::Rejected, NOW),
    ];
    assert!(run(records, &no_receipts(), &[], overdue()).is_empty());
}

#[test]
fn an_approval_use_with_no_intent_is_judged_from_its_own_time() {
    let w = world();
    let approval = w.approval(5, NOW);
    let due = NOW.plus(INTENT_WITHOUT_OUTCOME_AFTER);
    assert!(
        run(
            vec![approval.clone()],
            &no_receipts(),
            &[],
            due.minus(Duration::from_millis(1))
        )
        .is_empty()
    );
    let findings = run(vec![approval], &no_receipts(), &[], due);
    assert_eq!(
        kinds(&findings),
        vec![FindingKind::ApprovalUseWithoutOutcome]
    );
}

// ---- Conflicting intents --------------------------------------------------

#[test]
fn two_different_intents_for_one_operation_are_reported() {
    let w = world();
    let first = w.intent(6);
    let second = w.pki.verified(
        &w.engine,
        &Statement::Intent(DispatchIntent {
            registry_version: 9,
            ..intent(&engine(), 6, NOW)
        }),
    );
    let findings = run(
        vec![first.clone(), second.clone()],
        &no_receipts(),
        &[],
        NOW,
    );
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::ConflictingIntents,
            operation_id: Some(op(6)),
            records: digests(&[&first, &second]),
        }]
    );
}

#[test]
fn the_same_intent_read_from_two_replicas_is_one_intent() {
    let w = world();
    let findings = run(vec![w.intent(6), w.intent(6)], &no_receipts(), &[], NOW);
    assert!(findings.is_empty());
    // And it is reported once, not twice, when it has no outcome.
    let findings = run(
        vec![w.intent(6), w.intent(6)],
        &no_receipts(),
        &[],
        overdue(),
    );
    assert_eq!(kinds(&findings), vec![FindingKind::IntentWithoutOutcome]);
}

#[test]
fn a_mint_for_another_tree_is_not_the_intents_call() {
    let w = world();
    let intent = w.intent(7);
    let mut minted = crate::common::mint(&token_service(), 1, Some(7), NOW);
    minted.txn = crate::common::txn(2);
    let minted = w.pki.verified(&w.tokens, &Statement::Mint(minted));
    let findings = run(
        vec![intent.clone(), minted.clone()],
        &no_receipts(),
        &[],
        NOW,
    );
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::TxnDisagreement,
            operation_id: Some(op(7)),
            records: digests(&[&intent, &minted]),
        }]
    );
}

#[test]
fn a_mint_for_another_request_is_not_the_intents_call() {
    let w = world();
    let intent = w.intent(7);
    let mut minted = crate::common::mint(&token_service(), 1, Some(7), NOW);
    minted.request_digest = Some(crate::common::digest(99));
    let minted = w.pki.verified(&w.tokens, &Statement::Mint(minted));
    let findings = run(
        vec![intent.clone(), minted.clone()],
        &no_receipts(),
        &[],
        NOW,
    );
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::RequestDigestDisagreement,
            operation_id: Some(op(7)),
            records: digests(&[&intent, &minted]),
        }]
    );
}

#[test]
fn a_mint_that_omits_the_request_digest_disagrees_with_its_intent_cca_049() {
    let w = world();
    let intent = w.intent(7);
    let mut minted = crate::common::mint(&token_service(), 1, Some(7), NOW);
    minted.request_digest = None;
    let minted = w.pki.verified(&w.tokens, &Statement::Mint(minted));
    let findings = run(
        vec![intent.clone(), minted.clone()],
        &no_receipts(),
        &[],
        NOW,
    );
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::RequestDigestDisagreement,
            operation_id: Some(op(7)),
            records: digests(&[&intent, &minted]),
        }]
    );
}

#[test]
fn an_approval_digest_that_is_not_the_intents_is_reported() {
    let w = world();
    let intent = w.high_impact_intent(7);
    let mut approval = crate::common::approval_use(7, NOW, key_id());
    approval.h = crate::common::digest(1);
    let approval = w.pki.verified(&w.tokens, &Statement::ApprovalUse(approval));
    let findings = run(
        vec![intent.clone(), approval.clone()],
        &no_receipts(),
        &[],
        NOW,
    );
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::ApprovalDigestDisagreement,
            operation_id: Some(op(7)),
            records: digests(&[&intent, &approval]),
        }]
    );
}

#[test]
fn an_approval_used_where_the_intent_records_none_is_reported() {
    let w = world();
    let intent = w.intent(7);
    let approval = w.approval(7, NOW);
    let findings = run(
        vec![intent.clone(), approval.clone()],
        &no_receipts(),
        &[],
        NOW,
    );
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::ApprovalDigestDisagreement,
            operation_id: Some(op(7)),
            records: digests(&[&intent, &approval]),
        }]
    );
}

#[test]
fn one_approval_ticket_used_for_two_operations_is_reported_on_both() {
    let w = world();
    let first = w.approval(1, NOW);
    let second = w.approval(2, NOW);
    let findings = run(
        vec![w.intent(1), w.intent(2), first.clone(), second.clone()],
        &no_receipts(),
        &[],
        NOW,
    );
    let reused: Vec<&Finding> = findings
        .iter()
        .filter(|finding| finding.kind == FindingKind::ApprovalTicketReused)
        .collect();
    assert_eq!(reused.len(), 2);
    assert_eq!(reused[0].records, digests(&[&first, &second]));
    assert_eq!(reused[1].records, digests(&[&first, &second]));
    let operations: Vec<OperationId> = reused
        .iter()
        .filter_map(|finding| finding.operation_id.clone())
        .collect();
    assert_eq!(operations, vec![op(1), op(2)]);
}

#[test]
fn the_same_approval_record_read_twice_is_one_use() {
    let w = world();
    let approval = w.approval(7, NOW);
    let findings = run(
        vec![w.high_impact_intent(7), approval.clone(), approval],
        &no_receipts(),
        &[],
        NOW,
    );
    assert!(!kinds(&findings).contains(&FindingKind::ApprovalTicketReused));
}

#[test]
fn conflicting_intents_for_different_operations_are_not_conflicts() {
    let w = world();
    assert!(run(vec![w.intent(6), w.intent(7)], &no_receipts(), &[], NOW).is_empty());
}

// ---- Committed without receipt -------------------------------------------

#[test]
fn a_committed_outcome_with_no_receipt_is_reported_after_the_grace_period() {
    let w = world();
    let outcome = w.outcome(7, Outcome::Committed, NOW);
    let records = vec![w.intent(7), outcome.clone()];
    let findings = run(records, &no_receipts(), &[], NOW.plus(RECEIPT_GRACE));
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::CommittedWithoutReceipt,
            operation_id: Some(op(7)),
            records: vec![outcome.digest()],
        }]
    );
}

#[test]
fn a_committed_outcome_is_not_reported_while_its_receipt_may_be_on_its_way() {
    let w = world();
    let records = vec![w.intent(7), w.outcome(7, Outcome::Committed, NOW)];
    let findings = run(
        records,
        &no_receipts(),
        &[],
        NOW.plus(RECEIPT_GRACE).minus(Duration::from_millis(1)),
    );
    assert!(findings.is_empty());
}

#[test]
fn a_committed_outcome_with_a_receipt_is_not_reported() {
    let w = world();
    let records = vec![w.intent(7), w.outcome(7, Outcome::Committed, NOW)];
    assert!(run(records, &receipts(&[7]), &[], overdue()).is_empty());
}

#[test]
fn only_a_committed_outcome_needs_a_receipt() {
    let w = world();
    for result in [Outcome::Rejected, Outcome::NotSent] {
        let records = vec![w.intent(7), w.outcome(7, result, NOW)];
        assert!(
            run(records, &no_receipts(), &[], overdue()).is_empty(),
            "{result:?}"
        );
    }
    let unknown_findings = run(
        vec![w.intent(7), w.outcome(7, Outcome::Unknown, NOW)],
        &no_receipts(),
        &[],
        overdue(),
    );
    assert_eq!(
        kinds(&unknown_findings),
        vec![FindingKind::UnresolvedOutcome]
    );
}

#[test]
fn a_receipt_for_another_operation_is_not_this_operations_receipt() {
    let w = world();
    let records = vec![w.intent(7), w.outcome(7, Outcome::Committed, NOW)];
    let findings = run(records, &receipts(&[8]), &[], overdue());
    assert_eq!(kinds(&findings), vec![FindingKind::CommittedWithoutReceipt]);
}

// ---- Records that did not verify -----------------------------------------

#[test]
fn a_record_that_did_not_verify_is_reported_and_not_joined() {
    let w = world();
    // A forged intent: signed by a key from another authority.
    let foreign = Pki::new(KeyCustody::Hardware);
    let impostor = foreign.node(&engine());
    let forged = foreign.sign(&impostor, &Statement::Intent(intent(&engine(), 8, NOW)));
    let error = forged
        .verify_with_chain(&impostor.chain, &w.pki.roots, NOW)
        .unwrap_err();
    let unverified = UnverifiedRecord::new(&forged, error);
    assert_eq!(unverified.claimed_operation_id(), Some(&op(8)));

    // The forged intent does not explain the genuine outcome.
    let genuine_outcome = w.outcome(8, Outcome::Rejected, NOW);
    let findings = run(
        vec![genuine_outcome.clone()],
        &no_receipts(),
        std::slice::from_ref(&unverified),
        NOW,
    );
    assert_eq!(
        findings,
        vec![
            Finding {
                kind: FindingKind::OutcomeWithoutIntent,
                operation_id: Some(op(8)),
                records: vec![genuine_outcome.digest()],
            },
            Finding {
                kind: FindingKind::UnverifiedRecord,
                operation_id: Some(op(8)),
                records: vec![forged.digest()],
            },
        ]
    );
}

#[test]
fn an_unverified_record_whose_payload_cannot_be_read_claims_no_operation() {
    let w = world();
    let signer: &dyn Signer = w.engine.key.as_ref();
    let garbage = dsse::sign(payload_type::DISPATCH_INTENT, b"not a statement", &[signer]).unwrap();
    let record = WalRecord::from_envelope(garbage).unwrap();
    let error = record
        .verify_with_chain(&w.engine.chain, &w.pki.roots, NOW)
        .unwrap_err();
    let unverified = UnverifiedRecord::new(&record, error);
    assert_eq!(unverified.claimed_operation_id(), None);
    let findings = run(Vec::new(), &no_receipts(), &[unverified], NOW);
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::UnverifiedRecord,
            operation_id: None,
            records: vec![record.digest()],
        }]
    );
}

// ---- Properties of the whole ---------------------------------------------

#[test]
fn the_order_of_the_input_does_not_change_the_findings() {
    let w = world();
    let records = vec![
        w.intent(1),
        w.high_impact_intent(2),
        w.outcome(2, Outcome::Committed, NOW),
        w.outcome(3, Outcome::Rejected, NOW),
        w.mint(4, Some(5)),
        w.approval(6, NOW),
    ];
    let forward = run(records.clone(), &no_receipts(), &[], overdue());
    let mut reversed = records;
    reversed.reverse();
    let backward = run(reversed, &no_receipts(), &[], overdue());
    assert_eq!(forward, backward);
    // Each of these records is wrong in its own way.
    let seen: std::collections::BTreeSet<FindingKind> = kinds(&forward).into_iter().collect();
    assert!(seen.contains(&FindingKind::IntentWithoutOutcome));
    assert!(seen.contains(&FindingKind::HighImpactWithoutMint));
    assert!(seen.contains(&FindingKind::CommittedWithoutReceipt));
    assert!(seen.contains(&FindingKind::OutcomeWithoutIntent));
    assert!(seen.contains(&FindingKind::MintWithoutIntent));
    assert!(seen.contains(&FindingKind::ApprovalUseWithoutOutcome));
}

#[test]
fn no_finding_says_that_an_action_failed() {
    for kind in FindingKind::ALL {
        let text = kind.summary().to_lowercase();
        assert!(!text.contains("fail"), "{kind:?}: {text}");
        assert!(!text.is_empty());
    }
    // Only the two kinds that leave an operation open propose an outcome, and
    // it is unknown, never a guess about what the backend did.
    for kind in FindingKind::ALL {
        let expected = matches!(
            kind,
            FindingKind::IntentWithoutOutcome | FindingKind::ApprovalUseWithoutOutcome
        );
        assert_eq!(kind.close_as().is_some(), expected, "{kind:?}");
        if let Some(outcome) = kind.close_as() {
            assert_eq!(outcome, Outcome::Unknown);
        }
    }
}

#[test]
fn a_revocation_record_takes_no_part_in_the_join() {
    let w = world();
    let records = sorted(vec![
        w.pki
            .verified(&w.tokens, &Statement::RevocationAccepted(revocation(NOW))),
        w.intent(1),
    ]);
    assert_eq!(records.revocations.len(), 1);
    assert_eq!(records.intents.len(), 1);
    assert!(
        records.mints.is_empty() && records.outcomes.is_empty() && records.approval_uses.is_empty()
    );
}

#[test]
fn operation_ids_in_the_findings_are_the_ones_the_records_name() {
    let w = world();
    let findings = run(
        vec![w.intent(1), w.intent(2)],
        &no_receipts(),
        &[],
        overdue(),
    );
    let ids: Vec<Option<OperationId>> = findings.iter().map(|f| f.operation_id.clone()).collect();
    assert_eq!(ids, vec![Some(op(1)), Some(op(2))]);
}

#[test]
fn approved_intent_with_unapproved_mint_or_missing_approval_use_is_reported() {
    let w = world();
    let intent = w.high_impact_intent(10);
    let unapproved_mint = w.mint(10, Some(10));
    let committed = w.outcome(10, Outcome::Committed, NOW);
    let findings = run(
        vec![intent.clone(), unapproved_mint.clone(), committed.clone()],
        &receipts(&[10]),
        &[],
        NOW,
    );
    assert!(kinds(&findings).contains(&FindingKind::ApprovalDigestDisagreement));
    assert!(kinds(&findings).contains(&FindingKind::ApprovedWithoutApprovalUse));

    // Even when mint carries matching `approval_h`, omitting `ApprovalUse` on execution MUST fail.
    let approved_mint = w.approved_mint(11, 10);
    let findings_missing_use = run(
        vec![intent, approved_mint, committed],
        &receipts(&[10]),
        &[],
        NOW,
    );
    assert_eq!(
        kinds(&findings_missing_use),
        vec![FindingKind::ApprovedWithoutApprovalUse]
    );
}

#[test]
fn subject_and_outcome_node_disagreements_are_reported() {
    let w = world();
    let intent = w.intent(11);
    let mut bad_mint = mint(&token_service(), 12, Some(11), NOW);
    bad_mint.sub = tatarus_core::Subject::parse("usr_ffffffffffffffff").unwrap();
    let bad_mint_rec = w.pki.verified(&w.tokens, &Statement::Mint(bad_mint));

    let other_id = crate::common::spiffe("gateway", "other-engine");
    let other_node = w.pki.node(&other_id);
    let foreign_outcome = w.pki.verified(
        &other_node,
        &Statement::Outcome(outcome(&other_id, 11, NOW, Outcome::Committed)),
    );

    let findings = run(
        vec![intent, bad_mint_rec, foreign_outcome],
        &receipts(&[11]),
        &[],
        NOW,
    );
    assert!(kinds(&findings).contains(&FindingKind::SubjectDisagreement));
    assert!(kinds(&findings).contains(&FindingKind::OutcomeNodeDisagreement));
}

#[test]
fn policy_enforced_reconcile_rejects_engine_forged_mint_and_approval_use_cc_swarm_025() {
    use tatarus_wal::{StatementKind, WalAccess, reconcile_with_policy};

    let w = world();
    let access = WalAccess::new()
        .allow_writer(
            engine(),
            [
                StatementKind::DispatchIntent,
                StatementKind::DispatchOutcome,
            ],
        )
        .allow_writer(
            token_service(),
            [StatementKind::MintRecord, StatementKind::ApprovalUse],
        );

    let hi_intent = w.high_impact_intent(20);
    let committed = w.outcome(20, Outcome::Committed, NOW);

    // Compromised Engine key signs a MintRecord naming itself + an ApprovalUse for op 20.
    let forged_mint = w.pki.verified(
        &w.engine,
        &Statement::Mint(crate::common::approved_mint(&engine(), 20, 20, NOW)),
    );
    let forged_approval = w.pki.verified(
        &w.engine,
        &Statement::ApprovalUse(approval_use(20, NOW, key_id())),
    );

    // Direct verify_with_policy rejects forged statements with UnauthorizedKind.
    let engine_cert = tatarus_trust::verify_node_chain(&w.engine.chain, &w.pki.roots, NOW).unwrap();
    assert_eq!(
        forged_mint
            .record()
            .verify_with_policy(&engine_cert, &access)
            .unwrap_err(),
        tatarus_wal::RecordError::UnauthorizedKind
    );
    assert_eq!(
        forged_approval
            .record()
            .verify_with_policy(&engine_cert, &access)
            .unwrap_err(),
        tatarus_wal::RecordError::UnauthorizedKind
    );

    // Reconcile with policy excludes forged records and surfaces HighImpactWithoutMint,
    // ApprovedWithoutApprovalUse, AND UnverifiedRecord!
    let all = sorted(vec![hi_intent, committed, forged_mint, forged_approval]);
    let findings = reconcile_with_policy(
        &all.intents,
        &all.outcomes,
        &all.mints,
        &all.approval_uses,
        &receipts(&[20]),
        &[],
        &access,
        NOW,
    );
    let k = kinds(&findings);
    assert!(k.contains(&FindingKind::HighImpactWithoutMint), "{k:?}");
    assert!(
        k.contains(&FindingKind::ApprovedWithoutApprovalUse),
        "{k:?}"
    );
    assert!(k.contains(&FindingKind::UnverifiedRecord), "{k:?}");
}

#[test]
fn same_deployment_different_pod_key_and_unanchored_resolution_are_flagged_cc_swarm_039_cca_051() {
    use tatarus_wal::statement::{DispatchOutcome, Resolution};

    let w = world();
    let pod_a = w.pki.node_with(
        &engine(),
        Some(crate::common::pod(1)),
        NOW.minus(Duration::from_secs(3600)),
        NOW.plus(Duration::from_secs(3600)),
    );
    let pod_b = w.pki.node_with(
        &engine(),
        Some(crate::common::pod(2)),
        NOW.minus(Duration::from_secs(3600)),
        NOW.plus(Duration::from_secs(3600)),
    );

    // CC-SWARM-039: Pod A writes intent(21); Pod B (same SPIFFE ID, different key) writes outcome.
    let intent_a = w
        .pki
        .verified(&pod_a, &Statement::Intent(intent(&engine(), 21, NOW)));
    let outcome_b = w.pki.verified(
        &pod_b,
        &Statement::Outcome(outcome(&engine(), 21, NOW, Outcome::NotSent)),
    );
    let findings_039 = run(vec![intent_a, outcome_b], &no_receipts(), &[], overdue());
    let k039 = kinds(&findings_039);
    assert!(
        k039.contains(&FindingKind::OutcomeNodeDisagreement),
        "{k039:?}"
    );
    assert!(
        k039.contains(&FindingKind::IntentWithoutOutcome),
        "{k039:?}"
    );

    // CCA-051: Pod A writes intent(22); another node writes outcome{NotSent, resolved_by: Some}
    // without a prior Outcome::Unknown -> flagged AND does NOT suppress IntentWithoutOutcome!
    let intent_a2 = w
        .pki
        .verified(&pod_a, &Statement::Intent(intent(&engine(), 22, NOW)));
    let rogue_res = w.pki.verified(
        &pod_b,
        &Statement::Outcome(DispatchOutcome {
            resolved_by: Some(Resolution::Person),
            ..outcome(&engine(), 22, NOW, Outcome::NotSent)
        }),
    );
    let findings_051 = run(vec![intent_a2, rogue_res], &no_receipts(), &[], overdue());
    let k051 = kinds(&findings_051);
    assert!(
        k051.contains(&FindingKind::OutcomeNodeDisagreement),
        "{k051:?}"
    );
    assert!(
        k051.contains(&FindingKind::IntentWithoutOutcome),
        "{k051:?}"
    );
}

#[test]
fn unresolved_unknown_outcome_is_flagged_until_resolved_cc_swarm_043() {
    use tatarus_wal::UNRESOLVED_OUTCOME_AFTER;
    use tatarus_wal::statement::{DispatchOutcome, Resolution};

    let w = world();
    let intent_rec = w.intent(23);
    let unknown_rec = w.outcome(23, Outcome::Unknown, NOW);

    // Just before UNRESOLVED_OUTCOME_AFTER -> clean.
    let before = NOW
        .plus(UNRESOLVED_OUTCOME_AFTER)
        .minus(Duration::from_millis(1));
    assert!(
        run(
            vec![intent_rec.clone(), unknown_rec.clone()],
            &no_receipts(),
            &[],
            before,
        )
        .is_empty()
    );

    // At UNRESOLVED_OUTCOME_AFTER -> UnresolvedOutcome emitted.
    let at_due = NOW.plus(UNRESOLVED_OUTCOME_AFTER);
    let findings = run(
        vec![intent_rec.clone(), unknown_rec.clone()],
        &no_receipts(),
        &[],
        at_due,
    );
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::UnresolvedOutcome,
            operation_id: Some(op(23)),
            records: vec![unknown_rec.digest()],
        }]
    );

    // Once resolved with a definitive outcome, UnresolvedOutcome clears.
    let resolved = w.pki.verified(
        &w.engine,
        &Statement::Outcome(DispatchOutcome {
            resolved_by: Some(Resolution::StatusLookup),
            ..outcome(&engine(), 23, at_due, Outcome::Rejected)
        }),
    );
    assert!(
        run(
            vec![intent_rec, unknown_rec, resolved],
            &no_receipts(),
            &[],
            at_due.plus(Duration::from_secs(600)),
        )
        .is_empty()
    );
}
