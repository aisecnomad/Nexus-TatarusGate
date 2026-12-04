//! Reconciliation: one test for each finding, the boundaries of the rules
//! that depend on time, and a clean run.

use std::time::Duration;

use tatarus_core::limits::audit::INTENT_WITHOUT_OUTCOME_AFTER;
use tatarus_core::{KeyCustody, OperationId, Outcome, Sha256Digest, UnixMillis};
use tatarus_crypto::{Signer, dsse};
use tatarus_wal::reconcile::{RECEIPT_GRACE, UNRESOLVED_OUTCOME_AFTER};
use tatarus_wal::statement::{DispatchIntent, DispatchOutcome, Resolution, payload_type};
use tatarus_wal::{
    Finding, FindingKind, ReceiptSummary, Statement, UnverifiedRecord, VerifiedRecord, WalRecord,
    reconcile,
};

use crate::common::{
    NOW, Node, Pki, approval_use, engine, high_impact_intent, intent, key_id, mint, op, outcome,
    revocation, sorted, token_service,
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

    /// Another pod of the Engine deployment: the same workload identity as
    /// [`World::engine`], and a key of its own that is certified for it.
    fn another_engine_pod(&self) -> Node {
        self.pki.node(&engine())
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
        w.mint(1, Some(1)),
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

// ---- Outcome from another key ---------------------------------------------

#[test]
fn an_outcome_signed_by_another_key_than_its_intent_is_reported() {
    let w = world();
    let pod_b = w.another_engine_pod();
    let intent = w.intent(1);
    // Nothing is wrong with the record itself: it names the Engine's
    // workload, and its key is certified for it. It is not the key of the
    // pod that dispatched the call. `not_sent` tells the caller to retry.
    let forged = w.pki.verified(
        &pod_b,
        &Statement::Outcome(outcome(&engine(), 1, NOW, Outcome::NotSent)),
    );
    let findings = run(
        vec![intent.clone(), forged.clone()],
        &no_receipts(),
        &[],
        NOW,
    );
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::OutcomeFromAnotherKey,
            operation_id: Some(op(1)),
            records: digests(&[&intent, &forged]),
        }]
    );
}

#[test]
fn only_the_outcomes_of_another_key_are_named() {
    // Replicas that never exchanged records can hold two outcomes for one
    // operation. The one the dispatching node wrote is not the finding.
    let w = world();
    let pod_b = w.another_engine_pod();
    let intent = w.intent(1);
    let committed = w.outcome(1, Outcome::Committed, NOW);
    let forged = w.pki.verified(
        &pod_b,
        &Statement::Outcome(outcome(&engine(), 1, NOW, Outcome::NotSent)),
    );
    let findings = run(
        vec![intent.clone(), committed, forged.clone()],
        &receipts(&[1]),
        &[],
        NOW,
    );
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::OutcomeFromAnotherKey,
            operation_id: Some(op(1)),
            records: digests(&[&intent, &forged]),
        }]
    );
}

#[test]
fn a_resolution_may_be_signed_by_another_key() {
    let w = world();
    let resolver = w.another_engine_pod();
    let records = vec![
        w.intent(1),
        w.outcome(1, Outcome::Unknown, NOW),
        w.pki.verified(
            &resolver,
            &Statement::Outcome(DispatchOutcome {
                resolved_by: Some(Resolution::Person),
                ..outcome(&engine(), 1, NOW, Outcome::Committed)
            }),
        ),
    ];
    assert_eq!(run(records, &receipts(&[1]), &[], NOW), Vec::new());
}

#[test]
fn an_outcome_that_matches_one_of_two_conflicting_intents_is_not_from_another_key() {
    // The two intents are the finding. An outcome of the key of either is not
    // a second one.
    let w = world();
    let pod_b = w.another_engine_pod();
    let first = w.intent(1);
    let second = w.pki.verified(
        &pod_b,
        &Statement::Intent(DispatchIntent {
            registry_version: 99,
            ..intent(&engine(), 1, NOW)
        }),
    );
    let outcome = w.outcome(1, Outcome::Rejected, NOW);
    let findings = run(vec![first, second, outcome], &no_receipts(), &[], NOW);
    assert_eq!(kinds(&findings), vec![FindingKind::ConflictingIntents]);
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
        let findings = run(
            vec![intent.clone(), outcome.clone()],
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
            w.mint(1, Some(4)),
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
        vec![intent.clone(), w.mint(1, Some(5)), approval.clone()],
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
        w.mint(1, Some(5)),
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
        w.mint(1, Some(5)),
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

// ---- Unresolved outcome -----------------------------------------------------

/// The first moment at which an `unknown` outcome written at [`NOW`] is
/// reported as unresolved.
fn unresolved_from() -> UnixMillis {
    NOW.plus(UNRESOLVED_OUTCOME_AFTER)
}

/// An outcome that resolves an earlier one, written by another pod.
fn resolution(w: &World, n: u8, at: UnixMillis, result: Outcome) -> VerifiedRecord {
    w.pki.verified(
        &w.another_engine_pod(),
        &Statement::Outcome(DispatchOutcome {
            resolved_by: Some(Resolution::Person),
            ..outcome(&engine(), n, at, result)
        }),
    )
}

#[test]
fn an_outcome_that_is_still_unknown_after_the_time_to_resolve_it_is_reported() {
    let w = world();
    let unknown = w.outcome(1, Outcome::Unknown, NOW);
    let findings = run(
        vec![w.intent(1), unknown.clone()],
        &no_receipts(),
        &[],
        unresolved_from(),
    );
    assert_eq!(
        findings,
        vec![Finding {
            kind: FindingKind::UnresolvedOutcome,
            operation_id: Some(op(1)),
            records: digests(&[&unknown]),
        }]
    );
    // It cannot be closed by writing another unknown: a re-send, a status
    // call or a person has to settle it.
    assert_eq!(FindingKind::UnresolvedOutcome.close_as(), None);
}

#[test]
fn an_unknown_outcome_is_not_reported_until_the_time_to_resolve_it_has_passed() {
    let w = world();
    let records = vec![w.intent(1), w.outcome(1, Outcome::Unknown, NOW)];
    let just_before = unresolved_from().minus(Duration::from_millis(1));
    assert!(
        !kinds(&run(records.clone(), &no_receipts(), &[], just_before))
            .contains(&FindingKind::UnresolvedOutcome)
    );
    assert!(
        kinds(&run(records, &no_receipts(), &[], unresolved_from()))
            .contains(&FindingKind::UnresolvedOutcome)
    );
}

#[test]
fn an_unknown_outcome_that_was_resolved_is_not_reported() {
    let w = world();
    let resolved_at = NOW.plus(Duration::from_secs(1));
    for result in [Outcome::Committed, Outcome::Rejected, Outcome::NotSent] {
        let records = vec![
            w.intent(1),
            w.outcome(1, Outcome::Unknown, NOW),
            resolution(&w, 1, resolved_at, result),
        ];
        let findings = run(records, &receipts(&[1]), &[], overdue());
        assert!(
            !kinds(&findings).contains(&FindingKind::UnresolvedOutcome),
            "{result:?}"
        );
    }
}

#[test]
fn a_resolution_that_is_itself_unknown_resolves_nothing() {
    let w = world();
    let first = w.outcome(1, Outcome::Unknown, NOW);
    let later = NOW.plus(Duration::from_secs(60));
    let second = resolution(&w, 1, later, Outcome::Unknown);
    let records = vec![w.intent(1), first.clone(), second.clone()];
    // The time to resolve it runs from the latest unknown, not the first.
    assert!(
        !kinds(&run(
            records.clone(),
            &no_receipts(),
            &[],
            unresolved_from()
        ))
        .contains(&FindingKind::UnresolvedOutcome)
    );
    let findings = run(
        records,
        &no_receipts(),
        &[],
        later.plus(UNRESOLVED_OUTCOME_AFTER),
    );
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.kind == FindingKind::UnresolvedOutcome)
            .map(|f| f.records.clone())
            .collect::<Vec<_>>(),
        vec![digests(&[&first, &second])]
    );
}

#[test]
fn an_unknown_outcome_with_no_intent_is_counted_too() {
    let w = world();
    let findings = run(
        vec![w.outcome(1, Outcome::Unknown, NOW)],
        &no_receipts(),
        &[],
        unresolved_from(),
    );
    assert_eq!(
        kinds(&findings),
        vec![
            FindingKind::OutcomeWithoutIntent,
            FindingKind::UnresolvedOutcome
        ]
    );
}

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
    for result in [Outcome::Rejected, Outcome::NotSent, Outcome::Unknown] {
        let records = vec![w.intent(7), w.outcome(7, result, NOW)];
        // An unknown outcome that nobody has settled is a finding of its own
        // kind, and no outcome but a committed one asks for a receipt.
        let expected = if result == Outcome::Unknown {
            vec![FindingKind::UnresolvedOutcome]
        } else {
            Vec::new()
        };
        assert_eq!(
            kinds(&run(records, &no_receipts(), &[], overdue())),
            expected,
            "{result:?}"
        );
    }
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
        w.intent(7),
        w.outcome(7, Outcome::Unknown, NOW),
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
    assert!(seen.contains(&FindingKind::UnresolvedOutcome));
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
