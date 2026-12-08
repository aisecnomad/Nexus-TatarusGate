//! Resolving an unknown outcome: who may say what became of a call, what a
//! resolution needs for there to be something to resolve, and what a reader
//! makes of outcomes that contradict each other.

use std::path::Path;
use std::time::Duration;

use tatarus_core::limits::audit::INTENT_WITHOUT_OUTCOME_AFTER;
use tatarus_core::{KeyCustody, Outcome, SpiffeId, UnixMillis};
use tatarus_wal::statement::Resolution;
use tatarus_wal::store::{StoreOpenReport, default_log_options};
use tatarus_wal::{
    Finding, FindingKind, ReceiptSummary, RecordError, Statement, StatementKind, StoreError,
    VerifiedRecord, WalAccess, WalStore, reconcile,
};
use tempfile::TempDir;

use crate::common::{
    HOUR, NOW, Node, Pki, approval_use, engine, intent, key_id, op, outcome, pod, resolution,
    resolver, sorted_and_refused, token_service, writers,
};

fn open(dir: &Path) -> (WalStore, StoreOpenReport) {
    WalStore::open(dir, default_log_options()).unwrap()
}

/// What a reader reports for `records` at `now`, with a receipt for every
/// operation in `receipts`.
fn findings(records: Vec<VerifiedRecord>, receipts: &[u8], now: UnixMillis) -> Vec<Finding> {
    let (sorted, refused) = sorted_and_refused(records);
    reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &sorted.mints,
        &sorted.approval_uses,
        &ReceiptSummary::new(receipts.iter().copied().map(op)),
        &refused,
        now,
    )
}

fn kinds(findings: &[Finding]) -> Vec<FindingKind> {
    findings.iter().map(|f| f.kind).collect()
}

fn digests(records: &[&VerifiedRecord]) -> Vec<tatarus_core::Sha256Digest> {
    let mut digests: Vec<_> = records.iter().map(|record| record.digest()).collect();
    digests.sort();
    digests
}

/// When the intent of these tests, written at [`NOW`] with a minute to run,
/// is reported if it has no outcome.
fn overdue() -> UnixMillis {
    NOW.plus(Duration::from_secs(60))
        .plus(INTENT_WITHOUT_OUTCOME_AFTER)
}

/// The people of these tests: two pods of the Engine deployment, and the
/// workload that records what a person decided.
struct World {
    pki: Pki,
    pod_a: Node,
    pod_b: Node,
    console: Node,
}

fn world() -> World {
    let pki = Pki::new(KeyCustody::Hardware);
    let engine_pod = |n| {
        pki.node_with(
            &engine(),
            Some(pod(n)),
            NOW.minus(HOUR),
            NOW.plus(HOUR.saturating_mul(9)),
        )
    };
    let (pod_a, pod_b) = (engine_pod(1), engine_pod(2));
    let console = pki.node(&resolver());
    World {
        pki,
        pod_a,
        pod_b,
        console,
    }
}

impl World {
    fn intent(&self) -> VerifiedRecord {
        self.pki
            .verified(&self.pod_a, &Statement::Intent(intent(&engine(), 1, NOW)))
    }

    /// How `node`, an Engine pod, says the dispatch ended.
    fn ended(&self, node: &Node, result: Outcome) -> VerifiedRecord {
        self.pki.verified(
            node,
            &Statement::Outcome(outcome(&engine(), 1, NOW, result)),
        )
    }

    /// What `node`, an Engine pod, says a re-send or a status call found.
    fn found(&self, node: &Node, way: Resolution, result: Outcome) -> VerifiedRecord {
        self.pki.verified(
            node,
            &Statement::Outcome(resolution(&engine(), 1, NOW, result, way)),
        )
    }

    /// What a person decided, recorded by the resolver.
    fn decided(&self, result: Outcome, at: UnixMillis) -> VerifiedRecord {
        self.pki.verified(
            &self.console,
            &Statement::Outcome(resolution(&resolver(), 1, at, result, Resolution::Person)),
        )
    }
}

// ---- Who may write a resolution -------------------------------------------

#[test]
fn a_persons_decision_takes_the_resolvers_grant_and_no_other() {
    fn decision(node: &SpiffeId) -> Statement {
        Statement::Outcome(resolution(
            node,
            1,
            NOW,
            Outcome::NotSent,
            Resolution::Person,
        ))
    }
    let access = writers();

    // The Engine writes outcomes, and that grant does not reach a person's
    // decision.
    assert!(access.may_write(
        &engine(),
        &Statement::Outcome(outcome(&engine(), 1, NOW, Outcome::NotSent))
    ));
    assert!(!access.may_write(&engine(), &decision(&engine())));

    // The resolver writes a person's decision and nothing else: not an
    // intent, not how a dispatch ended, not what a re-send found.
    assert!(access.may_write(&resolver(), &decision(&resolver())));
    for statement in [
        Statement::Intent(intent(&resolver(), 1, NOW)),
        Statement::Outcome(outcome(&resolver(), 1, NOW, Outcome::NotSent)),
        Statement::Outcome(resolution(
            &resolver(),
            1,
            NOW,
            Outcome::NotSent,
            Resolution::Resend,
        )),
        Statement::Outcome(resolution(
            &resolver(),
            1,
            NOW,
            Outcome::NotSent,
            Resolution::StatusLookup,
        )),
    ] {
        assert!(!access.may_write(&resolver(), &statement), "{statement:?}");
    }

    // Before a replica reads a payload it can only ask about the kind. A
    // resolver passes for outcomes, and for no other kind.
    for kind in StatementKind::ALL {
        assert_eq!(
            access.may_write_kind(&resolver(), kind),
            kind == StatementKind::DispatchOutcome,
            "{kind}"
        );
    }
    assert!(access.is_writer(&resolver()));
    assert!(access.may_see_health(&resolver()));

    // Nobody is a resolver until a grant says so.
    let none = WalAccess::new();
    assert!(!none.may_write(&resolver(), &decision(&resolver())));
    assert!(!none.may_write_kind(&resolver(), StatementKind::DispatchOutcome));
    assert!(!none.is_writer(&resolver()));
}

#[test]
fn an_enforcement_point_cannot_say_that_a_person_decided() {
    let w = world();
    let intent = w.intent();
    // Pod B signs with its own certified key, and the statement names its
    // own workload. Only the grant says it is not the one to speak.
    let forged = w.pki.verified(
        &w.pod_b,
        &Statement::Outcome(resolution(
            &engine(),
            1,
            NOW,
            Outcome::NotSent,
            Resolution::Person,
        )),
    );

    let (sorted, refused) = sorted_and_refused([intent.clone(), forged.clone()]);
    assert!(sorted.outcomes.is_empty());
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].digest(), forged.digest());
    assert_eq!(refused[0].error(), &RecordError::WriterNotGranted);

    // The intent is still open, and the forgery is named.
    assert_eq!(
        findings(vec![intent.clone(), forged.clone()], &[], overdue()),
        vec![
            Finding {
                kind: FindingKind::IntentWithoutOutcome,
                operation_id: Some(op(1)),
                records: digests(&[&intent]),
            },
            Finding {
                kind: FindingKind::UnverifiedRecord,
                operation_id: Some(op(1)),
                records: digests(&[&forged]),
            },
        ]
    );
}

// ---- The replica ----------------------------------------------------------

#[tokio::test]
async fn only_the_pod_that_dispatched_a_call_records_what_a_resend_or_a_status_call_found() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = open(&path);
    store.append(&w.intent()).await.unwrap();
    store
        .append(&w.ended(&w.pod_a, Outcome::Unknown))
        .await
        .unwrap();

    for way in [Resolution::Resend, Resolution::StatusLookup] {
        let stolen = w.found(&w.pod_b, way, Outcome::NotSent);
        assert!(
            matches!(
                store.append(&stolen).await.unwrap_err(),
                StoreError::OtherWriter {
                    kind: StatementKind::DispatchOutcome
                }
            ),
            "{way:?}"
        );
    }

    // The rule is rebuilt from the log.
    drop(store);
    let (store, report) = open(&path);
    assert_eq!(report.conflicting_entries, 0);
    let stolen = w.found(&w.pod_b, Resolution::StatusLookup, Outcome::NotSent);
    assert!(matches!(
        store.append(&stolen).await.unwrap_err(),
        StoreError::OtherWriter { .. }
    ));

    // The pod that dispatched records both.
    for way in [Resolution::Resend, Resolution::StatusLookup] {
        let own = w.found(&w.pod_a, way, Outcome::Unknown);
        assert!(!store.append(&own).await.unwrap().duplicate, "{way:?}");
    }
}

#[tokio::test]
async fn a_resolution_held_first_refuses_the_intent_of_another_pod() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    // This replica missed the intent and the first outcome. What it holds
    // first decides whose operation it is, in any order.
    let early = w.found(&w.pod_b, Resolution::Resend, Outcome::NotSent);
    store.append(&early).await.unwrap();
    assert!(matches!(
        store.append(&w.intent()).await.unwrap_err(),
        StoreError::OtherWriter {
            kind: StatementKind::DispatchIntent
        }
    ));
    assert!(matches!(
        store
            .append(&w.ended(&w.pod_a, Outcome::Committed))
            .await
            .unwrap_err(),
        StoreError::OtherWriter {
            kind: StatementKind::DispatchOutcome
        }
    ));
}

#[tokio::test]
async fn a_person_decides_after_a_resend_and_a_status_call_that_found_nothing() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = open(&dir.path().join("wal"));
    // The three ways are tried in order. Each is a statement of its own, so
    // one that found nothing does not hold the place of the next.
    let records = vec![
        w.intent(),
        w.ended(&w.pod_a, Outcome::Unknown),
        w.found(&w.pod_a, Resolution::Resend, Outcome::Unknown),
        w.found(&w.pod_a, Resolution::StatusLookup, Outcome::Unknown),
        w.decided(Outcome::Committed, NOW),
    ];
    for record in &records {
        assert!(!store.append(record).await.unwrap().duplicate);
    }
    // A second decision that says something else is a contradiction.
    assert!(matches!(
        store
            .append(&w.decided(Outcome::NotSent, NOW))
            .await
            .unwrap_err(),
        StoreError::Conflict {
            kind: StatementKind::DispatchOutcome
        }
    ));

    let report = findings(records, &[1], NOW.plus(HOUR));
    assert!(report.is_empty(), "{report:?}");
}

// ---- The reader -----------------------------------------------------------

#[test]
fn a_resolution_from_another_pod_closes_no_intent() {
    let w = world();
    let intent = w.intent();
    for way in [Resolution::Resend, Resolution::StatusLookup] {
        // A replica that did not hold the intent stored this. It says the
        // call never left, for an operation that is not pod B's.
        let stolen = w.found(&w.pod_b, way, Outcome::NotSent);
        assert_eq!(
            findings(vec![intent.clone(), stolen.clone()], &[], overdue()),
            vec![
                Finding {
                    kind: FindingKind::IntentWithoutOutcome,
                    operation_id: Some(op(1)),
                    records: digests(&[&intent]),
                },
                Finding {
                    kind: FindingKind::OutcomeNodeDisagreement,
                    operation_id: Some(op(1)),
                    records: digests(&[&intent, &stolen]),
                },
            ],
            "{way:?}"
        );
    }
}

#[test]
fn an_outcome_from_another_pod_closes_no_intent_either() {
    let w = world();
    let intent = w.intent();
    let stolen = w.ended(&w.pod_b, Outcome::NotSent);
    assert_eq!(
        kinds(&findings(vec![intent, stolen], &[], overdue())),
        vec![
            FindingKind::IntentWithoutOutcome,
            FindingKind::OutcomeNodeDisagreement,
        ]
    );
}

#[test]
fn an_outcome_closes_only_the_intents_of_the_pod_that_signed_it() {
    let w = world();
    // Pod A's intent reached two replicas. Pod B wrote an intent of its own
    // for the same operation, and that the call never left, to the third,
    // which held no intent for it. B is an enforcement point too, so both
    // of its records are kept; they say nothing about the call A dispatched.
    let dispatched = w.intent();
    let claimed = w
        .pki
        .verified(&w.pod_b, &Statement::Intent(intent(&engine(), 1, NOW)));
    let never_left = w.ended(&w.pod_b, Outcome::NotSent);
    let records = vec![dispatched.clone(), claimed.clone(), never_left.clone()];
    assert_eq!(
        findings(records.clone(), &[], overdue()),
        vec![
            Finding {
                kind: FindingKind::IntentWithoutOutcome,
                operation_id: Some(op(1)),
                records: digests(&[&dispatched]),
            },
            Finding {
                kind: FindingKind::ConflictingIntents,
                operation_id: Some(op(1)),
                records: digests(&[&dispatched, &claimed]),
            },
        ]
    );
    // Before A's call must have ended, only the conflict is reported.
    assert_eq!(
        kinds(&findings(records.clone(), &[], NOW)),
        vec![FindingKind::ConflictingIntents]
    );

    // An approval A used for the call is not accounted for by B's outcome.
    let used = w.pki.verified(
        &w.pki.node(&token_service()),
        &Statement::ApprovalUse(approval_use(1, NOW, key_id())),
    );
    let with_approval: Vec<VerifiedRecord> =
        records.iter().cloned().chain([used.clone()]).collect();
    assert!(findings(with_approval, &[], overdue()).contains(&Finding {
        kind: FindingKind::ApprovalUseWithoutOutcome,
        operation_id: Some(op(1)),
        records: digests(&[&used]),
    }));

    // Each pod's own outcome closes its own intent, and a person's decision
    // closes them all.
    let a_ended = w.ended(&w.pod_a, Outcome::NotSent);
    let both: Vec<VerifiedRecord> = records.iter().cloned().chain([a_ended]).collect();
    assert!(!kinds(&findings(both, &[], overdue())).contains(&FindingKind::IntentWithoutOutcome));
    let decided = w.decided(Outcome::NotSent, overdue());
    let settled: Vec<VerifiedRecord> = records.into_iter().chain([decided]).collect();
    assert!(
        !kinds(&findings(settled, &[], overdue())).contains(&FindingKind::IntentWithoutOutcome)
    );
}

#[test]
fn one_record_read_with_two_chains_is_read_the_same_in_either_order() {
    let w = world();
    // The chain is not part of the record a digest names. A key certified
    // for two pods gives one intent two writers, and what a reader makes of
    // it must not turn on which chain it met last.
    let twice = w.pki.node_for_key(
        w.pod_a.key.clone(),
        &engine(),
        Some(pod(3)),
        NOW.minus(HOUR),
        NOW.plus(HOUR.saturating_mul(9)),
    );
    let signed = w
        .pki
        .sign(&w.pod_a, &Statement::Intent(intent(&engine(), 1, NOW)));
    let read_with = |node: &Node| {
        signed
            .clone()
            .verify_with_chain(&node.chain, &w.pki.roots, NOW)
            .unwrap()
    };
    let (as_a, as_third) = (read_with(&w.pod_a), read_with(&twice));
    assert_eq!(as_a.digest(), as_third.digest());
    assert_ne!(as_a.writer(), as_third.writer());

    // Pod A's outcome closes the intent, in either order.
    let ended = w.ended(&w.pod_a, Outcome::Committed);
    let one_way = vec![as_a.clone(), as_third.clone(), ended.clone()];
    let other_way = vec![as_third.clone(), as_a.clone(), ended];
    assert_eq!(findings(one_way, &[1], overdue()), vec![]);
    assert_eq!(findings(other_way, &[1], overdue()), vec![]);

    // An outcome from a pod the intent was not read with is another
    // instance's, in either order.
    let stolen = w.ended(&w.pod_b, Outcome::NotSent);
    let one_way = findings(
        vec![as_a.clone(), as_third.clone(), stolen.clone()],
        &[],
        overdue(),
    );
    let other_way = findings(vec![as_third, as_a.clone(), stolen.clone()], &[], overdue());
    assert_eq!(one_way, other_way);
    assert_eq!(
        one_way,
        vec![
            Finding {
                kind: FindingKind::IntentWithoutOutcome,
                operation_id: Some(op(1)),
                records: digests(&[&as_a]),
            },
            Finding {
                kind: FindingKind::OutcomeNodeDisagreement,
                operation_id: Some(op(1)),
                records: digests(&[&as_a, &stolen]),
            },
        ]
    );
}

#[test]
fn a_resolution_from_another_pod_resolves_no_unknown() {
    let w = world();
    let intent = w.intent();
    let unknown = w.ended(&w.pod_a, Outcome::Unknown);
    let stolen = w.found(&w.pod_b, Resolution::StatusLookup, Outcome::NotSent);
    assert_eq!(
        findings(
            vec![intent.clone(), unknown.clone(), stolen.clone()],
            &[],
            NOW.plus(HOUR)
        ),
        vec![
            Finding {
                kind: FindingKind::OutcomeNodeDisagreement,
                operation_id: Some(op(1)),
                records: digests(&[&intent, &unknown, &stolen]),
            },
            Finding {
                kind: FindingKind::UnresolvedOutcome,
                operation_id: Some(op(1)),
                records: digests(&[&unknown]),
            },
        ]
    );
}

#[test]
fn a_person_decides_for_an_operation_whose_dispatcher_is_gone() {
    let w = world();
    let intent = w.intent();
    let late = NOW.plus(HOUR);
    // The pod wrote the intent and was never heard from again.
    assert_eq!(
        kinds(&findings(vec![intent.clone()], &[], late)),
        vec![FindingKind::IntentWithoutOutcome]
    );
    for result in [Outcome::Committed, Outcome::Rejected, Outcome::NotSent] {
        let decided = w.decided(result, late);
        let report = findings(vec![intent.clone(), decided], &[1], late);
        assert!(report.is_empty(), "{result:?}: {report:?}");
    }

    // A person who cannot tell leaves the operation unknown, and it is
    // reported as that once the decision is five minutes old.
    let undecided = w.decided(Outcome::Unknown, late);
    let records = vec![intent, undecided.clone()];
    let before = late
        .plus(INTENT_WITHOUT_OUTCOME_AFTER)
        .minus(Duration::from_millis(1));
    assert!(findings(records.clone(), &[], before).is_empty());
    assert_eq!(
        findings(records, &[], late.plus(INTENT_WITHOUT_OUTCOME_AFTER)),
        vec![Finding {
            kind: FindingKind::UnresolvedOutcome,
            operation_id: Some(op(1)),
            records: digests(&[&undecided]),
        }]
    );
}

#[test]
fn a_resolution_of_a_dispatch_that_did_not_end_unknown_is_reported() {
    let w = world();
    let intent = w.intent();
    for result in [Outcome::Committed, Outcome::Rejected, Outcome::NotSent] {
        let ended = w.ended(&w.pod_a, result);
        // Whoever says it, there was nothing to resolve.
        let resolutions = [
            w.decided(Outcome::NotSent, NOW),
            w.found(&w.pod_a, Resolution::Resend, Outcome::NotSent),
            w.found(&w.pod_a, Resolution::StatusLookup, Outcome::NotSent),
        ];
        for resolved in resolutions {
            assert_eq!(
                findings(
                    vec![intent.clone(), ended.clone(), resolved.clone()],
                    &[1],
                    NOW.plus(HOUR)
                ),
                vec![Finding {
                    kind: FindingKind::ResolutionWithoutUnknown,
                    operation_id: Some(op(1)),
                    records: digests(&[&ended, &resolved]),
                }],
                "{result:?}"
            );
        }
    }
}

#[test]
fn a_resend_with_no_dispatch_before_it_resolves_nothing() {
    let w = world();
    let intent = w.intent();
    // The pod that dispatched says what a re-send found, and never said how
    // the dispatch ended. Only a person's decision stands alone.
    for way in [Resolution::Resend, Resolution::StatusLookup] {
        let found = w.found(&w.pod_a, way, Outcome::NotSent);
        assert_eq!(
            findings(vec![intent.clone(), found.clone()], &[], NOW.plus(HOUR)),
            vec![Finding {
                kind: FindingKind::ResolutionWithoutUnknown,
                operation_id: Some(op(1)),
                records: digests(&[&found]),
            }],
            "{way:?}"
        );
    }
}

#[test]
fn outcomes_that_contradict_each_other_are_reported() {
    let w = world();
    let intent = w.intent();
    let unknown = w.ended(&w.pod_a, Outcome::Unknown);
    let late = NOW.plus(HOUR);
    let conflict = |records: &[&VerifiedRecord]| Finding {
        kind: FindingKind::ConflictingOutcomes,
        operation_id: Some(op(1)),
        records: digests(records),
    };

    // Two replicas each hold a different statement of how the dispatch
    // ended. Neither would have stored the other's.
    let committed = w.ended(&w.pod_a, Outcome::Committed);
    let rejected = w.ended(&w.pod_a, Outcome::Rejected);
    assert_eq!(
        findings(
            vec![intent.clone(), committed.clone(), rejected.clone()],
            &[1],
            late
        ),
        vec![conflict(&[&committed, &rejected])]
    );

    // The same of one way of resolving.
    let found = w.found(&w.pod_a, Resolution::Resend, Outcome::Committed);
    let found_other = w.found(&w.pod_a, Resolution::Resend, Outcome::Rejected);
    assert_eq!(
        findings(
            vec![
                intent.clone(),
                unknown.clone(),
                found.clone(),
                found_other.clone()
            ],
            &[1],
            late
        ),
        vec![conflict(&[&unknown, &found, &found_other])]
    );

    // Two ways that settle the operation differently: the re-send went
    // through, and a person says nothing was sent.
    let decided = w.decided(Outcome::NotSent, NOW);
    assert_eq!(
        findings(
            vec![
                intent.clone(),
                unknown.clone(),
                found.clone(),
                decided.clone()
            ],
            &[1],
            late
        ),
        vec![conflict(&[&unknown, &found, &decided])]
    );

    // Two ways that agree do not contradict, and neither does one that
    // found nothing beside one that settled it.
    let agreed = w.found(&w.pod_a, Resolution::StatusLookup, Outcome::Committed);
    let nothing = w.found(&w.pod_a, Resolution::StatusLookup, Outcome::Unknown);
    for other in [agreed, nothing] {
        let report = findings(
            vec![intent.clone(), unknown.clone(), found.clone(), other],
            &[1],
            late,
        );
        assert!(report.is_empty(), "{report:?}");
    }
}
