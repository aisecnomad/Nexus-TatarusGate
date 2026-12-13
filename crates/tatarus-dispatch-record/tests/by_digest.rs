//! A call recorded by the digest of its payload
//! ([`DispatchRecorder::record_by_digest`]): the entry point for an adapter
//! that keeps the payload, as the Envoy external-processing path does.
//!
//! Each test names one thing the signed record must say or one way the call
//! must be refused.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::time::Duration;

use common::{
    GENEROUS, HOUR, Mode, NOW, dangerous_tool, digest, engine, facts, harmless_tool, operation,
    rig, rig_with,
};
use tatarus_core::{KeyCustody, Outcome, Reason, Sha256Digest};
use tatarus_dispatch_record::{
    BackendOutcome, BackendResult, CallByDigest, OutcomeRecord, RecordPolicy, RecorderConfig,
    UnrecordedCause,
};
use tatarus_wal::statement::BackendReference;
use tatarus_wal::{FindingKind, ReceiptSummary, reconcile};

/// The digest the adapter names the call by: 32 bytes of 0x07. It is the
/// digest of no payload in these tests, so a record that carries it can only
/// have taken it from the call.
fn other_digest() -> Sha256Digest {
    digest(7)
}

#[tokio::test]
async fn the_signed_intent_carries_the_digest_the_operation_and_the_target_it_was_given() {
    let rig = rig();
    let request_digest = other_digest();
    let target = dangerous_tool();

    let open = rig
        .recorder
        .record_by_digest(
            CallByDigest {
                operation: &operation(),
                target: &target,
                request_digest: &request_digest,
            },
            facts(),
        )
        .await
        .expect("three replicas acknowledge");
    assert_eq!(open.operation(), &operation());
    let acknowledged = open
        .intent()
        .expect("the default policy records every call");
    assert!(acknowledged.acks().len() >= 2, "a quorum of two");

    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert!(sorted.outcomes.is_empty(), "nothing closed it yet");
    let intent = sorted.intents[0].statement();
    assert_eq!(intent.operation_id, operation());
    assert_eq!(intent.node, engine());
    assert_eq!(intent.time, NOW);
    assert_eq!(intent.request_digest, request_digest);
    assert!(intent.high_impact, "the flag comes from the target");
    assert_eq!(intent.txn, facts().txn);
    assert_eq!(intent.tool_pin, facts().tool_pin);
    assert_eq!(intent.approval_h, facts().approval_h);

    // A replica's own store keeps the record: its signer may write intents.
    for answer in rig.replicas.stored_by_a_real_replica(&rig.pki.roots).await {
        answer.expect("a real replica stores the intent");
    }

    // Left open, it is what reconciliation reports after the deadline.
    drop(open);
    let findings = reconcile(
        &sorted.intents,
        &sorted.outcomes,
        &[],
        &[],
        &ReceiptSummary::new([]),
        &[],
        NOW.plus(HOUR),
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.kind == FindingKind::IntentWithoutOutcome),
        "an intent nobody closed must be reported: {findings:?}"
    );
}

#[tokio::test]
async fn the_harmless_flag_also_comes_from_the_target() {
    let rig = rig();
    let request_digest = other_digest();
    let target = harmless_tool();
    let open = rig
        .recorder
        .record_by_digest(
            CallByDigest {
                operation: &operation(),
                target: &target,
                request_digest: &request_digest,
            },
            common::unapproved(),
        )
        .await
        .unwrap();
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert!(!sorted.intents[0].statement().high_impact);
    let _ = open.not_sent().await;
}

#[tokio::test]
async fn each_ending_writes_its_outcome_for_the_same_operation_and_reconciles_clean() {
    for (ending, expected, withheld) in [
        ("not_sent", Outcome::NotSent, false),
        ("no_answer", Outcome::Unknown, false),
        ("committed", Outcome::Committed, false),
        ("committed_withheld", Outcome::Committed, true),
        ("rejected", Outcome::Rejected, false),
    ] {
        let rig = rig();
        let request_digest = other_digest();
        let target = harmless_tool();
        let open = rig
            .recorder
            .record_by_digest(
                CallByDigest {
                    operation: &operation(),
                    target: &target,
                    request_digest: &request_digest,
                },
                common::unapproved(),
            )
            .await
            .unwrap();
        rig.clock.advance(Duration::from_millis(40));
        let reference = || Some(BackendReference::parse("pay_991").unwrap());
        let record = match ending {
            "not_sent" => open.not_sent().await,
            "no_answer" => open.no_answer().await,
            "committed" | "committed_withheld" => {
                open.answered(
                    BackendResult {
                        outcome: BackendOutcome::Committed,
                        reference: reference(),
                    },
                    withheld,
                )
                .await
            }
            _ => {
                open.answered(
                    BackendResult {
                        outcome: BackendOutcome::Rejected,
                        reference: None,
                    },
                    withheld,
                )
                .await
            }
        };
        assert!(
            matches!(record, OutcomeRecord::Durable(_)),
            "{ending}: {record:?}"
        );

        let sorted = rig.replicas.sorted(&rig.pki.roots);
        assert_eq!(sorted.outcomes.len(), 1, "{ending}");
        let outcome = sorted.outcomes[0].statement();
        assert_eq!(outcome.operation_id, operation(), "{ending}");
        assert_eq!(outcome.node, engine(), "{ending}");
        assert_eq!(outcome.outcome, expected, "{ending}");
        assert_eq!(outcome.response_withheld, withheld, "{ending}");
        assert_eq!(
            outcome.time,
            NOW.plus(Duration::from_millis(40)),
            "{ending}"
        );
        assert_eq!(
            outcome.backend_reference.as_ref().map(|r| r.as_str()),
            ending.starts_with("committed").then_some("pay_991"),
            "{ending}"
        );
        for answer in rig.replicas.stored_by_a_real_replica(&rig.pki.roots).await {
            answer.unwrap_or_else(|error| panic!("{ending}: a replica refused: {error:?}"));
        }
        // `unknown` is itself a finding; the others close the call.
        let findings = reconcile(
            &sorted.intents,
            &sorted.outcomes,
            &[],
            &[],
            &ReceiptSummary::new([operation()]),
            &[],
            NOW.plus(HOUR),
        );
        assert!(
            !findings
                .iter()
                .any(|finding| finding.kind == FindingKind::IntentWithoutOutcome),
            "{ending}: {findings:?}"
        );
    }
}

#[tokio::test]
async fn no_quorum_refuses_the_call_and_hands_back_a_close_that_clears_the_minority_intent() {
    let rig = rig_with(
        KeyCustody::Hardware,
        vec![Mode::Ack, Mode::Refuse, Mode::Refuse],
        GENEROUS,
        RecorderConfig::default(),
    );
    let request_digest = other_digest();
    let target = dangerous_tool();
    let mut refused = rig
        .recorder
        .record_by_digest(
            CallByDigest {
                operation: &operation(),
                target: &target,
                request_digest: &request_digest,
            },
            facts(),
        )
        .await
        .expect_err("one acknowledgement of the two needed");
    assert_eq!(refused.reason(), Reason::RecordUnavailable);
    assert_eq!(refused.operation(), &operation());

    let before = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(before.intents.len(), 1, "one replica holds the intent");
    assert!(before.outcomes.is_empty());

    let close = refused.take_close().expect("a signed not_sent outcome");
    assert!(close.is_retryable());
    assert_eq!(close.outcome(), Outcome::NotSent);
    assert_eq!(close.cause(), &UnrecordedCause::NotSent);
    assert!(refused.take_close().is_none(), "handed over once");

    rig.replicas.set_all(Mode::Ack);
    rig.recorder.retry(&close).await.expect("the WAL is back");
    let after = rig.replicas.sorted(&rig.pki.roots);
    let findings = reconcile(
        &after.intents,
        &after.outcomes,
        &[],
        &[],
        &ReceiptSummary::new([]),
        &[],
        NOW.plus(HOUR),
    );
    assert!(findings.is_empty(), "{findings:?}");
}

#[tokio::test]
async fn silent_replicas_refuse_inside_the_deadline() {
    let rig = rig_with(
        KeyCustody::Hardware,
        vec![Mode::Silent; 3],
        Duration::from_millis(30),
        RecorderConfig::default(),
    );
    let request_digest = other_digest();
    let target = dangerous_tool();
    let refused = rig
        .recorder
        .record_by_digest(
            CallByDigest {
                operation: &operation(),
                target: &target,
                request_digest: &request_digest,
            },
            facts(),
        )
        .await
        .expect_err("no replica answers");
    assert_eq!(refused.reason(), Reason::RecordUnavailable);
}

#[tokio::test]
async fn an_evaluation_key_does_not_sign_a_high_impact_intent_and_no_replica_is_asked() {
    let rig = rig_with(
        KeyCustody::Evaluation,
        vec![Mode::Ack; 3],
        GENEROUS,
        RecorderConfig::default(),
    );
    let request_digest = other_digest();
    let target = dangerous_tool();
    let mut refused = rig
        .recorder
        .record_by_digest(
            CallByDigest {
                operation: &operation(),
                target: &target,
                request_digest: &request_digest,
            },
            facts(),
        )
        .await
        .expect_err("evaluation custody");
    assert_eq!(refused.reason(), Reason::EvaluationKeyCustody);
    assert!(refused.take_close().is_none(), "nothing was signed");
    assert_eq!(rig.replicas.appends_attempted(), 0);
}

#[tokio::test]
async fn a_deadline_that_is_past_or_beyond_the_call_window_is_refused_unsigned() {
    let rig = rig();
    let request_digest = other_digest();
    let target = dangerous_tool();
    for deadline in [
        NOW,
        NOW.minus(Duration::from_secs(1)),
        NOW.plus(rig.recorder.config().max_call_window())
            .plus(Duration::from_millis(1)),
    ] {
        let mut unusable = facts();
        unusable.call_deadline = deadline;
        let mut refused = rig
            .recorder
            .record_by_digest(
                CallByDigest {
                    operation: &operation(),
                    target: &target,
                    request_digest: &request_digest,
                },
                unusable,
            )
            .await
            .expect_err("an unusable deadline");
        assert_eq!(refused.reason(), Reason::PolicyError, "{deadline:?}");
        assert!(refused.take_close().is_none());
    }
    assert_eq!(rig.replicas.appends_attempted(), 0);
}

#[tokio::test]
async fn a_call_the_policy_does_not_record_writes_nothing_and_has_no_outcome() {
    let rig = rig_with(
        KeyCustody::Hardware,
        vec![Mode::Ack; 3],
        GENEROUS,
        RecorderConfig::new(RecordPolicy::StateChangingOrHighImpact, HOUR).unwrap(),
    );
    let request_digest = other_digest();
    let target = harmless_tool();
    let open = rig
        .recorder
        .record_by_digest(
            CallByDigest {
                operation: &operation(),
                target: &target,
                request_digest: &request_digest,
            },
            common::unapproved(),
        )
        .await
        .unwrap();
    assert!(open.intent().is_none());
    assert!(matches!(
        open.answered(
            BackendResult {
                outcome: BackendOutcome::Committed,
                reference: None,
            },
            false,
        )
        .await,
        OutcomeRecord::NotRequired
    ));
    assert_eq!(rig.replicas.appends_attempted(), 0);
}

#[tokio::test]
async fn a_read_with_approval_still_requires_a_durable_intent() {
    let rig = rig_with(
        KeyCustody::Hardware,
        vec![Mode::Ack; 3],
        GENEROUS,
        RecorderConfig::new(RecordPolicy::StateChangingOrHighImpact, HOUR).unwrap(),
    );
    let open = rig
        .recorder
        .record_by_digest(
            CallByDigest {
                operation: &operation(),
                target: &harmless_tool(),
                request_digest: &other_digest(),
            },
            facts(),
        )
        .await
        .unwrap();
    assert!(open.intent().is_some());
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.intents[0].statement().approval_h, facts().approval_h);
    assert!(sorted.intents[0].statement().high_impact);
    let _ = open.not_sent().await;
}
