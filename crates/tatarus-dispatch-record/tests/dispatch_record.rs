//! Positive and adversarial tests for the Receipt WAL dispatch boundary
//! (`RMP-035`: "no record, no action").

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::time::Duration;

use common::{
    Event, GENEROUS, HOUR, Mode, NOW, PAYLOAD, RESERVATION, call, dangerous_tool, digest, engine,
    facts, forward, harmless_tool, operation, rig, rig_with, sink, spiffe, subject, token_service,
    trace, txn,
};
use tatarus_core::{
    ActionClass, ActionClasses, Clock, Effect, Jti, KeyCustody, Outcome, Reason, ResourceUri,
    ScopeName, Stage,
};
use tatarus_crypto::sha256;
use tatarus_dispatch_record::{
    BackendOutcome, BackendResult, ConfigError, DispatchRecorder, MAX_CALL_WINDOW_CEILING,
    OutcomeRecord, RecordPolicy, RecorderConfig, RetryError, UnrecordedCause,
};
use tatarus_pep::{
    Budget, Completion, EchoedTag, PortFailure, ResponseAnswer, ResponseReply, Target, TargetKind,
};
use tatarus_wal::statement::{BackendReference, MintKind, MintRecord, Scopes};
use tatarus_wal::{FindingKind, ReceiptSummary, Statement, reconcile};

fn echo(tag: tatarus_pep::CallTag) -> EchoedTag {
    EchoedTag::from_wire(tag.wire())
}

fn mint_for_high_impact(rig: &common::Rig) -> tatarus_wal::VerifiedRecord {
    let ts_node = rig.pki.node(&token_service());
    let mint = MintRecord {
        operation_id: Some(operation()),
        jti: Jti::parse("5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b0001").unwrap(),
        txn: txn(),
        node: token_service(),
        time: NOW,
        kind: MintKind::Exchange,
        sub: subject(),
        actor: spiffe("agents", "assistant"),
        audience: ResourceUri::parse("https://payments.example/v1").unwrap(),
        scope: Scopes::new(std::iter::once(ScopeName::parse("payments:write").unwrap()).collect())
            .unwrap(),
        hops_left: 1,
        approval_h: Some(digest(200)),
        request_digest: Some(sha256(PAYLOAD)),
    };
    let signer = rig.pki.signer(&ts_node);
    let record = signer
        .sign(&Statement::Mint(mint), rig.clock.as_ref())
        .unwrap();
    record
        .verify_with_chain(&ts_node.chain, &rig.pki.roots, NOW)
        .unwrap()
}

fn approval_for_high_impact(rig: &common::Rig) -> tatarus_wal::VerifiedRecord {
    use tatarus_core::{KeyId, PersonId, TicketId};
    use tatarus_crypto::{SignatureAlgorithm, SigningKey};
    use tatarus_wal::statement::{ApprovalUse, Approver, Approvers};

    let ts_node = rig.pki.node(&token_service());
    let key_id: KeyId = SigningKey::generate(SignatureAlgorithm::Ed25519)
        .unwrap()
        .public_key()
        .key_id();
    let approval = ApprovalUse {
        ticket_id: TicketId::parse("apr-7d4f9c40-83a0-4f31-8e4d-9a5b3c7d0001").unwrap(),
        h: digest(200),
        txn: txn(),
        approvers: Approvers::new(vec![Approver {
            person: PersonId::parse("person:alice").unwrap(),
            key_id,
        }])
        .unwrap(),
        time: NOW,
        operation_id: operation(),
    };
    let signer = rig.pki.signer(&ts_node);
    let record = signer
        .sign(&Statement::ApprovalUse(approval), rig.clock.as_ref())
        .unwrap();
    record
        .verify_with_chain(&ts_node.chain, &rig.pki.roots, NOW)
        .unwrap()
}

#[tokio::test]
async fn high_impact_call_writes_quorum_intent_before_payload_and_outcome_after_with_clean_reconcile()
 {
    let rig = rig();
    let (orphan_sink, told) = sink();
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), Some(orphan_sink));

    let recorded = rig.recorder.dispatch(fwd, facts()).await.unwrap();
    let (payload, open) = recorded.into_parts();
    let intent_digest = open.intent().expect("intent durable").digest();
    assert_eq!(open.operation(), &operation());

    // Simulate transmitting the payload to the backend only after Recorded is obtained.
    rig.replicas
        .timeline
        .lock()
        .unwrap()
        .push(Event::PayloadSent(payload.payload().to_vec()));

    // Verify strict happens-before: at least a quorum (2) acknowledged the intent
    // before the payload was sent.
    {
        let events = rig.replicas.timeline.lock().unwrap();
        let sent_idx = events
            .iter()
            .position(|e| matches!(e, Event::PayloadSent(_)))
            .expect("payload sent");
        let acks_before_send = events[..sent_idx]
            .iter()
            .filter(|e| matches!(e, Event::Acked { digest, .. } if *digest == intent_digest))
            .count();
        assert!(
            acks_before_send >= 2,
            "quorum of intent acks must precede payload dispatch; saw {acks_before_send}"
        );
    }

    rig.clock.advance(Duration::from_millis(250));
    let answered = open.answered();
    let reply = Ok(ResponseReply {
        tag: echo(answered.tag()),
        operation: operation(),
        answer: ResponseAnswer::Release(b"{\"status\":\"ok\"}".to_vec()),
    });
    let closed = answered
        .record(
            BackendResult {
                outcome: BackendOutcome::Committed,
                reference: Some(BackendReference::parse("pay_991").unwrap()),
            },
            reply,
        )
        .await;

    let (completion, outcome_rec) = closed.into_parts();
    let delivery = match completion {
        Completion::Deliver(delivery) => delivery,
        Completion::Withhold(refused) => panic!("expected delivery, got {refused:?}"),
    };
    assert_eq!(delivery.into_response(), b"{\"status\":\"ok\"}");
    assert!(matches!(outcome_rec, OutcomeRecord::Durable(_)));
    assert!(told.lock().unwrap().is_empty(), "settled call has no debt");

    // Verify both records stored on replicas and check every intent/outcome field.
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    let intent = sorted.intents[0].statement();
    assert_eq!(intent.operation_id, operation());
    assert_eq!(intent.node, engine());
    assert_eq!(intent.time, NOW);
    assert_eq!(intent.request_digest, sha256(PAYLOAD));
    assert!(intent.high_impact);
    assert_eq!(intent.approval_h, Some(digest(200)));

    let outcome = sorted.outcomes[0].statement();
    assert_eq!(outcome.operation_id, operation());
    assert_eq!(outcome.node, engine());
    assert_eq!(outcome.time, NOW.plus(Duration::from_millis(250)));
    assert_eq!(outcome.outcome, Outcome::Committed);
    assert!(!outcome.response_withheld);
    assert_eq!(
        outcome.backend_reference.as_ref().map(|r| r.as_str()),
        Some("pay_991")
    );

    // Reconciliation with the matching mint and receipt summary must report zero findings,
    // even well after the call deadline and receipt grace window.
    let mut records = rig.replicas.verified(&rig.pki.roots);
    records.push(mint_for_high_impact(&rig));
    records.push(approval_for_high_impact(&rig));
    let all = common::sort(records);
    let receipts = ReceiptSummary::new([operation()]);
    let later = NOW.plus(HOUR);
    let findings = reconcile(
        &all.intents,
        &all.outcomes,
        &all.mints,
        &all.approval_uses,
        &receipts,
        &[],
        later,
    );
    assert!(
        findings.is_empty(),
        "expected clean reconcile, got {findings:?}"
    );
}

#[tokio::test]
async fn wal_unavailable_refuses_with_503_record_unavailable_and_never_dispatches() {
    let rig = rig_with(
        KeyCustody::Hardware,
        vec![Mode::Refuse, Mode::Refuse, Mode::Refuse],
        GENEROUS,
        RecorderConfig::default(),
    );
    let (orphan_sink, told) = sink();
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), Some(orphan_sink));

    let mut refused = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .expect_err("WAL down must refuse");
    assert_eq!(refused.refusal().reason, Reason::RecordUnavailable);
    assert_eq!(refused.refusal().http_status(), 503);
    assert_eq!(refused.refusal().stage, Stage::Dispatch);
    assert_eq!(refused.refusal().trace_id, Some(trace()));
    assert_eq!(refused.budget(), Budget::Release(RESERVATION));
    assert_eq!(refused.outcome(), Some(Outcome::NotSent));
    assert_eq!(refused.operation(), Some(&operation()));

    // No payload was sent and no replica stored anything.
    assert!(rig.replicas.timeline.lock().unwrap().is_empty());
    assert!(rig.replicas.verified(&rig.pki.roots).is_empty());

    // Debt transfers once cleanly; sink stays silent once taken.
    let debt = refused.take_debt().expect("debt present");
    assert_eq!(debt.budget(), Budget::Release(RESERVATION));
    assert_eq!(debt.outcome(), Some(Outcome::NotSent));
    assert!(refused.take_debt().is_none());
    drop(refused);
    assert!(told.lock().unwrap().is_empty());
}

#[tokio::test]
async fn wal_quorum_shortfall_refuses_dispatch_and_close_record_clears_minority_intent() {
    // Only 1 of 3 replicas acknowledges; quorum is 2.
    let rig = rig_with(
        KeyCustody::Hardware,
        vec![Mode::Ack, Mode::Refuse, Mode::Refuse],
        GENEROUS,
        RecorderConfig::default(),
    );
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);

    let mut refused = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .expect_err("1 of 2 acks must refuse");
    assert_eq!(refused.refusal().reason, Reason::RecordUnavailable);
    assert_eq!(refused.refusal().http_status(), 503);
    let _debt = refused.take_debt();

    // Minority replica holds the intent -> without closing, reconciliation would flag an orphan.
    let sorted_before = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted_before.intents.len(), 1);
    assert!(sorted_before.outcomes.is_empty());

    let close = refused
        .take_close()
        .expect("signed not_sent close record for minority intent");
    assert!(close.is_retryable());
    assert_eq!(close.outcome(), Outcome::NotSent);
    assert_eq!(close.cause(), &UnrecordedCause::NotSent);
    assert!(refused.take_close().is_none());

    // Once WAL quorum recovers, retrying the close record closes the minority intent cleanly.
    rig.replicas.set_all(Mode::Ack);
    let durable = rig.recorder.retry(&close).await.expect("close succeeds");
    assert!(durable.acks().len() >= 2);

    let sorted_after = rig.replicas.sorted(&rig.pki.roots);
    let findings = reconcile(
        &sorted_after.intents,
        &sorted_after.outcomes,
        &[],
        &[],
        &ReceiptSummary::new([]),
        &[],
        NOW.plus(HOUR),
    );
    assert!(
        findings.is_empty(),
        "minority intent closed as NotSent must reconcile cleanly: {findings:?}"
    );
}

#[tokio::test]
async fn wal_deadline_exceeded_refuses_before_dispatch() {
    let rig = rig_with(
        KeyCustody::Hardware,
        vec![Mode::Ack, Mode::Silent, Mode::Silent],
        Duration::from_millis(40),
        RecorderConfig::default(),
    );
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);

    let mut refused = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .expect_err("timed-out quorum must refuse");
    assert_eq!(refused.refusal().reason, Reason::RecordUnavailable);
    assert_eq!(refused.refusal().http_status(), 503);
    assert!(refused.take_close().is_some());
    let _debt = refused.take_debt();
}

#[tokio::test]
async fn evaluation_key_custody_refuses_high_impact_intent_without_touching_wal() {
    let rig = rig_with(
        KeyCustody::Evaluation,
        vec![Mode::Ack; 3],
        GENEROUS,
        RecorderConfig::default(),
    );
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);

    let mut refused = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .expect_err("evaluation key must not sign high-impact intent");
    assert_eq!(refused.refusal().reason, Reason::EvaluationKeyCustody);
    assert_eq!(refused.refusal().stage, Stage::Dispatch);
    assert_eq!(rig.replicas.appends_attempted(), 0);
    assert!(refused.take_close().is_none());
    let _debt = refused.take_debt();
}

#[tokio::test]
async fn expired_node_key_refuses_without_touching_wal() {
    let rig = rig();
    // Advance clock past the 9-hour validity of the test node certificate.
    rig.clock.advance(HOUR.saturating_mul(10));
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let mut f = facts();
    f.call_deadline = rig.clock.now().plus(Duration::from_secs(60));

    let mut refused = rig
        .recorder
        .dispatch(fwd, f)
        .await
        .expect_err("expired key must refuse");
    assert_eq!(refused.refusal().reason, Reason::RecordUnavailable);
    assert_eq!(rig.replicas.appends_attempted(), 0);
    assert!(refused.take_close().is_none());
    let _debt = refused.take_debt();
}

#[tokio::test]
async fn mismatched_dispatch_bindings_refuse_before_reaching_the_wal() {
    let rig = rig();
    let mut wrong_target = facts();
    wrong_target.target = ResourceUri::parse("https://other.example/pay").unwrap();
    let mut wrong_registry = facts();
    wrong_registry.registry_version = wrong_registry.registry_version.wrapping_add(1);
    let mut wrong_policy = facts();
    wrong_policy.policy_bundle_versions =
        tatarus_wal::statement::BundleVersions::new(std::collections::BTreeMap::from([(
            tatarus_core::Namespace::parse("platform").unwrap(),
            91,
        )]))
        .unwrap();

    for details in [wrong_target, wrong_registry, wrong_policy] {
        let fwd = forward(&call(dangerous_tool()), dangerous_tool(), None);
        let mut refused = rig.recorder.dispatch(fwd, details).await.unwrap_err();
        assert_eq!(refused.refusal().reason, Reason::PolicyError);
        assert_eq!(rig.replicas.appends_attempted(), 0);
        assert!(refused.take_close().is_none());
        assert!(refused.take_debt().is_some());
    }
}

#[tokio::test]
async fn invalid_call_deadlines_refuse_with_policy_error_and_touch_no_replica() {
    let rig = rig();
    for bad_deadline in [
        NOW,                               // not after now
        NOW.minus(Duration::from_secs(5)), // in the past
        NOW.plus(MAX_CALL_WINDOW_CEILING)
            .plus(Duration::from_secs(1)), // hides orphan forever
    ] {
        let req = call(dangerous_tool());
        let fwd = forward(&req, dangerous_tool(), None);
        let mut f = facts();
        f.call_deadline = bad_deadline;

        let mut refused = rig
            .recorder
            .dispatch(fwd, f)
            .await
            .expect_err("bad call_deadline must refuse");
        assert_eq!(refused.refusal().reason, Reason::PolicyError);
        assert_eq!(rig.replicas.appends_attempted(), 0);
        assert!(refused.take_close().is_none());
        let _debt = refused.take_debt();
    }
}

#[tokio::test]
async fn withheld_response_on_committed_action_records_both_committed_and_withheld() {
    let rig = rig();
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);

    let (_, open) = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .unwrap()
        .into_parts();
    let answered = open.answered();
    let reply: Result<ResponseReply<Vec<u8>>, PortFailure> = Ok(ResponseReply {
        tag: echo(answered.tag()),
        operation: operation(),
        answer: ResponseAnswer::Withhold,
    });
    let closed = answered
        .record(
            BackendResult {
                outcome: BackendOutcome::Committed,
                reference: Some(BackendReference::parse("txn_77").unwrap()),
            },
            reply,
        )
        .await;
    let (completion, record) = closed.into_parts();
    assert!(matches!(completion, Completion::Withhold(_)));
    assert!(matches!(record, OutcomeRecord::Durable(_)));

    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.outcomes.len(), 1);
    let outcome = sorted.outcomes[0].statement();
    assert_eq!(outcome.outcome, Outcome::Committed);
    assert!(outcome.response_withheld);
    assert_eq!(
        outcome.backend_reference.as_ref().map(|r| r.as_str()),
        Some("txn_77")
    );
}

#[tokio::test]
async fn not_sent_and_no_answer_record_matching_outcomes_and_clamp_clock_rollback() {
    // 1. not_sent with a minor clock rollback inside the key validity window.
    let rig = rig();
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let (_, open) = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .unwrap()
        .into_parts();
    rig.clock.set(NOW.minus(Duration::from_secs(5)));
    let (mut refused, record) = open.not_sent().await.into_parts();
    assert_eq!(refused.outcome(), Some(Outcome::NotSent));
    assert_eq!(refused.budget(), Budget::Release(RESERVATION));
    let _debt = refused.take_debt();
    assert!(matches!(record, OutcomeRecord::Durable(_)));
    let sorted = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!(sorted.outcomes[0].statement().outcome, Outcome::NotSent);
    assert_eq!(
        sorted.outcomes[0].statement().time,
        NOW,
        "outcome time must never precede its intent"
    );

    // 2. no_answer records Outcome::Unknown and holds the reservation.
    let rig2 = common::rig();
    let req2 = call(dangerous_tool());
    let fwd2 = forward(&req2, dangerous_tool(), None);
    let (_, open2) = rig2
        .recorder
        .dispatch(fwd2, facts())
        .await
        .unwrap()
        .into_parts();
    let (mut refused2, record2) = open2.no_answer().await.into_parts();
    assert_eq!(refused2.refusal().reason, Reason::OutcomeUnknown);
    assert_eq!(refused2.budget(), Budget::Hold(RESERVATION));
    assert_eq!(refused2.outcome(), Some(Outcome::Unknown));
    let _debt2 = refused2.take_debt();
    assert!(matches!(record2, OutcomeRecord::Durable(_)));
    let sorted2 = rig2.replicas.sorted(&rig2.pki.roots);
    assert_eq!(sorted2.outcomes[0].statement().outcome, Outcome::Unknown);
}

#[tokio::test]
async fn outcome_write_failure_surfaces_orphan_then_byte_identical_retry_clears_it_and_rejects_other_node()
 {
    let rig = rig();
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let (_, open) = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .unwrap()
        .into_parts();

    // WAL fails after the backend has already executed the action.
    rig.replicas.set_all(Mode::Refuse);
    let answered = open.answered();
    let reply = Ok(ResponseReply {
        tag: echo(answered.tag()),
        operation: operation(),
        answer: ResponseAnswer::Release(b"done".to_vec()),
    });
    let (_, outcome_rec) = answered
        .record(
            BackendResult {
                outcome: BackendOutcome::Committed,
                reference: None,
            },
            reply,
        )
        .await
        .into_parts();

    let pending = match outcome_rec {
        OutcomeRecord::Unrecorded(p) => p,
        other @ (OutcomeRecord::NotRequired | OutcomeRecord::Durable(_)) => {
            panic!("expected Unrecorded, got {other:?}")
        }
    };
    assert!(pending.is_retryable());
    assert_eq!(pending.operation(), &operation());
    assert_eq!(pending.outcome(), Outcome::Committed);
    assert!(matches!(pending.cause(), UnrecordedCause::NoQuorum(_)));

    // Before retry: reconciliation flags IntentWithoutOutcome after call_deadline + 5 min.
    let mut records = rig.replicas.verified(&rig.pki.roots);
    records.push(mint_for_high_impact(&rig));
    let before = common::sort(records);
    let findings_before = reconcile(
        &before.intents,
        &before.outcomes,
        &before.mints,
        &before.approval_uses,
        &ReceiptSummary::new([operation()]),
        &[],
        NOW.plus(HOUR),
    );
    assert!(
        findings_before
            .iter()
            .any(|f| f.kind == FindingKind::IntentWithoutOutcome
                && f.operation_id.as_ref() == Some(&operation())),
        "expected IntentWithoutOutcome, got {findings_before:?}"
    );

    // A recorder for a different node must refuse to retry another node's signed outcome.
    let other_node = rig.pki.node(&spiffe("gateway", "engine-b"));
    let other_recorder = DispatchRecorder::new(
        rig.replicas.client(2, GENEROUS),
        rig.pki.signer(&other_node),
        rig.clock.clone(),
        RecorderConfig::default(),
    );
    assert_eq!(
        other_recorder.retry(&pending).await.unwrap_err(),
        RetryError::OtherNode
    );

    // Recover WAL and retry twice: both succeed with the exact same digest (idempotent).
    rig.replicas.set_all(Mode::Ack);
    let d1 = rig.recorder.retry(&pending).await.unwrap();
    let d2 = rig.recorder.retry(&pending).await.unwrap();
    assert_eq!(d1.digest(), d2.digest());
    assert_eq!(rig.replicas.holders(&d1.digest()), 3);

    // Reconciliation now reports zero findings.
    let mut records_after = rig.replicas.verified(&rig.pki.roots);
    records_after.push(mint_for_high_impact(&rig));
    records_after.push(approval_for_high_impact(&rig));
    let after = common::sort(records_after);
    let findings_after = reconcile(
        &after.intents,
        &after.outcomes,
        &after.mints,
        &after.approval_uses,
        &ReceiptSummary::new([operation()]),
        &[],
        NOW.plus(HOUR),
    );
    assert!(
        findings_after.is_empty(),
        "expected zero findings after retry, got {findings_after:?}"
    );
}

#[tokio::test]
async fn dropped_open_intent_notifies_orphan_sink_and_reconcile_detects_missing_outcome() {
    let rig = rig();
    let (orphan_sink, told) = sink();
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), Some(orphan_sink));
    let (_, open) = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .unwrap()
        .into_parts();
    drop(open);

    let orphans = told.lock().unwrap();
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].budget(), Budget::Hold(RESERVATION));
    assert_eq!(orphans[0].outcome(), Some(Outcome::Unknown));
    drop(orphans);

    let sorted = rig.replicas.sorted(&rig.pki.roots);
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
            .any(|f| f.kind == FindingKind::IntentWithoutOutcome)
    );
}

#[tokio::test]
async fn state_changing_or_high_impact_policy_skips_harmless_and_records_external_models() {
    let config = RecorderConfig::new(
        RecordPolicy::StateChangingOrHighImpact,
        Duration::from_secs(300),
    )
    .unwrap();
    let rig = rig_with(KeyCustody::Hardware, vec![Mode::Ack; 3], GENEROUS, config);

    // 1. Read-only non-high-impact tool: not recorded, zero WAL traffic.
    let req_harmless = call(harmless_tool());
    let fwd_harmless = forward(&req_harmless, harmless_tool(), None);
    let (_, open_harmless) = rig
        .recorder
        .dispatch(fwd_harmless, common::unapproved())
        .await
        .unwrap()
        .into_parts();
    assert!(open_harmless.intent().is_none());
    let answered = open_harmless.answered();
    let reply = Ok(ResponseReply {
        tag: echo(answered.tag()),
        operation: operation(),
        answer: ResponseAnswer::Release(b"ok".to_vec()),
    });
    let (_, rec) = answered
        .record(
            BackendResult {
                outcome: BackendOutcome::Committed,
                reference: None,
            },
            reply,
        )
        .await
        .into_parts();
    assert!(matches!(rec, OutcomeRecord::NotRequired));
    assert_eq!(rig.replicas.appends_attempted(), 0);

    // 2. Model route in a high-impact class (ExternalSink): MUST be recorded even though
    //    the freshness ladder exempts model routes.
    let external_model = Target {
        audience: Some(facts().target),
        kind: TargetKind::Model,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::ExternalSink])),
        effect: Effect::ReadOnly,
    };
    let req_model = call(external_model.clone());
    let fwd_model = forward(&req_model, external_model, None);
    let (_, open_model) = rig
        .recorder
        .dispatch(fwd_model, common::unapproved())
        .await
        .unwrap()
        .into_parts();
    assert!(
        open_model.intent().is_some(),
        "external model must be recorded under StateChangingOrHighImpact"
    );
    let (mut refused, rec) = open_model.not_sent().await.into_parts();
    assert!(matches!(rec, OutcomeRecord::Durable(_)));
    let _debt = refused.take_debt();

    // Verify invalid config windows are rejected.
    assert_eq!(
        RecorderConfig::new(RecordPolicy::EveryCall, Duration::ZERO).unwrap_err(),
        ConfigError::CallWindow
    );
    assert_eq!(
        RecorderConfig::new(
            RecordPolicy::EveryCall,
            MAX_CALL_WINDOW_CEILING.saturating_add(Duration::from_secs(1))
        )
        .unwrap_err(),
        ConfigError::CallWindow
    );
}

#[tokio::test]
async fn rotate_signer_rejects_invalid_rotations_and_a_key_with_no_pod_cannot_close_past_expiry() {
    let rig = rig();

    // Wrong node identity is rejected.
    let wrong_node = rig.pki.node(&spiffe("gateway", "other-engine"));
    let wrong_signer = rig.pki.signer(&wrong_node);
    assert!(matches!(
        rig.recorder.rotate_signer(wrong_signer),
        Err(tatarus_wal::SignerError::NodeMismatch)
    ));

    // Shorter validity window is rejected.
    let shorter_node = rig.pki.node_with_window(&engine(), NOW, NOW.plus(HOUR));
    let shorter_signer = rig.pki.signer(&shorter_node);
    assert!(matches!(
        rig.recorder.rotate_signer(shorter_signer),
        Err(tatarus_wal::SignerError::KeyNotInForce)
    ));

    // Open an intent before original key expiry.
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let (_, open) = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .unwrap()
        .into_parts();

    // The certificates of this rig name no pod, so the renewed key is
    // another instance of the node, and a replica holds an operation to the
    // instance that wrote its intent. Past the old key's expiry nothing can
    // sign the outcome of the open call: it is reported as unrecorded, and
    // not signed by a key whose record every replica would refuse.
    let rotated_node = rig
        .pki
        .node_with_window(&engine(), NOW, NOW.plus(HOUR.saturating_mul(24)));
    let rotated_signer = rig.pki.signer_at(&rotated_node, NOW);
    rig.recorder.rotate_signer(rotated_signer).unwrap();

    rig.clock.advance(HOUR.saturating_mul(10));
    let outcome_rec = committed(open).await;
    let OutcomeRecord::Unrecorded(pending) = outcome_rec else {
        panic!("an outcome was recorded under another instance's key: {outcome_rec:?}");
    };
    assert_eq!(
        pending.cause(),
        &UnrecordedCause::Signing(tatarus_wal::SignerError::KeyNotInForce)
    );
    assert!(!pending.is_retryable());
    let stored = rig.replicas.stored_by_a_real_replica(&rig.pki.roots).await;
    assert_eq!(stored.len(), 1, "only the intent was written");
    assert!(stored.iter().all(Result::is_ok), "{stored:?}");
}

/// The companion of a paired rotation (the receipt spool's signer) is committed
/// with the dispatch signer or not at all. Which signer is active is observed
/// through the rule that a rotation may not shorten key validity: the rig's
/// key lasts nine hours, so after a twelve-hour key is installed a ten-hour key
/// is refused, and while the nine-hour key stays, a ten-hour key is accepted.
#[tokio::test]
async fn a_paired_rotation_installs_the_new_signer_only_when_its_companion_commits() {
    use std::cell::Cell;
    use tatarus_dispatch_record::PairedRotationError;

    let rig = rig();
    let twelve = rig
        .pki
        .node_with_window(&engine(), NOW, NOW.plus(HOUR.saturating_mul(12)));
    let ten = rig
        .pki
        .node_with_window(&engine(), NOW, NOW.plus(HOUR.saturating_mul(10)));
    let runs = Cell::new(0_u32);

    // The companion fails: the error names it, and the old signer stays.
    let refused = rig
        .recorder
        .rotate_signer_with(rig.pki.signer(&twelve), || {
            runs.set(runs.get() + 1);
            Err("spool refused")
        });
    assert!(matches!(
        refused,
        Err(PairedRotationError::Companion("spool refused"))
    ));
    assert_eq!(runs.get(), 1);
    rig.recorder
        .rotate_signer(rig.pki.signer(&ten))
        .expect("the nine-hour key is still the active one, so a ten-hour key extends it");
}

#[tokio::test]
async fn a_paired_rotation_that_commits_replaces_the_signer() {
    use std::cell::Cell;
    use tatarus_wal::SignerError;

    let rig = rig();
    let twelve = rig
        .pki
        .node_with_window(&engine(), NOW, NOW.plus(HOUR.saturating_mul(12)));
    let ten = rig
        .pki
        .node_with_window(&engine(), NOW, NOW.plus(HOUR.saturating_mul(10)));
    let runs = Cell::new(0_u32);
    rig.recorder
        .rotate_signer_with(rig.pki.signer(&twelve), || {
            runs.set(runs.get() + 1);
            Ok::<(), &str>(())
        })
        .expect("the companion committed");
    assert_eq!(runs.get(), 1);
    assert!(matches!(
        rig.recorder.rotate_signer(rig.pki.signer(&ten)),
        Err(SignerError::KeyNotInForce)
    ));
}

/// A signer that fails the dispatch checks never reaches the companion, so a
/// refused rotation cannot leave the spool signing with a key the dispatch
/// recorder did not accept.
#[tokio::test]
async fn a_paired_rotation_that_fails_signer_checks_never_runs_its_companion() {
    use std::cell::Cell;
    use tatarus_dispatch_record::PairedRotationError;
    use tatarus_wal::SignerError;

    let rig = rig();
    let runs = Cell::new(0_u32);
    let companion = || {
        runs.set(runs.get() + 1);
        Ok::<(), &str>(())
    };
    let other = rig.pki.node(&spiffe("gateway", "other-engine"));
    assert!(matches!(
        rig.recorder
            .rotate_signer_with(rig.pki.signer(&other), companion),
        Err(PairedRotationError::Signer(SignerError::NodeMismatch))
    ));
    let shorter = rig.pki.node_with_window(&engine(), NOW, NOW.plus(HOUR));
    assert!(matches!(
        rig.recorder
            .rotate_signer_with(rig.pki.signer(&shorter), companion),
        Err(PairedRotationError::Signer(SignerError::KeyNotInForce))
    ));
    assert_eq!(runs.get(), 0, "the companion ran for a refused signer");
}

/// Ends `open` as a call the backend committed, with its response released.
async fn committed(open: tatarus_dispatch_record::OpenIntent) -> OutcomeRecord {
    let answered = open.answered();
    let reply = Ok(ResponseReply {
        tag: echo(answered.tag()),
        operation: operation(),
        answer: ResponseAnswer::Release(b"{\"status\":\"ok\"}".to_vec()),
    });
    let (_, record) = answered
        .record(
            BackendResult {
                outcome: BackendOutcome::Committed,
                reference: None,
            },
            reply,
        )
        .await
        .into_parts();
    record
}

/// The writers of the intent and the outcome the replicas hold.
fn writers_of_the_call(rig: &common::Rig) -> (tatarus_wal::Writer, tatarus_wal::Writer) {
    let records = rig.replicas.sorted(&rig.pki.roots);
    assert_eq!((records.intents.len(), records.outcomes.len()), (1, 1));
    (
        records.intents[0].writer().clone(),
        records.outcomes[0].writer().clone(),
    )
}

#[tokio::test]
async fn an_outcome_written_after_a_key_renewal_is_one_a_replica_stores() {
    // No pod is named, so each key is an instance of its own. The call is
    // open when the key is renewed, and the old key is still in force when
    // it ends: the key that signed the intent signs the outcome.
    let rig = rig();
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let (_, open) = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .unwrap()
        .into_parts();
    let renewed = rig
        .pki
        .node_with_window(&engine(), NOW, NOW.plus(HOUR.saturating_mul(24)));
    rig.recorder
        .rotate_signer(rig.pki.signer_at(&renewed, NOW))
        .unwrap();
    rig.clock.advance(Duration::from_secs(30));

    assert!(matches!(committed(open).await, OutcomeRecord::Durable(_)));
    let (of_intent, of_outcome) = writers_of_the_call(&rig);
    assert_eq!(of_intent, of_outcome);
    let stored = rig.replicas.stored_by_a_real_replica(&rig.pki.roots).await;
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().all(Result::is_ok), "{stored:?}");

    // A call opened after the renewal is written by the renewed key, start
    // to end.
    let later = rig_call(&rig).await;
    assert!(matches!(committed(later).await, OutcomeRecord::Durable(_)));
}

/// Opens one more call on `rig`.
async fn rig_call(rig: &common::Rig) -> tatarus_dispatch_record::OpenIntent {
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let (_, open) = rig
        .recorder
        .dispatch(fwd, facts())
        .await
        .unwrap()
        .into_parts();
    open
}

#[tokio::test]
async fn a_key_renewed_for_the_same_pod_closes_a_call_past_the_old_keys_expiry() {
    // The certificates name the pod, so the renewed key is the same
    // instance and signs the outcome of a call the old key opened, after
    // the old key has expired (`NTG-SWARM-045`).
    let mut rig = rig();
    let pod = tatarus_core::PodUid::parse("0b1e6c1c-4f0a-4c57-9a55-0d7c1f2e3a41").unwrap();
    let first = rig.pki.node_for_pod(
        &engine(),
        &pod,
        NOW.minus(HOUR),
        NOW.plus(HOUR.saturating_mul(9)),
    );
    rig.recorder = DispatchRecorder::new(
        rig.replicas.client(2, GENEROUS),
        rig.pki.signer(&first),
        rig.clock.clone(),
        RecorderConfig::default(),
    );
    let open = rig_call(&rig).await;

    let renewed = rig
        .pki
        .node_for_pod(&engine(), &pod, NOW, NOW.plus(HOUR.saturating_mul(24)));
    rig.recorder
        .rotate_signer(rig.pki.signer_at(&renewed, NOW))
        .unwrap();
    rig.clock.advance(HOUR.saturating_mul(10));

    assert!(matches!(committed(open).await, OutcomeRecord::Durable(_)));
    let (of_intent, of_outcome) = writers_of_the_call(&rig);
    assert_eq!(of_intent, of_outcome);
    assert_eq!(of_outcome.pod_uid(), Some(&pod));
    let stored = rig.replicas.stored_by_a_real_replica(&rig.pki.roots).await;
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().all(Result::is_ok), "{stored:?}");
}

/// The log was out of reach for longer than a replica accepts a late
/// outcome. The record can never be stored, so it must leave the journal, or
/// it holds its slot for good and enough of them stop every dispatch. What
/// leaves the journal is kept: it is the only signed evidence of the result.
#[tokio::test]
async fn an_outcome_too_old_for_the_log_is_set_aside_and_frees_its_slot() {
    use tatarus_core::limits::audit::OUTCOME_RECOVERY_HORIZON;
    use tatarus_wal::outbox::{OutcomeJournal, UNDELIVERABLE_DIR, UNDELIVERABLE_SUFFIX};

    let rig = rig();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outcomes");
    let writer = rig.pki.signer(&rig.node).writer().clone();
    let roots = rig.pki.roots.as_ref();
    let reopen = || OutcomeJournal::open(&path, writer.clone(), roots.clone()).unwrap();
    let wal = rig.replicas.client(2, GENEROUS);
    let set_aside = || -> Vec<std::path::PathBuf> {
        std::fs::read_dir(path.join(UNDELIVERABLE_DIR))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    };

    let journal = reopen();
    let recorder = rig.recorder.clone().with_outcome_journal(journal.clone());
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let (_payload, open) = recorder.dispatch(fwd, facts()).await.unwrap().into_parts();
    rig.replicas.set_all(Mode::Refuse);
    let answered = open.answered();
    let reply = Ok(ResponseReply {
        tag: echo(answered.tag()),
        operation: operation(),
        answer: ResponseAnswer::Release(b"done".to_vec()),
    });
    let result = BackendResult {
        outcome: BackendOutcome::Committed,
        reference: Some(BackendReference::parse("pay_991").unwrap()),
    };
    let (_completion, record) = answered.record(result, reply).await.into_parts();
    assert!(matches!(record, OutcomeRecord::Unrecorded(_)));

    // Up to the horizon, and for the margin a replica's clock may be behind,
    // the record is still retried and nothing is set aside.
    let margin = Duration::from_secs(60);
    let last_retry = NOW.plus(OUTCOME_RECOVERY_HORIZON + margin);
    assert_eq!(journal.recover(&wal, last_retry).await.unwrap(), 1);
    assert_eq!(journal.undeliverable(), 0);
    assert!(set_aside().is_empty());

    let too_late = last_retry.plus(Duration::from_millis(1));
    assert_eq!(journal.recover(&wal, too_late).await.unwrap(), 0);
    assert_eq!(journal.undeliverable(), 1);
    let files = set_aside();
    assert_eq!(files.len(), 1, "{files:?}");
    let name = files[0].file_name().unwrap().to_str().unwrap();
    assert!(name.ends_with(UNDELIVERABLE_SUFFIX), "{name}");
    let kept = std::fs::read(&files[0]).unwrap();
    let text = String::from_utf8(kept).unwrap();
    assert!(
        text.contains("\"envelope\"") && text.contains("\"node_chain\""),
        "{text}"
    );
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&files[0]), 0o600);
        assert_eq!(mode(&path.join(UNDELIVERABLE_DIR)), 0o700);
    }

    // A later pass does not set it aside twice, and the record is never
    // sent again once the log is back.
    rig.replicas.set_all(Mode::Ack);
    assert_eq!(journal.recover(&wal, too_late).await.unwrap(), 0);
    assert_eq!(journal.undeliverable(), 1);
    assert!(journal.reserve(&writer).is_some());
    // One process holds the journal: let go of every handle before reopening.
    drop(recorder);
    drop(journal);

    // The slot is free on disk as well, and the count survives a restart.
    let journal = reopen();
    assert_eq!(journal.undeliverable(), 1);
    assert_eq!(journal.recover(&wal, too_late).await.unwrap(), 0);
    let sorted = rig.replicas.sorted(roots);
    assert_eq!(sorted.intents.len(), 1);
    assert!(
        sorted.outcomes.is_empty(),
        "the intent stays open for a person to resolve"
    );
}

/// The directory of records set aside is full, so the next one stays in the
/// journal and keeps its slot. An operator archives the files, as the limit
/// tells them to. The room is back on the next pass, in the same process: a
/// count taken once at start would keep refusing until a restart, with the
/// directory empty and the journal filling.
#[tokio::test]
async fn archiving_what_was_set_aside_gives_the_room_back_without_a_restart() {
    use tatarus_core::limits::audit::OUTCOME_RECOVERY_HORIZON;
    use tatarus_wal::outbox::{
        MAX_UNDELIVERABLE, OutcomeJournal, UNDELIVERABLE_DIR, UNDELIVERABLE_SUFFIX,
    };

    let rig = rig();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outcomes");
    let writer = rig.pki.signer(&rig.node).writer().clone();
    let roots = rig.pki.roots.as_ref();
    let wal = rig.replicas.client(2, GENEROUS);

    let journal = OutcomeJournal::open(&path, writer.clone(), roots.clone()).unwrap();
    let recorder = rig.recorder.clone().with_outcome_journal(journal.clone());
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let (_payload, open) = recorder.dispatch(fwd, facts()).await.unwrap().into_parts();
    rig.replicas.set_all(Mode::Refuse);
    let answered = open.answered();
    let reply = Ok(ResponseReply {
        tag: echo(answered.tag()),
        operation: operation(),
        answer: ResponseAnswer::Release(b"done".to_vec()),
    });
    let result = BackendResult {
        outcome: BackendOutcome::Committed,
        reference: Some(BackendReference::parse("pay_991").unwrap()),
    };
    let (_completion, record) = answered.record(result, reply).await.into_parts();
    assert!(matches!(record, OutcomeRecord::Unrecorded(_)));

    // Earlier passes of this process filled the directory.
    let aside = path.join(UNDELIVERABLE_DIR);
    let earlier = |n: usize| aside.join(format!("{n:064x}{UNDELIVERABLE_SUFFIX}"));
    for n in 0..MAX_UNDELIVERABLE {
        std::fs::write(earlier(n), b"an earlier record").unwrap();
    }
    let too_late = NOW.plus(OUTCOME_RECOVERY_HORIZON + Duration::from_secs(61));
    assert_eq!(journal.recover(&wal, too_late).await.unwrap(), 1);
    assert_eq!(journal.undeliverable(), MAX_UNDELIVERABLE);

    // The operator archives them. Nothing restarts.
    for n in 0..MAX_UNDELIVERABLE {
        std::fs::remove_file(earlier(n)).unwrap();
    }
    assert_eq!(journal.recover(&wal, too_late).await.unwrap(), 0);
    assert_eq!(journal.undeliverable(), 1);
    assert_eq!(std::fs::read_dir(&aside).unwrap().count(), 1);
}

#[tokio::test]
async fn a_restart_retries_the_signed_outcome_without_repeating_the_effect() {
    use tatarus_wal::outbox::{JournalError, OutcomeJournal};

    let rig = rig();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outcomes");
    let writer = rig.pki.signer(&rig.node).writer().clone();
    let roots = rig.pki.roots.as_ref();
    let reopen = || OutcomeJournal::open(&path, writer.clone(), roots.clone()).unwrap();
    let wal = rig.replicas.client(2, GENEROUS);

    {
        let journal = reopen();
        let recorder = rig.recorder.clone().with_outcome_journal(journal.clone());
        let req = call(dangerous_tool());
        let fwd = forward(&req, dangerous_tool(), None);
        let (payload, open) = recorder.dispatch(fwd, facts()).await.unwrap().into_parts();
        rig.replicas
            .timeline
            .lock()
            .unwrap()
            .push(Event::PayloadSent(payload.payload().to_vec()));

        rig.replicas.set_all(Mode::Refuse);
        let answered = open.answered();
        let reply = Ok(ResponseReply {
            tag: echo(answered.tag()),
            operation: operation(),
            answer: ResponseAnswer::Release(b"done".to_vec()),
        });
        let result = BackendResult {
            outcome: BackendOutcome::Committed,
            reference: Some(BackendReference::parse("pay_991").unwrap()),
        };
        let (completion, record) = answered.record(result, reply).await.into_parts();
        assert!(matches!(completion, Completion::Deliver(_)));
        assert!(matches!(record, OutcomeRecord::Unrecorded(_)));
        assert_eq!(journal.recover(&wal, NOW).await.unwrap(), 1);
        // Drop even the in-memory copy. Only the on-disk journal survives.
    }

    let other = rig.pki.signer(&rig.pki.node(&engine()));
    assert!(matches!(
        OutcomeJournal::open(&path, other.writer().clone(), roots.clone()),
        Err(JournalError::Invalid)
    ));
    let journal = reopen();
    assert!(journal.reserve(other.writer()).is_none());
    rig.replicas.set_all(Mode::Ack);
    assert_eq!(journal.recover(&wal, NOW).await.unwrap(), 0);
    drop(journal);
    rig.replicas.set_all(Mode::Refuse);
    assert_eq!(reopen().recover(&wal, NOW).await.unwrap(), 0);

    let sorted = rig.replicas.sorted(roots);
    assert_eq!(sorted.intents.len(), 1);
    assert_eq!(sorted.outcomes.len(), 1);
    let recorded = sorted.outcomes[0].statement();
    assert_eq!(recorded.operation_id, operation());
    assert_eq!(recorded.outcome, Outcome::Committed);
    assert_eq!(recorded.time, NOW);
    assert_eq!(
        recorded.backend_reference.as_ref().map(|r| r.as_str()),
        Some("pay_991")
    );
    let events = rig.replicas.timeline.lock().unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::PayloadSent(_)))
            .count(),
        1
    );
}

#[tokio::test]
async fn earlier_recorder_clones_cannot_rotate_a_journal_to_another_writer() {
    use tatarus_wal::outbox::OutcomeJournal;

    let rig = rig();
    let dir = tempfile::tempdir().unwrap();
    let writer = rig.pki.signer(&rig.node).writer().clone();
    let journal = OutcomeJournal::open(
        &dir.path().join("outcomes"),
        writer.clone(),
        rig.pki.roots.as_ref().clone(),
    )
    .unwrap();
    let recorder = rig.recorder.clone().with_outcome_journal(journal);
    let other = rig.pki.node(&engine());
    assert!(matches!(
        recorder.clone().rotate_signer(rig.pki.signer(&other)),
        Err(tatarus_wal::SignerError::NodeMismatch)
    ));
    rig.recorder.rotate_signer(rig.pki.signer(&other)).unwrap();
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let (_, open) = recorder.dispatch(fwd, facts()).await.unwrap().into_parts();
    assert!(matches!(committed(open).await, OutcomeRecord::Durable(_)));
    assert_eq!(writers_of_the_call(&rig), (writer.clone(), writer));
}

#[tokio::test]
async fn restart_closes_a_confirmed_minority_intent_but_creates_no_orphan_on_total_outage() {
    use tatarus_wal::outbox::OutcomeJournal;

    for minority in [true, false] {
        // Keep one replica silent so the acknowledgement arrives before
        // quorum becomes impossible, independent of replica scheduling.
        let modes = if minority {
            vec![Mode::Ack, Mode::Refuse, Mode::Silent]
        } else {
            vec![Mode::Refuse; 3]
        };
        let rig = rig_with(
            KeyCustody::Hardware,
            modes,
            Duration::from_millis(200),
            RecorderConfig::default(),
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("outcomes");
        let writer = rig.pki.signer(&rig.node).writer().clone();
        let roots = rig.pki.roots.as_ref();
        let reopen = || OutcomeJournal::open(&path, writer.clone(), roots.clone()).unwrap();
        {
            let recorder = rig.recorder.clone().with_outcome_journal(reopen());
            let req = call(dangerous_tool());
            let fwd = forward(&req, dangerous_tool(), None);
            let mut refused = recorder.dispatch(fwd, facts()).await.unwrap_err();
            assert_eq!(refused.refusal().reason, Reason::RecordUnavailable);
            assert_eq!(refused.take_close().unwrap().outcome(), Outcome::NotSent);
            let _debt = refused.take_debt();
        }
        assert!(rig.replicas.sorted(roots).outcomes.is_empty());
        rig.replicas.set_all(Mode::Ack);
        let wal = rig.replicas.client(2, GENEROUS);
        assert_eq!(reopen().recover(&wal, NOW).await.unwrap(), 0);
        let sorted = rig.replicas.sorted(roots);
        assert_eq!(sorted.intents.len(), usize::from(minority));
        assert_eq!(sorted.outcomes.len(), usize::from(minority));
        if minority {
            let close = sorted.outcomes[0].statement();
            assert_eq!(close.operation_id, operation());
            assert_eq!(close.outcome, Outcome::NotSent);
        }
    }
}

#[tokio::test]
async fn exhausted_outcome_capacity_stops_dispatch_before_the_intent() {
    use tatarus_wal::outbox::OutcomeJournal;

    let rig = rig();
    let dir = tempfile::tempdir().unwrap();
    let writer = rig.pki.signer(&rig.node).writer().clone();
    let journal = OutcomeJournal::open(
        &dir.path().join("outcomes"),
        writer.clone(),
        rig.pki.roots.as_ref().clone(),
    )
    .unwrap();
    let slots: Vec<_> = std::iter::from_fn(|| journal.reserve(&writer))
        .take(4097)
        .collect();
    assert_eq!(slots.len(), 4096);
    let recorder = rig.recorder.clone().with_outcome_journal(journal.clone());
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let refused = recorder.dispatch(fwd, facts()).await.unwrap_err();
    assert_eq!(refused.refusal().reason, Reason::RecordUnavailable);
    assert_eq!(rig.replicas.appends_attempted(), 0);
    drop(slots);
    assert!(journal.reserve(&writer).is_some());
}

#[tokio::test]
async fn a_crash_after_quorum_before_compaction_replays_the_exact_same_digest() {
    use tatarus_wal::outbox::OutcomeJournal;

    let rig = rig();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outcomes");
    let writer = rig.pki.signer(&rig.node).writer().clone();
    let roots = rig.pki.roots.as_ref();
    let reopen = || OutcomeJournal::open(&path, writer.clone(), roots.clone()).unwrap();
    let wal = rig.replicas.client(2, GENEROUS);

    let digest = {
        let recorder = rig.recorder.clone().with_outcome_journal(reopen());
        let req = call(dangerous_tool());
        let fwd = forward(&req, dangerous_tool(), None);
        let (_, open) = recorder.dispatch(fwd, facts()).await.unwrap().into_parts();
        let (_, record) = open.no_answer().await.into_parts();
        let OutcomeRecord::Durable(ack) = record else {
            panic!("expected a quorum acknowledgement");
        };
        ack.digest()
    };

    // The next process knows nothing about the previous quorum. Advancing
    // the clock would change the digest if the worker signed a fresh record.
    rig.clock.advance(Duration::from_secs(60));
    let journal = reopen();
    let before = rig.replicas.appends_attempted();
    assert_eq!(journal.recover(&wal, NOW).await.unwrap(), 0);
    assert!(rig.replicas.appends_attempted() > before);
    let only_copy = rig.replicas.verified(roots);
    assert_eq!(only_copy.len(), 2);
    assert!(only_copy.iter().any(|record| record.digest() == digest));
    assert_eq!(rig.replicas.sorted(roots).outcomes.len(), 1);
}

#[tokio::test]
async fn a_wrong_writer_open_leaves_a_partial_tail_untouched_on_disk() {
    use std::io::Write;
    use tatarus_wal::outbox::{JournalError, OutcomeJournal};

    let rig = rig();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outcomes");
    let writer = rig.pki.signer(&rig.node).writer().clone();
    let roots = rig.pki.roots.as_ref();

    {
        let journal = OutcomeJournal::open(&path, writer.clone(), roots.clone()).unwrap();
        let recorder = rig.recorder.clone().with_outcome_journal(journal);
        let req = call(dangerous_tool());
        let fwd = forward(&req, dangerous_tool(), None);
        let (_, open) = recorder.dispatch(fwd, facts()).await.unwrap().into_parts();
        let (_, record) = open.no_answer().await.into_parts();
        assert!(matches!(record, OutcomeRecord::Durable(_)));
    }

    let segment = std::fs::read_dir(&path)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|p| p.is_file())
        .expect("segment file exists");
    let before_tail = std::fs::metadata(&segment).unwrap().len();
    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&segment)
            .unwrap();
        file.write_all(b"partial-tail").unwrap();
        file.sync_all().unwrap();
    }
    let with_tail = std::fs::metadata(&segment).unwrap().len();
    assert_eq!(with_tail, before_tail.saturating_add(12));

    let other = rig.pki.signer(&rig.pki.node(&engine()));
    assert!(matches!(
        OutcomeJournal::open(&path, other.writer().clone(), roots.clone()),
        Err(JournalError::Invalid)
    ));
    assert_eq!(std::fs::metadata(&segment).unwrap().len(), with_tail);

    let _journal = OutcomeJournal::open(&path, writer, roots.clone()).unwrap();
    assert_eq!(std::fs::metadata(&segment).unwrap().len(), before_tail);
}

#[tokio::test]
async fn bounded_recovery_passes_reach_every_pending_outcome_during_an_outage() {
    use tatarus_core::OperationId;
    use tatarus_wal::outbox::OutcomeJournal;

    let rig = rig();
    let dir = tempfile::tempdir().unwrap();
    let journal = OutcomeJournal::open(
        &dir.path().join("outcomes"),
        rig.pki.signer(&rig.node).writer().clone(),
        rig.pki.roots.as_ref().clone(),
    )
    .unwrap();
    let recorder = rig.recorder.clone().with_outcome_journal(journal.clone());
    let mut calls = Vec::new();
    for n in 1..=5 {
        let op = OperationId::parse(&format!("op-123e4567-e89b-42d3-a456-42661417400{n}")).unwrap();
        let req = call(dangerous_tool());
        let fwd = common::forward_with_op(&req, dangerous_tool(), op, None);
        let (_, open) = recorder.dispatch(fwd, facts()).await.unwrap().into_parts();
        calls.push(open);
    }
    rig.replicas.set_all(Mode::Refuse);
    for open in calls {
        let (_, record) = open.no_answer().await.into_parts();
        assert!(matches!(record, OutcomeRecord::Unrecorded(_)));
    }

    // Observe only the recovery attempts. Late replies from the original
    // appends cannot contribute to the retry count.
    let retries = common::Replicas::new(vec![Mode::Refuse; 3]);
    let wal = retries.client(2, GENEROUS);
    assert_eq!(journal.recover(&wal, NOW).await.unwrap(), 5);
    assert_eq!(retries.attempted_digests().len(), 4);
    assert_eq!(journal.recover(&wal, NOW).await.unwrap(), 5);
    assert_eq!(retries.attempted_digests().len(), 5);
}

#[tokio::test]
async fn compaction_failure_stops_admission_but_still_retries_pending_outcomes() {
    use tatarus_core::OperationId;
    use tatarus_wal::outbox::{JournalError, OutcomeJournal};

    let rig = rig();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outcomes");
    let writer = rig.pki.signer(&rig.node).writer().clone();
    let roots = rig.pki.roots.as_ref();
    let journal = OutcomeJournal::open(&path, writer.clone(), roots.clone()).unwrap();
    let recorder = rig.recorder.clone().with_outcome_journal(journal.clone());
    let req = call(dangerous_tool());
    let fwd = forward(&req, dangerous_tool(), None);
    let (_, first) = recorder.dispatch(fwd, facts()).await.unwrap().into_parts();
    let (_, record) = first.no_answer().await.into_parts();
    assert!(matches!(record, OutcomeRecord::Durable(_)));

    let op = OperationId::parse("op-123e4567-e89b-42d3-a456-426614174002").unwrap();
    let fwd = common::forward_with_op(&req, dangerous_tool(), op.clone(), None);
    let (_, second) = recorder.dispatch(fwd, facts()).await.unwrap().into_parts();
    rig.replicas.set_all(Mode::Refuse);
    let (_, record) = second.no_answer().await.into_parts();
    assert!(matches!(record, OutcomeRecord::Unrecorded(_)));

    // The first frame needs compaction. Because FramedLog pins its directory
    // descriptor (resisting directory-swap/symlink attacks), renaming the
    // directory no longer breaks compaction; place a directory at the next
    // generation's temporary path so unlinkat fails closed with EISDIR while
    // keeping both durable frames intact (works for both root and non-root).
    std::fs::create_dir(path.join("0000000001-00000000000000000001.log.tmp")).unwrap();
    let wal = rig.replicas.client(2, GENEROUS);
    rig.replicas.set_all(Mode::Ack);
    assert!(matches!(
        journal.recover(&wal, NOW).await,
        Err(JournalError::Log(_))
    ));
    assert!(journal.reserve(&writer).is_none());
    let sorted = rig.replicas.sorted(roots);
    assert_eq!(sorted.outcomes.len(), 2);
    let retried = sorted
        .outcomes
        .iter()
        .find(|record| record.statement().operation_id == op)
        .expect("the pending outcome reached the WAL");
    assert!(rig.replicas.holders(&retried.digest()) >= 2);
}
