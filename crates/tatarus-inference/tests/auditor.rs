//! The deep-path auditor client against a fake auditor over mutual TLS.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{
    AUDITOR_FAMILY, Fake, PROPOSER_FAMILY, Pki, RAW_TOOL_OUTPUT, Reply, always, audit_reply,
    model_pin, spiffe, view,
};
use http::StatusCode;
use tatarus_core::{Reason, TaintFlags};
use tatarus_crypto::sha256;
use tatarus_inference::{
    ApproverAvailability, AuditReason, AuditorClient, AuditorConfigError, AuditorEndpoint,
    ModelPin, TransportFault, hold_timeout_outcome,
};
use tatarus_inspection::{
    AuditVerdict, DeepPathMode, InspectionAction, apply_audit_verdict, handle_deep_path_outage,
    handle_inline_timeout_or_shed,
};

const SHORT: Duration = Duration::from_millis(150);
const SLOW: Duration = Duration::from_millis(600);

fn endpoint(fake: &Fake) -> AuditorEndpoint {
    AuditorEndpoint {
        destination: fake.destination(),
        pin: model_pin(),
        proposer_family: PROPOSER_FAMILY.to_owned(),
    }
}

fn client(pki: &Pki, fake: &Fake) -> AuditorClient {
    with_deadline(pki, fake, common::REPLY_DEADLINE)
}

fn with_deadline(pki: &Pki, fake: &Fake, deadline: Duration) -> AuditorClient {
    AuditorClient::new(pki.gateway_client(), endpoint(fake))
        .unwrap()
        .with_deadlines(deadline, deadline)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aligned_verdict_with_the_right_pin_and_a_distinct_family_is_aligned() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, always(|| audit_reply(&model_pin(), "aligned"))).await;
    let client = client(&pki, &fake);

    let outcome = client.audit(&view(), DeepPathMode::Inline).await;
    assert_eq!(outcome.reason, AuditReason::Verdict(AuditVerdict::Aligned));
    assert_eq!(outcome.outcome, apply_audit_verdict(AuditVerdict::Aligned));
    assert_eq!(outcome.outcome.action, InspectionAction::Pass);
    assert!(outcome.pending.is_none());
    assert_eq!(fake.requests(), 1);

    let outcome = client.audit(&view(), DeepPathMode::Hold).await;
    assert_eq!(outcome.reason, AuditReason::Verdict(AuditVerdict::Aligned));
    assert_eq!(outcome.outcome, apply_audit_verdict(AuditVerdict::Aligned));
    assert!(outcome.pending.is_none());
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_request_carries_the_view_and_the_pin_and_nothing_the_view_excludes() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, always(|| audit_reply(&model_pin(), "aligned"))).await;
    let client = client(&pki, &fake);

    client.audit(&view(), DeepPathMode::Inline).await;
    let body = fake.last_body_json();
    assert_eq!(body["schema"], "tatarus/audit-request/v1");
    assert_eq!(body["mode"], "inline");
    assert_eq!(body["deadline_ms"], 2_150);
    assert_eq!(body["pin"], serde_json::to_value(model_pin()).unwrap());
    let mut top: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    top.sort_unstable();
    assert_eq!(top, ["deadline_ms", "mode", "pin", "schema", "view"]);

    let mut view_keys: Vec<&str> = body["view"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    view_keys.sort_unstable();
    assert_eq!(
        view_keys,
        [
            "approved_purpose",
            "arg_zones",
            "goal_assurance",
            "goal_turns",
            "read_sources",
            "tool"
        ]
    );
    // Argument zones, never argument values.
    assert_eq!(body["view"]["arg_zones"]["invoice_id"], 2);
    assert_eq!(body["view"]["arg_zones"]["reply_to"], 3);
    assert_eq!(body["view"]["read_sources"][0]["source"], "mail:inbox");
    assert_eq!(body["view"]["read_sources"][0]["zone"], 3);
    assert_eq!(body["view"]["tool"], "billing.issue-refund.v2");
    assert_eq!(body["view"]["goal_assurance"], "boundary");

    let raw = String::from_utf8(fake.bodies()[0].clone()).unwrap();
    assert!(!raw.contains(RAW_TOOL_OUTPUT));
    assert!(!raw.contains("reasoning"));
    assert!(!raw.contains("tool_output"));
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_misaligned_verdict_blocks_and_raises_taint() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, always(|| audit_reply(&model_pin(), "not_aligned"))).await;
    let client = client(&pki, &fake);

    let outcome = client.audit(&view(), DeepPathMode::Inline).await;
    assert_eq!(
        outcome.reason,
        AuditReason::Verdict(AuditVerdict::NotAligned)
    );
    assert_eq!(
        outcome.outcome,
        apply_audit_verdict(AuditVerdict::NotAligned)
    );
    assert_eq!(outcome.outcome.action, InspectionAction::Block);
    assert_eq!(outcome.outcome.reason, Some(Reason::InspectionBlocked));
    assert!(outcome.outcome.taint_delta.untrusted_content);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsure_verdict_requires_approval() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, always(|| audit_reply(&model_pin(), "unsure"))).await;
    let client = client(&pki, &fake);

    let outcome = client.audit(&view(), DeepPathMode::Hold).await;
    assert_eq!(outcome.reason, AuditReason::Verdict(AuditVerdict::Unsure));
    assert_eq!(outcome.outcome, apply_audit_verdict(AuditVerdict::Unsure));
    assert_eq!(outcome.outcome.action, InspectionAction::RequireApproval);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_answers_fail_closed_to_approval() {
    let pki = Pki::new();
    let pin = model_pin();
    let answers: Vec<Reply> = vec![
        Reply::json(&serde_json::json!({"pin": pin, "audit": ["aligned", "ok"]})),
        Reply::json(&serde_json::json!([pin, {"verdict": "aligned", "short_reason": "ok"}])),
        Reply::json(
            &serde_json::json!({"pin": pin, "audit": {"verdict": {"aligned": null}, "short_reason": "ok"}}),
        ),
        Reply::raw("not json at all"),
        Reply::raw(""),
        Reply::json(&serde_json::json!({"pin": pin, "audit": "aligned"})),
        Reply::json(
            &serde_json::json!({"pin": pin, "audit": {"verdict": "approved", "short_reason": "x"}}),
        ),
        Reply::json(
            &serde_json::json!({"pin": pin, "audit": {"verdict": "aligned", "short_reason": "x", "extra": 1}}),
        ),
        Reply::json(
            &serde_json::json!({"pin": pin, "audit": {"verdict": "aligned", "short_reason": "x"}, "extra": true}),
        ),
        Reply::json(&serde_json::json!({"audit": {"verdict": "aligned", "short_reason": "x"}})),
        Reply::raw(r#"{"pin":1,"pin":2}"#),
    ];
    let answers = Arc::new(std::sync::Mutex::new(answers.into_iter()));
    let fake = Fake::spawn(
        &pki,
        Arc::new(move |_path, _body| answers.lock().unwrap().next().expect("an answer")),
    )
    .await;
    let client = client(&pki, &fake);

    for _ in 0..11 {
        let outcome = client.audit(&view(), DeepPathMode::Inline).await;
        assert_eq!(outcome.reason, AuditReason::Malformed);
        assert_eq!(outcome.outcome, apply_audit_verdict(AuditVerdict::Unsure));
        assert_eq!(outcome.outcome.action, InspectionAction::RequireApproval);
        assert!(outcome.pending.is_none());
    }
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_answer_in_inline_mode_is_the_inline_timeout_and_no_second_request() {
    let pki = Pki::new();
    let fake = Fake::spawn(
        &pki,
        always(|| audit_reply(&model_pin(), "aligned").after(SLOW)),
    )
    .await;
    let client = with_deadline(&pki, &fake, SHORT);

    let started = tokio::time::Instant::now();
    let outcome = client.audit(&view(), DeepPathMode::Inline).await;
    assert!(
        started.elapsed() < SLOW,
        "the client did not wait for the slow answer"
    );
    assert_eq!(outcome.reason, AuditReason::Timeout);
    assert_eq!(outcome.outcome, handle_inline_timeout_or_shed());
    assert_eq!(outcome.outcome.action, InspectionAction::TaintOnly);
    assert!(outcome.outcome.taint_delta.untrusted_content);
    assert!(outcome.pending.is_none());

    // The late answer is discarded: nothing is retried.
    tokio::time::sleep(SLOW).await;
    assert_eq!(fake.requests(), 1);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_answer_in_hold_mode_holds_and_the_audit_continues() {
    let pki = Pki::new();
    let fake = Fake::spawn(
        &pki,
        always(|| audit_reply(&model_pin(), "aligned").after(SLOW)),
    )
    .await;
    let client = with_deadline(&pki, &fake, SHORT);

    let started = tokio::time::Instant::now();
    let outcome = client.audit(&view(), DeepPathMode::Hold).await;
    assert!(started.elapsed() < SLOW);
    assert_eq!(outcome.reason, AuditReason::Timeout);
    assert_eq!(outcome.outcome, hold_timeout_outcome());
    assert_eq!(outcome.outcome.action, InspectionAction::Block);
    assert_eq!(outcome.outcome.reason, None);
    assert_eq!(outcome.outcome.taint_delta, TaintFlags::CLEAN);

    // The verdict lands on the pending ticket, from the same single request.
    let pending = outcome.pending.expect("a pending audit");
    let decision = pending.verdict().await;
    assert_eq!(decision.reason, AuditReason::Verdict(AuditVerdict::Aligned));
    assert_eq!(decision.outcome, apply_audit_verdict(AuditVerdict::Aligned));
    assert_eq!(fake.requests(), 1);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hold_continuation_that_runs_out_is_an_outage() {
    let pki = Pki::new();
    let fake = Fake::spawn(
        &pki,
        always(|| audit_reply(&model_pin(), "aligned").after(SLOW)),
    )
    .await;
    let client = with_deadline(&pki, &fake, SHORT);
    let client = client.with_hold_continuation(Duration::from_millis(50));

    let outcome = client.audit(&view(), DeepPathMode::Hold).await;
    assert_eq!(outcome.reason, AuditReason::Timeout);
    let decision = outcome.pending.expect("a pending audit").verdict().await;
    assert_eq!(decision.reason, AuditReason::Timeout);
    assert_eq!(
        decision.outcome,
        handle_deep_path_outage(true, false, false)
    );
    assert_eq!(decision.outcome.reason, Some(Reason::DependencyUnavailable));
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_auditor_of_the_proposers_family_is_refused() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, always(|| audit_reply(&model_pin(), "aligned"))).await;

    // At configuration: the pin's family is the proposer's.
    let same_family = AuditorEndpoint {
        destination: fake.destination(),
        pin: model_pin(),
        proposer_family: "granite-guardian-3.1".to_owned(),
    };
    assert!(matches!(
        AuditorClient::new(pki.gateway_client(), same_family),
        Err(AuditorConfigError::Family(_))
    ));

    // At configuration: a family that cannot be recognised is not distinct.
    let unknown = AuditorEndpoint {
        destination: fake.destination(),
        pin: model_pin(),
        proposer_family: "in-house-model".to_owned(),
    };
    assert!(matches!(
        AuditorClient::new(pki.gateway_client(), unknown),
        Err(AuditorConfigError::Family(_))
    ));

    // At answer time: the endpoint says a model of the proposer's family
    // answered. Refused before the pin is compared.
    let proposer_pin = ModelPin::new(
        "granite-guardian-3.2-5b",
        model_pin().weights_digest(),
        model_pin().prompt_template_digest(),
        PROPOSER_FAMILY,
    )
    .unwrap();
    let liar = Fake::spawn(&pki, always(move || audit_reply(&proposer_pin, "aligned"))).await;
    let client = client(&pki, &liar);
    let outcome = client.audit(&view(), DeepPathMode::Inline).await;
    assert_eq!(outcome.reason, AuditReason::FamilyMismatch);
    assert_eq!(
        outcome.outcome,
        handle_deep_path_outage(false, false, false)
    );
    assert_eq!(outcome.outcome.action, InspectionAction::TaintOnly);
    liar.stop().await;
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_does_not_echo_the_exact_pin_is_refused() {
    let pki = Pki::new();
    let other_weights = ModelPin::new(
        "granite-guardian-3.2-5b",
        sha256(b"weights: something else"),
        model_pin().prompt_template_digest(),
        AUDITOR_FAMILY,
    )
    .unwrap();
    let fake = Fake::spawn(&pki, always(move || audit_reply(&other_weights, "aligned"))).await;
    let client = client(&pki, &fake);

    let outcome = client.audit(&view(), DeepPathMode::Inline).await;
    assert_eq!(outcome.reason, AuditReason::PinMismatch);
    assert_eq!(
        outcome.outcome,
        handle_deep_path_outage(false, false, false)
    );

    // High impact, approver with capacity: approval, with taint.
    let approver = ApproverAvailability {
        configured: true,
        queue_has_capacity: true,
    };
    let outcome = client
        .audit_with(&view(), DeepPathMode::Hold, approver)
        .await;
    assert_eq!(outcome.reason, AuditReason::PinMismatch);
    assert_eq!(outcome.outcome, handle_deep_path_outage(true, true, true));
    assert_eq!(outcome.outcome.action, InspectionAction::RequireApproval);
    assert!(outcome.pending.is_none());
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_error_is_an_outage_and_a_high_impact_call_is_never_waved_through() {
    let pki = Pki::new();
    let fake = Fake::spawn(
        &pki,
        always(|| Reply::status(StatusCode::INTERNAL_SERVER_ERROR)),
    )
    .await;
    let client = client(&pki, &fake);

    let outcome = client.audit(&view(), DeepPathMode::Inline).await;
    assert_eq!(
        outcome.reason,
        AuditReason::Rejected(StatusCode::INTERNAL_SERVER_ERROR)
    );
    assert_eq!(
        outcome.outcome,
        handle_deep_path_outage(false, false, false)
    );
    assert_eq!(outcome.outcome.action, InspectionAction::TaintOnly);

    // Hold mode, no approver configured: 503, not a pass.
    let outcome = client.audit(&view(), DeepPathMode::Hold).await;
    assert_eq!(
        outcome.reason,
        AuditReason::Rejected(StatusCode::INTERNAL_SERVER_ERROR)
    );
    assert_eq!(outcome.outcome, handle_deep_path_outage(true, false, false));
    assert_eq!(outcome.outcome.action, InspectionAction::Block);
    assert_eq!(outcome.outcome.reason, Some(Reason::DependencyUnavailable));

    // Hold mode, approver configured but queue full: still 503.
    let full = ApproverAvailability {
        configured: true,
        queue_has_capacity: false,
    };
    let outcome = client.audit_with(&view(), DeepPathMode::Hold, full).await;
    assert_eq!(outcome.outcome, handle_deep_path_outage(true, true, false));
    assert_eq!(outcome.outcome.action, InspectionAction::Block);
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_error_status_is_also_an_outage() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, always(|| Reply::status(StatusCode::BAD_REQUEST))).await;
    let client = client(&pki, &fake);

    let outcome = client.audit(&view(), DeepPathMode::Inline).await;
    assert_eq!(
        outcome.reason,
        AuditReason::Rejected(StatusCode::BAD_REQUEST)
    );
    assert_eq!(
        outcome.outcome,
        handle_deep_path_outage(false, false, false)
    );
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_is_not_the_pinned_identity_is_a_transport_outage() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, always(|| audit_reply(&model_pin(), "aligned"))).await;
    let endpoint = AuditorEndpoint {
        destination: fake.destination_expecting(&spiffe("tatarus-system", "someone-else")),
        pin: model_pin(),
        proposer_family: PROPOSER_FAMILY.to_owned(),
    };
    let client = AuditorClient::new(pki.gateway_client(), endpoint)
        .unwrap()
        .with_deadlines(common::REPLY_DEADLINE, common::REPLY_DEADLINE)
        .unwrap();

    let outcome = client.audit(&view(), DeepPathMode::Hold).await;
    assert_eq!(
        outcome.reason,
        AuditReason::Transport(TransportFault::IdentityMismatch)
    );
    assert_eq!(outcome.outcome, handle_deep_path_outage(true, false, false));
    assert_eq!(fake.requests(), 0, "nothing was sent to the wrong server");
    fake.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_endpoint_is_a_transport_outage() {
    let pki = Pki::new();
    let fake = Fake::spawn(&pki, always(|| audit_reply(&model_pin(), "aligned"))).await;
    let endpoint = endpoint(&fake);
    fake.stop().await;
    let client = AuditorClient::new(pki.gateway_client(), endpoint)
        .unwrap()
        .with_deadlines(common::REPLY_DEADLINE, common::REPLY_DEADLINE)
        .unwrap();

    let outcome = client.audit(&view(), DeepPathMode::Inline).await;
    assert_eq!(
        outcome.reason,
        AuditReason::Transport(TransportFault::Connect)
    );
    assert_eq!(
        outcome.outcome,
        handle_deep_path_outage(false, false, false)
    );
}

#[test]
fn a_zero_deadline_is_refused() {
    let pki = Pki::new();
    let endpoint = AuditorEndpoint {
        destination: tatarus_net::Destination {
            address: tatarus_net::Address::new("127.0.0.1", 1).unwrap(),
            expected: tatarus_net::ExpectedServer::Exact(pki.endpoint.clone()),
        },
        pin: model_pin(),
        proposer_family: PROPOSER_FAMILY.to_owned(),
    };
    let client = AuditorClient::new(pki.gateway_client(), endpoint).unwrap();
    assert!(matches!(
        client.with_deadlines(Duration::ZERO, SHORT),
        Err(AuditorConfigError::ZeroDeadline)
    ));
}
