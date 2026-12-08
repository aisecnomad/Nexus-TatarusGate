//! Regression tests for Envoy filter settings parity and Gate 7 token-exchange
//! failure semantics (`NTG-SWARM-016`, `MODE-081..084`, `RMP-054`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use tatarus_core::{
    ActionClass, ActionClasses, Effect, OperationId, PodUid, Reason, RouteId, SpiffeId, Stage,
    Subject, TraceId, Txn,
};
use tatarus_dataplane_diff::replay::RecordedGate8Decision;
use tatarus_dataplane_diff::{
    EnvoyFilterSettings, ObservedBudgetOutcome, ObservedVerdictKind, PlainEnvoyFaultInjection,
    RecordedBackendOutcome, RecordedEngineDecision, RecordedTrafficVector, TrafficProtocol,
    run_differential_replay, run_fork_dataplane, run_plain_envoy_dataplane,
};
use tatarus_pep::{
    AdmissionAnswer, Caller, Freshness, PortFailure, Reservation, RevocationView, RouteRules,
    Target, TargetKind, TokenAnswer, TokenFacts,
};

fn base_vector() -> RecordedTrafficVector {
    let spiffe =
        SpiffeId::parse("spiffe://prod.tatarus.internal/ns/finance/sa/refund-agent").unwrap();
    let target = Target {
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
        effect: Effect::Additive,
    };
    RecordedTrafficVector {
        id: "ntg_swarm_016_envoy_parity".to_owned(),
        protocol: TrafficProtocol::McpToolsCall,
        trace_id: TraceId::parse("0af7651916cd43dd8448eb211c80319c").unwrap(),
        route: RouteId::parse("finance-erp-mcp").unwrap(),
        caller: Some(Caller::Workload {
            id: spiffe,
            instance: Some(PodUid::parse("pod-00000000-0000-4000-8000-000000000001").unwrap()),
        }),
        inbound_bearer: Some("caller-subject-jwt-v1".to_owned()),
        initial_target: target.clone(),
        token_answer: Some(Ok(TokenAnswer::Valid(TokenFacts::new(
            Txn::from_random([0x22; 16]),
            Subject::parse("usr_0123456789abcdef").unwrap(),
        )))),
        gate2_revocation: Ok(RevocationView {
            listed: false,
            freshness: Freshness::Fresh,
            tree_predates_heartbeat: true,
        }),
        admission: Ok(AdmissionAnswer::Admitted(Reservation(77))),
        route_rules: Ok(RouteRules::Pass),
        engine_decision: RecordedEngineDecision::Allow {
            operation: OperationId::from_random([0x11; 16]),
            resolved_target: target,
            canonical_payload: br#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#.to_vec(),
            corrupt_echoed_tag: false,
        },
        gate7_revocation: Ok(RevocationView {
            listed: false,
            freshness: Freshness::Fresh,
            tree_predates_heartbeat: true,
        }),
        gate7_token_exchange: Ok("exchanged-gate7-backend-jwt-v2".to_owned()),
        backend_outcome: RecordedBackendOutcome::Answered {
            raw_response: br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#.to_vec(),
        },
        gate8_decision: RecordedGate8Decision::Release {
            sanitized_response: br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#.to_vec(),
            corrupt_tag: false,
            wrong_operation: None,
        },
    }
}

fn assert_policy_error_at_dispatch(obs: &tatarus_dataplane_diff::DataPlaneObservation) {
    assert_eq!(obs.verdict_kind, ObservedVerdictKind::Refused);
    assert_eq!(obs.http_status, 403);
    assert_eq!(obs.reason, Some(Reason::PolicyError));
    assert_eq!(obs.stage, Some(Stage::Dispatch));
    assert_eq!(obs.retry_after_secs, None);
    assert!(!obs.upstream_received_exchanged_token);
    assert_eq!(obs.dispatched_payload_digest, None);
    assert_eq!(obs.budget_outcome, ObservedBudgetOutcome::Released);
}

#[test]
fn envoy_filter_settings_reject_mode_override_and_route_bypass() {
    let vector = base_vector();

    let mut override_settings = EnvoyFilterSettings::hardened_default();
    assert!(override_settings.is_compliant());
    override_settings.allow_mode_override = true;
    assert!(!override_settings.is_compliant());
    let obs_override =
        run_plain_envoy_dataplane(&vector, &override_settings, PlainEnvoyFaultInjection::None);
    assert_eq!(obs_override.verdict_kind, ObservedVerdictKind::Refused);
    assert_eq!(obs_override.http_status, 403);
    assert_eq!(obs_override.reason, Some(Reason::PolicyError));
    assert_eq!(obs_override.stage, Some(Stage::Validate));
    assert_eq!(obs_override.retry_after_secs, None);
    assert!(!obs_override.upstream_received_exchanged_token);
    assert_eq!(
        obs_override.budget_outcome,
        ObservedBudgetOutcome::Untouched
    );

    let mut bypass_settings = EnvoyFilterSettings::hardened_default();
    bypass_settings.route_bypass_detected = true;
    assert!(!bypass_settings.is_compliant());
    let obs_bypass =
        run_plain_envoy_dataplane(&vector, &bypass_settings, PlainEnvoyFaultInjection::None);
    assert_eq!(obs_bypass.verdict_kind, ObservedVerdictKind::Refused);
    assert_eq!(obs_bypass.http_status, 403);
    assert_eq!(obs_bypass.reason, Some(Reason::PolicyError));
    assert_eq!(obs_bypass.stage, Some(Stage::Validate));
    assert_eq!(obs_bypass.retry_after_secs, None);
    assert!(!obs_bypass.upstream_received_exchanged_token);
    assert_eq!(obs_bypass.budget_outcome, ObservedBudgetOutcome::Untouched);
}

#[test]
fn gate7_malformed_token_exchange_returns_403_policy_error_in_parity() {
    let settings = EnvoyFilterSettings::hardened_default();
    let mut vector = base_vector();
    vector.gate7_token_exchange = Err(PortFailure::Malformed);

    let fork_obs = run_fork_dataplane(&vector);
    let envoy_obs = run_plain_envoy_dataplane(&vector, &settings, PlainEnvoyFaultInjection::None);
    assert_policy_error_at_dispatch(&fork_obs);
    assert_policy_error_at_dispatch(&envoy_obs);

    let report = run_differential_replay(
        std::slice::from_ref(&vector),
        &settings,
        PlainEnvoyFaultInjection::None,
    )
    .unwrap();
    assert_eq!(report.total_vectors, 1);
    assert!(report.rows.iter().all(|row| row.row_passed));
}

#[test]
fn gate7_invalid_exchanged_bearer_strings_return_403_policy_error() {
    let settings = EnvoyFilterSettings::hardened_default();
    let mut corpus = Vec::new();

    for (idx, invalid_bearer) in ["", "bad\r\nX-Injected: 1", "has space"]
        .into_iter()
        .enumerate()
    {
        let mut vector = base_vector();
        vector.id = format!("invalid_bearer_{idx}");
        vector.gate7_token_exchange = Ok(invalid_bearer.to_owned());

        let fork_obs = run_fork_dataplane(&vector);
        let envoy_obs =
            run_plain_envoy_dataplane(&vector, &settings, PlainEnvoyFaultInjection::None);
        assert_policy_error_at_dispatch(&fork_obs);
        assert_policy_error_at_dispatch(&envoy_obs);
        corpus.push(vector);
    }

    let report =
        run_differential_replay(&corpus, &settings, PlainEnvoyFaultInjection::None).unwrap();
    assert_eq!(report.total_vectors, 3);
    assert!(report.rows.iter().all(|row| row.row_passed));
}

#[test]
fn gate7_token_exchange_outages_preserve_503_dependency_unavailable() {
    let settings = EnvoyFilterSettings::hardened_default();

    for (idx, failure) in [PortFailure::Unavailable, PortFailure::DeadlineExceeded]
        .into_iter()
        .enumerate()
    {
        let mut vector = base_vector();
        vector.id = format!("outage_{idx}");
        vector.gate7_token_exchange = Err(failure);

        let fork_obs = run_fork_dataplane(&vector);
        let envoy_obs =
            run_plain_envoy_dataplane(&vector, &settings, PlainEnvoyFaultInjection::None);
        for obs in [&fork_obs, &envoy_obs] {
            assert_eq!(obs.verdict_kind, ObservedVerdictKind::Refused);
            assert_eq!(obs.http_status, 503);
            assert_eq!(obs.reason, Some(Reason::DependencyUnavailable));
            assert_eq!(obs.stage, Some(Stage::Dispatch));
            assert_eq!(obs.retry_after_secs, Some(1));
            assert!(!obs.upstream_received_exchanged_token);
            assert_eq!(obs.dispatched_payload_digest, None);
            assert_eq!(obs.budget_outcome, ObservedBudgetOutcome::Released);
        }
    }
}
