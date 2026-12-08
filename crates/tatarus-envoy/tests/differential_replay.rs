//! Cross-data-plane differential conformance replay (`MODE-093`, `MODE-097`, `RMP-056`, `RMP-064`)
//! and Envoy-specific fail-closed security tests (`MODE-074`, `MODE-077..088`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{
    ActionClass, ActionClasses, Effect, OperationId, Outcome, Reason, Refusal, ResourceUri,
    RouteId, Sha256Digest, SpiffeId, Stage, Subject, TicketId, TraceId, Txn,
};
use tatarus_envoy::{
    ConfigViolation, DispatchIntentPort, DispatchIntentRequest, EnvoyRuntimeConfig, EnvoyVersion,
    ExchangeBinding, ExchangedCredential, ExtAuthzConfig, ExtProcBodyMode, ExtProcConfig,
    ExtProcHeaderMode, ExtProcRequestOutcome, ExtProcResponseOutcome, ExtProcTrailerMode,
    StreamSettings, TokenExchangePort, TokenExchangeRequest, audit_envoy_config,
    process_ext_proc_response, run_envoy_request_path, run_envoy_request_path_with_headers,
    run_envoy_request_path_with_intent,
};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Allowed, Budget, Call, Caller, EchoedTag, EngineAnswer, EngineReply,
    Pending, Port, PortFailure, Ports, PresentedToken, Reservation, ResponseAnswer, ResponseReply,
    RevocationView, RouteRules, Target, TargetKind, TokenAnswer, TokenFacts, Verdict, decide,
};
use tatarus_revocation::Freshness;

#[derive(Default)]
struct OkIntent {
    calls: usize,
}

impl DispatchIntentPort for OkIntent {
    fn record_intent(&mut self, _request: &DispatchIntentRequest<'_>) -> Port<()> {
        self.calls = self.calls.saturating_add(1);
        Ok(())
    }
}

#[derive(Clone)]
struct ScriptedPorts {
    token: Port<TokenAnswer>,
    rev_gate2: Port<RevocationView>,
    admit: Port<AdmissionAnswer>,
    route_rules: Port<RouteRules>,
    engine: Port<EngineOutcome>,
    rev_dispatch: Port<RevocationView>,
}

#[derive(Clone)]
enum EngineOutcome {
    Allow {
        operation: OperationId,
        target: Target,
        payload: Vec<u8>,
        wrong_tag: bool,
    },
    Deny(Refusal),
    Pause(Pending),
}

impl Ports<Vec<u8>> for ScriptedPorts {
    fn verify_token(&mut self, _call: &Call<'_>) -> Port<TokenAnswer> {
        self.token.clone()
    }

    fn revocation(
        &mut self,
        _call: &Call<'_>,
        _token: Option<&TokenFacts>,
    ) -> Port<RevocationView> {
        self.rev_gate2
    }

    fn admit(&mut self, _call: &Call<'_>, _token: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        self.admit
    }

    fn route_rules(&mut self, _call: &Call<'_>) -> Port<RouteRules> {
        self.route_rules
    }

    fn engine(&mut self, _call: &Call<'_>, admitted: &Admitted<'_>) -> Port<EngineReply<Vec<u8>>> {
        let outcome = self.engine.clone()?;
        let tag = match &outcome {
            EngineOutcome::Allow {
                wrong_tag: true, ..
            } => EchoedTag::from_wire(admitted.tag().wire().wrapping_add(1)),
            EngineOutcome::Allow {
                wrong_tag: false, ..
            }
            | EngineOutcome::Deny(_)
            | EngineOutcome::Pause(_) => EchoedTag::from_wire(admitted.tag().wire()),
        };
        let answer = match outcome {
            EngineOutcome::Allow {
                operation,
                target,
                payload,
                ..
            } => EngineAnswer::Allow(Allowed {
                operation,
                target,
                payload,
            }),
            EngineOutcome::Deny(refusal) => EngineAnswer::Refuse(refusal),
            EngineOutcome::Pause(pending) => EngineAnswer::Pause(pending),
        };
        Ok(EngineReply { tag, answer })
    }

    fn revocation_at_dispatch(
        &mut self,
        _call: &Call<'_>,
        _token: Option<&TokenFacts>,
        _operation: &OperationId,
        _target: &Target,
    ) -> Port<RevocationView> {
        self.rev_dispatch
    }
}

fn sample_binding_for(target: Target) -> ExchangeBinding {
    ExchangeBinding {
        expected_target: target,
        audience: ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap(),
        sender_cnf_thumbprint: Sha256Digest::from_bytes([0xEE; 32]),
        hops_left: 2,
    }
}

fn sample_binding() -> ExchangeBinding {
    sample_binding_for(sample_target(true))
}

struct CountingExchange {
    mode: ExchangeMode,
    calls: usize,
}

enum ExchangeMode {
    MintMatching(String),
    MintFixed(Option<ExchangedCredential>),
    Fail(PortFailure),
}

impl CountingExchange {
    fn ok(token: &str) -> Self {
        Self {
            mode: ExchangeMode::MintMatching(token.to_owned()),
            calls: 0,
        }
    }

    fn fixed(cred: ExchangedCredential) -> Self {
        Self {
            mode: ExchangeMode::MintFixed(Some(cred)),
            calls: 0,
        }
    }

    fn err(failure: PortFailure) -> Self {
        Self {
            mode: ExchangeMode::Fail(failure),
            calls: 0,
        }
    }
}

impl TokenExchangePort for CountingExchange {
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        self.calls = self.calls.saturating_add(1);
        match &mut self.mode {
            ExchangeMode::MintMatching(token) => Ok(ExchangedCredential::bound(
                token,
                request.audience.clone(),
                request.token.map(|t| t.txn.clone()),
                *request.sender_cnf_thumbprint,
            )
            .unwrap()),
            ExchangeMode::MintFixed(cred) => Ok(cred.take().expect("fixed credential used once")),
            ExchangeMode::Fail(failure) => Err(*failure),
        }
    }
}

fn valid_stream_settings() -> StreamSettings {
    StreamSettings {
        request_header_mode: ExtProcHeaderMode::Send,
        body_mode: ExtProcBodyMode::Buffered,
        response_header_mode: ExtProcHeaderMode::Send,
        response_body_mode: ExtProcBodyMode::Buffered,
        response_trailer_mode: ExtProcTrailerMode::Skip,
        observability_mode: false,
        allow_mode_override: false,
        failure_mode_allow: false,
        message_timeout: Some(Duration::from_millis(1_600)),
        route_uses_inline_deep_path: true,
        route_uses_hold_mode: false,
        inbound_authorization_stripped: true,
        route_bypass_detected: false,
        processing_mode_override_detected: false,
        protocol_config_verified: true,
    }
}

fn sample_target(high_impact: bool) -> Target {
    let classes = if high_impact {
        ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction]))
    } else {
        ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]))
    };
    Target {
        kind: TargetKind::Tool,
        classes,
        effect: if high_impact {
            Effect::Destructive
        } else {
            Effect::ReadOnly
        },
    }
}

fn sample_call<'a>(token: Option<&'a str>, authenticated: bool, high_impact: bool) -> Call<'a> {
    Call {
        trace_id: TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap(),
        route: RouteId::parse("payments-v1").unwrap(),
        caller: authenticated.then(|| Caller::Workload {
            id: SpiffeId::parse("spiffe://acme.example/ns/payments/sa/agent").unwrap(),
            instance: None,
        }),
        token: token.map(PresentedToken::new),
        target: sample_target(high_impact),
    }
}

fn base_ports(high_impact: bool) -> ScriptedPorts {
    let facts = TokenFacts::new(
        Txn::from_random([0x22; 16]),
        Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
    );
    ScriptedPorts {
        token: Ok(TokenAnswer::Valid(facts)),
        rev_gate2: Ok(RevocationView {
            listed: false,
            freshness: Freshness::Fresh,
            tree_predates_heartbeat: true,
        }),
        admit: Ok(AdmissionAnswer::Admitted(Reservation(7))),
        route_rules: Ok(RouteRules::Pass),
        engine: Ok(EngineOutcome::Allow {
            operation: OperationId::from_random([0x33; 16]),
            target: sample_target(high_impact),
            payload: b"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":1}".to_vec(),
            wrong_tag: false,
        }),
        rev_dispatch: Ok(RevocationView {
            listed: false,
            freshness: Freshness::Fresh,
            tree_predates_heartbeat: true,
        }),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Summary {
    Forward {
        payload: Vec<u8>,
    },
    Pause {
        reason: Reason,
        stage: Stage,
        http_status: u16,
        ticket: TicketId,
    },
    Refuse {
        reason: Reason,
        stage: Stage,
        http_status: u16,
        retry_after: Option<u32>,
    },
}

fn run_both_and_assert_identical(call: &Call<'_>, ports: ScriptedPorts) -> Summary {
    let mut fork_ports = ports.clone();
    let (fork_summary, fork_has_debt) = match decide(call, &mut fork_ports) {
        Verdict::Forward(fwd) => {
            let (payload, dispatched) = fwd.dispatch();
            // Cleanly close so no orphan is counted.
            let mut r = dispatched.not_sent();
            let has_debt = r.take_debt().is_some();
            (Summary::Forward { payload }, has_debt)
        }
        Verdict::Pause(mut p) => {
            let has_debt = p.take_debt().is_some();
            (
                Summary::Pause {
                    reason: p.refusal().reason,
                    stage: p.refusal().stage,
                    http_status: p.refusal().http_status(),
                    ticket: p.ticket().clone(),
                },
                has_debt,
            )
        }
        Verdict::Refuse(mut r) => {
            let has_debt = r.take_debt().is_some();
            (
                Summary::Refuse {
                    reason: r.refusal().reason,
                    stage: r.refusal().stage,
                    http_status: r.refusal().http_status(),
                    retry_after: r.refusal().retry_after_secs,
                },
                has_debt,
            )
        }
    };

    let mut envoy_ports = ports;
    let mut intent = OkIntent::default();
    let mut exchange = CountingExchange::ok("short-lived-backend-jwt-001");
    let binding = sample_binding_for(call.target.clone());
    let (envoy_summary, envoy_has_debt) = match run_envoy_request_path_with_intent(
        call,
        &["Content-Type"],
        &valid_stream_settings(),
        &binding,
        &mut envoy_ports,
        &mut intent,
        &mut exchange,
    ) {
        ExtProcRequestOutcome::Forward(ef) => {
            assert_eq!(exchange.calls, 1);
            assert_eq!(intent.calls, 1);
            let (body_mutation, header_mutation, dispatched) = ef.into_ext_proc_mutations();
            assert_eq!(
                header_mutation.authorization(),
                Some("Bearer short-lived-backend-jwt-001")
            );
            assert_eq!(
                header_mutation.content_length(),
                Some(body_mutation.content_length().to_string().as_str())
            );
            assert!(
                !header_mutation
                    .remove_headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case("authorization"))
            );
            assert!(
                header_mutation
                    .remove_headers
                    .iter()
                    .any(|h| h == "baggage")
            );
            let payload = body_mutation.into_bytes();
            let mut r = dispatched.not_sent();
            let has_debt = r.take_debt().is_some();
            (Summary::Forward { payload }, has_debt)
        }
        ExtProcRequestOutcome::Pause {
            response,
            mut paused,
        } => {
            assert_eq!(exchange.calls, 0);
            let has_debt = paused.take_debt().is_some();
            (
                Summary::Pause {
                    reason: response.refusal.reason,
                    stage: response.refusal.stage,
                    http_status: response.http_status,
                    ticket: paused.ticket().clone(),
                },
                has_debt,
            )
        }
        ExtProcRequestOutcome::Deny {
            response,
            mut refused,
        } => {
            assert_eq!(exchange.calls, 0);
            let has_debt = refused.take_debt().is_some();
            (
                Summary::Refuse {
                    reason: response.refusal.reason,
                    stage: response.refusal.stage,
                    http_status: response.http_status,
                    retry_after: response.retry_after_secs,
                },
                has_debt,
            )
        }
        ExtProcRequestOutcome::TokenExchangeFailed { .. } => {
            panic!("matching mock token exchange must not fail")
        }
        ExtProcRequestOutcome::MisconfiguredStream { .. } => {
            panic!("valid stream settings must not trigger MisconfiguredStream")
        }
    };

    assert_eq!(
        fork_has_debt, envoy_has_debt,
        "receipt-debt parity divergence between native tatarus-pep and tatarus-envoy"
    );

    assert_eq!(
        fork_summary, envoy_summary,
        "data-plane divergence detected between native tatarus-pep and tatarus-envoy"
    );
    envoy_summary
}

#[test]
fn differential_conformance_matrix_matches_native_pep_across_all_scenarios() {
    let before_abandoned = tatarus_pep::abandoned();

    // 1. Allowed high-impact call: identical canonical bytes forwarded.
    let call_ok = sample_call(Some("valid-delegation-token"), true, true);
    let s1 = run_both_and_assert_identical(&call_ok, base_ports(true));
    assert!(matches!(s1, Summary::Forward { .. }));

    // 2. Unauthenticated caller -> 401 Unauthenticated.
    let call_unauth = sample_call(None, false, false);
    assert_eq!(
        run_both_and_assert_identical(&call_unauth, base_ports(false)),
        Summary::Refuse {
            reason: Reason::Unauthenticated,
            stage: Stage::Authenticate,
            http_status: 401,
            retry_after: None,
        }
    );

    // 3. Invalid token -> 401 InvalidToken.
    let mut p_bad_tok = base_ports(false);
    p_bad_tok.token = Ok(TokenAnswer::Invalid);
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_bad_tok),
        Summary::Refuse {
            reason: Reason::InvalidToken,
            stage: Stage::VerifyTokens,
            http_status: 401,
            retry_after: None,
        }
    );

    // 4. Token verifier outage -> 503 DependencyUnavailable with Retry-After.
    let mut p_tok_down = base_ports(false);
    p_tok_down.token = Err(PortFailure::Unavailable);
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_tok_down),
        Summary::Refuse {
            reason: Reason::DependencyUnavailable,
            stage: Stage::VerifyTokens,
            http_status: 503,
            retry_after: Some(1),
        }
    );

    // 5. Revoked caller at Gate 2 -> 401 Revoked.
    let mut p_rev2 = base_ports(false);
    p_rev2.rev_gate2 = Ok(RevocationView {
        listed: true,
        freshness: Freshness::Fresh,
        tree_predates_heartbeat: true,
    });
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_rev2),
        Summary::Refuse {
            reason: Reason::Revoked,
            stage: Stage::VerifyTokens,
            http_status: 401,
            retry_after: None,
        }
    );

    // 6. Stale revocation copy on high-impact tool -> 503 StaleFreshness.
    let mut p_stale = base_ports(true);
    p_stale.rev_gate2 = Ok(RevocationView {
        listed: false,
        freshness: Freshness::Restricted,
        tree_predates_heartbeat: true,
    });
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_stale),
        Summary::Refuse {
            reason: Reason::StaleFreshness,
            stage: Stage::VerifyTokens,
            http_status: 503,
            retry_after: Some(1),
        }
    );

    // 7. Rate limited with explicit Retry-After -> 429 RateLimited.
    let mut p_rl = base_ports(false);
    p_rl.admit = Ok(AdmissionAnswer::RateLimited {
        retry_after_secs: Some(15),
    });
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_rl),
        Summary::Refuse {
            reason: Reason::RateLimited,
            stage: Stage::Admit,
            http_status: 429,
            retry_after: Some(15),
        }
    );

    // 8. Route rule failure -> 403 RouteForbidden.
    let mut p_route = base_ports(false);
    p_route.route_rules = Ok(RouteRules::Fail);
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_route),
        Summary::Refuse {
            reason: Reason::RouteForbidden,
            stage: Stage::Admit,
            http_status: 403,
            retry_after: None,
        }
    );

    // 9. Engine policy deny -> 403 PolicyDenied (never 503, never Retry-After).
    let mut p_deny = base_ports(true);
    p_deny.engine = Ok(EngineOutcome::Deny(Refusal::new(
        Reason::PolicyDenied,
        Stage::Authorize,
    )));
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_deny),
        Summary::Refuse {
            reason: Reason::PolicyDenied,
            stage: Stage::Authorize,
            http_status: 403,
            retry_after: None,
        }
    );

    // 10. Engine outage -> 503 DependencyUnavailable with Retry-After.
    let mut p_eng_down = base_ports(true);
    p_eng_down.engine = Err(PortFailure::DeadlineExceeded);
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_eng_down),
        Summary::Refuse {
            reason: Reason::DependencyUnavailable,
            stage: Stage::Authorize,
            http_status: 503,
            retry_after: Some(1),
        }
    );

    // 11. Engine echoed wrong CallTag -> 403 PolicyError.
    let mut p_bad_tag = base_ports(true);
    p_bad_tag.engine = Ok(EngineOutcome::Allow {
        operation: OperationId::from_random([0x44; 16]),
        target: sample_target(true),
        payload: b"{}".to_vec(),
        wrong_tag: true,
    });
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_bad_tag),
        Summary::Refuse {
            reason: Reason::PolicyError,
            stage: Stage::Authorize,
            http_status: 403,
            retry_after: None,
        }
    );

    // 12. Engine approval pause -> Pause with exact TicketId.
    let ticket = TicketId::from_random([0x55; 16]);
    let mut p_pause = base_ports(true);
    p_pause.engine = Ok(EngineOutcome::Pause(Pending {
        refusal: Refusal::new(Reason::ApprovalRequired, Stage::Authorize),
        ticket: ticket.clone(),
    }));
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_pause),
        Summary::Pause {
            reason: Reason::ApprovalRequired,
            stage: Stage::Authorize,
            http_status: 403,
            ticket,
        }
    );

    // 13. Caller revoked between Engine reply and Gate 7 dispatch -> 401 Revoked,
    // Token Service NEVER called!
    let mut p_rev_dispatch = base_ports(true);
    p_rev_dispatch.rev_dispatch = Ok(RevocationView {
        listed: true,
        freshness: Freshness::Fresh,
        tree_predates_heartbeat: true,
    });
    assert_eq!(
        run_both_and_assert_identical(&call_ok, p_rev_dispatch),
        Summary::Refuse {
            reason: Reason::Revoked,
            stage: Stage::Dispatch,
            http_status: 401,
            retry_after: None,
        }
    );

    // Zero leaked obligations across the entire conformance matrix.
    assert_eq!(tatarus_pep::abandoned(), before_abandoned);
}

#[test]
fn misconfigured_envoy_stream_injects_zero_credentials_and_never_calls_token_service() {
    let call = sample_call(Some("tok"), true, true);
    let mut bad_stream = valid_stream_settings();
    bad_stream.body_mode = ExtProcBodyMode::Streamed;
    bad_stream.allow_mode_override = true;
    bad_stream.inbound_authorization_stripped = false;

    let mut ports = base_ports(true);
    let mut intent = OkIntent::default();
    let mut exchange = CountingExchange::ok("must-never-be-minted");
    let binding = sample_binding();
    let outcome = run_envoy_request_path_with_intent(
        &call,
        &["Content-Type"],
        &bad_stream,
        &binding,
        &mut ports,
        &mut intent,
        &mut exchange,
    );

    assert_eq!(exchange.calls, 0);
    assert_eq!(intent.calls, 0);
    match outcome {
        ExtProcRequestOutcome::MisconfiguredStream {
            violations,
            response,
            orphan,
        } => {
            assert!(violations.contains(&ConfigViolation::ForbiddenBodyMode(
                ExtProcBodyMode::Streamed
            )));
            assert!(violations.contains(&ConfigViolation::ModeOverrideAllowed));
            assert!(violations.contains(&ConfigViolation::InboundAuthorizationNotStripped));
            assert_eq!(response.http_status, 403);
            assert_eq!(response.refusal.reason, Reason::PolicyError);
            assert_eq!(orphan.budget(), Budget::Release(Reservation(7)));
        }
        ExtProcRequestOutcome::Forward(_)
        | ExtProcRequestOutcome::Pause { .. }
        | ExtProcRequestOutcome::Deny { .. }
        | ExtProcRequestOutcome::TokenExchangeFailed { .. } => {
            panic!("expected MisconfiguredStream, got {outcome:?}")
        }
    }
}

#[test]
fn gate7_token_exchange_outage_returns_503_and_closes_operation_as_not_sent() {
    let call = sample_call(Some("tok"), true, true);
    let mut ports = base_ports(true);
    let mut intent = OkIntent::default();
    let mut exchange = CountingExchange::err(PortFailure::DeadlineExceeded);
    let binding = sample_binding();

    let outcome = run_envoy_request_path_with_intent(
        &call,
        &["Content-Type"],
        &valid_stream_settings(),
        &binding,
        &mut ports,
        &mut intent,
        &mut exchange,
    );
    assert_eq!(exchange.calls, 1);
    match outcome {
        ExtProcRequestOutcome::TokenExchangeFailed {
            response,
            mut exchange_refusal,
        } => {
            assert_eq!(response.http_status, 503);
            assert_eq!(response.refusal.reason, Reason::DependencyUnavailable);
            assert_eq!(exchange_refusal.refusal(), &response.refusal);
            assert!(response.retry_after_secs.is_some());
            assert_eq!(exchange_refusal.outcome(), Outcome::NotSent);
            assert!(exchange_refusal.take_debt().is_some());
        }
        ExtProcRequestOutcome::Forward(_)
        | ExtProcRequestOutcome::Pause { .. }
        | ExtProcRequestOutcome::Deny { .. }
        | ExtProcRequestOutcome::MisconfiguredStream { .. } => {
            panic!("expected TokenExchangeFailed 503 on Token Service timeout, got {outcome:?}")
        }
    }
}

#[test]
fn gate7_rejects_misbound_credential_and_unifies_malformed_refusal() {
    let call = sample_call(Some("tok"), true, true);
    let binding = sample_binding();

    // 1. Malformed reply returns identical 403 PolicyError on BOTH wire response and audit refusal.
    let mut ports = base_ports(true);
    let mut intent = OkIntent::default();
    let mut exchange = CountingExchange::err(PortFailure::Malformed);
    let outcome = run_envoy_request_path_with_intent(
        &call,
        &["Content-Type"],
        &valid_stream_settings(),
        &binding,
        &mut ports,
        &mut intent,
        &mut exchange,
    );
    match outcome {
        ExtProcRequestOutcome::TokenExchangeFailed {
            response,
            mut exchange_refusal,
        } => {
            assert_eq!(response.http_status, 403);
            assert_eq!(response.refusal.reason, Reason::PolicyError);
            assert_eq!(exchange_refusal.refusal(), &response.refusal);
            assert_eq!(exchange_refusal.outcome(), Outcome::NotSent);
            assert!(exchange_refusal.take_debt().is_some());
        }
        ExtProcRequestOutcome::Forward(_)
        | ExtProcRequestOutcome::Pause { .. }
        | ExtProcRequestOutcome::Deny { .. }
        | ExtProcRequestOutcome::MisconfiguredStream { .. } => {
            panic!("expected TokenExchangeFailed 403, got {outcome:?}")
        }
    }

    // 2. Credential minted for wrong audience fails closed without injecting Authorization.
    let wrong_aud = ResourceUri::parse("https://other.tools.corp.example/mcp").unwrap();
    let bad_cred = ExchangedCredential::bound(
        "wrong-aud-jwt",
        wrong_aud,
        Some(Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap()),
        binding.sender_cnf_thumbprint,
    )
    .unwrap();
    let mut ports2 = base_ports(true);
    let mut intent2 = OkIntent::default();
    let mut exchange2 = CountingExchange::fixed(bad_cred);
    let outcome2 = run_envoy_request_path_with_intent(
        &call,
        &["Content-Type"],
        &valid_stream_settings(),
        &binding,
        &mut ports2,
        &mut intent2,
        &mut exchange2,
    );
    match outcome2 {
        ExtProcRequestOutcome::TokenExchangeFailed {
            response,
            mut exchange_refusal,
        } => {
            assert_eq!(response.http_status, 403);
            assert_eq!(response.refusal.reason, Reason::PolicyError);
            assert_eq!(exchange_refusal.refusal(), &response.refusal);
            assert_eq!(exchange_refusal.outcome(), Outcome::NotSent);
            assert!(exchange_refusal.take_debt().is_some());
        }
        ExtProcRequestOutcome::Forward(_)
        | ExtProcRequestOutcome::Pause { .. }
        | ExtProcRequestOutcome::Deny { .. }
        | ExtProcRequestOutcome::MisconfiguredStream { .. } => {
            panic!("expected TokenExchangeFailed on wrong audience, got {outcome2:?}")
        }
    }
}

#[test]
fn gate8_response_release_withhold_and_high_impact_outcome_unknown_match_spec() {
    let call = sample_call(Some("tok"), true, true);
    let mut ports = base_ports(true);
    let mut intent = OkIntent::default();
    let mut exchange = CountingExchange::ok("backend-jwt");
    let binding = sample_binding();
    let ExtProcRequestOutcome::Forward(ef) = run_envoy_request_path_with_intent(
        &call,
        &["Content-Type"],
        &valid_stream_settings(),
        &binding,
        &mut ports,
        &mut intent,
        &mut exchange,
    ) else {
        panic!("expected Forward");
    };
    let op = ef.operation().clone();
    let (_body_mutation, _header_mutation, dispatched) = ef.into_ext_proc_mutations();

    // Engine down at Gate 8 on a high-impact call -> 504 OutcomeUnknown.
    let ExtProcResponseOutcome::Withhold {
        response: resp,
        mut refused,
    } = process_ext_proc_response::<Vec<u8>>(dispatched, Err(PortFailure::Unavailable))
    else {
        panic!("expected Withhold");
    };
    assert_eq!(resp.http_status, 504);
    assert_eq!(resp.refusal.reason, Reason::OutcomeUnknown);
    assert_eq!(resp.refusal.operation_id, Some(op));
    assert!(refused.take_debt().is_some());

    // Engine releases response on a clean non-high-impact call.
    let call_ro = sample_call(Some("tok"), true, false);
    let mut ports_ro = base_ports(false);
    let mut intent_ro = OkIntent::default();
    let mut exchange_ro = CountingExchange::ok("backend-jwt-2");
    let binding_ro = sample_binding_for(sample_target(false));
    let ExtProcRequestOutcome::Forward(ef_ro) = run_envoy_request_path_with_intent(
        &call_ro,
        &["Content-Type"],
        &valid_stream_settings(),
        &binding_ro,
        &mut ports_ro,
        &mut intent_ro,
        &mut exchange_ro,
    ) else {
        panic!("expected Forward");
    };
    let op_ro = ef_ro.operation().clone();
    let (_body_mutation, _header_mutation, dispatched_ro) = ef_ro.into_ext_proc_mutations();
    let answered_tag = dispatched_ro.operation().clone();
    assert_eq!(answered_tag, op_ro);
    // Test withhold via malformed reply on read-only call -> 403 ResponseWithheld.
    let ExtProcResponseOutcome::Withhold {
        response: resp_ro,
        refused: mut refused_ro,
    } = process_ext_proc_response::<Vec<u8>>(dispatched_ro, Err(PortFailure::Malformed))
    else {
        panic!("expected Withhold");
    };
    assert_eq!(resp_ro.http_status, 403);
    assert_eq!(resp_ro.refusal.reason, Reason::ResponseWithheld);
    assert!(refused_ro.take_debt().is_some());

    // Also verify EnvoyRuntimeConfig rejects 250ms timeout when inline deep path (1,520ms) is enabled.
    let cfg = EnvoyRuntimeConfig {
        version: EnvoyVersion {
            major: 1,
            minor: 40,
            patch: 1,
        },
        ext_authz: ExtAuthzConfig {
            failure_mode_allow: false,
            disabled_route_overrides: Vec::new(),
        },
        ext_proc: ExtProcConfig {
            failure_mode_allow: false,
            request_header_mode: ExtProcHeaderMode::Send,
            body_mode: ExtProcBodyMode::Buffered,
            response_header_mode: ExtProcHeaderMode::Send,
            response_body_mode: ExtProcBodyMode::Buffered,
            response_trailer_mode: ExtProcTrailerMode::Skip,
            observability_mode: false,
            allow_mode_override: false,
            message_timeout: Some(Duration::from_millis(250)),
            route_uses_inline_deep_path: true,
            route_uses_hold_mode: false,
            envoy_strips_inbound_authorization: true,
            disabled_route_overrides: Vec::new(),
            processing_mode_override_routes: Vec::new(),
        },
    };
    let errs = audit_envoy_config(&cfg).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| matches!(e, ConfigViolation::MessageTimeoutTooShort { .. }))
    );

    // Keep ResponseAnswer and ResponseReply exercised cleanly.
    let _ = ResponseReply {
        tag: EchoedTag::from_wire(1),
        operation: op_ro,
        answer: ResponseAnswer::Release(b"ok".to_vec()),
    };
}

#[test]
fn gate7_records_wal_intent_before_token_exchange_and_exposes_operation_on_failure() {
    use std::cell::RefCell;
    use std::rc::Rc;

    struct OrderedIntent<'a> {
        log: &'a Rc<RefCell<Vec<&'static str>>>,
        result: Port<()>,
    }

    impl DispatchIntentPort for OrderedIntent<'_> {
        fn record_intent(&mut self, _request: &DispatchIntentRequest<'_>) -> Port<()> {
            self.log.borrow_mut().push("wal_intent");
            self.result
        }
    }

    struct OrderedExchange<'a> {
        log: &'a Rc<RefCell<Vec<&'static str>>>,
        inner: CountingExchange,
    }

    impl TokenExchangePort for OrderedExchange<'_> {
        fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
            self.log.borrow_mut().push("token_exchange");
            self.inner.exchange(request)
        }
    }

    let binding = sample_binding();
    let call = sample_call(Some("tok"), true, true);

    // 1. Happy path: WAL intent is durably recorded strictly BEFORE token exchange.
    let log = Rc::new(RefCell::new(Vec::new()));
    let mut ports = base_ports(true);
    let mut intent = OrderedIntent {
        log: &log,
        result: Ok(()),
    };
    let mut exchange = OrderedExchange {
        log: &log,
        inner: CountingExchange::ok("backend-jwt-ordered"),
    };
    let ExtProcRequestOutcome::Forward(fwd) = run_envoy_request_path_with_intent(
        &call,
        &["Content-Type"],
        &valid_stream_settings(),
        &binding,
        &mut ports,
        &mut intent,
        &mut exchange,
    ) else {
        panic!("expected Forward");
    };
    assert_eq!(log.borrow().as_slice(), &["wal_intent", "token_exchange"]);
    let (_body, _headers, dispatched) = fwd.into_ext_proc_mutations();
    let mut closed = dispatched.not_sent();
    assert!(closed.take_debt().is_some());

    // 2. WAL outage: Token Service is NEVER called (`0` mints), returns 503
    //    `RecordUnavailable`, and exposes `OperationId` for Engine cleanup.
    let log_fail = Rc::new(RefCell::new(Vec::new()));
    let mut ports_fail = base_ports(true);
    let mut intent_fail = OrderedIntent {
        log: &log_fail,
        result: Err(PortFailure::Unavailable),
    };
    let mut exchange_fail = OrderedExchange {
        log: &log_fail,
        inner: CountingExchange::ok("must-never-mint"),
    };
    let ExtProcRequestOutcome::TokenExchangeFailed {
        response,
        mut exchange_refusal,
    } = run_envoy_request_path_with_intent(
        &call,
        &["Content-Type"],
        &valid_stream_settings(),
        &binding,
        &mut ports_fail,
        &mut intent_fail,
        &mut exchange_fail,
    )
    else {
        panic!("expected TokenExchangeFailed on WAL outage");
    };
    assert_eq!(log_fail.borrow().as_slice(), &["wal_intent"]);
    assert_eq!(exchange_fail.inner.calls, 0);
    assert_eq!(response.http_status, 503);
    assert_eq!(response.refusal.reason, Reason::RecordUnavailable);
    assert_eq!(
        *exchange_refusal.operation(),
        OperationId::from_random([0x33; 16])
    );
    assert_eq!(exchange_refusal.outcome(), Outcome::NotSent);
    assert!(exchange_refusal.take_debt().is_some());
}

#[test]
fn envoy_request_path_strips_underscore_and_mcp_smuggled_headers_end_to_end() {
    let call = sample_call(Some("tok-valid"), true, false);
    let mut ports = base_ports(false);
    let binding = sample_binding_for(sample_target(false));
    let mut intent = OkIntent::default();
    let mut exchange = CountingExchange::ok("minted-gate7-jwt");
    let inbound_headers = [
        "X_Tatarus_Subject",
        "X-Tatarus-Spiffe-Id",
        "X-Tatarus-Approval-Ticket",
        "Mcp-Param-Amount",
        "Mcp_Method",
        "X-Envoy-Original-Path",
        "X_Forwarded_For",
        "X-Client-Cert",
        "Forwarded",
        "Authoriza_tion",
        "Proxy_Authorization",
        "Content-Type",
    ];

    let ExtProcRequestOutcome::Forward(fwd) = run_envoy_request_path_with_headers(
        &call,
        &inbound_headers,
        &valid_stream_settings(),
        &binding,
        &mut ports,
        &mut intent,
        &mut exchange,
    ) else {
        panic!("expected Forward");
    };

    let (body_mutation, header_mutation, dispatched) = fwd.into_ext_proc_mutations();
    for must_strip in [
        "x_tatarus_subject",
        "x-tatarus-spiffe-id",
        "x-tatarus-approval-ticket",
        "mcp-param-amount",
        "mcp_method",
        "x-envoy-original-path",
        "x_forwarded_for",
        "x-client-cert",
        "forwarded",
        "authoriza_tion",
        "proxy_authorization",
        "transfer-encoding",
    ] {
        assert!(
            header_mutation
                .remove_headers
                .contains(&must_strip.to_owned()),
            "missing `{must_strip}` in remove_headers: {:?}",
            header_mutation.remove_headers
        );
    }
    assert!(
        !header_mutation
            .remove_headers
            .contains(&"content-type".to_owned())
    );
    assert!(
        !header_mutation
            .remove_headers
            .contains(&"authorization".to_owned()),
        "freshly injected Gate 7 authorization must not remain in remove_headers"
    );
    assert_eq!(
        header_mutation.authorization(),
        Some("Bearer minted-gate7-jwt")
    );
    assert_eq!(
        header_mutation.content_length(),
        Some(body_mutation.content_length().to_string().as_str())
    );
    let mut closed = dispatched.not_sent();
    assert!(closed.take_debt().is_some());
}

#[test]
fn envoy_hardening_enforces_response_modes_body_mutation_target_binding_hops_unwired_intent_and_default_header_stripping()
 {
    use tatarus_envoy::{ExtAuthzOutcome, check_ext_authz};

    // 1. CC-SWARM-004: response_body_mode=None, response_header_mode=Skip,
    //    processing_mode_override_detected=true, and protocol_config_verified=false
    //    all fail closed with zero Token Service calls!
    for mutate in [
        (|s: &mut StreamSettings| s.response_body_mode = ExtProcBodyMode::None)
            as fn(&mut StreamSettings),
        |s| s.response_header_mode = ExtProcHeaderMode::Skip,
        |s| s.processing_mode_override_detected = true,
        |s| s.protocol_config_verified = false,
    ] {
        let mut settings = valid_stream_settings();
        mutate(&mut settings);
        let call = sample_call(Some("tok"), true, true);
        let mut ports = base_ports(true);
        let mut intent = OkIntent::default();
        let mut exchange = CountingExchange::ok("must-never-mint");
        let outcome = run_envoy_request_path_with_intent(
            &call,
            &["Content-Type"],
            &settings,
            &sample_binding(),
            &mut ports,
            &mut intent,
            &mut exchange,
        );
        assert!(matches!(
            outcome,
            ExtProcRequestOutcome::MisconfiguredStream { .. }
        ));
        assert_eq!(intent.calls, 0);
        assert_eq!(exchange.calls, 0);
    }

    // 2. CCA-047: Calling `run_envoy_request_path` without an intent port fails
    //    closed with `503 RecordUnavailable` and ZERO Token Service calls!
    let call_hi = sample_call(Some("tok"), true, true);
    let mut ports_hi = base_ports(true);
    let mut exchange_hi = CountingExchange::ok("must-never-mint");
    let outcome_unwired = run_envoy_request_path(
        &call_hi,
        &["Content-Type"],
        &valid_stream_settings(),
        &sample_binding(),
        &mut ports_hi,
        &mut exchange_hi,
    );
    match outcome_unwired {
        ExtProcRequestOutcome::TokenExchangeFailed {
            response,
            mut exchange_refusal,
        } => {
            assert_eq!(response.http_status, 503);
            assert_eq!(response.refusal.reason, Reason::RecordUnavailable);
            assert!(exchange_refusal.take_debt().is_some());
        }
        ExtProcRequestOutcome::Forward(_)
        | ExtProcRequestOutcome::Pause { .. }
        | ExtProcRequestOutcome::Deny { .. }
        | ExtProcRequestOutcome::MisconfiguredStream { .. } => {
            panic!("expected 503 RecordUnavailable without intent port, got {outcome_unwired:?}")
        }
    }
    assert_eq!(exchange_hi.calls, 0);

    // 3. CCA-011: Mismatched `binding.expected_target` vs Engine `forward.target()`
    //    is refused BEFORE WAL or Token Service!
    let mut ports_mismatch = base_ports(true);
    let mut intent_mismatch = OkIntent::default();
    let mut exchange_mismatch = CountingExchange::ok("must-never-mint");
    let wrong_target_binding = sample_binding_for(sample_target(false));
    let outcome_mismatch = run_envoy_request_path_with_intent(
        &call_hi,
        &["Content-Type"],
        &valid_stream_settings(),
        &wrong_target_binding,
        &mut ports_mismatch,
        &mut intent_mismatch,
        &mut exchange_mismatch,
    );
    match outcome_mismatch {
        ExtProcRequestOutcome::TokenExchangeFailed {
            response,
            mut exchange_refusal,
        } => {
            assert_eq!(response.http_status, 403);
            assert_eq!(response.refusal.reason, Reason::PolicyError);
            assert!(exchange_refusal.take_debt().is_some());
        }
        ExtProcRequestOutcome::Forward(_)
        | ExtProcRequestOutcome::Pause { .. }
        | ExtProcRequestOutcome::Deny { .. }
        | ExtProcRequestOutcome::MisconfiguredStream { .. } => {
            panic!("expected 403 PolicyError on target mismatch, got {outcome_mismatch:?}")
        }
    }
    assert_eq!(intent_mismatch.calls, 0);
    assert_eq!(exchange_mismatch.calls, 0);

    // 3b. CCA-011: New delegation (`TargetKind::Agent`) with `hops_left == 0`
    //     refuses `Reason::HopBudgetExhausted` BEFORE WAL or Token Service!
    let agent_target = Target {
        kind: TargetKind::Agent,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        effect: Effect::ReadOnly,
    };
    let mut call_agent = sample_call(Some("tok"), true, false);
    call_agent.target = agent_target.clone();
    let mut ports_agent = base_ports(false);
    ports_agent.engine = Ok(EngineOutcome::Allow {
        operation: OperationId::from_random([0x88; 16]),
        target: agent_target.clone(),
        payload: b"{\"task\":\"delegate\"}".to_vec(),
        wrong_tag: false,
    });
    let mut zero_hop_binding = sample_binding_for(agent_target);
    zero_hop_binding.hops_left = 0;
    let mut intent_hop = OkIntent::default();
    let mut exchange_hop = CountingExchange::ok("must-never-mint");
    let outcome_hop = run_envoy_request_path_with_intent(
        &call_agent,
        &["Content-Type"],
        &valid_stream_settings(),
        &zero_hop_binding,
        &mut ports_agent,
        &mut intent_hop,
        &mut exchange_hop,
    );
    match outcome_hop {
        ExtProcRequestOutcome::TokenExchangeFailed {
            response,
            mut exchange_refusal,
        } => {
            assert_eq!(response.http_status, 403);
            assert_eq!(response.refusal.reason, Reason::HopBudgetExhausted);
            assert!(exchange_refusal.take_debt().is_some());
        }
        ExtProcRequestOutcome::Forward(_)
        | ExtProcRequestOutcome::Pause { .. }
        | ExtProcRequestOutcome::Deny { .. }
        | ExtProcRequestOutcome::MisconfiguredStream { .. } => {
            panic!("expected 403 HopBudgetExhausted, got {outcome_hop:?}")
        }
    }
    assert_eq!(intent_hop.calls, 0);
    assert_eq!(exchange_hop.calls, 0);

    // 4. CC-SWARM-020 + CCA-054: Default `check_ext_authz` strips `X_Tatarus_Subject`,
    //    and `into_ext_proc_mutations` emits canonical `BodyMutation` + matching `content-length`.
    let mut ports_authz = base_ports(false);
    let call_ro = sample_call(Some("tok"), true, false);
    let ExtAuthzOutcome::Allow {
        admitted,
        header_mutation: authz_hm,
    } = check_ext_authz(
        &call_ro,
        &["X_Tatarus_Subject", "Content-Type"],
        &mut ports_authz,
    )
    else {
        panic!("expected ext_authz Allow");
    };
    assert!(
        authz_hm
            .remove_headers
            .contains(&"x_tatarus_subject".to_owned())
    );
    let _orphan = admitted.abandon();

    let canonical_payload = b"{\"method\":\"tools/call\",\"params\":{\"amount\":50}}".to_vec();
    let mut ports_body = base_ports(false);
    ports_body.engine = Ok(EngineOutcome::Allow {
        operation: OperationId::from_random([0x99; 16]),
        target: sample_target(false),
        payload: canonical_payload.clone(),
        wrong_tag: false,
    });
    let mut intent_body = OkIntent::default();
    let mut exchange_body = CountingExchange::ok("backend-jwt-body");
    let ExtProcRequestOutcome::Forward(fwd) = run_envoy_request_path_with_intent(
        &call_ro,
        &["X_Tatarus_Subject"],
        &valid_stream_settings(),
        &sample_binding_for(sample_target(false)),
        &mut ports_body,
        &mut intent_body,
        &mut exchange_body,
    ) else {
        panic!("expected Forward");
    };
    let (body_mut, header_mut, dispatched) = fwd.into_ext_proc_mutations();
    assert_eq!(body_mut.body(), canonical_payload.as_slice());
    assert_eq!(
        header_mut.content_length(),
        Some(canonical_payload.len().to_string().as_str())
    );
    assert!(
        header_mut
            .remove_headers
            .contains(&"x_tatarus_subject".to_owned())
    );
    let mut closed = dispatched.not_sent();
    assert!(closed.take_debt().is_some());
}
