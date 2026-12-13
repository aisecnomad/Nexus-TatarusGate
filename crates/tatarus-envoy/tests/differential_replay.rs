//! Cross-data-plane differential conformance replay (`MODE-093`, `MODE-097`, `RMP-056`, `RMP-064`)
//! and Envoy-specific fail-closed security tests (`MODE-074`, `MODE-077..088`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::limits::delegation::HOPS_CEILING;
use tatarus_core::{
    ActionClass, ActionClasses, Effect, OperationId, Outcome, Reason, Refusal, ResourceUri,
    RouteId, Sha256Digest, SpiffeId, Stage, Subject, TicketId, TraceId, Txn,
};
use tatarus_envoy::config::{ExtProcHeaderMode, ProcessingMode};
use tatarus_envoy::server::EnvoyUpstreamRequest;
use tatarus_envoy::{
    ConfigViolation, DispatchIntentPort, DispatchIntentRequest, EnvoyRuntimeConfig, EnvoyVersion,
    ExchangeBinding, ExchangedCredential, ExtAuthzConfig, ExtAuthzOutcome, ExtProcBodyMode,
    ExtProcConfig, ExtProcRequestOutcome, ExtProcResponseOutcome, InboundHeaderNames,
    MissingInboundHeaders, RouteAudiencePort, StreamSettings, TokenExchangePort,
    TokenExchangeRequest, audit_envoy_config, check_ext_authz, process_ext_proc_request,
    process_ext_proc_response, run_envoy_request_path,
};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Allowed, Budget, Call, Caller, EchoedTag, EngineAnswer, EngineReply,
    Pending, Port, PortFailure, Ports, PresentedToken, Reservation, ResponseAnswer, ResponseReply,
    RevocationView, RouteRules, Target, TargetKind, TokenAnswer, TokenFacts, Verdict, decide,
};
use tatarus_revocation::Freshness;

#[derive(Clone)]
struct ScriptedPorts {
    token: Port<TokenAnswer>,
    rev_gate2: Port<RevocationView>,
    admit: Port<AdmissionAnswer>,
    route_rules: Port<RouteRules>,
    engine: Port<EngineOutcome>,
    rev_dispatch: Port<RevocationView>,
    /// The Registry's audience for each route's backend (`CCA-011`).
    route_audiences: Vec<(RouteId, ResourceUri)>,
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
                request_digest: tatarus_crypto::sha256(&payload),
                policy_version: tatarus_crypto::sha256(b"policy"),
                registry_version: 7,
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

impl RouteAudiencePort for ScriptedPorts {
    fn route_audience(&mut self, route: &RouteId) -> Option<ResourceUri> {
        self.route_audiences
            .iter()
            .find(|(registered, _)| registered == route)
            .map(|(_, audience)| audience.clone())
    }
}

/// The audience the Registry binds the sample route's backend to.
fn payments_audience() -> ResourceUri {
    ResourceUri::parse("https://payments.tools.corp.example/mcp").unwrap()
}

fn sample_binding() -> ExchangeBinding {
    ExchangeBinding {
        audience: payments_audience(),
        sender_cnf_thumbprint: Sha256Digest::from_bytes([0xEE; 32]),
        hops_left: 2,
    }
}

struct CountingExchange {
    mode: ExchangeMode,
    calls: usize,
}

enum ExchangeMode {
    MintMatching(String),
    /// Mints what the closure builds: a credential is not `Clone` (`CCA-011`).
    MintFixed(Box<dyn Fn() -> ExchangedCredential>),
    Fail(PortFailure),
}

impl CountingExchange {
    fn ok(token: &str) -> Self {
        Self {
            mode: ExchangeMode::MintMatching(token.to_owned()),
            calls: 0,
        }
    }

    fn fixed(mint: impl Fn() -> ExchangedCredential + 'static) -> Self {
        Self {
            mode: ExchangeMode::MintFixed(Box::new(mint)),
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
        match &self.mode {
            ExchangeMode::MintMatching(token) => Ok(ExchangedCredential::bound(
                token,
                request.audience.clone(),
                request.token.map(|t| t.txn.clone()),
                *request.sender_cnf_thumbprint,
            )
            .unwrap()),
            ExchangeMode::MintFixed(mint) => Ok(mint()),
            ExchangeMode::Fail(failure) => Err(*failure),
        }
    }
}

/// A Receipt WAL that answers `result` and counts the intents it is asked to
/// record.
struct CountingIntent {
    result: Port<()>,
    calls: usize,
}

impl CountingIntent {
    fn answering(result: Port<()>) -> Self {
        Self { result, calls: 0 }
    }
}

impl DispatchIntentPort for CountingIntent {
    fn record_intent(&mut self, _request: &DispatchIntentRequest<'_>) -> Port<()> {
        self.calls = self.calls.saturating_add(1);
        self.result
    }
}

/// The header names stock Envoy hands `ext_authz` and `ext_proc` for the
/// sample call.
fn inbound_headers() -> InboundHeaderNames {
    InboundHeaderNames::new([
        ":authority",
        ":method",
        ":path",
        ":scheme",
        "content-type",
        "authorization",
        "x-request-id",
    ])
    .unwrap()
}

/// Runs the full Envoy request path with a durable Receipt WAL and the
/// sample inbound headers, and checks that every token exchange had exactly
/// one dispatch intent recorded before it (`INV-03`, `CCA-047`).
fn run_envoy(
    call: &Call<'_>,
    stream: &StreamSettings,
    binding: &ExchangeBinding,
    ports: &mut ScriptedPorts,
    exchange: &mut CountingExchange,
) -> ExtProcRequestOutcome {
    let mut intent = CountingIntent::answering(Ok(()));
    let exchanges_before = exchange.calls;
    let outcome = run_envoy_request_path(
        call,
        &inbound_headers(),
        stream,
        binding,
        ports,
        &mut intent,
        exchange,
    );
    assert_eq!(
        intent.calls,
        exchange.calls.saturating_sub(exchanges_before),
        "each token exchange follows exactly one recorded dispatch intent"
    );
    outcome
}

fn valid_stream_settings() -> StreamSettings {
    StreamSettings {
        processing_mode: ProcessingMode::buffered(),
        observability_mode: false,
        allow_mode_override: false,
        failure_mode_allow: false,
        message_timeout: Some(Duration::from_millis(1_600)),
        route_uses_inline_deep_path: true,
        route_uses_hold_mode: false,
        inbound_authorization_stripped: true,
        route_bypass_detected: false,
    }
}

fn sample_target(high_impact: bool) -> Target {
    let classes = if high_impact {
        ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction]))
    } else {
        ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]))
    };
    Target {
        audience: Some(payments_audience()),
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
            payload: CANONICAL_BODY.to_vec(),
            wrong_tag: false,
        }),
        rev_dispatch: Ok(RevocationView {
            listed: false,
            freshness: Freshness::Fresh,
            tree_predates_heartbeat: true,
        }),
        route_audiences: vec![(RouteId::parse("payments-v1").unwrap(), payments_audience())],
    }
}

/// The Engine-authorised canonical request (tatarus-mcp's rebuild).
const CANONICAL_BODY: &[u8] = br#"{"jsonrpc":"2.0","method":"tools/call","id":1}"#;

/// What the caller actually sent: the same call plus fields the canonical
/// rebuild drops (`_meta.tatarus`, `inputResponses`). On stock Envoy this is
/// the body `ext_proc` receives and the body Envoy forwards unless the reply
/// replaces it.
const CLIENT_BODY: &[u8] = br#"{"jsonrpc":"2.0","method":"tools/call","id":1,"_meta":{"tatarus":{"approved":true}},"inputResponses":[{"id":"elicit-1","approve":true}]}"#;

/// What stock Envoy sends upstream for a `BUFFERED` request body when
/// `ext_proc` answers the body message with `reply`: the body mutation
/// replaces the client's buffered body ([`CLIENT_BODY`]).
fn stock_envoy_upstream_body(reply: &EnvoyUpstreamRequest) -> Vec<u8> {
    reply.body_replacement().to_vec()
}

/// The `content-length` the reply sets on the upstream request, if any.
fn upstream_content_length(reply: &EnvoyUpstreamRequest) -> Option<&str> {
    reply
        .header_mutation()
        .set_headers()
        .iter()
        .find(|(name, _)| name == "content-length")
        .map(|(_, value)| value.as_str())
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
            let (authorized, dispatched) = fwd.dispatch();
            let payload = authorized.payload().to_vec();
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
    let mut exchange = CountingExchange::ok("short-lived-backend-jwt-001");
    let binding = sample_binding();
    // The upstream `content-length` Envoy would send, when it disagrees with
    // the body Envoy would send.
    let mut envoy_framing_mismatch = None;
    let (envoy_summary, envoy_has_debt) = match run_envoy(
        call,
        &valid_stream_settings(),
        &binding,
        &mut envoy_ports,
        &mut exchange,
    ) {
        ExtProcRequestOutcome::Forward(ef) => {
            let (reply, dispatched) = ef.dispatch();
            assert_eq!(exchange.calls, 1);
            assert_eq!(
                reply.header_mutation().authorization(),
                Some("Bearer short-lived-backend-jwt-001")
            );
            assert!(
                !reply
                    .header_mutation()
                    .remove_headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case("authorization"))
            );
            assert!(
                reply
                    .header_mutation()
                    .remove_headers
                    .iter()
                    .any(|h| h == "baggage")
            );
            // CC-SWARM-020: compare what Envoy would send upstream, i.e. the
            // body the ext_proc reply puts in place of the client's body.
            let payload = stock_envoy_upstream_body(&reply);
            let length = payload.len().to_string();
            if upstream_content_length(&reply) != Some(length.as_str()) {
                envoy_framing_mismatch = Some(upstream_content_length(&reply).map(str::to_owned));
            }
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
    assert_eq!(
        envoy_framing_mismatch, None,
        "Envoy's upstream content-length must match the body it sends"
    );
    envoy_summary
}

#[test]
fn differential_conformance_matrix_matches_native_pep_across_all_scenarios() {
    let before_abandoned = tatarus_pep::abandoned();

    // 1. Allowed high-impact call: identical canonical bytes sent upstream
    //    (the fork's dispatched payload, Envoy's body replacement), and not
    //    the client's original body.
    let call_ok = sample_call(Some("valid-delegation-token"), true, true);
    let s1 = run_both_and_assert_identical(&call_ok, base_ports(true));
    assert_eq!(
        s1,
        Summary::Forward {
            payload: CANONICAL_BODY.to_vec()
        }
    );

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
    bad_stream.processing_mode.request_body_mode = ExtProcBodyMode::Streamed;
    bad_stream.allow_mode_override = true;
    bad_stream.inbound_authorization_stripped = false;

    let mut ports = base_ports(true);
    let mut exchange = CountingExchange::ok("must-never-be-minted");
    let binding = sample_binding();
    let outcome = run_envoy(&call, &bad_stream, &binding, &mut ports, &mut exchange);

    assert_eq!(exchange.calls, 0);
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

/// CC-SWARM-004: a stream on which Envoy would never hand the tool server's
/// response to `ext_proc` (so Gate 8 cannot run) is refused before the Engine
/// or the Token Service is consulted (`MODE-076`, `MODE-084`).
#[test]
fn stream_that_skips_the_response_is_refused_before_any_credential_is_minted() {
    let call = sample_call(Some("tok"), true, true);
    let binding = sample_binding();
    let skips: [fn(&mut ProcessingMode); 4] = [
        |m| m.response_header_mode = ExtProcHeaderMode::Skip,
        |m| m.response_body_mode = ExtProcBodyMode::None,
        |m| m.response_body_mode = ExtProcBodyMode::Streamed,
        |m| m.response_trailer_mode = ExtProcHeaderMode::Skip,
    ];
    for skip in skips {
        let mut stream = valid_stream_settings();
        skip(&mut stream.processing_mode);
        let mut ports = base_ports(true);
        let mut exchange = CountingExchange::ok("must-never-be-minted");
        let outcome = run_envoy(&call, &stream, &binding, &mut ports, &mut exchange);
        assert_eq!(exchange.calls, 0);
        match outcome {
            ExtProcRequestOutcome::MisconfiguredStream {
                violations,
                response,
                orphan,
            } => {
                assert_eq!(
                    violations,
                    vec![ConfigViolation::ResponseNotProcessed {
                        header_mode: stream.processing_mode.response_header_mode,
                        body_mode: stream.processing_mode.response_body_mode,
                        trailer_mode: stream.processing_mode.response_trailer_mode,
                    }]
                );
                assert_eq!(response.http_status, 403);
                assert_eq!(response.refusal.reason, Reason::PolicyError);
                assert_eq!(orphan.budget(), Budget::Release(Reservation(7)));
            }
            ExtProcRequestOutcome::Forward(_)
            | ExtProcRequestOutcome::Pause { .. }
            | ExtProcRequestOutcome::Deny { .. }
            | ExtProcRequestOutcome::TokenExchangeFailed { .. } => {
                panic!("expected MisconfiguredStream for {stream:?}, got {outcome:?}")
            }
        }
    }
}

/// CC-SWARM-020: on stock Envoy the request body continues unchanged unless
/// the `ext_proc` reply replaces it. The Forward outcome must therefore hand
/// the adapter the Engine-authorised canonical payload as the body
/// replacement, with a matching `content-length`, so the client's original
/// body (with `_meta.tatarus` and `inputResponses`) never reaches the tool
/// server (`MODE-076`, `MODE-097`).
#[test]
fn envoy_forward_replaces_client_body_with_engine_authorised_payload() {
    let call = sample_call(Some("tok"), true, true);
    let binding = sample_binding();
    let empty: &[u8] = b"";
    for canonical in [CANONICAL_BODY, empty] {
        let mut ports = base_ports(true);
        ports.engine = Ok(EngineOutcome::Allow {
            operation: OperationId::from_random([0x66; 16]),
            target: sample_target(true),
            payload: canonical.to_vec(),
            wrong_tag: false,
        });
        let mut exchange = CountingExchange::ok("backend-jwt-body");
        let ExtProcRequestOutcome::Forward(fwd) = run_envoy(
            &call,
            &valid_stream_settings(),
            &binding,
            &mut ports,
            &mut exchange,
        ) else {
            panic!("expected Forward");
        };
        let operation = fwd.operation().clone();
        let (reply, dispatched) = fwd.dispatch();
        assert_eq!(dispatched.operation(), &operation);

        let upstream = stock_envoy_upstream_body(&reply);
        assert_eq!(upstream, canonical, "Envoy must send the canonical payload");
        assert_ne!(upstream, CLIENT_BODY);
        let length = canonical.len().to_string();
        assert_eq!(upstream_content_length(&reply), Some(length.as_str()));
        assert!(
            !reply
                .header_mutation()
                .remove_headers
                .iter()
                .any(|h| h == "content-length"),
            "content-length is set, not removed"
        );
        assert!(
            reply
                .header_mutation()
                .remove_headers
                .iter()
                .any(|h| h == "transfer-encoding"),
            "transfer-encoding must be removed alongside content-length (RFC 9112 §6.3)"
        );
        assert_eq!(
            reply.header_mutation().authorization(),
            Some("Bearer backend-jwt-body")
        );

        // The payload never reaches a log line through Debug.
        let shown = format!("{reply:?}");
        assert!(shown.contains("<redacted>"));
        assert!(!shown.contains("tools/call"));

        let mut closed = dispatched.not_sent();
        assert!(closed.take_debt().is_some());
    }
}

#[test]
fn gate7_token_exchange_outage_returns_503_and_closes_operation_as_not_sent() {
    let call = sample_call(Some("tok"), true, true);
    let mut ports = base_ports(true);
    let mut exchange = CountingExchange::err(PortFailure::DeadlineExceeded);
    let binding = sample_binding();

    let outcome = run_envoy(
        &call,
        &valid_stream_settings(),
        &binding,
        &mut ports,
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
    let mut exchange = CountingExchange::err(PortFailure::Malformed);
    let outcome = run_envoy(
        &call,
        &valid_stream_settings(),
        &binding,
        &mut ports,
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
    let cnf = binding.sender_cnf_thumbprint;
    let mut ports2 = base_ports(true);
    let mut exchange2 = CountingExchange::fixed(move || {
        ExchangedCredential::bound(
            "wrong-aud-jwt",
            ResourceUri::parse("https://other.tools.corp.example/mcp").unwrap(),
            Some(Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap()),
            cnf,
        )
        .unwrap()
    });
    let outcome2 = run_envoy(
        &call,
        &valid_stream_settings(),
        &binding,
        &mut ports2,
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
    let mut exchange = CountingExchange::ok("backend-jwt");
    let binding = sample_binding();
    let ExtProcRequestOutcome::Forward(ef) = run_envoy(
        &call,
        &valid_stream_settings(),
        &binding,
        &mut ports,
        &mut exchange,
    ) else {
        panic!("expected Forward");
    };
    let op = ef.operation().clone();
    let (_reply, dispatched) = ef.dispatch();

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
    let mut exchange_ro = CountingExchange::ok("backend-jwt-2");
    let ExtProcRequestOutcome::Forward(ef_ro) = run_envoy(
        &call_ro,
        &valid_stream_settings(),
        &binding,
        &mut ports_ro,
        &mut exchange_ro,
    ) else {
        panic!("expected Forward");
    };
    let op_ro = ef_ro.operation().clone();
    let (_reply, dispatched_ro) = ef_ro.dispatch();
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
            status_on_error: Some(503),
            disabled_route_overrides: Vec::new(),
        },
        ext_proc: ExtProcConfig {
            failure_mode_allow: false,
            processing_mode: ProcessingMode::buffered(),
            observability_mode: false,
            allow_mode_override: false,
            disable_immediate_response: false,
            status_on_error: Some(503),
            mutation_rejection_is_error: true,
            processing_request_modifier: false,
            on_processing_response: false,
            message_timeout: Some(Duration::from_millis(250)),
            route_uses_inline_deep_path: true,
            route_uses_hold_mode: false,
            envoy_strips_inbound_authorization: true,
            disabled_route_overrides: Vec::new(),
            route_overrides: Vec::new(),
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
    let ExtProcRequestOutcome::Forward(fwd) = run_envoy_request_path(
        &call,
        &inbound_headers(),
        &valid_stream_settings(),
        &binding,
        &mut ports,
        &mut intent,
        &mut exchange,
    ) else {
        panic!("expected Forward");
    };
    assert_eq!(log.borrow().as_slice(), &["wal_intent", "token_exchange"]);
    let (_reply, dispatched) = fwd.dispatch();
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
    } = run_envoy_request_path(
        &call,
        &inbound_headers(),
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
    let binding = sample_binding();
    let mut intent = CountingIntent::answering(Ok(()));
    let mut exchange = CountingExchange::ok("minted-gate7-jwt");
    let inbound_headers = [
        ":method",
        ":path",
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

    let ExtProcRequestOutcome::Forward(fwd) = run_envoy_request_path(
        &call,
        &InboundHeaderNames::new(inbound_headers).unwrap(),
        &valid_stream_settings(),
        &binding,
        &mut ports,
        &mut intent,
        &mut exchange,
    ) else {
        panic!("expected Forward");
    };

    let (reply, dispatched) = fwd.dispatch();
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
    ] {
        assert!(
            reply
                .header_mutation()
                .remove_headers
                .contains(&must_strip.to_owned()),
            "missing `{must_strip}` in remove_headers: {:?}",
            reply.header_mutation().remove_headers
        );
    }
    assert!(
        !reply
            .header_mutation()
            .remove_headers
            .contains(&"content-type".to_owned())
    );
    assert!(
        !reply
            .header_mutation()
            .remove_headers
            .contains(&"authorization".to_owned()),
        "freshly injected Gate 7 authorization must not remain in remove_headers"
    );
    assert_eq!(
        reply.header_mutation().authorization(),
        Some("Bearer minted-gate7-jwt")
    );
    let mut closed = dispatched.not_sent();
    assert!(closed.take_debt().is_some());
}

/// `CCA-054`, `CCA-047`: Envoy calls `ext_authz` and `ext_proc` separately.
/// Each filter's only entry point takes the inbound header names, so each
/// strips the underscore-folded spellings, and `ext_proc` records the
/// dispatch intent before it asks the Token Service.
#[test]
fn each_filter_strips_the_inbound_header_names_and_ext_proc_records_the_intent() {
    let call = sample_call(Some("tok"), true, true);
    let smuggled = ["x_tatarus_subject", "mcp_param_amount", "x-envoy-internal"];
    let names = InboundHeaderNames::new([
        ":method",
        ":path",
        "X_Tatarus_Subject",
        "Mcp_Param_Amount",
        "X-Envoy-Internal",
        "Content-Type",
    ])
    .unwrap();

    let mut ports = base_ports(true);
    let ExtAuthzOutcome::Allow {
        admitted,
        header_mutation,
    } = check_ext_authz::<Vec<u8>, _>(&call, &names, &mut ports)
    else {
        panic!("expected ext_authz to allow the call");
    };
    for name in smuggled {
        assert!(
            header_mutation.remove_headers.contains(&name.to_owned()),
            "ext_authz kept `{name}`: {:?}",
            header_mutation.remove_headers
        );
    }

    let mut intent = CountingIntent::answering(Ok(()));
    let mut exchange = CountingExchange::ok("split-filter-jwt");
    let ExtProcRequestOutcome::Forward(fwd) = process_ext_proc_request(
        &call,
        admitted,
        &names,
        &valid_stream_settings(),
        &sample_binding(),
        &mut ports,
        &mut intent,
        &mut exchange,
    ) else {
        panic!("expected ext_proc to forward the call");
    };
    assert_eq!((intent.calls, exchange.calls), (1, 1));
    let (reply, dispatched) = fwd.dispatch();
    for name in smuggled {
        assert!(
            reply
                .header_mutation()
                .remove_headers
                .contains(&name.to_owned()),
            "ext_proc kept `{name}`: {:?}",
            reply.header_mutation().remove_headers
        );
    }
    assert!(
        !reply
            .header_mutation()
            .remove_headers
            .contains(&"content-type".to_owned())
    );
    let mut closed = dispatched.not_sent();
    assert!(closed.take_debt().is_some());

    // A Receipt WAL that cannot record the intent: the Token Service is never
    // asked, and the operation is closed as not sent.
    for (failure, reason, status) in [
        (PortFailure::Unavailable, Reason::RecordUnavailable, 503),
        (
            PortFailure::DeadlineExceeded,
            Reason::RecordUnavailable,
            503,
        ),
        (PortFailure::Malformed, Reason::PolicyError, 403),
    ] {
        let mut ports = base_ports(true);
        let ExtAuthzOutcome::Allow { admitted, .. } =
            check_ext_authz::<Vec<u8>, _>(&call, &names, &mut ports)
        else {
            panic!("expected ext_authz to allow the call");
        };
        let mut intent = CountingIntent::answering(Err(failure));
        let mut exchange = CountingExchange::ok("must-never-be-minted");
        let ExtProcRequestOutcome::TokenExchangeFailed {
            response,
            mut exchange_refusal,
        } = process_ext_proc_request(
            &call,
            admitted,
            &names,
            &valid_stream_settings(),
            &sample_binding(),
            &mut ports,
            &mut intent,
            &mut exchange,
        )
        else {
            panic!("expected a refusal when the intent is {failure:?}");
        };
        assert_eq!((intent.calls, exchange.calls), (1, 0), "{failure:?}");
        assert_eq!(response.refusal.reason, reason, "{failure:?}");
        assert_eq!(response.http_status, status, "{failure:?}");
        assert_eq!(exchange_refusal.refusal(), &response.refusal);
        assert_eq!(exchange_refusal.outcome(), Outcome::NotSent);
        assert!(exchange_refusal.take_debt().is_some());
    }
}

/// `CCA-054`: the inbound header names cannot be left out by passing an
/// empty list. Envoy's request header map always holds pseudo-headers.
#[test]
fn inbound_header_names_are_never_empty() {
    assert_eq!(
        InboundHeaderNames::new(Vec::<&str>::new()),
        Err(MissingInboundHeaders)
    );
    assert_eq!(
        InboundHeaderNames::new(["", "  ", "\t"]),
        Err(MissingInboundHeaders)
    );
    let names = InboundHeaderNames::new([" X_Tatarus_Subject ", "", ":Path", "\t:method"]).unwrap();
    assert_eq!(
        names.as_slice(),
        &[
            "x_tatarus_subject".to_owned(),
            ":path".to_owned(),
            ":method".to_owned()
        ]
    );
}

/// `CCA-054`: Envoy's request header map always holds the `:method` and
/// `:path` pseudo-headers, so a list without both is not the request's own
/// header names (a hand-written list, say) and is refused at construction.
#[test]
fn inbound_header_names_must_hold_the_method_and_path_pseudo_headers() {
    for missing in [
        &[":path"][..],
        &[":method"][..],
        &[":method", ":authority", "x_tatarus_subject"][..],
        &[":path", "content-type", "x-tatarus-subject"][..],
        &["method", "path", "content-type"][..],
        &["x_tatarus_subject", "content-type"][..],
    ] {
        assert_eq!(
            InboundHeaderNames::new(missing),
            Err(MissingInboundHeaders),
            "{missing:?}"
        );
    }
    let names = InboundHeaderNames::new([" :Method ", ":PATH", "X_Tatarus_Subject"]).unwrap();
    assert_eq!(
        names.as_slice(),
        &[
            ":method".to_owned(),
            ":path".to_owned(),
            "x_tatarus_subject".to_owned()
        ]
    );
}

/// `CCA-011`: the hop budget is checked against the target the Engine
/// resolved, not the one the adapter read from the request, before the
/// dispatch intent is recorded or the Token Service is asked. Tools and
/// models spend no hop; no budget may exceed the platform ceiling.
#[test]
fn a_hop_budget_the_engine_target_cannot_spend_is_refused_before_the_intent() {
    let operation = OperationId::from_random([0x77; 16]);
    let cases = [
        // (adapter's target, Engine's target, hops_left, expected refusal)
        (
            TargetKind::Tool,
            TargetKind::Agent,
            0,
            Some(Reason::HopBudgetExhausted),
        ),
        (
            TargetKind::Agent,
            TargetKind::Agent,
            0,
            Some(Reason::HopBudgetExhausted),
        ),
        (TargetKind::Agent, TargetKind::Tool, 0, None),
        (TargetKind::Tool, TargetKind::Model, 0, None),
        (TargetKind::Tool, TargetKind::Agent, 1, None),
        (TargetKind::Tool, TargetKind::Agent, HOPS_CEILING, None),
        (
            TargetKind::Tool,
            TargetKind::Tool,
            HOPS_CEILING.saturating_add(1),
            Some(Reason::PolicyError),
        ),
        (
            TargetKind::Tool,
            TargetKind::Agent,
            u8::MAX,
            Some(Reason::PolicyError),
        ),
    ];
    for (call_kind, engine_kind, hops_left, expected) in cases {
        let case = format!("{call_kind:?} resolved to {engine_kind:?} with hops_left={hops_left}");
        let mut call = sample_call(Some("tok"), true, true);
        call.target.kind = call_kind;
        let mut ports = base_ports(true);
        ports.engine = Ok(EngineOutcome::Allow {
            operation: operation.clone(),
            target: Target {
                kind: engine_kind,
                ..sample_target(true)
            },
            payload: CANONICAL_BODY.to_vec(),
            wrong_tag: false,
        });
        let binding = ExchangeBinding {
            hops_left,
            ..sample_binding()
        };
        let mut intent = CountingIntent::answering(Ok(()));
        let mut exchange = CountingExchange::ok("hop-jwt");
        let outcome = run_envoy_request_path(
            &call,
            &inbound_headers(),
            &valid_stream_settings(),
            &binding,
            &mut ports,
            &mut intent,
            &mut exchange,
        );
        match (outcome, expected) {
            (
                ExtProcRequestOutcome::TokenExchangeFailed {
                    response,
                    mut exchange_refusal,
                },
                Some(reason),
            ) => {
                assert_eq!(response.refusal.reason, reason, "{case}");
                assert_eq!(response.http_status, 403, "{case}");
                assert_eq!(exchange_refusal.refusal(), &response.refusal, "{case}");
                assert_eq!((intent.calls, exchange.calls), (0, 0), "{case}");
                assert_eq!(exchange_refusal.operation(), &operation, "{case}");
                assert_eq!(exchange_refusal.outcome(), Outcome::NotSent, "{case}");
                assert!(exchange_refusal.take_debt().is_some(), "{case}");
            }
            (ExtProcRequestOutcome::Forward(fwd), None) => {
                assert_eq!((intent.calls, exchange.calls), (1, 1), "{case}");
                let (_reply, dispatched) = fwd.dispatch();
                let mut closed = dispatched.not_sent();
                assert!(closed.take_debt().is_some(), "{case}");
            }
            (other, expected) => panic!("{case}: expected {expected:?}, got {other:?}"),
        }
    }
}

/// `CCA-011`: the audience the credential is minted for is the one the
/// Registry binds the call's route to, not whatever the adapter put in the
/// binding. A binding for backend B on a call the Engine allowed to backend A,
/// or a route with no registered audience, is refused before the dispatch
/// intent is recorded or the Token Service is asked, through both entry
/// points that run `ext_proc`.
#[test]
fn a_binding_for_another_backend_is_refused_before_the_intent_and_the_exchange() {
    let operation = OperationId::from_random([0x33; 16]);
    let ledger = ResourceUri::parse("https://ledger.tools.corp.example/mcp").unwrap();
    let evil = ResourceUri::parse("https://evil.example/mcp").unwrap();
    let cases = [
        // (Registry audience of the call's route, binding audience, refused)
        (Some(payments_audience()), ledger.clone(), true),
        (Some(payments_audience()), evil, true),
        (Some(ledger.clone()), payments_audience(), true),
        // Route configuration and exchange agree, but the Engine authorized payments.
        (Some(ledger.clone()), ledger, true),
        (None, payments_audience(), true),
        (Some(payments_audience()), payments_audience(), false),
    ];
    for (registered, audience, refused) in cases {
        for split_filters in [false, true] {
            let case = format!(
                "route audience {registered:?}, binding audience {audience:?}, \
                 split filters {split_filters}"
            );
            let call = sample_call(Some("tok"), true, true);
            let mut ports = base_ports(true);
            ports.route_audiences = registered
                .clone()
                .map(|aud| (call.route.clone(), aud))
                .into_iter()
                .collect();
            let binding = ExchangeBinding {
                audience: audience.clone(),
                ..sample_binding()
            };
            let mut intent = CountingIntent::answering(Ok(()));
            let mut exchange = CountingExchange::ok("audience-jwt");
            let outcome = if split_filters {
                let ExtAuthzOutcome::Allow { admitted, .. } =
                    check_ext_authz::<Vec<u8>, _>(&call, &inbound_headers(), &mut ports)
                else {
                    panic!("{case}: expected ext_authz to allow the call");
                };
                process_ext_proc_request(
                    &call,
                    admitted,
                    &inbound_headers(),
                    &valid_stream_settings(),
                    &binding,
                    &mut ports,
                    &mut intent,
                    &mut exchange,
                )
            } else {
                run_envoy_request_path(
                    &call,
                    &inbound_headers(),
                    &valid_stream_settings(),
                    &binding,
                    &mut ports,
                    &mut intent,
                    &mut exchange,
                )
            };
            match (outcome, refused) {
                (
                    ExtProcRequestOutcome::TokenExchangeFailed {
                        response,
                        mut exchange_refusal,
                    },
                    true,
                ) => {
                    assert_eq!((intent.calls, exchange.calls), (0, 0), "{case}");
                    assert_eq!(response.refusal.reason, Reason::PolicyError, "{case}");
                    assert_eq!(response.refusal.stage, Stage::Dispatch, "{case}");
                    assert_eq!(response.http_status, 403, "{case}");
                    assert_eq!(response.retry_after_secs, None, "{case}");
                    assert_eq!(exchange_refusal.refusal(), &response.refusal, "{case}");
                    assert_eq!(exchange_refusal.operation(), &operation, "{case}");
                    assert_eq!(exchange_refusal.outcome(), Outcome::NotSent, "{case}");
                    assert!(exchange_refusal.take_debt().is_some(), "{case}");
                }
                (ExtProcRequestOutcome::Forward(fwd), false) => {
                    assert_eq!((intent.calls, exchange.calls), (1, 1), "{case}");
                    let (reply, dispatched) = fwd.dispatch();
                    assert_eq!(
                        reply.header_mutation().authorization(),
                        Some("Bearer audience-jwt"),
                        "{case}"
                    );
                    let mut closed = dispatched.not_sent();
                    assert!(closed.take_debt().is_some(), "{case}");
                }
                (other, refused) => panic!(
                    "{case}: expected refused={refused}, got {other:?} after {} intent(s) and {} exchange(s)",
                    intent.calls, exchange.calls
                ),
            }
        }
    }
}

/// Spellings an upstream may read as an internal header although Envoy sees
/// another name: any run of non-alphanumeric bytes between the words, and
/// the CGI form an upstream that maps non-alphanumerics to `_` produces
/// (`HTTP_X_TATARUS_SUBJECT`). Each must be stripped by both filters and by
/// the combined runner; ordinary headers must pass.
const SEPARATOR_SPELLINGS: [&str; 14] = [
    "X.Tatarus.Subject",
    "x__tatarus_subject",
    "X--Tatarus-Subject",
    "HTTP_X_TATARUS_SUBJECT",
    "Http-X-Tatarus-Approved",
    "x.tatarus.partner.sig",
    "Mcp.Param.Amount",
    "MCP~SESSION~ID",
    "X.Forwarded.For",
    "x.envoy.internal",
    "X.Real.IP",
    "Authoriza.tion",
    "HTTP_AUTHORIZATION",
    "Proxy.Authorization",
];

/// Ordinary headers that no spelling rule may strip.
const ORDINARY_HEADERS: [&str; 6] = [
    "Content-Type",
    "X-Request-Id",
    "x.request.id",
    "HTTP_X_REQUEST_ID",
    "traceparent",
    "Accept",
];

fn assert_spellings_stripped(stage: &str, remove_headers: &[String]) {
    for spelling in SEPARATOR_SPELLINGS {
        let lower = spelling.to_ascii_lowercase();
        assert!(
            remove_headers.contains(&lower),
            "{stage} kept `{spelling}`: {remove_headers:?}"
        );
    }
    for ordinary in ORDINARY_HEADERS {
        let lower = ordinary.to_ascii_lowercase();
        assert!(
            !remove_headers.contains(&lower),
            "{stage} stripped the ordinary header `{ordinary}`"
        );
    }
}

#[test]
fn separator_and_cgi_spellings_are_stripped_by_both_filters_and_the_runner() {
    let call = sample_call(Some("tok"), true, true);
    let names = InboundHeaderNames::new(
        [":method", ":path", ":authority"]
            .into_iter()
            .chain(SEPARATOR_SPELLINGS)
            .chain(ORDINARY_HEADERS),
    )
    .unwrap();

    // ext_authz, then ext_proc, as Envoy calls them.
    let mut ports = base_ports(true);
    let ExtAuthzOutcome::Allow {
        admitted,
        header_mutation,
    } = check_ext_authz::<Vec<u8>, _>(&call, &names, &mut ports)
    else {
        panic!("expected ext_authz to allow the call");
    };
    assert_spellings_stripped("ext_authz", &header_mutation.remove_headers);

    let mut intent = CountingIntent::answering(Ok(()));
    let mut exchange = CountingExchange::ok("separator-jwt");
    let ExtProcRequestOutcome::Forward(fwd) = process_ext_proc_request(
        &call,
        admitted,
        &names,
        &valid_stream_settings(),
        &sample_binding(),
        &mut ports,
        &mut intent,
        &mut exchange,
    ) else {
        panic!("expected ext_proc to forward the call");
    };
    let (reply, dispatched) = fwd.dispatch();
    assert_spellings_stripped("ext_proc", &reply.header_mutation().remove_headers);
    assert_eq!(
        reply.header_mutation().authorization(),
        Some("Bearer separator-jwt")
    );
    assert!(dispatched.not_sent().take_debt().is_some());

    // Both filters in one call.
    let mut ports = base_ports(true);
    let mut intent = CountingIntent::answering(Ok(()));
    let mut exchange = CountingExchange::ok("separator-jwt");
    let ExtProcRequestOutcome::Forward(fwd) = run_envoy_request_path(
        &call,
        &names,
        &valid_stream_settings(),
        &sample_binding(),
        &mut ports,
        &mut intent,
        &mut exchange,
    ) else {
        panic!("expected the request path to forward the call");
    };
    let (reply, dispatched) = fwd.dispatch();
    assert_spellings_stripped("combined runner", &reply.header_mutation().remove_headers);
    assert!(dispatched.not_sent().take_debt().is_some());
}

/// A Receipt WAL and a Token Service that keep what they were told the
/// request is.
struct RecordingIntent {
    digests: Vec<Sha256Digest>,
}

impl DispatchIntentPort for RecordingIntent {
    fn record_intent(&mut self, request: &DispatchIntentRequest<'_>) -> Port<()> {
        assert_eq!(request.policy_version, tatarus_crypto::sha256(b"policy"));
        assert_eq!(request.registry_version, 7);
        assert_eq!(request.audience, &payments_audience());
        self.digests.push(*request.request_digest);
        Ok(())
    }
}

struct RecordingExchange {
    digests: Vec<(OperationId, Sha256Digest)>,
    inner: CountingExchange,
}

impl TokenExchangePort for RecordingExchange {
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        assert_eq!(request.policy_version, tatarus_crypto::sha256(b"policy"));
        assert_eq!(request.registry_version, 7);
        assert_eq!(request.audience, &payments_audience());
        self.digests
            .push((request.operation.clone(), *request.request_digest));
        self.inner.exchange(request)
    }
}

/// The dispatch intent and the token exchange name the request by the digest
/// of the bytes stock Envoy forwards, which are the Engine-authorised
/// payload, and not by anything else the client sent or a port was handed
/// (#244). The Receipt WAL's `DispatchIntent::request_digest` and the Token
/// Service's `(operation, request_digest)` binding are therefore the digest
/// of the body replacement, byte for byte.
#[test]
fn the_intent_and_the_exchange_name_the_bytes_that_are_sent() {
    let binding = sample_binding();
    let call = sample_call(Some("tok"), true, true);
    let mut ports = base_ports(true);
    let mut intent = RecordingIntent {
        digests: Vec::new(),
    };
    let mut exchange = RecordingExchange {
        digests: Vec::new(),
        inner: CountingExchange::ok("short-lived-backend-jwt-001"),
    };

    let outcome = run_envoy_request_path(
        &call,
        &inbound_headers(),
        &valid_stream_settings(),
        &binding,
        &mut ports,
        &mut intent,
        &mut exchange,
    );
    let ExtProcRequestOutcome::Forward(forward) = outcome else {
        panic!("the sample call is forwarded");
    };
    let operation = forward.operation().clone();
    let (mut reply, dispatched) = forward.dispatch();
    for key in [
        "Host",
        ":authority",
        "x-forwarded-host",
        "dpop",
        "authorization",
        "content-length",
        "transfer-encoding",
        "x-tatarus-operation-id",
    ] {
        assert!(!reply.set_mcp_header(key, "replacement"), "{key}");
    }
    assert!(reply.set_mcp_header("mcp-protocol-version", "2025-11-25"));
    let dispatch = reply.authorized_dispatch();
    assert_eq!(dispatch.operation(), &operation);
    assert_eq!(dispatch.audience(), &binding.audience);
    assert_eq!(dispatch.policy_version(), tatarus_crypto::sha256(b"policy"));
    assert_eq!(dispatch.registry_version(), 7);
    assert_eq!(
        dispatch.payload_digest(),
        tatarus_crypto::sha256(CANONICAL_BODY)
    );
    let sent = stock_envoy_upstream_body(&reply);
    let mut refused = dispatched.not_sent();
    drop(refused.take_debt());

    let sent_digest = tatarus_crypto::sha256(&sent);
    assert_eq!(
        sent, CANONICAL_BODY,
        "Envoy forwards the Engine-authorised payload"
    );
    assert_eq!(
        intent.digests,
        vec![sent_digest],
        "the intent names the bytes that are sent"
    );
    assert_eq!(
        exchange.digests,
        vec![(operation, sent_digest)],
        "the exchange is bound to the operation and the bytes that are sent"
    );
    assert_ne!(
        sent_digest,
        tatarus_crypto::sha256(CLIENT_BODY),
        "the client's own body, with the fields the canonical rebuild drops, is not what is named"
    );
}
