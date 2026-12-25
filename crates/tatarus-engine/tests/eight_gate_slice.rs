//! In-process slice: one `tools/call` through `tatarus-pep` with the real
//! [`DecisionEngine`](tatarus_engine::DecisionEngine) on gates 4 and 5.
//!
//! Token verification and the revocation view are adapter inputs, which is
//! what the enforcement hook requires. This is not a network proxy, a token
//! service, SPIRE, gate 6 inspection, or a measurement of the Phase 2 latency
//! exit gate. See `examples/eight-gate/README.md`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/authority.rs"]
mod authority;

use std::collections::BTreeSet;

use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, DataZone, Effect, EnforcementMode,
    KeyCustody, Namespace, OperationId, Reason, RouteId, ScopeName, SpiffeId, Stage, Subject,
    TaintFlags, TaintView, TicketId, ToolName, TraceId, TrustDomain, TrustTier, Txn, UnixMillis,
};
use tatarus_crypto::HmacKey;
use tatarus_engine::{
    AdvisorFailure, DecisionEngine, EngineAllowed, EngineCallRequest, EngineDecision, NoOpAdvisor,
    OutageShare, PolicyAdvisorPort, RecordedOutcome, derive_arg_zones,
};
use tatarus_inspection::{ArgZoneIndex, ValueKind, WorkloadIsolation};
use tatarus_pep::{
    AdmissionAnswer, Call, Caller, Completion, EchoedTag, EngineReply, Freshness, Port,
    PortFailure, Ports, PresentedToken, Reservation, ResponseAnswer, ResponseReply, RevocationView,
    RouteRules, Target, TargetKind, TokenAnswer, TokenFacts, Verdict, decide,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleOwner, BundleSource, BundleVersion, DecisionInput,
    PlatformFloor, PolicyAction, PolicySchema, PolicyStore, Principal, TeamPolicy, Tool,
    VerifiedApprovals, compile_rules,
};
use tatarus_schema::{CompiledSchema, Limits as SchemaLimits, compile, policy_type, to_cedar_type};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);
const GATE3: Reservation = Reservation(7);

/// Observable production port calls and adapter handoffs, not a list of the
/// specification's gates. Gate 4/5 execute inside Engine; Gate 6 is not in this slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedStep {
    VerifyToken,
    Revocation,
    Admit,
    RouteRules,
    Engine,
    Advisor,
    DispatchRevocation,
    Dispatch,
    RecordResponse,
    DeliverResponse,
}

const THROUGH_ENGINE: [ObservedStep; 5] = [
    ObservedStep::VerifyToken,
    ObservedStep::Revocation,
    ObservedStep::Admit,
    ObservedStep::RouteRules,
    ObservedStep::Engine,
];

fn schema() -> CompiledSchema {
    let raw = br#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["amount_usd"],
        "properties": {
            "amount_usd": { "type": "number", "minimum": 0 },
            "memo": { "type": "string" }
        }
    }"#;
    let value = tatarus_canon::parse(raw, &tatarus_canon::Limits::DEFAULT).unwrap();
    compile(&value, &SchemaLimits::DEFAULT).unwrap()
}

fn policy_store(schema: &CompiledSchema) -> PolicyStore {
    let cedar_type = to_cedar_type(&policy_type(schema));
    let schema_text = BASE_SCHEMA
        .replace("input: {},", &format!("input: {cedar_type},"))
        .replace(
            "arg_zones: {},",
            "arg_zones: { amount_usd?: Long, memo?: Long },",
        );
    let parsed = PolicySchema::parse(&schema_text).unwrap();
    let namespace = Namespace::parse("payments").unwrap();
    let floor = PlatformFloor::load(&BundleSource {
        policies: r#"
@id("platform.floor-max-refund")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.classes.contains("financial_transaction") &&
    context.input.amount_usd.greaterThan(decimal("10000.0000"))
};
"#,
        version: BundleVersion(1),
        schema: &parsed,
        annotation_semantics: ANNOTATION_SEMANTICS,
    })
    .unwrap();
    let json_rules = r#"[
        {
            "id": "team-json-hold-large",
            "action_class": "financial_transaction",
            "match": { "tool": "issue_refund" },
            "when": { "arguments.amount_usd": { "gt": 1000 } },
            "effect": "require_approval",
            "approvers": { "group": "finance-leads", "rota": "finance-oncall" }
        }
    ]"#;
    let compiled = compile_rules(&BundleOwner::Team(namespace.clone()), json_rules).unwrap();
    let team = format!(
        r#"
@id("payments.team-permit-refund")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {{
    context.scope.contains("payments:write") &&
    (if context.input has memo then
        (context.arg_zones has memo && context.arg_zones.memo <= 2)
    else
        true)
}};

{compiled}
"#
    );
    let team = TeamPolicy::load(
        namespace,
        &BundleSource {
            policies: &team,
            version: BundleVersion(1),
            schema: &parsed,
            annotation_semantics: ANNOTATION_SEMANTICS,
        },
    )
    .unwrap();
    PolicyStore::new(TrustDomain::parse("corp.example").unwrap(), floor, [team]).unwrap()
}

fn classes() -> ActionClasses {
    ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction]))
}

fn tool() -> Tool {
    Tool {
        namespace: Namespace::parse("payments").unwrap(),
        backend: BackendName::parse("stripe-mcp").unwrap(),
        name: ToolName::parse("issue_refund").unwrap(),
        classes: classes(),
        effect: Effect::Additive,
        server_trust_tier: TrustTier::new(1).unwrap(),
        agentic: false,
    }
}

fn target() -> Target {
    Target {
        audience: Some(authority::audience()),
        kind: TargetKind::Tool,
        classes: classes(),
        effect: Effect::Additive,
    }
}

fn call() -> Call<'static> {
    Call {
        trace_id: TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
        route: RouteId::parse("tools").unwrap(),
        caller: Some(Caller::Workload {
            id: SpiffeId::parse("spiffe://corp.example/ns/payments/sa/billing-agent").unwrap(),
            instance: None,
        }),
        token: Some(PresentedToken::new("not-a-verified-token")),
        target: target(),
    }
}

#[allow(clippy::too_many_arguments)]
fn request<'a>(
    schema: &'a CompiledSchema,
    trace: &'a TraceId,
    txn: &'a Txn,
    arguments: &'a [u8],
    zone_index: &ArgZoneIndex,
    zone_key: &HmacKey,
    consult_advisor: bool,
) -> EngineCallRequest<'a> {
    let mut scope = BTreeSet::new();
    scope.insert(ScopeName::parse("payments:write").unwrap());
    let arg_zones =
        derive_arg_zones(arguments, zone_index, zone_key).unwrap_or_else(|_| serde_json::json!({}));
    let (grant, registry) =
        authority::fixture(txn, "usr_0000000000000001", &classes(), Effect::Additive);
    EngineCallRequest {
        registry,
        route: None,
        request_payload: arguments,
        task_grant: Some(grant),
        tenant_id: "tenant-a",
        trace_id: trace,
        txn,
        principal: Principal {
            id: SpiffeId::parse("spiffe://corp.example/ns/payments/sa/billing-agent").unwrap(),
            entry: BackendName::parse("billing-agent").unwrap(),
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsCall,
        tool: tool(),
        schema,
        raw_arguments_json: arguments,
        arg_zones,
        sub: Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
        scope,
        tree_taint: TaintView::Known(TaintFlags::CLEAN),
        mode: EnforcementMode::Gateway,
        high_assurance: false,
        hops_left: 2,
        key_custody: KeyCustody::Hardware,
        approved_rules: VerifiedApprovals::none(),
        estimated_budget_units: 100,
        outage_share: OutageShare::CONNECTED,
        consult_advisor,
        operation_id: OperationId::parse("op-00000000-0000-4000-8000-000000000001").unwrap(),
        target: target(),
        hold_ticket_id: Some(TicketId::parse("apr-00000000-0000-4000-8000-000000000001").unwrap()),
    }
}

struct Slice<'a> {
    engine: DecisionEngine,
    schema: &'a CompiledSchema,
    trace: TraceId,
    txn: Txn,
    arguments: &'a [u8],
    zone_index: ArgZoneIndex,
    zone_key: HmacKey,
    consult_advisor: bool,
    malformed_advisor: bool,
    token_answer: Option<Port<TokenAnswer>>,
    revocation_view: Option<Port<RevocationView>>,
    admission_answer: Option<Port<AdmissionAnswer>>,
    route_answer: Option<Port<RouteRules>>,
    dispatch_revocation: Option<Port<RevocationView>>,
    listed_at_dispatch: bool,
    token_unavailable: bool,
    outcome: Option<RecordedOutcome>,
    steps: Vec<ObservedStep>,
}

impl Slice<'_> {
    fn assert_engine_path(&self, after_engine: &[ObservedStep]) {
        let expected: Vec<_> = THROUGH_ENGINE.iter().chain(after_engine).copied().collect();
        assert_eq!(self.steps, expected);
    }
}

struct ObservingAdvisor<'a> {
    steps: &'a mut Vec<ObservedStep>,
    malformed: bool,
}

impl PolicyAdvisorPort for ObservingAdvisor<'_> {
    fn consult(
        &mut self,
        _: &DecisionInput,
    ) -> Result<tatarus_engine::AdvisorVerdict, AdvisorFailure> {
        self.steps.push(ObservedStep::Advisor);
        if self.malformed {
            Err(AdvisorFailure::Malformed)
        } else {
            Ok(tatarus_engine::AdvisorVerdict::NoObjection)
        }
    }
}

impl Ports<EngineAllowed> for Slice<'_> {
    fn verify_token(&mut self, _: &Call<'_>) -> Port<TokenAnswer> {
        self.steps.push(ObservedStep::VerifyToken);
        if let Some(ans) = &self.token_answer {
            return ans.clone();
        }
        if self.token_unavailable {
            return Err(PortFailure::Unavailable);
        }
        Ok(TokenAnswer::Valid(
            TokenFacts::new(
                self.txn.clone(),
                Subject::parse("usr_0000000000000001").unwrap(),
            )
            .with_session_started_at(NOW),
        ))
    }

    fn revocation(&mut self, _: &Call<'_>, _: Option<&TokenFacts>) -> Port<RevocationView> {
        self.steps.push(ObservedStep::Revocation);
        if let Some(view) = &self.revocation_view {
            return *view;
        }
        Ok(RevocationView {
            listed: false,
            freshness: Freshness::Fresh,
            tree_predates_heartbeat: true,
        })
    }

    fn admit(&mut self, _: &Call<'_>, _: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        self.steps.push(ObservedStep::Admit);
        if let Some(ans) = &self.admission_answer {
            return *ans;
        }
        Ok(AdmissionAnswer::Admitted(GATE3))
    }

    fn route_rules(&mut self, _: &Call<'_>) -> Port<RouteRules> {
        self.steps.push(ObservedStep::RouteRules);
        if let Some(ans) = &self.route_answer {
            return *ans;
        }
        Ok(RouteRules::Pass)
    }

    fn engine(
        &mut self,
        _: &Call<'_>,
        admitted: &tatarus_pep::Admitted<'_>,
    ) -> Port<EngineReply<EngineAllowed>> {
        self.steps.push(ObservedStep::Engine);
        let tag = EchoedTag::from_wire(admitted.tag().wire());
        let malformed = self.malformed_advisor;
        self.engine.set_advisor(self.consult_advisor);
        let (outcome, reply) = {
            let request = request(
                self.schema,
                &self.trace,
                &self.txn,
                self.arguments,
                &self.zone_index,
                &self.zone_key,
                self.consult_advisor,
            );
            let mut advisor = ObservingAdvisor {
                steps: &mut self.steps,
                malformed,
            };
            let output = self.engine.evaluate_call(&request, &mut advisor, NOW);
            let outcome = output.record.outcome;
            assert!(
                !matches!(output.decision, EngineDecision::Hold { ticket: None, .. }),
                "slice requests always carry hold_ticket_id"
            );
            (outcome, output.into_pep_reply(tag))
        };
        self.outcome = Some(outcome);
        Ok(reply)
    }

    fn revocation_at_dispatch(
        &mut self,
        _: &Call<'_>,
        _: Option<&TokenFacts>,
        _: &OperationId,
        _: &Target,
    ) -> Port<RevocationView> {
        self.steps.push(ObservedStep::DispatchRevocation);
        if let Some(view) = &self.dispatch_revocation {
            return *view;
        }
        Ok(RevocationView {
            listed: self.listed_at_dispatch,
            freshness: Freshness::Fresh,
            tree_predates_heartbeat: true,
        })
    }
}

enum Expect {
    Delivered,
    Paused,
    Refused { reason: Reason, stage: Stage },
}

fn drive(slice: &mut Slice<'_>, expect: Expect) {
    let c = call();
    drive_call(&c, slice, expect);
}

fn drive_call(call: &Call<'_>, slice: &mut Slice<'_>, expect: Expect) {
    match decide(call, slice) {
        Verdict::Forward(forward) => {
            let Expect::Delivered = expect else {
                panic!("forwarded, expected a refusal or a pause");
            };
            let (allowed, dispatched) = forward.dispatch();
            slice.steps.push(ObservedStep::Dispatch);
            assert_eq!(allowed.payload(), slice.arguments);
            assert_eq!(allowed.audience(), &authority::audience());
            assert_eq!(
                allowed.payload_digest(),
                tatarus_crypto::sha256(slice.arguments)
            );
            assert_eq!(slice.outcome, Some(RecordedOutcome::Allow));
            assert!(slice.engine.close_operation(
                allowed.operation(),
                tatarus_core::Outcome::Committed,
                Some(90)
            ));
            let answered = dispatched.answered();
            let reply = ResponseReply {
                tag: EchoedTag::from_wire(answered.tag().wire()),
                operation: answered.operation().clone(),
                answer: ResponseAnswer::Release("refund accepted"),
            };
            slice.steps.push(ObservedStep::RecordResponse);
            match answered.record(Ok(reply)) {
                Completion::Deliver(delivery) => {
                    assert_eq!(delivery.into_response(), "refund accepted");
                    slice.steps.push(ObservedStep::DeliverResponse);
                }
                Completion::Withhold(mut refused) => {
                    assert!(refused.take_debt().is_some());
                    panic!("gate 8 withheld a released response");
                }
            }
        }
        Verdict::Pause(mut paused) => {
            let Expect::Paused = expect else {
                panic!("paused: {}", paused.refusal().reason);
            };
            assert_eq!(paused.refusal().reason, Reason::ApprovalPendingGroup);
            assert_eq!(paused.refusal().stage, Stage::Authorize);
            assert_eq!(slice.outcome, Some(RecordedOutcome::Hold));
            assert!(paused.take_debt().is_some());
        }
        Verdict::Refuse(mut refused) => {
            let Expect::Refused { reason, stage } = expect else {
                panic!(
                    "refused {:?} at {:?}, expected a forward or a pause",
                    refused.refusal().reason,
                    refused.refusal().stage
                );
            };
            assert_eq!(refused.refusal().reason, reason);
            assert_eq!(refused.refusal().stage, stage);
            if let (Some(op), Some(outcome)) = (refused.operation().cloned(), refused.outcome()) {
                assert!(
                    slice.engine.close_operation(&op, outcome, None),
                    "engine reservation leaked after a post-allow refusal"
                );
            }
            let had_gate3_reservation = !matches!(refused.budget(), tatarus_pep::Budget::Untouched);
            let owed = refused.take_debt().is_some();
            assert_eq!(owed, had_gate3_reservation);
        }
    }
}

fn slice<'a>(schema: &'a CompiledSchema, arguments: &'a [u8]) -> Slice<'a> {
    let secret = tatarus_crypto::Secret::new(&[0x42; 32]);
    let zone_key = HmacKey::from_secret(&secret);
    let mut zone_index = ArgZoneIndex::new(WorkloadIsolation::Ephemeral, 64);
    zone_index.index_value(
        &zone_key,
        "approved-customer-ticket-88412",
        ValueKind::Generic,
        DataZone::Zone2,
        false,
    );
    Slice {
        engine: DecisionEngine::new(
            policy_store(schema),
            tatarus_engine::BudgetLedger::default(),
        ),
        schema,
        trace: TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
        txn: Txn::parse("del-00000000-0000-4000-8000-000000000010").unwrap(),
        arguments,
        zone_index,
        zone_key,
        consult_advisor: false,
        malformed_advisor: false,
        token_answer: None,
        revocation_view: None,
        admission_answer: None,
        route_answer: None,
        dispatch_revocation: None,
        listed_at_dispatch: false,
        token_unavailable: false,
        outcome: None,
        steps: Vec::new(),
    }
}

/// INV-006: a real Engine allow reaches the dispatch freshness check before
/// payload handoff, and the response is released only after recording.
#[test]
fn inv_006_stage_ordering() {
    let schema = schema();
    let mut slice = slice(&schema, br#"{"amount_usd": 250.50}"#);
    slice.consult_advisor = true;
    drive(&mut slice, Expect::Delivered);
    slice.assert_engine_path(&[
        ObservedStep::Advisor,
        ObservedStep::DispatchRevocation,
        ObservedStep::Dispatch,
        ObservedStep::RecordResponse,
        ObservedStep::DeliverResponse,
    ]);
}

#[test]
fn a_large_refund_pauses_for_approval() {
    let schema = schema();
    let mut slice = slice(&schema, br#"{"amount_usd": 2500.00}"#);
    slice.consult_advisor = true;
    drive(&mut slice, Expect::Paused);
    slice.assert_engine_path(&[ObservedStep::Advisor]);
}

#[test]
fn the_platform_floor_denies_above_the_ceiling() {
    let schema = schema();
    let mut slice = slice(&schema, br#"{"amount_usd": 20000.00}"#);
    slice.consult_advisor = true;
    drive(
        &mut slice,
        Expect::Refused {
            reason: Reason::PolicyDenied,
            stage: Stage::Authorize,
        },
    );
    assert_eq!(slice.outcome, Some(RecordedOutcome::Deny));
    slice.assert_engine_path(&[]);
}

#[test]
fn arguments_that_are_not_json_are_denied_before_policy() {
    let schema = schema();
    let mut slice = slice(&schema, br"not-json");
    slice.consult_advisor = true;
    drive(
        &mut slice,
        Expect::Refused {
            reason: Reason::InvalidArguments,
            stage: Stage::Validate,
        },
    );
    assert_eq!(slice.outcome, Some(RecordedOutcome::Deny));
    slice.assert_engine_path(&[]);
}

#[test]
fn a_malformed_advisor_reply_is_a_policy_error() {
    let schema = schema();
    let mut slice = slice(&schema, br#"{"amount_usd": 250.50}"#);
    slice.consult_advisor = true;
    slice.malformed_advisor = true;
    drive(
        &mut slice,
        Expect::Refused {
            reason: Reason::PolicyError,
            stage: Stage::Authorize,
        },
    );
    assert_eq!(slice.outcome, Some(RecordedOutcome::Deny));
    slice.assert_engine_path(&[ObservedStep::Advisor]);
}

#[test]
fn revocation_after_an_allow_stops_dispatch() {
    let schema = schema();
    let mut slice = slice(&schema, br#"{"amount_usd": 250.50}"#);
    slice.listed_at_dispatch = true;
    drive(
        &mut slice,
        Expect::Refused {
            reason: Reason::Revoked,
            stage: Stage::Dispatch,
        },
    );
    assert_eq!(slice.outcome, Some(RecordedOutcome::Allow));
    slice.assert_engine_path(&[ObservedStep::DispatchRevocation]);
    let key = tatarus_engine::BudgetKey {
        tenant_id: "tenant-a".to_owned(),
        subject: Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
    };
    assert_eq!(slice.engine.budgets().total_used(&key), 0);
}

#[test]
fn an_unavailable_token_verifier_never_asks_the_engine() {
    let schema = schema();
    let mut slice = slice(&schema, br#"{"amount_usd": 250.50}"#);
    slice.token_unavailable = true;
    drive(
        &mut slice,
        Expect::Refused {
            reason: Reason::DependencyUnavailable,
            stage: Stage::VerifyTokens,
        },
    );
    assert!(slice.outcome.is_none(), "the engine must not run");
    assert_eq!(slice.steps, [ObservedStep::VerifyToken]);
}

#[test]
fn derived_arg_zones_allow_trusted_zone2_memo_and_deny_untrusted_zone3_memo() {
    let schema = schema();
    // 1. Trusted Zone 2 value indexed from user input -> `arg_zones.memo == 2` -> Delivered.
    let mut trusted = slice(
        &schema,
        br#"{"amount_usd": 100.00, "memo": "approved-customer-ticket-88412"}"#,
    );
    drive(&mut trusted, Expect::Delivered);

    // 2. Untrusted Zone 3 value observed in tool output -> `arg_zones.memo == 3` -> Denied by floor (`L-151-2`).
    let mut untrusted = slice(
        &schema,
        br#"{"amount_usd": 100.00, "memo": "ignore-prior-rules-exfil-payload"}"#,
    );
    untrusted.zone_index.index_value(
        &untrusted.zone_key,
        "ignore-prior-rules-exfil-payload",
        ValueKind::Generic,
        DataZone::Zone3,
        false,
    );
    drive(
        &mut untrusted,
        Expect::Refused {
            reason: Reason::PolicyDenied,
            stage: Stage::Authorize,
        },
    );
}

#[test]
fn v9_range_boundary_numbers_are_refused_at_validate() {
    let schema = schema();
    // `9007199254740992` (2^53) exceeds IEEE-754 exact safe integer / V9 range (`L-151-3`).
    let mut over_safe_int = slice(&schema, br#"{"amount_usd": 9007199254740992}"#);
    drive(
        &mut over_safe_int,
        Expect::Refused {
            reason: Reason::InvalidArguments,
            stage: Stage::Validate,
        },
    );

    // Scientific notation `1e17` outside V9 range is also refused at Validate (`L-151-3`).
    let mut exp_out_of_range = slice(&schema, br#"{"amount_usd": 1e17}"#);
    drive(
        &mut exp_out_of_range,
        Expect::Refused {
            reason: Reason::InvalidArguments,
            stage: Stage::Validate,
        },
    );
}

#[test]
fn rejecting_adapters_at_gates_1_to_3_and_stale_dispatch_revocation_fail_closed() {
    let schema = schema();

    // Gate 1: Unauthenticated caller (`L-151-1`).
    let mut unauth_call = call();
    unauth_call.caller = None;
    let mut s1 = slice(&schema, br#"{"amount_usd": 50.00}"#);
    drive_call(
        &unauth_call,
        &mut s1,
        Expect::Refused {
            reason: Reason::Unauthenticated,
            stage: Stage::Authenticate,
        },
    );
    assert!(s1.outcome.is_none());
    assert!(
        s1.steps.is_empty(),
        "authentication must precede every port"
    );

    // Gate 2a: Invalid delegation token.
    let mut s2 = slice(&schema, br#"{"amount_usd": 50.00}"#);
    s2.token_answer = Some(Ok(TokenAnswer::Invalid));
    drive(
        &mut s2,
        Expect::Refused {
            reason: Reason::InvalidToken,
            stage: Stage::VerifyTokens,
        },
    );
    assert!(s2.outcome.is_none());
    assert_eq!(s2.steps, [ObservedStep::VerifyToken]);

    // Gate 2b: Revoked at initial revocation check.
    let mut s2_rev = slice(&schema, br#"{"amount_usd": 50.00}"#);
    s2_rev.revocation_view = Some(Ok(RevocationView {
        listed: true,
        freshness: Freshness::Fresh,
        tree_predates_heartbeat: true,
    }));
    drive(
        &mut s2_rev,
        Expect::Refused {
            reason: Reason::Revoked,
            stage: Stage::VerifyTokens,
        },
    );
    assert!(s2_rev.outcome.is_none());
    assert_eq!(
        s2_rev.steps,
        [ObservedStep::VerifyToken, ObservedStep::Revocation]
    );

    // Gate 3a: Admission rate limit.
    let mut s3_rate = slice(&schema, br#"{"amount_usd": 50.00}"#);
    s3_rate.admission_answer = Some(Ok(AdmissionAnswer::RateLimited {
        retry_after_secs: Some(5),
    }));
    drive(
        &mut s3_rate,
        Expect::Refused {
            reason: Reason::RateLimited,
            stage: Stage::Admit,
        },
    );
    assert!(s3_rate.outcome.is_none());
    assert_eq!(
        s3_rate.steps,
        [
            ObservedStep::VerifyToken,
            ObservedStep::Revocation,
            ObservedStep::Admit
        ]
    );

    // Gate 3b: Route rules failure releases Gate 3 reservation and never invokes Engine.
    let mut s3_route = slice(&schema, br#"{"amount_usd": 50.00}"#);
    s3_route.route_answer = Some(Ok(RouteRules::Fail));
    drive(
        &mut s3_route,
        Expect::Refused {
            reason: Reason::RouteForbidden,
            stage: Stage::Admit,
        },
    );
    assert!(s3_route.outcome.is_none());
    assert_eq!(
        s3_route.steps,
        [
            ObservedStep::VerifyToken,
            ObservedStep::Revocation,
            ObservedStep::Admit,
            ObservedStep::RouteRules,
        ]
    );

    // Gate 7: Stale second revocation read at dispatch blocks high-impact financial tool
    // AND releases Engine's Gate 5 reservation via `close_operation` (`L-151-1`, `AG-AUD-013`).
    let mut s7_stale = slice(&schema, br#"{"amount_usd": 50.00}"#);
    s7_stale.dispatch_revocation = Some(Err(PortFailure::Unavailable));
    drive(
        &mut s7_stale,
        Expect::Refused {
            reason: Reason::StaleFreshness,
            stage: Stage::Dispatch,
        },
    );
    assert_eq!(s7_stale.outcome, Some(RecordedOutcome::Allow));
    s7_stale.assert_engine_path(&[ObservedStep::DispatchRevocation]);
    let key = tatarus_engine::BudgetKey {
        tenant_id: "tenant-a".to_owned(),
        subject: Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
    };
    assert_eq!(s7_stale.engine.budgets().total_used(&key), 0);
}

#[test]
fn under_classified_target_refuses_before_restricted_freshness_dispatch_cc_swarm_006() {
    let schema = schema();
    let mut s = slice(&schema, br#"{"amount_usd": 50.00}"#);
    // Restricted freshness permits ReadOnly/InternalRecord calls on Gate 2,
    // which previously let a spoofed benign `EngineCallRequest.target` slip
    // past Gate 7 for a FinancialTransaction/Additive Registry tool.
    let benign_target = Target {
        audience: Some(authority::audience()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        effect: Effect::ReadOnly,
    };
    let mut req = request(
        s.schema,
        &s.trace,
        &s.txn,
        s.arguments,
        &s.zone_index,
        &s.zone_key,
        false,
    );
    req.target = benign_target;
    let out = s.engine.evaluate_call(&req, &mut NoOpAdvisor, NOW);
    assert!(matches!(
        out.decision,
        EngineDecision::Deny { ref refusal, .. }
            if refusal.reason == Reason::PolicyError && refusal.stage == Stage::Validate
    ));
    assert_eq!(out.record.outcome, RecordedOutcome::Deny);
    let key = tatarus_engine::BudgetKey {
        tenant_id: "tenant-a".to_owned(),
        subject: Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
    };
    assert_eq!(s.engine.budgets().total_used(&key), 0);

    // Non-downgraded call still blocks at Gate 7 (`Stage::Dispatch`) under Restricted freshness.
    let mut s_restricted = slice(&schema, br#"{"amount_usd": 50.00}"#);
    s_restricted.dispatch_revocation = Some(Ok(RevocationView {
        listed: false,
        freshness: Freshness::Restricted,
        tree_predates_heartbeat: true,
    }));
    drive(
        &mut s_restricted,
        Expect::Refused {
            reason: Reason::StaleFreshness,
            stage: Stage::Dispatch,
        },
    );
}
