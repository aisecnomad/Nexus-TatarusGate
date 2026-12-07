//! In-process slice: one `tools/call` through `tatarus-pep` with the real
//! [`DecisionEngine`](tatarus_engine::DecisionEngine) on gates 4 and 5.
//!
//! Token verification and the revocation view are adapter inputs, which is
//! what the enforcement hook requires. This is not a network proxy, a token
//! service, SPIRE, gate 6 inspection, or a measurement of the Phase 2 latency
//! exit gate. See `examples/eight-gate/README.md`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, OperationId, Reason, RouteId, ScopeName, SpiffeId, Stage, Subject, TaintFlags,
    TaintView, TicketId, ToolName, TraceId, TrustDomain, TrustTier, Txn, UnixMillis,
};
use tatarus_engine::{
    AdvisorFailure, DecisionEngine, EngineAllowed, EngineCallRequest, EngineDecision, NoOpAdvisor,
    OutageShare, PolicyAdvisorPort, RecordedOutcome,
};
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

fn schema() -> CompiledSchema {
    let raw = br#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["amount_usd"],
        "properties": { "amount_usd": { "type": "number", "minimum": 0 } }
    }"#;
    let value = tatarus_canon::parse(raw, &tatarus_canon::Limits::DEFAULT).unwrap();
    compile(&value, &SchemaLimits::DEFAULT).unwrap()
}

fn policy_store(schema: &CompiledSchema) -> PolicyStore {
    let cedar_type = to_cedar_type(&policy_type(schema));
    let schema_text = BASE_SCHEMA
        .replace("input: {},", &format!("input: {cedar_type},"))
        .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },");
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
when {{ context.scope.contains("payments:write") }};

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

fn request<'a>(
    schema: &'a CompiledSchema,
    trace: &'a TraceId,
    txn: &'a Txn,
    arguments: &'a [u8],
    consult_advisor: bool,
) -> EngineCallRequest<'a> {
    let mut scope = BTreeSet::new();
    scope.insert(ScopeName::parse("payments:write").unwrap());
    EngineCallRequest {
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
        arg_zones: serde_json::json!({"amount_usd": 2}),
        sub: Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
        scope,
        tree_taint: TaintView::Known(TaintFlags::CLEAN),
        record_in_task_scope: true,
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
    consult_advisor: bool,
    malformed_advisor: bool,
    listed_at_dispatch: bool,
    token_unavailable: bool,
    engine_reservation: Option<Reservation>,
    outcome: Option<RecordedOutcome>,
}

struct FailingAdvisor;

impl PolicyAdvisorPort for FailingAdvisor {
    fn consult(
        &mut self,
        _: &DecisionInput,
    ) -> Result<tatarus_engine::AdvisorVerdict, AdvisorFailure> {
        Err(AdvisorFailure::Malformed)
    }
}

impl Ports<EngineAllowed> for Slice<'_> {
    fn verify_token(&mut self, _: &Call<'_>) -> Port<TokenAnswer> {
        if self.token_unavailable {
            return Err(PortFailure::Unavailable);
        }
        Ok(TokenAnswer::Valid(TokenFacts::new(
            self.txn.clone(),
            Subject::parse("usr_0000000000000001").unwrap(),
        )))
    }

    fn revocation(&mut self, _: &Call<'_>, _: Option<&TokenFacts>) -> Port<RevocationView> {
        Ok(RevocationView {
            listed: false,
            freshness: Freshness::Fresh,
            tree_predates_heartbeat: true,
        })
    }

    fn admit(&mut self, _: &Call<'_>, _: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        Ok(AdmissionAnswer::Admitted(GATE3))
    }

    fn route_rules(&mut self, _: &Call<'_>) -> Port<RouteRules> {
        Ok(RouteRules::Pass)
    }

    fn engine(
        &mut self,
        _: &Call<'_>,
        admitted: &tatarus_pep::Admitted<'_>,
    ) -> Port<EngineReply<EngineAllowed>> {
        let tag = EchoedTag::from_wire(admitted.tag().wire());
        let malformed = self.malformed_advisor;
        let (outcome, reservation, reply) = {
            let request = request(
                self.schema,
                &self.trace,
                &self.txn,
                self.arguments,
                self.consult_advisor,
            );
            let output = if malformed {
                self.engine
                    .evaluate_call(&request, &mut FailingAdvisor, NOW)
            } else {
                self.engine.evaluate_call(&request, &mut NoOpAdvisor, NOW)
            };
            let reservation = match &output.decision {
                EngineDecision::Allow(allowed) => Some(allowed.reservation),
                EngineDecision::Deny { .. }
                | EngineDecision::Hold { .. }
                | EngineDecision::BudgetDenied { .. }
                | EngineDecision::Outage { .. } => None,
            };
            let outcome = output.record.outcome;
            (outcome, reservation, output.into_pep_reply(tag))
        };
        self.outcome = Some(outcome);
        self.engine_reservation = reservation;
        Ok(reply)
    }

    fn revocation_at_dispatch(
        &mut self,
        _: &Call<'_>,
        _: Option<&TokenFacts>,
        _: &OperationId,
        _: &Target,
    ) -> Port<RevocationView> {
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
    let call = call();
    match decide(&call, slice) {
        Verdict::Forward(forward) => {
            let Expect::Delivered = expect else {
                panic!("forwarded, expected a refusal or a pause");
            };
            let (allowed, dispatched) = forward.dispatch();
            assert!(allowed.permit.covers(&allowed.decision_input));
            assert_eq!(slice.outcome, Some(RecordedOutcome::Allow));
            assert!(slice.engine.settle_call(allowed.reservation, 90));
            let answered = dispatched.answered();
            let reply = ResponseReply {
                tag: EchoedTag::from_wire(answered.tag().wire()),
                operation: answered.operation().clone(),
                answer: ResponseAnswer::Release("refund accepted"),
            };
            match answered.record(Ok(reply)) {
                Completion::Deliver(delivery) => {
                    assert_eq!(delivery.into_response(), "refund accepted");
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
            assert_eq!(paused.refusal().reason, Reason::ApprovalRequired);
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
            if let Some(reservation) = slice.engine_reservation {
                assert!(
                    slice.engine.release_rejected_call(reservation),
                    "engine reservation leaked after a post-allow refusal"
                );
            }
            let owed = refused.take_debt().is_some();
            assert_eq!(owed, stage != Stage::VerifyTokens);
        }
    }
}

fn slice<'a>(schema: &'a CompiledSchema, arguments: &'a [u8]) -> Slice<'a> {
    Slice {
        engine: DecisionEngine::new(
            policy_store(schema),
            tatarus_engine::BudgetLedger::default(),
        ),
        schema,
        trace: TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
        txn: Txn::parse("del-00000000-0000-4000-8000-000000000010").unwrap(),
        arguments,
        consult_advisor: false,
        malformed_advisor: false,
        listed_at_dispatch: false,
        token_unavailable: false,
        engine_reservation: None,
        outcome: None,
    }
}

#[test]
fn a_small_refund_is_forwarded_and_the_response_is_released() {
    let schema = schema();
    let mut slice = slice(&schema, br#"{"amount_usd": 250.50}"#);
    drive(&mut slice, Expect::Delivered);
}

#[test]
fn a_large_refund_pauses_for_approval() {
    let schema = schema();
    let mut slice = slice(&schema, br#"{"amount_usd": 2500.00}"#);
    drive(&mut slice, Expect::Paused);
}

#[test]
fn the_platform_floor_denies_above_the_ceiling() {
    let schema = schema();
    let mut slice = slice(&schema, br#"{"amount_usd": 20000.00}"#);
    drive(
        &mut slice,
        Expect::Refused {
            reason: Reason::PolicyDenied,
            stage: Stage::Authorize,
        },
    );
    assert_eq!(slice.outcome, Some(RecordedOutcome::Deny));
}

#[test]
fn arguments_that_are_not_json_are_denied_before_policy() {
    let schema = schema();
    let mut slice = slice(&schema, br"not-json");
    drive(
        &mut slice,
        Expect::Refused {
            reason: Reason::InvalidArguments,
            stage: Stage::Validate,
        },
    );
    assert_eq!(slice.outcome, Some(RecordedOutcome::Deny));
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
}
