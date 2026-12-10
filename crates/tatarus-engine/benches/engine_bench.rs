#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments,
    clippy::indexing_slicing
)]

//! Criterion benchmarks for `DecisionEngine::evaluate_call`.
//!
//! Target: p99 at most 600 µs on the allow-minimal path (ADR 0028).

use std::collections::BTreeSet;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use serde_json::json;
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, OperationId, ScopeName, SpiffeId, Subject, TaintFlags, TaintView, TicketId,
    ToolName, TraceId, TrustDomain, TrustTier, Txn,
};
use tatarus_engine::{
    BudgetLedger, BudgetPolicy, DecisionEngine, EngineCallRequest, NoOpAdvisor, OutageShare,
};
use tatarus_pep::{Target, TargetKind};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleOwner, BundleSource, BundleVersion, PlatformFloor,
    PolicyAction, PolicySchema, PolicyStore, Principal, TeamPolicy, Tool, VerifiedApprovals,
    compile_rules,
};
use tatarus_schema::{CompiledSchema, Limits as SchemaLimits, compile, policy_type, to_cedar_type};

// ---------------------------------------------------------------------------
// Fixture construction (mirrors tests/support/mod.rs)
// ---------------------------------------------------------------------------

fn refund_schema() -> CompiledSchema {
    let raw = br#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["amount_usd"],
        "properties": {
            "amount_usd": { "type": "number", "minimum": 0 }
        }
    }"#;
    let val = tatarus_canon::parse(raw, &tatarus_canon::Limits::DEFAULT).unwrap();
    compile(&val, &SchemaLimits::DEFAULT).unwrap()
}

fn rich_policy_schema(compiled: &CompiledSchema) -> PolicySchema {
    let ptype = policy_type(compiled);
    let cedar_type = to_cedar_type(&ptype);
    let schema_text = BASE_SCHEMA
        .replace("input: {},", &format!("input: {cedar_type},"))
        .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },");
    PolicySchema::parse(&schema_text).unwrap()
}

fn build_store_allow_only(pschema: &PolicySchema) -> PolicyStore {
    let ns = Namespace::parse("payments").unwrap();
    let floor = PlatformFloor::load(&BundleSource {
        policies: "",
        version: BundleVersion(1),
        schema: pschema,
        annotation_semantics: ANNOTATION_SEMANTICS,
    })
    .unwrap();

    let team_cedar = r#"
@id("payments.team-permit-refund")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.scope.contains("payments:write")
};
"#;
    let team_policy = TeamPolicy::load(
        ns,
        &BundleSource {
            policies: team_cedar,
            version: BundleVersion(1),
            schema: pschema,
            annotation_semantics: ANNOTATION_SEMANTICS,
        },
    )
    .unwrap();

    let td = TrustDomain::parse("corp.example").unwrap();
    PolicyStore::new(td, floor, [team_policy]).unwrap()
}

fn build_store_realistic(pschema: &PolicySchema) -> PolicyStore {
    let ns = Namespace::parse("payments").unwrap();

    let floor_text = r#"
@id("floor-max-refund")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.classes.contains("financial_transaction") &&
    context.input.amount_usd.greaterThan(decimal("10000.0000"))
};
"#;
    let floor = PlatformFloor::load(&BundleSource {
        policies: floor_text,
        version: BundleVersion(1),
        schema: pschema,
        annotation_semantics: ANNOTATION_SEMANTICS,
    })
    .unwrap();

    let json_rules_text = r#"[
        {
            "id": "team-json-hold-large",
            "action_class": "financial_transaction",
            "match": { "tool": "issue_refund" },
            "when": { "arguments.amount_usd": { "gt": 1000 } },
            "effect": "require_approval",
            "approvers": { "group": "finance-leads", "rota": "finance-oncall" }
        }
    ]"#;
    let compiled_json_cedar =
        compile_rules(&BundleOwner::Team(ns.clone()), json_rules_text).unwrap();

    let team_cedar = format!(
        r#"
@id("payments.team-permit-refund")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {{
    context.scope.contains("payments:write")
}};

{compiled_json_cedar}
"#
    );
    let team_policy = TeamPolicy::load(
        ns,
        &BundleSource {
            policies: &team_cedar,
            version: BundleVersion(1),
            schema: pschema,
            annotation_semantics: ANNOTATION_SEMANTICS,
        },
    )
    .unwrap();

    let td = TrustDomain::parse("corp.example").unwrap();
    PolicyStore::new(td, floor, [team_policy]).unwrap()
}

fn single_class(class: ActionClass) -> ActionClasses {
    ActionClasses::from_recorded(Some(&[class]))
}

fn make_request<'a>(
    schema: &'a CompiledSchema,
    trace: &'a TraceId,
    txn: &'a Txn,
    raw_args: &'a [u8],
    classes: ActionClasses,
    effect: Effect,
    amount_zone: i64,
) -> EngineCallRequest<'a> {
    let mut scope = BTreeSet::new();
    scope.insert(ScopeName::parse("payments:write").unwrap());
    EngineCallRequest {
        tenant_id: "bench-tenant",
        trace_id: trace,
        txn,
        principal: Principal {
            id: SpiffeId::parse("spiffe://corp.example/ns/payments/sa/billing-agent").unwrap(),
            entry: BackendName::parse("billing-agent").unwrap(),
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsCall,
        tool: Tool {
            namespace: Namespace::parse("payments").unwrap(),
            backend: BackendName::parse("stripe-mcp").unwrap(),
            name: ToolName::parse("issue_refund").unwrap(),
            classes,
            effect,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        },
        schema,
        raw_arguments_json: raw_args,
        arg_zones: json!({"amount_usd": amount_zone}),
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
        consult_advisor: false,
        operation_id: OperationId::parse("op-00000000-0000-4000-8000-000000000001").unwrap(),
        target: Target {
            kind: TargetKind::Tool,
            classes: single_class(ActionClass::FinancialTransaction),
            effect: Effect::Destructive,
        },
        hold_ticket_id: Some(TicketId::parse("apr-00000000-0000-4000-8000-000000000001").unwrap()),
    }
}

// ---------------------------------------------------------------------------
// Benchmarks
// ---------------------------------------------------------------------------

fn bench_evaluate_allow_minimal(c: &mut Criterion) {
    let compiled = refund_schema();
    let pschema = rich_policy_schema(&compiled);
    let trace = TraceId::parse("0123456789abcdef0123456789abcde1").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap();
    let raw_args: &[u8] = br#"{"amount_usd":49.99}"#;
    let classes = single_class(ActionClass::FinancialTransaction);
    let now = tatarus_core::UnixMillis::from_secs(1_700_000_000);

    c.bench_function("evaluate_allow_minimal", |b| {
        b.iter_batched(
            || DecisionEngine::new(build_store_allow_only(&pschema), BudgetLedger::default()),
            |mut engine| {
                let mut advisor = NoOpAdvisor;
                let req = make_request(
                    &compiled,
                    &trace,
                    &txn,
                    raw_args,
                    classes.clone(),
                    Effect::ReadOnly,
                    1,
                );
                engine.evaluate_call(&req, &mut advisor, now)
            },
            BatchSize::SmallInput,
        );
    });
}

fn bench_evaluate_allow_realistic(c: &mut Criterion) {
    let compiled = refund_schema();
    let pschema = rich_policy_schema(&compiled);
    let trace = TraceId::parse("0123456789abcdef0123456789abcde2").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000002").unwrap();
    let raw_args: &[u8] = br#"{"amount_usd":49.99}"#;
    let classes = single_class(ActionClass::FinancialTransaction);
    let now = tatarus_core::UnixMillis::from_secs(1_700_000_000);

    c.bench_function("evaluate_allow_realistic", |b| {
        b.iter_batched(
            || DecisionEngine::new(build_store_realistic(&pschema), BudgetLedger::default()),
            |mut engine| {
                let mut advisor = NoOpAdvisor;
                let req = make_request(
                    &compiled,
                    &trace,
                    &txn,
                    raw_args,
                    classes.clone(),
                    Effect::Destructive,
                    1,
                );
                engine.evaluate_call(&req, &mut advisor, now)
            },
            BatchSize::SmallInput,
        );
    });
}

fn bench_evaluate_deny_floor(c: &mut Criterion) {
    let compiled = refund_schema();
    let pschema = rich_policy_schema(&compiled);
    let trace = TraceId::parse("0123456789abcdef0123456789abcde3").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000003").unwrap();
    let raw_args: &[u8] = br#"{"amount_usd":99999.99}"#;
    let classes = single_class(ActionClass::FinancialTransaction);
    let now = tatarus_core::UnixMillis::from_secs(1_700_000_000);

    c.bench_function("evaluate_deny_floor", |b| {
        b.iter_batched(
            || DecisionEngine::new(build_store_realistic(&pschema), BudgetLedger::default()),
            |mut engine| {
                let mut advisor = NoOpAdvisor;
                let req = make_request(
                    &compiled,
                    &trace,
                    &txn,
                    raw_args,
                    classes.clone(),
                    Effect::Destructive,
                    1,
                );
                engine.evaluate_call(&req, &mut advisor, now)
            },
            BatchSize::SmallInput,
        );
    });
}

fn bench_evaluate_hold_approval(c: &mut Criterion) {
    let compiled = refund_schema();
    let pschema = rich_policy_schema(&compiled);
    let trace = TraceId::parse("0123456789abcdef0123456789abcde4").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000004").unwrap();
    let raw_args: &[u8] = br#"{"amount_usd":5000.00}"#;
    let classes = single_class(ActionClass::FinancialTransaction);
    let now = tatarus_core::UnixMillis::from_secs(1_700_000_000);

    c.bench_function("evaluate_hold_approval", |b| {
        b.iter_batched(
            || DecisionEngine::new(build_store_realistic(&pschema), BudgetLedger::default()),
            |mut engine| {
                let mut advisor = NoOpAdvisor;
                let req = make_request(
                    &compiled,
                    &trace,
                    &txn,
                    raw_args,
                    classes.clone(),
                    Effect::Destructive,
                    1,
                );
                engine.evaluate_call(&req, &mut advisor, now)
            },
            BatchSize::SmallInput,
        );
    });
}

fn bench_evaluate_budget_deny(c: &mut Criterion) {
    let compiled = refund_schema();
    let pschema = rich_policy_schema(&compiled);
    let trace = TraceId::parse("0123456789abcdef0123456789abcde5").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000005").unwrap();
    let raw_args: &[u8] = br#"{"amount_usd":49.99}"#;
    let classes = single_class(ActionClass::FinancialTransaction);
    let now = tatarus_core::UnixMillis::from_secs(1_700_000_000);
    let exhausted_policy = BudgetPolicy {
        unit_cap: 1,
        txn_call_cap: 200,
        window_secs: 60,
    };

    c.bench_function("evaluate_budget_deny", |b| {
        b.iter_batched(
            || {
                let mut engine = DecisionEngine::new(
                    build_store_allow_only(&pschema),
                    BudgetLedger::new(exhausted_policy),
                );
                // Exhaust the budget with one call.
                let mut advisor = NoOpAdvisor;
                let req = make_request(
                    &compiled,
                    &trace,
                    &txn,
                    raw_args,
                    classes.clone(),
                    Effect::ReadOnly,
                    1,
                );
                let _ = engine.evaluate_call(&req, &mut advisor, now);
                engine
            },
            |mut engine| {
                let mut advisor = NoOpAdvisor;
                let req = make_request(
                    &compiled,
                    &trace,
                    &txn,
                    raw_args,
                    classes.clone(),
                    Effect::ReadOnly,
                    1,
                );
                engine.evaluate_call(&req, &mut advisor, now)
            },
            BatchSize::SmallInput,
        );
    });
}

criterion_group!(
    benches,
    bench_evaluate_allow_minimal,
    bench_evaluate_allow_realistic,
    bench_evaluate_deny_floor,
    bench_evaluate_hold_approval,
    bench_evaluate_budget_deny,
);
criterion_main!(benches);
