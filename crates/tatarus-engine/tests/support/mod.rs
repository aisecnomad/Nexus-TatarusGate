//! Shared fixture for the engine integration tests: a refund tool whose Cedar
//! policy permits small refunds and holds large ones for a finance group.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

pub(crate) mod authority;

use std::collections::BTreeSet;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use serde_json::json;
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, OperationId, ScopeName, SpiffeId, Subject, TaintFlags, TaintView, TicketId,
    ToolName, TraceId, TrustDomain, TrustTier, Txn,
};
use tatarus_engine::{
    AdvisorFailure, AdvisorVerdict, EngineCallRequest, OutageShare, PolicyAdvisorPort,
};
use tatarus_pep::{Target, TargetKind};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleOwner, BundleSource, BundleVersion, DecisionInput,
    PlatformFloor, PolicyAction, PolicySchema, PolicyStore, Principal, TeamPolicy, Tool,
    VerifiedApprovals, compile_rules,
};
use tatarus_schema::{CompiledSchema, Limits as SchemaLimits, compile, policy_type, to_cedar_type};

/// Longer than any scheduler needs. Only a failing test waits this long.
pub(crate) const PATIENCE: Duration = Duration::from_secs(10);

/// Has no objection once `expected` calls are being judged at the same time.
/// Times out, which refuses the call, when they are asked about one by one.
pub(crate) struct Meeting {
    present: Mutex<usize>,
    arrived: Condvar,
    expected: usize,
}

impl Meeting {
    pub(crate) fn of(expected: usize) -> Self {
        Self {
            present: Mutex::new(0),
            arrived: Condvar::new(),
            expected,
        }
    }
}

impl PolicyAdvisorPort for &Meeting {
    fn consult(&mut self, _: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
        let mut present = self.present.lock().unwrap();
        *present = present.saturating_add(1);
        self.arrived.notify_all();
        let (_present, wait) = self
            .arrived
            .wait_timeout_while(present, PATIENCE, |present| *present < self.expected)
            .unwrap();
        if wait.timed_out() {
            return Err(AdvisorFailure::Timeout);
        }
        Ok(AdvisorVerdict::NoObjection)
    }
}

pub(crate) fn refund_schema() -> CompiledSchema {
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

pub(crate) fn build_policy_store(schema: &CompiledSchema) -> PolicyStore {
    let ptype = policy_type(schema);
    let cedar_type = to_cedar_type(&ptype);
    let schema_text = BASE_SCHEMA
        .replace("input: {},", &format!("input: {cedar_type},"))
        .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },");
    let pschema = PolicySchema::parse(&schema_text).unwrap();
    let ns = Namespace::parse("payments").unwrap();

    // Platform floor forbids any refund over 10,000 USD unconditionally (`RMP-048`).
    let floor_text = r#"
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
"#;
    let floor = PlatformFloor::load(&BundleSource {
        policies: floor_text,
        version: BundleVersion(1),
        schema: &pschema,
        annotation_semantics: ANNOTATION_SEMANTICS,
    })
    .unwrap();

    // Team policy combines Cedar rules AND JSON rules compiled by `compile_rules` (`RMP-048`).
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
            schema: &pschema,
            annotation_semantics: ANNOTATION_SEMANTICS,
        },
    )
    .unwrap();

    let td = TrustDomain::parse("corp.example").unwrap();
    PolicyStore::new(td, floor, [team_policy]).unwrap()
}

pub(crate) fn single_class(class: ActionClass) -> ActionClasses {
    ActionClasses::from_recorded(Some(&[class]))
}

pub(crate) fn make_request<'a>(
    schema: &'a CompiledSchema,
    trace: &'a TraceId,
    txn: &'a Txn,
    sub: &str,
    tenant: &'a str,
    raw_args: &'a [u8],
    classes: ActionClasses,
    effect: Effect,
    consult_advisor: bool,
) -> EngineCallRequest<'a> {
    let mut scope = BTreeSet::new();
    scope.insert(ScopeName::parse("payments:write").unwrap());
    let (grant, registry) = authority::fixture(txn, sub, &classes, effect);
    EngineCallRequest {
        registry,
        route: None,
        request_payload: raw_args,
        task_grant: Some(grant),
        tenant_id: tenant,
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
            classes: classes.clone(),
            effect,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        },
        schema,
        raw_arguments_json: raw_args,
        arg_zones: json!({"amount_usd": 1}),
        sub: Subject::parse(sub).unwrap(),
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
        target: Target {
            audience: Some(authority::audience()),
            kind: TargetKind::Tool,
            classes,
            effect,
        },
        hold_ticket_id: Some(TicketId::parse("apr-00000000-0000-4000-8000-000000000001").unwrap()),
    }
}
