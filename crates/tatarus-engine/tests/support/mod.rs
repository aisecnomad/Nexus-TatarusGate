//! Shared fixture for the engine integration tests: a refund tool whose Cedar
//! policy permits small refunds and holds large ones for a finance group.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock, PoisonError};

use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, DataZone, Effect, EnforcementMode,
    KeyCustody, Namespace, OperationId, ScopeName, SpiffeId, Subject, TaintFlags, TaintView,
    TicketId, ToolName, TraceId, TrustDomain, TrustTier, Txn,
};
use tatarus_crypto::{HmacKey, Secret};
use tatarus_engine::{EngineCallRequest, OutageShare, ProvenanceRules};
use tatarus_inspection::{ArgZoneIndex, ValueKind, WorkloadIsolation};
use tatarus_pep::{Target, TargetKind};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleOwner, BundleSource, BundleVersion, PlatformFloor,
    PolicyAction, PolicySchema, PolicyStore, Principal, TeamPolicy, Tool, VerifiedApprovals,
    compile_rules,
};
use tatarus_schema::{CompiledSchema, Limits as SchemaLimits, compile, policy_type, to_cedar_type};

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

/// The value every zone fixture has seen as trusted Zone 2 user input.
pub(crate) const TRUSTED_MEMO: &str = "approved-customer-ticket-88412";

/// The value a zone fixture can be told it saw as untrusted Zone 3 tool output.
pub(crate) const UNTRUSTED_MEMO: &str = "ignore-prior-rules-exfil-payload";

/// A test-only zone key: 32 fixed bytes.
pub(crate) fn zone_key() -> HmacKey {
    HmacKey::from_secret(&Secret::new(&[0x42; 32]))
}

/// An ephemeral-workload zone index for `txn`, keyed with `key`, that has seen
/// [`TRUSTED_MEMO`] as Zone 2 and, when `with_untrusted` is set,
/// [`UNTRUSTED_MEMO`] as Zone 3. With no Zone 3 sighting the index gives an
/// unmatched value Zone 2; with one, it gives Zone 3.
pub(crate) fn zone_index(key: &HmacKey, txn: &Txn, with_untrusted: bool) -> ArgZoneIndex {
    let mut index = ArgZoneIndex::new(WorkloadIsolation::Ephemeral, 64, txn.clone(), key);
    index.index_value(
        key,
        TRUSTED_MEMO,
        ValueKind::Generic,
        DataZone::Zone2,
        false,
    );
    if with_untrusted {
        index.index_value(
            key,
            UNTRUSTED_MEMO,
            ValueKind::Generic,
            DataZone::Zone3,
            false,
        );
    }
    index
}

/// The zone index of `txn` and its key, which [`make_request`] borrows for
/// `'static`, so that a request can be built from borrowed schema, trace and
/// txn alone. An index is bound to its tree, so there is one per txn, made on
/// first use and kept for the rest of the test run. Tests that need a
/// different index build one with [`zone_index`] and set
/// `EngineCallRequest::zone_index` / `zone_key` on the returned request.
pub(crate) fn default_zones(txn: &Txn) -> &'static (ArgZoneIndex, HmacKey) {
    type Zones = &'static (ArgZoneIndex, HmacKey);
    static ZONES: OnceLock<Mutex<BTreeMap<Txn, Zones>>> = OnceLock::new();
    let mut zones = ZONES
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    zones.entry(txn.clone()).or_insert_with(|| {
        let key = zone_key();
        let index = zone_index(&key, txn, false);
        Box::leak(Box::new((index, key)))
    })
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
    EngineCallRequest {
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
        zone_index: &default_zones(txn).0,
        zone_key: &default_zones(txn).1,
        narrowed_arg_zones: None,
        provenance: ProvenanceRules::default(),
        sub: Subject::parse(sub).unwrap(),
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
        target: Target {
            kind: TargetKind::Tool,
            classes,
            effect,
        },
        hold_ticket_id: Some(TicketId::parse("apr-00000000-0000-4000-8000-000000000001").unwrap()),
    }
}
