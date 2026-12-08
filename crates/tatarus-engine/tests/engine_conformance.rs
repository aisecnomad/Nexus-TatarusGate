//! Phase 2 Local Decision Engine conformance and adversarial security tests
//! (`RMP-048`, `RMP-050`, `RMP-053`, `RMP-062`, `LIFE-147`, `LIFE-199`,
//! `MED-166`, `MED-167`, `DEP-031`, `DEP-154`, `DEP-246`, `KEY-101`,
//! `KEY-102`, `KEY-106`, `KEY-114`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use serde_json::json;
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, OperationId, Reason, RuleId, ScopeName, SpiffeId, Subject, TaintFlags, TaintView,
    TicketId, ToolName, TraceId, TrustDomain, TrustTier, Txn, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_engine::{
    AdvisorFailure, AdvisorVerdict, BudgetDenyReason, BudgetKey, BudgetLedger, BudgetPolicy,
    BudgetStateError, DEFAULT_TXN_CALL_CAP, DecisionEngine, EngineCallRequest, EngineDecision,
    NoOpAdvisor, OutageShare, PolicyAdvisorPort, RecordedOutcome, StreamBudgetVerdict,
    sign_consume_event, sign_window_reset_event,
};
use tatarus_pep::{Target, TargetKind};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleOwner, BundleSource, BundleVersion, DecisionInput,
    PlatformFloor, PolicyAction, PolicySchema, PolicyStore, Principal, TeamPolicy, Tool,
    VerifiedApprovals, compile_rules,
};
use tatarus_schema::{CompiledSchema, Limits as SchemaLimits, compile, policy_type, to_cedar_type};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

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

fn build_policy_store(schema: &CompiledSchema) -> PolicyStore {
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

fn single_class(class: ActionClass) -> ActionClasses {
    ActionClasses::from_recorded(Some(&[class]))
}

#[allow(clippy::too_many_arguments)]
fn make_request<'a>(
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
        arg_zones: json!({"amount_usd": 1}),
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

struct ScriptedAdvisor {
    next: Result<AdvisorVerdict, AdvisorFailure>,
}

impl PolicyAdvisorPort for ScriptedAdvisor {
    fn consult(&mut self, _input: &DecisionInput) -> Result<AdvisorVerdict, AdvisorFailure> {
        self.next.clone()
    }
}

#[test]
fn engine_enforces_floor_cedar_and_json_rules_typed_values_advisor_and_errors_deny() {
    let schema = refund_schema();
    let store = build_policy_store(&schema);
    let mut engine = DecisionEngine::new(store, BudgetLedger::default());
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000010").unwrap();
    let mut noop = NoOpAdvisor;

    // 1. Valid small refund (250.50) -> Allow with unforgeable Permit covering exact input (`RMP-048`).
    let req_ok = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 250.50}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    let out = engine.evaluate_call(&req_ok, &mut noop, T0);
    assert_eq!(out.record.outcome, RecordedOutcome::Allow);
    assert!(
        out.record
            .action_classes
            .contains(ActionClass::FinancialTransaction)
    );
    match out.decision {
        EngineDecision::Allow(allowed) => {
            assert!(allowed.permit.covers(&allowed.decision_input));
            assert!(engine.settle_call(allowed.reservation, 90));
        }
        EngineDecision::Deny { .. }
        | EngineDecision::Hold { .. }
        | EngineDecision::BudgetDenied { .. }
        | EngineDecision::Outage { .. } => panic!("expected Allow"),
    }

    // 2. JSON-compiled team rule (> 1000.00) -> RequireApproval Hold (`RMP-048`).
    let req_hold = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 2500.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    let out_hold = engine.evaluate_call(&req_hold, &mut noop, T0);
    assert_eq!(out_hold.record.outcome, RecordedOutcome::Hold);
    assert!(matches!(out_hold.decision, EngineDecision::Hold { .. }));

    // 3. Platform floor (> 10,000.00) overrides team permit -> Deny (`RMP-048`).
    let req_floor = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 25000.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    let out_floor = engine.evaluate_call(&req_floor, &mut noop, T0);
    assert_eq!(out_floor.record.outcome, RecordedOutcome::Deny);
    assert!(matches!(out_floor.decision, EngineDecision::Deny { .. }));

    // 4. Wrong argument type (string instead of number) rejected at Gate 4 (`RMP-048`).
    let req_bad_type = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": "not-a-number"}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    let out_bad = engine.evaluate_call(&req_bad_type, &mut noop, T0);
    assert_eq!(out_bad.record.outcome, RecordedOutcome::Deny);
    assert!(matches!(
        out_bad.decision,
        EngineDecision::Deny { ref refusal, .. } if refusal.reason == Reason::InvalidArguments
    ));

    // 5. Foreign trust domain -> evaluation error denies (`RMP-048`).
    let mut req_foreign = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 10.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_foreign.principal.id =
        SpiffeId::parse("spiffe://evil.example/ns/payments/sa/attacker").unwrap();
    let out_foreign = engine.evaluate_call(&req_foreign, &mut noop, T0);
    assert_eq!(out_foreign.record.outcome, RecordedOutcome::Deny);

    // 6. Restrict-only OPA advisor narrows an allowed call to Deny (`RMP-048`).
    let req_adv = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        true,
    );
    let mut deny_adv = ScriptedAdvisor {
        next: Ok(AdvisorVerdict::RestrictDeny {
            rule_id: RuleId::parse("opa::sanctions-deny").unwrap(),
        }),
    };
    let out_adv_deny = engine.evaluate_call(&req_adv, &mut deny_adv, T0);
    assert_eq!(out_adv_deny.record.outcome, RecordedOutcome::Deny);

    // 7. Advisor outage fails closed (`Outage`, 503 + Retry-After).
    let mut fail_adv = ScriptedAdvisor {
        next: Err(AdvisorFailure::Timeout),
    };
    let out_adv_outage = engine.evaluate_call(&req_adv, &mut fail_adv, T0);
    assert_eq!(out_adv_outage.record.outcome, RecordedOutcome::Outage);
}

#[test]
fn decision_record_captures_every_high_impact_action_class() {
    let schema = refund_schema();
    let store = build_policy_store(&schema);
    let mut engine = DecisionEngine::new(store, BudgetLedger::default());
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000011").unwrap();
    let mut noop = NoOpAdvisor;

    for class in ActionClass::HIGH_IMPACT {
        let req = make_request(
            &schema,
            &trace,
            &txn,
            "usr_0000000000000003",
            "tenant-a",
            br#"{"amount_usd": 10.00}"#,
            single_class(class),
            Effect::Additive,
            false,
        );
        let out = engine.evaluate_call(&req, &mut noop, T0);
        assert!(
            out.record.action_classes.contains(class),
            "receipt must record {class:?}"
        );
    }
}

#[test]
fn identity_keyed_budgets_isolate_identities_and_tenants_settle_cut_streams_and_split_on_valkey_outage()
 {
    let mut ledger = BudgetLedger::new(BudgetPolicy {
        unit_cap: 1_000,
        txn_call_cap: DEFAULT_TXN_CALL_CAP,
        window_secs: 60,
    });
    let alice = BudgetKey {
        tenant_id: "tenant-a".to_owned(),
        subject: Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
    };
    let bob = BudgetKey {
        tenant_id: "tenant-a".to_owned(),
        subject: Subject::parse("usr_0000000000000002").unwrap(),
        pod: None,
    };
    let alice_tenant_b = BudgetKey {
        tenant_id: "tenant-b".to_owned(),
        subject: Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
    };
    let txn_a = Txn::parse("del-00000000-0000-4000-8000-000000000020").unwrap();
    let txn_b = Txn::parse("del-00000000-0000-4000-8000-000000000021").unwrap();

    // 1. Exhaust Alice's budget in tenant-a (`RMP-053`).
    let r1 = ledger
        .reserve(&alice, &txn_a, 1_000, OutageShare::CONNECTED, T0)
        .unwrap();
    assert!(ledger.settle(r1, 1_000));

    // Alice's next call is refused with HTTP 429 + Retry-After (`LIFE-199`).
    let err = ledger
        .reserve(&alice, &txn_a, 1, OutageShare::CONNECTED, T0)
        .unwrap_err();
    assert_eq!(err.http_status(), 429);
    assert!(err.retry_after_secs() >= 1);
    assert!(matches!(
        err,
        BudgetDenyReason::IdentityBudgetExhausted { .. }
    ));

    // Bob on the same route and tenant STILL succeeds (`RMP-053`)!
    let r_bob = ledger
        .reserve(&bob, &txn_b, 500, OutageShare::CONNECTED, T0)
        .unwrap();
    // Alice in tenant-b ALSO succeeds (`DEP-031`)!
    let r_tb = ledger
        .reserve(&alice_tenant_b, &txn_b, 500, OutageShare::CONNECTED, T0)
        .unwrap();

    // 2. Rejected call releases reservation (`LIFE-147`) and double release is idempotent.
    assert!(ledger.release(r_tb));
    assert!(!ledger.release(r_tb));
    assert_eq!(ledger.total_used(&alice_tenant_b), 0);

    // 3. Streaming budget cut (`MED-166`) + Gate 8 exact settlement (`MED-167`).
    assert_eq!(
        ledger.check_stream_usage(r_bob, 900, OutageShare::CONNECTED),
        StreamBudgetVerdict::Continue
    );
    assert!(matches!(
        ledger.check_stream_usage(r_bob, 1_001, OutageShare::CONNECTED),
        StreamBudgetVerdict::Cut { .. }
    ));
    assert!(ledger.settle(r_bob, 320));
    assert_eq!(ledger.total_used(&bob), 320);

    // 4. Valkey outage splits global cap across N nodes so sum <= global_cap (`DEP-154`).
    let outage = OutageShare {
        valkey_down: true,
        cluster_nodes: 4,
    };
    assert_eq!(outage.effective_cap(1_000), 250);
    let r_out = ledger
        .reserve(&alice_tenant_b, &txn_b, 250, outage, T0)
        .unwrap();
    assert!(
        ledger
            .reserve(&alice_tenant_b, &txn_b, 1, outage, T0)
            .is_err()
    );
    assert!(ledger.release(r_out));

    // 5. Default 200-call cap per delegation tree (`DEP-246`).
    let txn_loop = Txn::parse("del-00000000-0000-4000-8000-000000000099").unwrap();
    for _ in 0..DEFAULT_TXN_CALL_CAP {
        let r = ledger
            .reserve(&alice_tenant_b, &txn_loop, 0, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.settle(r, 0));
    }
    assert!(matches!(
        ledger.reserve(&alice_tenant_b, &txn_loop, 0, OutageShare::CONNECTED, T0),
        Err(BudgetDenyReason::TxnCallCapExhausted { .. })
    ));
}

#[test]
fn asymmetric_state_authority_prevents_compromised_node_from_resetting_budget() {
    let authority = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let node_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

    let mut ledger = BudgetLedger::default();
    ledger.set_authority_key(authority.public_key().clone());
    ledger.enroll_node(node_a.public_key().clone());

    let key = BudgetKey {
        tenant_id: "tenant-a".to_owned(),
        subject: Subject::parse("usr_0000000000000004").unwrap(),
        pod: None,
    };

    // 1. Enrolled node CAN sign restrictive budget consumption (`KEY-101`).
    let consume_evt = sign_consume_event(&node_a, key.clone(), 4_500, T0).unwrap();
    ledger.apply_signed_consume(&consume_evt).unwrap();
    assert_eq!(ledger.total_used(&key), 4_500);

    // 2. Compromised enrolled node CANNOT sign a permissive budget window reset (`KEY-102`, `KEY-106`).
    let forged_reset = sign_window_reset_event(&node_a, key.clone(), T0).unwrap();
    assert_eq!(
        ledger.apply_signed_window_reset(&forged_reset),
        Err(BudgetStateError::PermissiveRequiresAuthority)
    );
    assert_eq!(ledger.total_used(&key), 4_500);

    // 3. Revoking compromised node rejects future events from it while KEEPING its prior consumption (`KEY-114`).
    ledger.revoke_node(&node_a.key_id());
    assert_eq!(ledger.total_used(&key), 4_500);
    let post_revoke_consume = sign_consume_event(&node_a, key.clone(), 100, T0).unwrap();
    assert_eq!(
        ledger.apply_signed_consume(&post_revoke_consume),
        Err(BudgetStateError::UntrustedSigner)
    );
    assert_eq!(ledger.total_used(&key), 4_500);

    // 4. Token Service authority CAN sign a permissive window reset (`KEY-102`).
    // The new window starts after the recorded consumption; spend at or after it would stay.
    let auth_reset =
        sign_window_reset_event(&authority, key.clone(), UnixMillis(T0.0 + 1)).unwrap();
    ledger.apply_signed_window_reset(&auth_reset).unwrap();
    assert_eq!(ledger.total_used(&key), 0);
}

#[test]
fn cedar_policy_evaluation_latency_measured_for_phase_2_gate() {
    let schema = refund_schema();
    let store = build_policy_store(&schema);
    let mut engine = DecisionEngine::new(
        store,
        BudgetLedger::new(BudgetPolicy {
            unit_cap: u64::MAX,
            txn_call_cap: 10_000,
            window_secs: 60,
        }),
    );
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000055").unwrap();
    let mut noop = NoOpAdvisor;
    let req = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000005",
        "tenant-bench",
        br#"{"amount_usd": 42.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );

    // Warmup + 100 measured evaluations (`RMP-062`).
    for _ in 0..10 {
        let out = engine.evaluate_call(&req, &mut noop, T0);
        if let EngineDecision::Allow(a) = out.decision {
            let _ = engine.release_rejected_call(a.reservation);
        }
    }
    let mut samples_us = Vec::with_capacity(100);
    for _ in 0..100 {
        let out = engine.evaluate_call(&req, &mut noop, T0);
        samples_us.push(out.record.policy_eval_micros);
        if let EngineDecision::Allow(a) = out.decision {
            let _ = engine.release_rejected_call(a.reservation);
        }
    }
    samples_us.sort_unstable();
    let p50 = samples_us.get(50).copied().unwrap_or(u64::MAX);
    // In optimized (--release) builds, enforce the RMP-062 < 100 us gate strictly.
    #[cfg(not(debug_assertions))]
    assert!(
        p50 < 100,
        "RMP-062 policy evaluation p50 was {p50} us (limit < 100 us)"
    );
    // In debug builds, assert evaluation succeeded and produced bounded latency readings.
    #[cfg(debug_assertions)]
    assert!(p50 < 50_000, "unexpectedly slow debug eval: {p50} us");
}

#[test]
fn replayed_window_reset_and_duplicate_consume_events_fail_closed() {
    let authority = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let node_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

    let mut ledger = BudgetLedger::default();
    ledger.set_authority_key(authority.public_key().clone());
    ledger.enroll_node(node_a.public_key().clone());

    let key = BudgetKey {
        tenant_id: "tenant-replay".to_owned(),
        subject: Subject::parse("usr_0000000000000099").unwrap(),
        pod: None,
    };

    // Apply initial consume + reject identical duplicate consume replay.
    let t1 = UnixMillis(T0.0 + 1_000);
    let consume_one = sign_consume_event(&node_a, key.clone(), 300, t1).unwrap();
    ledger.apply_signed_consume(&consume_one).unwrap();
    assert_eq!(ledger.total_used(&key), 300);
    assert_eq!(
        ledger.apply_signed_consume(&consume_one),
        Err(BudgetStateError::StaleOrReplayedEvent)
    );
    assert_eq!(ledger.total_used(&key), 300);

    // Authority applies explicit window reset at t2; subsequent consume settles 700.
    let t2 = UnixMillis(T0.0 + 2_000);
    let reset_t2 = sign_window_reset_event(&authority, key.clone(), t2).unwrap();
    ledger.apply_signed_window_reset(&reset_t2).unwrap();
    assert_eq!(ledger.total_used(&key), 0);

    let t3 = UnixMillis(T0.0 + 3_000);
    let consume_two = sign_consume_event(&node_a, key.clone(), 700, t3).unwrap();
    ledger.apply_signed_consume(&consume_two).unwrap();
    assert_eq!(ledger.total_used(&key), 700);

    // Replaying reset_t2 or applying an older reset (t1) MUST NOT wipe accumulated spend.
    assert_eq!(
        ledger.apply_signed_window_reset(&reset_t2),
        Err(BudgetStateError::StaleOrReplayedEvent)
    );
    let stale_reset_t1 = sign_window_reset_event(&authority, key.clone(), t1).unwrap();
    assert_eq!(
        ledger.apply_signed_window_reset(&stale_reset_t1),
        Err(BudgetStateError::StaleOrReplayedEvent)
    );
    assert_eq!(ledger.total_used(&key), 700);

    // A strictly newer authority-signed reset (t4 > t2) succeeds cleanly.
    let t4 = UnixMillis(T0.0 + 4_000);
    let reset_t4 = sign_window_reset_event(&authority, key.clone(), t4).unwrap();
    ledger.apply_signed_window_reset(&reset_t4).unwrap();
    assert_eq!(ledger.total_used(&key), 0);

    // A consume event whose timestamp predates the latest reset (t3 < t4) MUST be rejected.
    let stale_consume = sign_consume_event(&node_a, key.clone(), 50, t3).unwrap();
    assert_eq!(
        ledger.apply_signed_consume(&stale_consume),
        Err(BudgetStateError::StaleOrReplayedEvent)
    );
    assert_eq!(ledger.total_used(&key), 0);
}

#[test]
fn advisor_malformed_denies_with_policy_error_and_budget_denied_uses_authorize_stage() {
    let schema = refund_schema();
    let store = build_policy_store(&schema);
    let mut engine = DecisionEngine::new(
        store,
        BudgetLedger::new(BudgetPolicy {
            unit_cap: 50,
            txn_call_cap: DEFAULT_TXN_CALL_CAP,
            window_secs: 60,
        }),
    );
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000077").unwrap();

    // 1. AdvisorFailure::Malformed maps to Deny(PolicyError, Stage::Authorize) — never 503 Outage.
    let req_adv = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000077",
        "tenant-a",
        br#"{"amount_usd": 10.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        true,
    );
    let mut malformed_adv = ScriptedAdvisor {
        next: Err(AdvisorFailure::Malformed),
    };
    let out_malformed = engine.evaluate_call(&req_adv, &mut malformed_adv, T0);
    assert_eq!(out_malformed.record.outcome, RecordedOutcome::Deny);
    assert!(matches!(
        out_malformed.decision,
        EngineDecision::Deny { ref refusal, .. }
            if refusal.reason == Reason::PolicyError
                && refusal.stage == tatarus_core::Stage::Authorize
                && refusal.http_status() == 403
    ));

    // 2. BudgetDenied emits Stage::Authorize so PEP preserves HTTP 429 + Retry-After.
    let mut noop = NoOpAdvisor;
    let req_budget = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000077",
        "tenant-a",
        br#"{"amount_usd": 10.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    let out_budget = engine.evaluate_call(&req_budget, &mut noop, T0);
    assert_eq!(out_budget.record.outcome, RecordedOutcome::BudgetExhausted);
    assert!(matches!(
        out_budget.decision,
        EngineDecision::BudgetDenied { ref refusal, .. }
            if refusal.reason == Reason::BudgetExhausted
                && refusal.stage == tatarus_core::Stage::Authorize
                && refusal.http_status() == 429
                && refusal.retry_after_secs.is_some()
    ));
}

#[test]
fn budget_reserve_overflow_and_malleable_es256_duplicate_consume_fail_closed() {
    // 1. u64::MAX unit cap + overflow in reserve must fail closed rather than saturating.
    let mut ledger = BudgetLedger::new(BudgetPolicy {
        unit_cap: u64::MAX,
        txn_call_cap: DEFAULT_TXN_CALL_CAP,
        window_secs: 60,
    });
    let key = BudgetKey {
        tenant_id: "tenant-overflow".to_owned(),
        subject: Subject::parse("usr_0000000000000088").unwrap(),
        pod: None,
    };
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000088").unwrap();
    let r1 = ledger
        .reserve(&key, &txn, u64::MAX - 10, OutageShare::CONNECTED, T0)
        .unwrap();
    assert!(matches!(
        ledger.reserve(&key, &txn, 100, OutageShare::CONNECTED, T0),
        Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
    ));
    assert!(ledger.release(r1));

    // 2. Distinct ES256 signatures over the exact same consume payload must dedup to one charge.
    let es256_node = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    ledger.enroll_node(es256_node.public_key().clone());
    let evt_a = sign_consume_event(&es256_node, key.clone(), 250, T0).unwrap();
    let evt_b = sign_consume_event(&es256_node, key.clone(), 250, T0).unwrap();
    ledger.apply_signed_consume(&evt_a).unwrap();
    assert_eq!(
        ledger.apply_signed_consume(&evt_b),
        Err(BudgetStateError::StaleOrReplayedEvent)
    );
    assert_eq!(ledger.total_used(&key), 250);
}

#[test]
fn group_holds_advisor_escalation_ticketless_reply_and_arg_zones_validation_fail_closed() {
    let schema = refund_schema();
    let store = build_policy_store(&schema);
    let mut engine = DecisionEngine::new(store, BudgetLedger::default());
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000101").unwrap();
    let mut noop = NoOpAdvisor;

    // 1. Group hold (`approvers: { group: "finance-leads" }`) emits `Reason::ApprovalPendingGroup` (`Grok-3`, `NTG-SWARM-012`).
    let req_group_hold = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 2500.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    let out_group = engine.evaluate_call(&req_group_hold, &mut noop, T0);
    assert!(matches!(
        out_group.decision,
        EngineDecision::Hold { ref refusal, .. } if refusal.reason == Reason::ApprovalPendingGroup
    ));

    // 2. Restrict-only advisor consulted on Cedar `RequireApproval` can escalate to `RestrictDeny` (`NTG-SWARM-004`).
    let req_hold_adv = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 2500.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        true,
    );
    let mut deny_adv = ScriptedAdvisor {
        next: Ok(AdvisorVerdict::RestrictDeny {
            rule_id: RuleId::parse("opa::sanctioned-recipient").unwrap(),
        }),
    };
    let out_escalated = engine.evaluate_call(&req_hold_adv, &mut deny_adv, T0);
    assert_eq!(out_escalated.record.outcome, RecordedOutcome::Deny);
    assert!(matches!(
        out_escalated.decision,
        EngineDecision::Deny { ref refusal, .. } if refusal.reason == Reason::PolicyDenied
    ));

    // 3. `Hold { ticket: None }` mapped via `into_pep_reply` fails closed with `Reason::PolicyError` (`AG-AUD-034`, `AG-AUD-070`).
    let mut req_no_ticket = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 2500.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_no_ticket.hold_ticket_id = None;
    let out_no_ticket = engine.evaluate_call(&req_no_ticket, &mut noop, T0);
    let reply = out_no_ticket.into_pep_reply(tatarus_pep::EchoedTag::from_wire(1));
    assert!(matches!(
        reply.answer,
        tatarus_pep::EngineAnswer::Refuse(ref r)
            if r.reason == Reason::PolicyError && r.stage == tatarus_core::Stage::Authorize
    ));

    // 4. Forged / out-of-range or unknown-key `arg_zones` are rejected at `Stage::Validate` (`NTG-SWARM-033`).
    let mut req_bad_zone = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_bad_zone.arg_zones = json!({"amount_usd": 0});
    let out_zone0 = engine.evaluate_call(&req_bad_zone, &mut noop, T0);
    assert!(matches!(
        out_zone0.decision,
        EngineDecision::Deny { ref refusal, .. }
            if refusal.reason == Reason::PolicyError && refusal.stage == tatarus_core::Stage::Validate
    ));
    req_bad_zone.arg_zones = json!({"undeclared_field": 1});
    let out_unknown_key = engine.evaluate_call(&req_bad_zone, &mut noop, T0);
    assert!(matches!(
        out_unknown_key.decision,
        EngineDecision::Deny { ref refusal, .. }
            if refusal.reason == Reason::PolicyError && refusal.stage == tatarus_core::Stage::Validate
    ));
}

#[test]
fn pod_replicas_share_identity_cap_settle_rejects_zero_and_per_node_consume_watermarks_isolate_floods()
 {
    // 1. Pod replicas inherit `(tenant, sub, pod: None)` override and cannot multiply identity cap (`NTG-SWARM-028`).
    let mut ledger = BudgetLedger::default();
    let sub = Subject::parse("usr_0000000000000071").unwrap();
    let id_key = BudgetKey {
        tenant_id: "tenant-pod".to_owned(),
        subject: sub.clone(),
        pod: None,
    };
    ledger.set_policy(
        id_key.clone(),
        BudgetPolicy {
            unit_cap: 500,
            txn_call_cap: 10,
            window_secs: 60,
        },
    );
    let pod_a = BudgetKey {
        tenant_id: "tenant-pod".to_owned(),
        subject: sub.clone(),
        pod: Some(tatarus_core::PodUid::parse("00000000-0000-4000-8000-0000000000aa").unwrap()),
    };
    let pod_b = BudgetKey {
        tenant_id: "tenant-pod".to_owned(),
        subject: sub,
        pod: Some(tatarus_core::PodUid::parse("00000000-0000-4000-8000-0000000000bb").unwrap()),
    };
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000071").unwrap();

    let ra = ledger
        .reserve(&pod_a, &txn, 300, OutageShare::CONNECTED, T0)
        .unwrap();
    // `pod_b` attempting 300 more (total 600 > 500 identity cap) MUST fail closed!
    assert!(matches!(
        ledger.reserve(&pod_b, &txn, 300, OutageShare::CONNECTED, T0),
        Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
    ));
    assert_eq!(ledger.total_used(&id_key), 300);

    // 2. `settle(ra, 0)` on a non-zero reservation (`300`) MUST fail closed without releasing (`AG-AUD-013`).
    assert!(!ledger.settle(ra, 0));
    assert_eq!(ledger.total_used(&id_key), 300);
    // Over-cap settlement (`600 > 500`) signals `false` while debiting fail-closed (`F106-1`).
    assert!(!ledger.settle(ra, 600));
    assert_eq!(ledger.total_used(&id_key), 600);
    assert!(
        ledger
            .reserve(&pod_b, &txn, 1, OutageShare::CONNECTED, T0)
            .is_err()
    );

    // 3. Compromised Node A flooding future-timestamped consume events CANNOT blind healthy Node B (`AG-AUD-030`, `TG-AUD-023`).
    let node_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let node_b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut repl_ledger = BudgetLedger::default();
    repl_ledger.enroll_node(node_a.public_key().clone());
    repl_ledger.enroll_node(node_b.public_key().clone());

    let far_future = UnixMillis(T0.0 + 86_400_000);
    // `apply_signed_consume_at` rejects future-skewed timestamps past `now + 30s`.
    let skewed = sign_consume_event(&node_a, id_key.clone(), 1, far_future).unwrap();
    assert_eq!(
        repl_ledger.apply_signed_consume_at(&skewed, T0),
        Err(BudgetStateError::StaleOrReplayedEvent)
    );

    // Even if unclocked `apply_signed_consume` is flooded past Node A's 8,192-entry window,
    // healthy Node B's event at `T0` is still accepted!
    for i in 0_u64..8_200 {
        let mut eid = [0_u8; 16];
        eid[..8].copy_from_slice(&i.to_be_bytes());
        let ts = UnixMillis(far_future.0 + i64::try_from(i).unwrap());
        let evt = tatarus_engine::sign_consume_event_with_id(&node_a, id_key.clone(), 1, ts, eid)
            .unwrap();
        repl_ledger.apply_signed_consume(&evt).unwrap();
    }
    let healthy_evt_1 =
        tatarus_engine::sign_consume_event_with_id(&node_b, id_key.clone(), 50, T0, [1_u8; 16])
            .unwrap();
    let healthy_evt_2 =
        tatarus_engine::sign_consume_event_with_id(&node_b, id_key.clone(), 50, T0, [2_u8; 16])
            .unwrap();
    // Sub-millisecond distinct `event_id`s on `node_b` at identical `(key, delta, T0)` BOTH apply (`TG-AUD-059`)!
    repl_ledger
        .apply_signed_consume_at(&healthy_evt_1, T0)
        .unwrap();
    repl_ledger
        .apply_signed_consume_at(&healthy_evt_2, T0)
        .unwrap();
    assert_eq!(repl_ledger.total_used(&id_key), 8_200 + 100);
}

#[test]
fn engine_and_budget_harden_capability_handles_window_roll_pruning_call_tags_and_zone_index() {
    let sub_a = Subject::parse("usr_00000000000000a1").unwrap();
    let sub_b = Subject::parse("usr_00000000000000b2").unwrap();
    let key_a = BudgetKey {
        tenant_id: "tenant-hardened".to_owned(),
        subject: sub_a.clone(),
        pod: None,
    };
    let key_b = BudgetKey {
        tenant_id: "tenant-hardened".to_owned(),
        subject: sub_b.clone(),
        pod: None,
    };
    let txn_1 = Txn::parse("del-00000000-0000-4000-8000-000000000081").unwrap();
    let txn_2 = Txn::parse("del-00000000-0000-4000-8000-000000000082").unwrap();

    // 1. Unpredictable non-sequential reservation handles + owner-bound release/settle (`TG-AUD-094`).
    let mut ledger = BudgetLedger::new(BudgetPolicy {
        unit_cap: 100,
        txn_call_cap: 5,
        window_secs: 60,
    });
    let r1 = ledger
        .reserve(&key_a, &txn_1, 40, OutageShare::CONNECTED, T0)
        .unwrap();
    let r2 = ledger
        .reserve(&key_b, &txn_2, 40, OutageShare::CONNECTED, T0)
        .unwrap();
    assert_ne!(r1.0, 0);
    assert_ne!(r2.0, 0);
    assert_ne!(
        r1.0, 1,
        "reservation handles must not be sequential 1, 2..."
    );
    assert_ne!(r2.0, r1.0.wrapping_add(1));
    assert!(!ledger.release_for_key(r1, &key_b));
    assert!(!ledger.settle_for_key(r1, &key_b, 40));
    assert!(ledger.is_active_reservation(r1));
    assert!(ledger.settle_for_key(r1, &key_a, 100));

    // 2. Ceiling-rounded Retry-After and local window roll (`TG-AUD-060`).
    let err = ledger
        .reserve(
            &key_a,
            &txn_1,
            10,
            OutageShare::CONNECTED,
            UnixMillis(T0.0 + 58_500),
        )
        .unwrap_err();
    assert_eq!(
        err.retry_after_secs(),
        2,
        "1.5s remaining must ceiling-round to 2s"
    );
    // Past window_end without authority key: local window rolls and clears settled usage
    // while keeping active reservations intact.
    let r_next = ledger
        .reserve(
            &key_a,
            &txn_1,
            50,
            OutageShare::CONNECTED,
            UnixMillis(T0.0 + 60_000),
        )
        .unwrap();
    assert_eq!(ledger.total_used(&key_a), 50);
    assert!(ledger.settle(r_next, 50));

    // With authority key configured (`KEY-102`), local window does NOT reset, and overdue
    // Retry-After returns 1s instead of jumping to full window_secs.
    let auth_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut auth_ledger = BudgetLedger::new(BudgetPolicy {
        unit_cap: 100,
        txn_call_cap: 5,
        window_secs: 60,
    });
    auth_ledger.set_authority_key(auth_key.public_key().clone());
    let ra = auth_ledger
        .reserve(&key_a, &txn_1, 100, OutageShare::CONNECTED, T0)
        .unwrap();
    assert!(auth_ledger.settle(ra, 100));
    let overdue_err = auth_ledger
        .reserve(
            &key_a,
            &txn_1,
            1,
            OutageShare::CONNECTED,
            UnixMillis(T0.0 + 90_000),
        )
        .unwrap_err();
    assert_eq!(overdue_err.retry_after_secs(), 1);

    // 3. Orphan reservation reaping (`M-60-1`) & idle txn pruning (`AG-AUD-070`).
    let reaped = ledger.reap_expired_reservations(
        T0.plus(tatarus_engine::DEFAULT_RESERVATION_TTL),
        tatarus_engine::DEFAULT_RESERVATION_TTL,
    );
    assert_eq!(
        reaped, 1,
        "r2 should be reaped after DEFAULT_RESERVATION_TTL"
    );
    assert_eq!(ledger.total_used(&key_b), 0);
    assert_eq!(ledger.tracked_txn_count(), 2);
    let pruned = ledger.prune_idle_txns(
        T0.plus(tatarus_engine::TXN_IDLE_TTL)
            .plus(std::time::Duration::from_secs(600)),
    );
    assert_eq!(pruned, 2);
    assert_eq!(ledger.tracked_txn_count(), 0);

    // 4. DecisionEngine: mandatory advisor (`TG-AUD-094`), duplicate op_id rejection,
    //    cap-breach open_operations cleanup, CallTag close (`M-60-1`), and complete/derived arg_zones (`NTG-SWARM-033`).
    let schema = refund_schema();
    let store = build_policy_store(&schema);
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let mut engine = DecisionEngine::new(
        store,
        BudgetLedger::new(BudgetPolicy {
            unit_cap: 150,
            txn_call_cap: 10,
            window_secs: 60,
        }),
    )
    .with_mandatory_advisor(true);

    let mut deny_adv = ScriptedAdvisor {
        next: Ok(AdvisorVerdict::RestrictDeny {
            rule_id: RuleId::parse("advisor::mandatory_deny").unwrap(),
        }),
    };
    let mut noop = NoOpAdvisor;
    let req_bypass_adv = make_request(
        &schema,
        &trace,
        &txn_1,
        "usr_00000000000000a1",
        "tenant-hardened",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false, // Caller attempts to skip advisor while engine requires it.
    );
    assert!(matches!(
        engine.evaluate_call(&req_bypass_adv, &mut deny_adv, T0).decision,
        EngineDecision::Deny { refusal, .. } if refusal.reason == Reason::PolicyDenied
    ));

    // Missing `arg_zones` keys (empty `{}`) MUST fail closed at `Stage::Validate` (`NTG-SWARM-033`).
    let mut req_empty_zones = make_request(
        &schema,
        &trace,
        &txn_1,
        "usr_00000000000000a1",
        "tenant-hardened",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_empty_zones.arg_zones = json!({});
    engine.set_mandatory_advisor(false);
    assert!(matches!(
        engine.evaluate_call(&req_empty_zones, &mut noop, T0).decision,
        EngineDecision::Deny { refusal, .. }
            if refusal.reason == Reason::PolicyError && refusal.stage == tatarus_core::Stage::Validate
    ));

    // `evaluate_call_with_zone_index` overrides forged caller `arg_zones` and elevates taint.
    let zone_key = tatarus_crypto::HmacKey::from_secret(&tatarus_crypto::Secret::new(&[0x42; 32]));
    let zone_index = tatarus_inspection::ArgZoneIndex::new(
        tatarus_inspection::WorkloadIsolation::SharedMutable,
        64,
    );
    let out_derived = engine.evaluate_call_with_zone_index(
        &req_empty_zones,
        &zone_index,
        &zone_key,
        &mut noop,
        T0,
    );
    let EngineDecision::Allow(allowed) = out_derived.decision else {
        panic!("expected Allow with derived Zone3 arg_zones on non-zone-gated rule");
    };
    assert_eq!(
        allowed.decision_input.context.arg_zones,
        json!({"amount_usd": 3})
    );
    assert!(
        allowed
            .decision_input
            .context
            .tree
            .effective()
            .untrusted_content,
        "Zone 3 derived arg must force untrusted_content taint"
    );

    // Duplicate in-flight `operation_id` is refused without leaking/overwriting reservation (`M-60-1`).
    let dup_out = engine.evaluate_call(&req_bypass_adv, &mut noop, T0);
    assert!(matches!(
        dup_out.decision,
        EngineDecision::Deny { refusal, .. } if refusal.reason == Reason::PolicyError
    ));

    // Over-cap settlement (`200 > 150`) returns `false` AND prunes `open_operations` (`AG-AUD-013`).
    assert!(!engine.settle_call(allowed.reservation, 200));
    assert!(!engine.close_operation(
        &req_bypass_adv.operation_id,
        tatarus_core::Outcome::NotSent,
        None
    ));

    // `evaluate_call_for_tag` + `close_call_tag` releases Gate 5c reservation by `CallTag` alone.
    let mut engine2 = DecisionEngine::new(build_policy_store(&schema), BudgetLedger::default());
    let out_tagged = engine2.evaluate_call_for_tag(0xDEAD_BEEF, &req_bypass_adv, &mut noop, T0);
    assert!(matches!(out_tagged.decision, EngineDecision::Allow(_)));
    assert_eq!(engine2.budgets().total_used(&key_a), 100);
    assert!(engine2.close_call_tag(0xDEAD_BEEF, tatarus_core::Outcome::NotSent, None));
    assert_eq!(engine2.budgets().total_used(&key_a), 0);
}

#[test]
fn target_underclassification_group_advisor_hold_reservation_recovery_and_reordered_reset_are_hardened()
 {
    use std::time::Duration;
    use tatarus_core::GroupName;
    use tatarus_engine::target_for_tool;
    use tatarus_policy::{ApproverCount, Approvers};

    let schema = refund_schema();
    let store = build_policy_store(&schema);
    let mut engine = DecisionEngine::new(store, BudgetLedger::default());
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000555").unwrap();
    let key = BudgetKey {
        tenant_id: "tenant-hardened".to_owned(),
        subject: Subject::parse("usr_00000000000000a5").unwrap(),
        pod: None,
    };
    let mut noop = NoOpAdvisor;

    // 1. CC-SWARM-006: Under-classifying `req.target` relative to Registry `req.tool`
    //    MUST fail closed at `Stage::Validate` with zero budget reserved.
    let mut req_under_class = make_request(
        &schema,
        &trace,
        &txn,
        "usr_00000000000000a5",
        "tenant-hardened",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_under_class.target = Target {
        kind: TargetKind::Tool,
        classes: single_class(ActionClass::InternalRecord),
        effect: Effect::ReadOnly,
    };
    let out_under = engine.evaluate_call(&req_under_class, &mut noop, T0);
    assert!(matches!(
        out_under.decision,
        EngineDecision::Deny { refusal, .. }
            if refusal.reason == Reason::PolicyError && refusal.stage == tatarus_core::Stage::Validate
    ));
    assert_eq!(engine.budgets().total_used(&key), 0);

    // Agentic tool with TargetKind::Tool (under-classified kind) MUST also fail closed.
    let mut req_agentic_downgrade = make_request(
        &schema,
        &trace,
        &txn,
        "usr_00000000000000a5",
        "tenant-hardened",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_agentic_downgrade.tool.agentic = true;
    req_agentic_downgrade.target.kind = TargetKind::Tool;
    let out_agentic = engine.evaluate_call(&req_agentic_downgrade, &mut noop, T0);
    assert!(matches!(
        out_agentic.decision,
        EngineDecision::Deny { refusal, .. }
            if refusal.reason == Reason::PolicyError && refusal.stage == tatarus_core::Stage::Validate
    ));
    assert_eq!(
        target_for_tool(&req_agentic_downgrade.tool).kind,
        TargetKind::Agent
    );

    // 2. CCA-043: Advisor group-approval RestrictHold surfaces `ApprovalPendingGroup`
    //    and approver spec, and succeeds once that rule is present in `approved_rules`.
    let group_rule = RuleId::parse("opa::secops-dual-control").unwrap();
    let group_name = GroupName::parse("secops-leads").unwrap();
    let rota_name = GroupName::parse("secops-oncall").unwrap();
    let mut group_adv = ScriptedAdvisor {
        next: Ok(AdvisorVerdict::restrict_hold_group(
            group_rule.clone(),
            group_name.clone(),
            rota_name.clone(),
            ApproverCount::Two,
        )),
    };
    let mut req_adv_hold = make_request(
        &schema,
        &trace,
        &txn,
        "usr_00000000000000a5",
        "tenant-hardened",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        true,
    );
    let out_adv_hold = engine.evaluate_call(&req_adv_hold, &mut group_adv, T0);
    match out_adv_hold.decision {
        EngineDecision::Hold {
            refusal,
            advisor_rule,
            advisor_approvers,
            advisor_approver_count,
            ..
        } => {
            assert_eq!(refusal.reason, Reason::ApprovalPendingGroup);
            assert_eq!(advisor_rule, Some(group_rule.clone()));
            assert_eq!(
                advisor_approvers,
                Some(Approvers::Group {
                    group: group_name.clone(),
                    rota: rota_name.clone(),
                })
            );
            assert_eq!(advisor_approver_count, Some(ApproverCount::Two));
        }
        EngineDecision::Allow(_)
        | EngineDecision::Deny { .. }
        | EngineDecision::BudgetDenied { .. }
        | EngineDecision::Outage { .. } => {
            panic!("expected Hold with ApprovalPendingGroup")
        }
    }

    // Once approved, the same advisor hold passes through to Allow.
    req_adv_hold.approved_rules = VerifiedApprovals::from_verified_assertions([group_rule.clone()]);
    let mut group_adv_again = ScriptedAdvisor {
        next: Ok(AdvisorVerdict::restrict_hold_group(
            group_rule,
            group_name,
            rota_name,
            ApproverCount::Two,
        )),
    };
    let out_adv_approved = engine.evaluate_call(&req_adv_hold, &mut group_adv_again, T0);
    assert!(matches!(
        out_adv_approved.decision,
        EngineDecision::Allow(_)
    ));
    let op_id = req_adv_hold.operation_id.clone();

    // 3. CCA-044: Failing settle (actual_units=0 on non-zero reservation) MUST NOT
    //    drop `open_operations`, so the reservation can still be cleanly settled or released.
    assert!(!engine.close_operation(&op_id, tatarus_core::Outcome::Committed, Some(0)));
    assert_eq!(engine.budgets().total_used(&key), 100);
    assert!(engine.close_operation(&op_id, tatarus_core::Outcome::Committed, Some(40)));
    assert_eq!(engine.budgets().total_used(&key), 40);

    // `(Outcome::Committed, None)` settles the reserved units instead of leaking them!
    let mut req_commit_none = make_request(
        &schema,
        &trace,
        &txn,
        "usr_00000000000000a5",
        "tenant-hardened",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_commit_none.operation_id = OperationId::from_random([0x77; 16]);
    req_commit_none.estimated_budget_units = 60;
    assert!(matches!(
        engine
            .evaluate_call(&req_commit_none, &mut noop, T0)
            .decision,
        EngineDecision::Allow(_)
    ));
    assert!(engine.close_operation(
        &req_commit_none.operation_id,
        tatarus_core::Outcome::Committed,
        None,
    ));
    assert_eq!(engine.budgets().total_used(&key), 100);

    // 4. CCA-045: Reordered signed window reset at `T0` MUST NOT erase a consume
    //    recorded after `T0` (at `T0 + 10s`), and idle identities prune cleanly.
    let mut ledger = BudgetLedger::default();
    let node_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let auth_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    ledger.enroll_node(node_key.public_key().clone());
    ledger.set_authority_key(auth_key.public_key().clone());

    let consume_old = sign_consume_event(&node_key, key.clone(), 200, T0).unwrap();
    let consume_after = sign_consume_event(
        &node_key,
        key.clone(),
        350,
        T0.plus(Duration::from_secs(10)),
    )
    .unwrap();
    ledger.apply_signed_consume(&consume_old).unwrap();
    ledger.apply_signed_consume(&consume_after).unwrap();
    assert_eq!(ledger.total_used(&key), 550);

    let reordered_reset = sign_window_reset_event(&auth_key, key.clone(), T0).unwrap();
    ledger.apply_signed_window_reset(&reordered_reset).unwrap();
    assert_eq!(
        ledger.total_used(&key),
        350,
        "window reset at T0 must preserve consume recorded at T0+10s"
    );

    // A later reset at T0+20s clears all settled buckets and allows idle pruning.
    let full_reset =
        sign_window_reset_event(&auth_key, key.clone(), T0.plus(Duration::from_secs(20))).unwrap();
    ledger.apply_signed_window_reset(&full_reset).unwrap();
    assert_eq!(ledger.total_used(&key), 0);
    assert_eq!(
        ledger.prune_idle_identities(T0.plus(Duration::from_secs(25)), Duration::from_secs(1),),
        1
    );
    assert_eq!(ledger.tracked_identity_count(), 0);
}

#[test]
fn engine_validates_target_against_registry_tool_and_requires_complete_arg_zones_cc_swarm_006() {
    use tatarus_pep::EngineAnswer;

    let schema = refund_schema();
    let store = build_policy_store(&schema);
    let mut engine = DecisionEngine::new(store, BudgetLedger::default());
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000099").unwrap();
    let mut noop = NoOpAdvisor;

    // 1. Spoofed InternalRecord/ReadOnly Target for FinancialTransaction/Additive tool fails closed.
    let mut req_under_class = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_under_class.target = Target {
        kind: TargetKind::Tool,
        classes: single_class(ActionClass::InternalRecord),
        effect: Effect::ReadOnly,
    };
    let out = engine.evaluate_call(&req_under_class, &mut noop, T0);
    assert!(matches!(
        out.decision,
        EngineDecision::Deny { ref refusal, .. }
            if refusal.reason == Reason::PolicyError && refusal.stage == tatarus_core::Stage::Validate
    ));
    assert_eq!(out.record.outcome, RecordedOutcome::Deny);

    // 2. Downgraded Effect (Additive < Destructive) fails closed.
    let mut req_under_effect = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Destructive,
        false,
    );
    req_under_effect.target.effect = Effect::Additive;
    let out_eff = engine.evaluate_call(&req_under_effect, &mut noop, T0);
    assert!(matches!(
        out_eff.decision,
        EngineDecision::Deny { ref refusal, .. }
            if refusal.reason == Reason::PolicyError && refusal.stage == tatarus_core::Stage::Validate
    ));

    // 3. Downgraded TargetKind (Tool < Agent when tool.agentic == true) fails closed.
    let mut req_under_kind = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_under_kind.tool.agentic = true;
    req_under_kind.target.kind = TargetKind::Tool;
    let out_kind = engine.evaluate_call(&req_under_kind, &mut noop, T0);
    assert!(matches!(
        out_kind.decision,
        EngineDecision::Deny { ref refusal, .. }
            if refusal.reason == Reason::PolicyError && refusal.stage == tatarus_core::Stage::Validate
    ));

    // 4. Omitted arg_zones entry for a projected input argument is rejected at Stage::Validate.
    let mut req_missing_zone = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_missing_zone.arg_zones = json!({});
    let out_missing_zone = engine.evaluate_call(&req_missing_zone, &mut noop, T0);
    assert!(matches!(
        out_missing_zone.decision,
        EngineDecision::Deny { ref refusal, .. }
            if refusal.reason == Reason::PolicyError && refusal.stage == tatarus_core::Stage::Validate
    ));

    // 5. Stricter superset `req.target` passes and is preserved in `EngineAllowed.target`.
    let mut req_superset = make_request(
        &schema,
        &trace,
        &txn,
        "usr_0000000000000001",
        "tenant-a",
        br#"{"amount_usd": 50.00}"#,
        single_class(ActionClass::FinancialTransaction),
        Effect::Additive,
        false,
    );
    req_superset.target = Target {
        kind: TargetKind::Agent,
        classes: ActionClasses::from_recorded(Some(&[
            ActionClass::FinancialTransaction,
            ActionClass::ExternalSink,
        ])),
        effect: Effect::Destructive,
    };
    let out_ok = engine.evaluate_call(&req_superset, &mut noop, T0);
    let reply = out_ok.into_pep_reply(tatarus_pep::EchoedTag::from_wire(1));
    match reply.answer {
        EngineAnswer::Allow(allowed) => {
            assert_eq!(allowed.target.kind, TargetKind::Agent);
            assert!(
                allowed
                    .target
                    .classes
                    .contains(ActionClass::FinancialTransaction)
            );
            assert!(allowed.target.classes.contains(ActionClass::ExternalSink));
            assert_eq!(allowed.target.effect, Effect::Destructive);
        }
        EngineAnswer::Refuse(_) | EngineAnswer::Pause(_) => {
            panic!("expected Allow for superset target")
        }
    }

    // Zero budget consumed by the rejected calls.
    let id_key = BudgetKey {
        tenant_id: "tenant-a".to_owned(),
        subject: Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
    };
    assert_eq!(engine.budgets().total_used(&id_key), 100);
}
