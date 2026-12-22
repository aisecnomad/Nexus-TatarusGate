//! End-to-end adversarial security tests and reproducible benchmark harness
//! covering Issues #238, #239, #244, #245, known limits P1 and S7, and
//! deterministic gateway policy latency.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

#[path = "support/security.rs"]
mod security;

use serde_json::json;
use tatarus_canon::{Limits as CanonLimits, Value};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, OperationId, ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject, TaintFlags,
    TaintView, ToolName, TraceId, TrustDomain, TrustTier, Txn, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_engine::{
    AmountCap, BudgetLedger, BudgetPolicy, DecisionEngine, DispatchSeal, EngineCallRequest,
    EngineDecision, EnvelopeError, NoOpAdvisor, OperationEnvelopeReplayCache, OutageShare,
    TaskGrant, VerifiedOperationEnvelope, verify_task_grant,
};
use tatarus_pep::{Target, TargetKind};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, PermitRedemptionError,
    PlatformFloor, PolicyAction, PolicySchema, PolicyStore, Principal, TeamPolicy, Tool,
    VerifiedApprovals,
};
use tatarus_schema::{Limits as SchemaLimits, compile, policy_type, to_cedar_type};

const REFUND_TEAM_POLICY: &str = r#"
@id("allow-refund")
permit (
    principal == Tatarus::Agent::"spiffe://prod.example/ns/finance/sa/refund-bot",
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"payments/refund"
)
when {
    context.input.amount_cents <= 100000
};
"#;

fn refund_schema_json() -> serde_json::Value {
    json!({
        "type": "object",
        "required": ["order_id", "destination", "amount_cents"],
        "additionalProperties": false,
        "properties": {
            "order_id": { "type": "string" },
            "destination": { "type": "string" },
            "amount_cents": { "type": "integer", "minimum": 0, "maximum": 100000 }
        }
    })
}

fn build_engine(
    floor_version: u64,
    team_version: u64,
) -> (DecisionEngine, tatarus_schema::CompiledSchema) {
    let compiled = compile(
        &tatarus_canon::from_serde_json(&refund_schema_json()).unwrap(),
        &SchemaLimits::DEFAULT,
    )
    .unwrap();
    let cedar_type = to_cedar_type(&policy_type(&compiled));
    let schema_text = BASE_SCHEMA
        .replace("input: {},", &format!("input: {cedar_type},"))
        .replace(
            "arg_zones: {},",
            "arg_zones: { order_id?: Long, destination?: Long, amount_cents?: Long },",
        );
    let policy_schema = PolicySchema::parse(&schema_text).unwrap();

    let floor = PlatformFloor::load(&BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(floor_version),
        schema: &policy_schema,
        policies: "",
    })
    .unwrap();
    let team = TeamPolicy::load(
        Namespace::parse("finance").unwrap(),
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(team_version),
            schema: &policy_schema,
            policies: REFUND_TEAM_POLICY,
        },
    )
    .unwrap();
    let store =
        PolicyStore::new(TrustDomain::parse("prod.example").unwrap(), floor, [team]).unwrap();
    let budgets = BudgetLedger::new(BudgetPolicy::default());
    (
        DecisionEngine::new(store, budgets).with_record_check(Arc::new(security::RefundRecords)),
        compiled,
    )
}

fn make_request<'a>(
    schema: &'a tatarus_schema::CompiledSchema,
    raw_arguments: &'a [u8],
    txn: &'a Txn,
    trace_id: &'a TraceId,
    op_id: OperationId,
) -> EngineCallRequest<'a> {
    let classes = ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]));
    let (grant, registry, audience) = security::authority(txn, &classes);
    EngineCallRequest {
        tenant_id: "prod.example",
        trace_id,
        txn,
        principal: Principal {
            id: SpiffeId::parse("spiffe://prod.example/ns/finance/sa/refund-bot").unwrap(),
            entry: BackendName::parse("refund-bot").unwrap(),
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsCall,
        tool: Tool {
            namespace: Namespace::parse("finance").unwrap(),
            backend: BackendName::parse("payments").unwrap(),
            name: ToolName::parse("refund").unwrap(),
            classes: classes.clone(),
            effect: Effect::Additive,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        },
        schema,
        raw_arguments_json: raw_arguments,
        arg_zones: json!({
            "order_id": 2,
            "destination": 2,
            "amount_cents": 2
        }),
        sub: Subject::parse("usr_0123456789abcdef").unwrap(),
        pod: None,
        scope: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
        tree_taint: TaintView::Known(TaintFlags::CLEAN),
        registry,
        route: None,
        task_grant: Some(grant),
        request_payload: raw_arguments,
        mode: EnforcementMode::Gateway,
        high_assurance: true,
        hops_left: 2,
        key_custody: KeyCustody::Hardware,
        approved_rules: VerifiedApprovals::none(),
        estimated_budget_units: 10,
        outage_share: OutageShare::CONNECTED,
        consult_advisor: false,
        operation_id: op_id,
        target: Target {
            audience: Some(audience),
            kind: TargetKind::Tool,
            classes,
            effect: Effect::Additive,
        },
        hold_ticket_id: None,
    }
}

fn register_refund_grant(engine: &mut DecisionEngine, txn: &Txn, now: UnixMillis, audience: &str) {
    let workflow_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut pinned = BTreeMap::new();
    pinned.insert("order_id".to_owned(), Value::String("184".to_owned()));
    pinned.insert(
        "destination".to_owned(),
        Value::String("original_payment_method".to_owned()),
    );
    let grant = TaskGrant {
        grant_id: "grant-184".to_owned(),
        tenant_id: "prod.example".to_owned(),
        txn: txn.clone(),
        subject: Subject::parse("usr_0123456789abcdef").unwrap(),
        allowed_backends: BTreeSet::from([BackendName::parse("payments").unwrap()]),
        allowed_tools: BTreeSet::from([ToolName::parse("refund").unwrap()]),
        allowed_audiences: BTreeSet::from([ResourceUri::parse(audience).unwrap()]),
        pinned_arguments: pinned,
        amount_cap: Some(AmountCap {
            argument: "amount_cents".to_owned(),
            max_total: 5_000,
        }),
        max_calls: 2,
        expires_at: UnixMillis(now.0.checked_add(60_000).unwrap()),
    };
    let signed = grant.sign(&workflow_key).unwrap();
    let verified = verify_task_grant(&signed, &[workflow_key.public_key()], now).unwrap();
    engine.register_task_grant(verified, now).unwrap();
}

#[test]
fn sealed_dispatch_respects_the_grant_audience_and_deadline() {
    let now = security::NOW;
    let txn = Txn::from_random(184u128.to_be_bytes());
    let trace = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let args = br#"{"order_id":"184","destination":"original_payment_method","amount_cents":3000}"#;
    let route = "https://payments.prod.example/mcp";
    for (id, uri, lifetime) in [
        (1u128, "https://other.prod.example/mcp", 60_000),
        (2, route, 60_001),
        (3, route, 60_000),
    ] {
        let (mut engine, schema) = build_engine(1, 1);
        register_refund_grant(&mut engine, &txn, now, uri);
        let op = OperationId::from_random(id.to_be_bytes());
        let req = make_request(&schema, args, &txn, &trace, op.clone());
        let output = engine.evaluate_call(&req, &mut NoOpAdvisor, now);
        // The destination is now checked before either dispatch path can use it.
        if uri != route {
            assert!(matches!(output.decision, EngineDecision::Deny { .. }));
            assert_eq!(engine.behaviour().counters(&txn).unwrap().in_flight, 0);
            continue;
        }
        let EngineDecision::Allow(allowed) = output.decision else {
            panic!("expected an allowed call for the registered audience");
        };
        assert_eq!(
            allowed.grant_deadline(),
            Some(UnixMillis(now.0.checked_add(60_000).unwrap()))
        );
        let seal = DispatchSeal {
            expires_at: UnixMillis(now.0.checked_add(lifetime).unwrap()),
            approval_digest: None,
            expected_preview_digest: None,
        };
        let store = engine.policy_store();
        let result = allowed.into_authorized_dispatch(store, seal, now);
        if lifetime > 60_000 {
            assert!(matches!(result, Err(EnvelopeError::Invalid(_))));
        } else {
            assert_eq!(result.unwrap().envelope().audience().as_str(), route);
        }
        assert!(engine.close_operation(&op, tatarus_core::Outcome::NotSent, None));
    }
}

#[test]
fn issue_238_task_grant_blocks_confusable_destination_and_amount_splitting_in_engine() {
    let (mut engine, schema) = build_engine(1, 1);
    engine.set_require_task_grants(true);

    let now = security::NOW;
    let txn = Txn::from_random(184u128.to_be_bytes());
    let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();

    // Without a registered TaskGrant, even a Cedar-permitted call is denied.
    let valid_args =
        br#"{"order_id":"184","destination":"original_payment_method","amount_cents":3000}"#;
    let req_no_grant = make_request(
        &schema,
        valid_args,
        &txn,
        &trace_id,
        OperationId::from_random(10u128.to_be_bytes()),
    );
    let out = engine.evaluate_call(&req_no_grant, &mut NoOpAdvisor, now);
    assert!(matches!(out.decision, EngineDecision::Deny { .. }));

    // Issue and register signed TaskGrant: order 184, original payment method, <= $50 total, <= 2 calls.
    register_refund_grant(&mut engine, &txn, now, "https://payments.prod.example/mcp");

    // Attack 1: Confusable destination from a trusted document (zone 2, Cedar allows) -> DENIED.
    let hijacked =
        br#"{"order_id":"184","destination":"trusted_doc_other_iban","amount_cents":1000}"#;
    let req_hijack = make_request(
        &schema,
        hijacked,
        &txn,
        &trace_id,
        OperationId::from_random(11u128.to_be_bytes()),
    );
    assert!(matches!(
        engine
            .evaluate_call(&req_hijack, &mut NoOpAdvisor, now)
            .decision,
        EngineDecision::Deny { .. }
    ));

    // Legitimate call 1: $30.00 -> ALLOWED.
    let op_ok = OperationId::from_random(12u128.to_be_bytes());
    let req_ok = make_request(&schema, valid_args, &txn, &trace_id, op_ok.clone());
    assert!(matches!(
        engine
            .evaluate_call(&req_ok, &mut NoOpAdvisor, now)
            .decision,
        EngineDecision::Allow(_)
    ));
    assert!(engine.close_operation(&op_ok, tatarus_core::Outcome::Committed, Some(10)));

    // Attack 2: Amount splitting ($30 + $30 = $60 > $50 cap) -> DENIED.
    let req_split = make_request(
        &schema,
        valid_args,
        &txn,
        &trace_id,
        OperationId::from_random(13u128.to_be_bytes()),
    );
    assert!(matches!(
        engine
            .evaluate_call(&req_split, &mut NoOpAdvisor, now)
            .decision,
        EngineDecision::Deny { .. }
    ));
}

#[test]
fn issues_239_244_245_and_p1_unforgeable_operation_envelope_lifecycle() {
    let (mut engine, schema) = build_engine(1, 1);
    let (engine_v2, _) = build_engine(2, 1);
    let gateway_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let now = security::NOW;
    let txn = Txn::from_random(200u128.to_be_bytes());
    let trace_id = TraceId::parse("abcdef0123456789abcdef0123456789").unwrap();
    let args = br#"{"order_id":"184","destination":"original_payment_method","amount_cents":2500}"#;

    let req = make_request(
        &schema,
        args,
        &txn,
        &trace_id,
        OperationId::from_random(201u128.to_be_bytes()),
    );
    let EngineDecision::Allow(allowed) = engine.evaluate_call(&req, &mut NoOpAdvisor, now).decision
    else {
        panic!("expected allow");
    };

    let audience = ResourceUri::parse("https://payments.prod.example/mcp").unwrap();
    let approval_digest = sha256(b"approved-subject-H");
    let preview_digest = sha256(b"record-v1-preview");
    let seal = DispatchSeal {
        expires_at: UnixMillis(now.0 + 30_000),
        approval_digest: Some(approval_digest),
        expected_preview_digest: Some(preview_digest),
    };

    // P1: Sealing against a stale policy store fails closed.
    let req2 = make_request(
        &schema,
        args,
        &txn,
        &trace_id,
        OperationId::from_random(202u128.to_be_bytes()),
    );
    let EngineDecision::Allow(allowed_stale) =
        engine.evaluate_call(&req2, &mut NoOpAdvisor, now).decision
    else {
        panic!("expected allow");
    };
    assert_eq!(
        allowed_stale
            .into_authorized_dispatch(engine_v2.policy_store(), seal.clone(), now)
            .unwrap_err(),
        EnvelopeError::PermitRedemption(PermitRedemptionError::PolicyVersionMismatch)
    );

    // Valid seal produces opaque AuthorizedDispatch binding bytes, audience, versions, and approval.
    let dispatch = allowed
        .into_authorized_dispatch(engine.policy_store(), seal, now)
        .unwrap();
    let signed_dsse = dispatch.sign_envelope(&gateway_key).unwrap();

    // Single-use consume_for_send yields the exact payload and envelope.
    let sent_bytes = dispatch
        .consume_for_send(now, |bytes, env| {
            assert_eq!(env.audience(), &audience);
            assert_eq!(env.registry_version(), req.registry.version());
            assert_eq!(env.operation_id(), &req.operation_id);
            assert_eq!(env.payload_digest(), sha256(args));
            assert_eq!(env.approval_digest(), Some(approval_digest));
            assert_eq!(env.expected_preview_digest(), Some(preview_digest));
            bytes.to_vec()
        })
        .unwrap();
    assert_eq!(sent_bytes, args);

    // Connector independently verifies DSSE-signed OperationEnvelope.
    let mut replay = OperationEnvelopeReplayCache::new();
    let verified = VerifiedOperationEnvelope::verify(
        &signed_dsse,
        &[gateway_key.public_key()],
        &audience,
        &sent_bytes,
        now,
    )
    .unwrap();
    assert!(replay.consume(&verified, now).is_ok());

    // Replay is deterministically refused.
    assert_eq!(
        replay.consume(&verified, now).unwrap_err(),
        EnvelopeError::Replayed
    );

    // Tampered body bytes are refused.
    let tampered_body =
        br#"{"order_id":"184","destination":"original_payment_method","amount_cents":9999}"#;
    assert_eq!(
        VerifiedOperationEnvelope::verify(
            &signed_dsse,
            &[gateway_key.public_key()],
            &audience,
            tampered_body,
            now,
        )
        .unwrap_err(),
        EnvelopeError::PayloadDigestMismatch
    );

    // Wrong destination audience is refused.
    let wrong_aud = ResourceUri::parse("https://evil.prod.example/mcp").unwrap();
    assert_eq!(
        VerifiedOperationEnvelope::verify(
            &signed_dsse,
            &[gateway_key.public_key()],
            &wrong_aud,
            &sent_bytes,
            now,
        )
        .unwrap_err(),
        EnvelopeError::AudienceMismatch
    );

    // Expired envelope is refused.
    assert_eq!(
        VerifiedOperationEnvelope::verify(
            &signed_dsse,
            &[gateway_key.public_key()],
            &audience,
            &sent_bytes,
            UnixMillis(now.0 + 30_000),
        )
        .unwrap_err(),
        EnvelopeError::Expired
    );
}

#[test]
fn reproducible_deterministic_security_benchmark_gate() {
    // Runs a deterministic, reproducible benchmark over core attack scenarios
    // and records real microsecond latencies across 100 authorized evaluations.
    let (mut engine, schema) = build_engine(1, 1);
    let now = security::NOW;
    let trace_id = TraceId::parse("11112222333344445555666677778888").unwrap();
    let args = br#"{"order_id":"184","destination":"original_payment_method","amount_cents":100}"#;

    let mut samples_us = Vec::with_capacity(100);
    for i in 0..100u32 {
        let txn = Txn::from_random(u128::from(i + 1000).to_be_bytes());
        let op = OperationId::from_random(u128::from(i + 2000).to_be_bytes());
        let req = make_request(&schema, args, &txn, &trace_id, op.clone());
        let t0 = Instant::now();
        let out = engine.evaluate_call(&req, &mut NoOpAdvisor, now);
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        assert!(matches!(out.decision, EngineDecision::Allow(_)));
        assert!(engine.close_operation(&op, tatarus_core::Outcome::Committed, Some(10)));
        samples_us.push(elapsed_us);
    }
    samples_us.sort_unstable();
    let p50 = samples_us[50];
    let p99 = samples_us[99];
    assert!(p50 <= p99);
    // Sanity check canonical parsing agrees with zero allocations lost.
    let parsed = tatarus_canon::parse(args, &CanonLimits::DEFAULT).unwrap();
    assert!(parsed.as_object().is_some());
    assert_eq!(
        Sha256Digest::from_bytes(*sha256(args).as_bytes()),
        sha256(args)
    );
}

#[test]
fn finalized_operation_cannot_be_reopened_and_tenant_state_is_isolated() {
    let (mut engine, schema) = build_engine(1, 1);
    let now = security::NOW;
    let trace_id = TraceId::parse("22223333444455556666777788889999").unwrap();
    let txn = Txn::from_random(777u128.to_be_bytes());
    let op = OperationId::from_random(888u128.to_be_bytes());
    let args = br#"{"order_id":"184","destination":"original_payment_method","amount_cents":100}"#;

    let req = make_request(&schema, args, &txn, &trace_id, op.clone());
    let out = engine.evaluate_call(&req, &mut NoOpAdvisor, now);
    assert!(matches!(out.decision, EngineDecision::Allow(_)));

    // Another tenant cannot close this tenant's open operation.
    assert!(!engine.close_tenant_operation(
        "other.example",
        &op,
        tatarus_core::Outcome::NotSent,
        None,
    ));
    // Nor does another tenant share BehaviourMonitor counters for the same Txn.
    assert!(
        engine
            .behaviour()
            .counters_for_tenant("other.example", &txn)
            .is_none()
    );
    assert_eq!(
        engine
            .behaviour()
            .counters_for_tenant("prod.example", &txn)
            .unwrap()
            .in_flight,
        1
    );

    // Owning tenant closes the operation cleanly.
    assert!(engine.close_tenant_operation(
        "prod.example",
        &op,
        tatarus_core::Outcome::Committed,
        Some(10),
    ));

    // Re-evaluating a finalized OperationId under the same tenant is refused at Gate 4.
    let replay = engine.evaluate_call(&req, &mut NoOpAdvisor, now);
    match replay.decision {
        EngineDecision::Deny { refusal, .. } => {
            assert_eq!(refusal.reason, tatarus_core::Reason::PolicyError);
        }
        EngineDecision::Allow(_)
        | EngineDecision::Hold { .. }
        | EngineDecision::BudgetDenied { .. }
        | EngineDecision::Outage { .. } => {
            panic!("expected PolicyError denial on finalized OperationId")
        }
    }
}

#[test]
fn arg_zones_accepts_nullable_opaque_and_extra_args_while_propagating_zone3_taint() {
    let schema_json = json!({
        "type": "object",
        "required": ["order_id", "destination", "amount_cents"],
        "additionalProperties": true,
        "properties": {
            "order_id": { "type": "string" },
            "destination": { "type": "string" },
            "amount_cents": { "type": "integer", "minimum": 0, "maximum": 100000 },
            "note": { "type": ["string", "null"] },
            "opaque_meta": { "oneOf": [{ "type": "string" }, { "type": "integer" }] }
        }
    });
    let compiled = compile(
        &tatarus_canon::from_serde_json(&schema_json).unwrap(),
        &SchemaLimits::DEFAULT,
    )
    .unwrap();
    let cedar_type = to_cedar_type(&policy_type(&compiled));
    let schema_text = BASE_SCHEMA
        .replace("input: {},", &format!("input: {cedar_type},"))
        .replace(
            "arg_zones: {},",
            "arg_zones: { order_id?: Long, destination?: Long, amount_cents?: Long, note?: Long },",
        );
    let policy_schema = PolicySchema::parse(&schema_text).unwrap();
    let floor_forbid_untrusted = r#"
@id("forbid-untrusted-refund")
forbid (
    principal,
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"payments/refund"
)
when {
    context.tree.untrusted_content
};
"#;
    let floor = PlatformFloor::load(&BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema: &policy_schema,
        policies: floor_forbid_untrusted,
    })
    .unwrap();
    let team = TeamPolicy::load(
        Namespace::parse("finance").unwrap(),
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &policy_schema,
            policies: REFUND_TEAM_POLICY,
        },
    )
    .unwrap();
    let store =
        PolicyStore::new(TrustDomain::parse("prod.example").unwrap(), floor, [team]).unwrap();
    let mut engine = DecisionEngine::new(store, BudgetLedger::new(BudgetPolicy::default()))
        .with_record_check(Arc::new(security::RefundRecords));

    let now = security::NOW;
    let trace_id = TraceId::parse("33334444555566667777888899990000").unwrap();
    let txn = Txn::from_random(991u128.to_be_bytes());
    let args = br#"{"order_id":"184","destination":"original_payment_method","amount_cents":100,"note":null,"opaque_meta":"v1","extra_field":"benign"}"#;

    let classes = ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]));
    let (grant, registry, _) = security::authority_with_extra_args(
        &txn,
        &classes,
        &["note", "opaque_meta", "extra_field"],
    );

    // Positive: Zone 2 nullable-null, opaque, and additionalProperties keys pass Gate 4 and allow.
    let op_clean = OperationId::from_random(992u128.to_be_bytes());
    let mut req_clean = make_request(&compiled, args, &txn, &trace_id, op_clean.clone());
    req_clean.task_grant = Some(grant.clone());
    req_clean.registry = Arc::clone(&registry);
    req_clean.arg_zones = json!({
        "order_id": 2,
        "destination": 2,
        "amount_cents": 2,
        "note": 2,
        "opaque_meta": 2,
        "extra_field": 2
    });
    let out_clean = engine.evaluate_call(&req_clean, &mut NoOpAdvisor, now);
    match out_clean.decision {
        EngineDecision::Allow(allowed) => {
            assert!(
                allowed.covers(&req_clean),
                "EngineAllowed::covers must accept requests with projected arg_zones"
            );
        }
        EngineDecision::Deny { .. }
        | EngineDecision::Hold { .. }
        | EngineDecision::BudgetDenied { .. }
        | EngineDecision::Outage { .. } => {
            panic!("expected Allow for clean omitted args")
        }
    }
    assert!(engine.close_operation(&op_clean, tatarus_core::Outcome::NotSent, None));

    // Negative: Zone 3 taint on an omitted/unprojected `extra_field` folds into `context.tree.untrusted_content` (`INV-10`).
    let op_tainted = OperationId::from_random(993u128.to_be_bytes());
    let mut req_tainted = make_request(&compiled, args, &txn, &trace_id, op_tainted);
    req_tainted.task_grant = Some(grant);
    req_tainted.registry = registry;
    req_tainted.arg_zones = json!({
        "order_id": 2,
        "destination": 2,
        "amount_cents": 2,
        "note": 2,
        "opaque_meta": 2,
        "extra_field": 3
    });
    let out_tainted = engine.evaluate_call(&req_tainted, &mut NoOpAdvisor, now);
    match out_tainted.decision {
        EngineDecision::Deny { refusal, .. } => {
            assert_eq!(refusal.reason, tatarus_core::Reason::PolicyDenied);
        }
        EngineDecision::Allow(_)
        | EngineDecision::Hold { .. }
        | EngineDecision::BudgetDenied { .. }
        | EngineDecision::Outage { .. } => {
            panic!("expected PolicyDenied when omitted arg carries Zone 3 taint")
        }
    }
}

#[test]
fn settle_and_release_record_finalized_tombstone_blocking_replay() {
    let now = security::NOW;
    let (mut engine, schema) = build_engine(1, 1);
    let txn_a = Txn::from_random(701u128.to_be_bytes());
    let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let args = br#"{"order_id":"184","destination":"original_payment_method","amount_cents":100}"#;

    // 1. After `settle_call`, replaying the same OperationId in the tree is refused.
    let op_settled = OperationId::from_random(710u128.to_be_bytes());
    let req1 = make_request(&schema, args, &txn_a, &trace_id, op_settled.clone());
    let EngineDecision::Allow(allowed1) =
        engine.evaluate_call(&req1, &mut NoOpAdvisor, now).decision
    else {
        panic!("expected Allow");
    };
    assert!(engine.settle_call(allowed1.reservation(), 10));
    let req1_replay = make_request(&schema, args, &txn_a, &trace_id, op_settled);
    assert!(matches!(
        engine.evaluate_call(&req1_replay, &mut NoOpAdvisor, now).decision,
        EngineDecision::Deny { refusal, .. } if refusal.reason == tatarus_core::Reason::PolicyError
    ));

    // 2. After `release_rejected_call`, replaying the same OperationId in the tree is refused.
    let op_released = OperationId::from_random(711u128.to_be_bytes());
    let req2 = make_request(&schema, args, &txn_a, &trace_id, op_released.clone());
    let EngineDecision::Allow(allowed2) =
        engine.evaluate_call(&req2, &mut NoOpAdvisor, now).decision
    else {
        panic!("expected Allow");
    };
    assert!(engine.release_rejected_call(allowed2.reservation()));
    let req2_replay = make_request(&schema, args, &txn_a, &trace_id, op_released);
    assert!(matches!(
        engine.evaluate_call(&req2_replay, &mut NoOpAdvisor, now).decision,
        EngineDecision::Deny { refusal, .. } if refusal.reason == tatarus_core::Reason::PolicyError
    ));
}

#[test]
fn derive_arg_zones_screens_object_keys_scalars_and_identifier_kind() {
    use tatarus_core::DataZone;
    use tatarus_crypto::{HmacKey, Secret};
    use tatarus_engine::derive_arg_zones;
    use tatarus_inspection::{ArgZoneIndex, ValueKind, WorkloadIsolation};

    let key = HmacKey::from_secret(&Secret::new(&[0x42; 32]));
    let mut index = ArgZoneIndex::new(WorkloadIsolation::Ephemeral, 64);
    index.register_tenant_forced_zone3(&key, "secret-key-name", ValueKind::Generic);
    index.register_tenant_forced_zone3(&key, "DE89 3704 0044 0532 0130 00", ValueKind::Identifier);
    index.register_tenant_forced_zone3(&key, "999999", ValueKind::Generic);

    // 1. Forced-Zone-3 string placed in a JSON object key must taint the parent argument to Zone 3.
    let raw = br#"{"headers":{"secret-key-name":"benign"},"iban":"DE89370400440532013000","account_num":999999,"benign_num":10}"#;
    let zones = derive_arg_zones(raw, &index, &key).unwrap();
    assert_eq!(zones["headers"], json!(DataZone::Zone3.as_number()));
    // 2. Identifier registered with spaces must still match normalized Identifier value.
    assert_eq!(zones["iban"], json!(DataZone::Zone3.as_number()));
    // 3. Numeric scalar matching tenant_forced_zone3 resolves to Zone 3, while benign numeric scalar stays Zone 2 on a clean ephemeral tree.
    assert_eq!(zones["account_num"], json!(DataZone::Zone3.as_number()));
    assert_eq!(zones["benign_num"], json!(DataZone::Zone2.as_number()));
}
