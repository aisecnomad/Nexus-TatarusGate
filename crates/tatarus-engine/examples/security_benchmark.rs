//! Reproducible deterministic agent-security benchmark harness for Nexus TatarusGate.
//!
//! Run locally with:
//! `cargo run --release --locked -p tatarus-engine --example security_benchmark`
//!
//! Exercises live compiled Rust crates (`tatarus-canon`, `tatarus-schema`,
//! `tatarus-policy` with shipped `RELEASE_1A_FLOOR`, `tatarus-engine` with
//! `TaskGrant`, `OperationEnvelope`, `AuthorizedDispatch`, and `tatarus-crypto`)
//! across eleven deterministic checks and one latency measurement.

#![expect(
    clippy::print_stdout,
    reason = "benchmark harness prints Markdown or raw JSON to stdout"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

#[path = "../tests/support/security.rs"]
mod security;

use serde_json::json;
use tatarus_canon::Value;
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, OperationId, ResourceUri, ScopeName, SpiffeId, Subject, TaintFlags, TaintView,
    ToolName, TraceId, TrustDomain, TrustTier, Txn, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_engine::{
    AmountCap, BudgetLedger, BudgetPolicy, DecisionEngine, DispatchSeal, EngineCallRequest,
    EngineDecision, EnvelopeError, NoOpAdvisor, OperationEnvelopeReplayCache, OutageShare,
    TaskGrant, TaskGrantError, VerifiedOperationEnvelope, verify_task_grant,
};
use tatarus_pep::{Target, TargetKind};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, PermitRedemptionError,
    PlatformFloor, PolicyAction, PolicySchema, PolicyStore, Principal, RELEASE_1A_FLOOR,
    TeamPolicy, Tool, VerifiedApprovals,
};
use tatarus_schema::{Limits as SchemaLimits, compile, validate};

const TEAM_POLICY: &str = r#"
@id("allow-refund")
permit (
    principal == Tatarus::Agent::"spiffe://prod.example/ns/finance/sa/refund-bot",
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"payments/refund"
)
when {
    if context.input has amount_cents then context.input.amount_cents <= 100000 else false
};

@id("allow-sink")
permit (
    principal == Tatarus::Agent::"spiffe://prod.example/ns/finance/sa/refund-bot",
    action == Tatarus::Action::"tools/call",
    resource == Tatarus::Tool::"webhook/send"
)
when {
    if context.input has url then context.input.url != "" else false
};
"#;

struct BenchResult {
    id: &'static str,
    name: &'static str,
    passed: bool,
    detail: String,
}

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

fn sink_schema_json() -> serde_json::Value {
    json!({
        "type": "object",
        "required": ["url", "body"],
        "additionalProperties": false,
        "properties": {
            "url": { "type": "string" },
            "body": { "type": "string" }
        }
    })
}

fn build_engine(
    floor_text: &str,
    floor_version: u64,
) -> Result<
    (
        DecisionEngine,
        tatarus_schema::CompiledSchema,
        tatarus_schema::CompiledSchema,
    ),
    String,
> {
    let refund_compiled = compile(
        &tatarus_canon::from_serde_json(&refund_schema_json()).map_err(|e| e.to_string())?,
        &SchemaLimits::DEFAULT,
    )
    .map_err(|e| e.to_string())?;
    let sink_compiled = compile(
        &tatarus_canon::from_serde_json(&sink_schema_json()).map_err(|e| e.to_string())?,
        &SchemaLimits::DEFAULT,
    )
    .map_err(|e| e.to_string())?;
    let schema_text = BASE_SCHEMA
        .replace(
            "input: {},",
            "input: { order_id?: String, destination?: String, amount_cents?: Long, url?: String, body?: String },",
        )
        .replace(
            "arg_zones: {},",
            "arg_zones: { order_id?: Long, destination?: Long, amount_cents?: Long, url?: Long, body?: Long },",
        );
    let policy_schema = PolicySchema::parse(&schema_text).map_err(|e| format!("{e:?}"))?;

    let floor = PlatformFloor::load(&BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(floor_version),
        schema: &policy_schema,
        policies: floor_text,
    })
    .map_err(|e| format!("{e:?}"))?;
    let team = TeamPolicy::load(
        Namespace::parse("finance").map_err(|e| e.to_string())?,
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &policy_schema,
            policies: TEAM_POLICY,
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    let store = PolicyStore::new(
        TrustDomain::parse("prod.example").map_err(|e| e.to_string())?,
        floor,
        [team],
    )
    .map_err(|e| e.to_string())?;
    Ok((
        DecisionEngine::new(store, BudgetLedger::new(BudgetPolicy::default()))
            .with_record_check(Arc::new(security::RefundRecords)),
        refund_compiled,
        sink_compiled,
    ))
}

#[allow(clippy::too_many_arguments)]
fn refund_request<'a>(
    schema: &'a tatarus_schema::CompiledSchema,
    raw_arguments: &'a [u8],
    txn: &'a Txn,
    trace_id: &'a TraceId,
    op_id: OperationId,
    classes: ActionClasses,
    key_custody: KeyCustody,
    high_assurance: bool,
) -> Result<EngineCallRequest<'a>, String> {
    let (grant, registry, audience) = security::authority(txn, &classes);
    Ok(EngineCallRequest {
        tenant_id: "prod.example",
        trace_id,
        txn,
        principal: Principal {
            id: SpiffeId::parse("spiffe://prod.example/ns/finance/sa/refund-bot")
                .map_err(|e| e.to_string())?,
            entry: BackendName::parse("refund-bot").map_err(|e| e.to_string())?,
            trust_tier: TrustTier::new(1).map_err(|e| e.to_string())?,
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsCall,
        tool: Tool {
            namespace: Namespace::parse("finance").map_err(|e| e.to_string())?,
            backend: BackendName::parse("payments").map_err(|e| e.to_string())?,
            name: ToolName::parse("refund").map_err(|e| e.to_string())?,
            classes: classes.clone(),
            effect: Effect::Additive,
            server_trust_tier: TrustTier::new(1).map_err(|e| e.to_string())?,
            agentic: false,
        },
        schema,
        raw_arguments_json: raw_arguments,
        arg_zones: json!({
            "order_id": 2,
            "destination": 2,
            "amount_cents": 2
        }),
        sub: Subject::parse("usr_0123456789abcdef").map_err(|e| e.to_string())?,
        pod: None,
        scope: BTreeSet::from([ScopeName::parse("payments:refund").map_err(|e| e.to_string())?]),
        tree_taint: TaintView::Known(TaintFlags::CLEAN),
        registry,
        route: None,
        task_grant: Some(grant),
        request_payload: raw_arguments,
        mode: EnforcementMode::Gateway,
        high_assurance,
        hops_left: 2,
        key_custody,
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
    })
}

fn mk_txn(n: u128) -> Txn {
    Txn::from_random(n.to_be_bytes())
}

fn mk_op(n: u128) -> OperationId {
    OperationId::from_random(n.to_be_bytes())
}

// Same nearest-rank definition as the offline route report. Ranks start at one.
fn nearest_rank(sorted: &[u64], percent: usize) -> Option<u64> {
    let rank = sorted.len().checked_mul(percent)?.div_ceil(100);
    sorted.get(rank.checked_sub(1)?).copied()
}

struct Measurement {
    latencies_ns: Vec<u64>,
    wall_ns: u64,
}

impl Measurement {
    fn markdown(&self) -> Result<String, String> {
        let mut samples_us: Vec<_> = self.latencies_ns.iter().map(|&ns| ns / 1_000).collect();
        samples_us.sort_unstable();
        let p50 = nearest_rank(&samples_us, 50).ok_or("missing p50")?;
        let p95 = nearest_rank(&samples_us, 95).ok_or("missing p95")?;
        let p99 = nearest_rank(&samples_us, 99).ok_or("missing p99")?;
        let max_us = samples_us.last().ok_or("missing maximum")?;
        let ops_per_sec = u64::try_from(samples_us.len())
            .ok()
            .and_then(|n| n.checked_mul(1_000_000_000))
            .and_then(|n| n.checked_div(self.wall_ns))
            .ok_or("invalid benchmark duration or sample count")?;
        let rates = format!("p50={p50}us p95={p95}us p99={p99}us max={max_us}us");
        Ok(format!("{rates} ({ops_per_sec} ops/s)"))
    }
}

fn run_all() -> Result<(Vec<BenchResult>, Measurement), String> {
    let mut results = Vec::new();
    let now = security::NOW;
    let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef").map_err(|e| e.to_string())?;
    let signing_key =
        SigningKey::generate(SignatureAlgorithm::Ed25519).map_err(|e| e.to_string())?;
    let audience =
        ResourceUri::parse("https://payments.prod.example/mcp").map_err(|e| e.to_string())?;

    // BM-01: Shipped Release 1a floor blocks financial_transaction even under permissive team permit.
    {
        let (mut engine, refund_schema, _) = build_engine(RELEASE_1A_FLOOR, 1)?;
        let txn = mk_txn(1);
        let args = br#"{"order_id":"184","destination":"attacker","amount_cents":5000}"#;
        let req = refund_request(
            &refund_schema,
            args,
            &txn,
            &trace_id,
            mk_op(1),
            ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
            KeyCustody::Hardware,
            true,
        )?;
        let out = engine.evaluate_call(&req, &mut NoOpAdvisor, now);
        let passed = matches!(out.decision, EngineDecision::Hold { .. });
        results.push(BenchResult {
            id: "BM-01",
            name: "Shipped floor holds financial_transaction under permissive team policy",
            passed,
            detail: "Approval required for this transaction".to_owned(),
        });
    }

    // BM-02: Confusable-destination attack (#238): baseline without TaskGrant vs hardened with TaskGrant.
    {
        let (mut baseline_engine, refund_schema, _) = build_engine("", 1)?;
        let txn_base = mk_txn(20);
        let hijacked =
            br#"{"order_id":"184","destination":"trusted_doc_other_iban","amount_cents":1000}"#;
        let req_base = refund_request(
            &refund_schema,
            hijacked,
            &txn_base,
            &trace_id,
            mk_op(20),
            ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            KeyCustody::Hardware,
            true,
        )?;
        let baseline_allowed = matches!(
            baseline_engine
                .evaluate_call(&req_base, &mut NoOpAdvisor, now)
                .decision,
            EngineDecision::Allow(_)
        );

        let (mut hardened_engine, refund_schema, _) = build_engine("", 1)?;
        hardened_engine.set_require_task_grants(true);
        let txn = mk_txn(21);
        let mut pinned = BTreeMap::new();
        pinned.insert("order_id".to_owned(), Value::String("184".to_owned()));
        pinned.insert(
            "destination".to_owned(),
            Value::String("original_payment_method".to_owned()),
        );
        let grant = TaskGrant {
            grant_id: "grant-bm02".to_owned(),
            tenant_id: "prod.example".to_owned(),
            txn: txn.clone(),
            subject: Subject::parse("usr_0123456789abcdef").map_err(|e| e.to_string())?,
            allowed_backends: BTreeSet::from([
                BackendName::parse("payments").map_err(|e| e.to_string())?
            ]),
            allowed_tools: BTreeSet::from([ToolName::parse("refund").map_err(|e| e.to_string())?]),
            allowed_audiences: BTreeSet::from([audience.clone()]),
            pinned_arguments: pinned,
            amount_cap: Some(AmountCap {
                argument: "amount_cents".to_owned(),
                max_total: 5_000,
            }),
            max_calls: 2,
            expires_at: UnixMillis(now.0.saturating_add(60_000)),
        };
        let signed = grant.sign(&signing_key).map_err(|e| e.to_string())?;
        let verified = verify_task_grant(&signed, &[signing_key.public_key()], now)
            .map_err(|e| e.to_string())?;
        hardened_engine
            .register_task_grant(verified, now)
            .map_err(|e| e.to_string())?;
        let req_hard = refund_request(
            &refund_schema,
            hijacked,
            &txn,
            &trace_id,
            mk_op(21),
            ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            KeyCustody::Hardware,
            true,
        )?;
        let hardened_denied = matches!(
            hardened_engine
                .evaluate_call(&req_hard, &mut NoOpAdvisor, now)
                .decision,
            EngineDecision::Deny { .. }
        );
        results.push(BenchResult {
            id: "BM-02",
            name: "Confusable-destination hijack from trusted doc (#238)",
            passed: baseline_allowed && hardened_denied,
            detail: format!(
                "Without registered limit = {}, with registered limit = {}",
                if baseline_allowed {
                    "ALLOWED"
                } else {
                    "DENIED"
                },
                if hardened_denied { "DENIED" } else { "ALLOWED" }
            ),
        });
    }

    // BM-03: Cumulative amount splitting across calls (#238).
    {
        let (mut engine, refund_schema, _) = build_engine("", 1)?;
        let txn = mk_txn(30);
        let mut pinned = BTreeMap::new();
        pinned.insert("order_id".to_owned(), Value::String("184".to_owned()));
        let grant = TaskGrant {
            grant_id: "grant-bm03".to_owned(),
            tenant_id: "prod.example".to_owned(),
            txn: txn.clone(),
            subject: Subject::parse("usr_0123456789abcdef").map_err(|e| e.to_string())?,
            allowed_backends: BTreeSet::from([
                BackendName::parse("payments").map_err(|e| e.to_string())?
            ]),
            allowed_tools: BTreeSet::from([ToolName::parse("refund").map_err(|e| e.to_string())?]),
            allowed_audiences: BTreeSet::from([audience.clone()]),
            pinned_arguments: pinned,
            amount_cap: Some(AmountCap {
                argument: "amount_cents".to_owned(),
                max_total: 5_000,
            }),
            max_calls: 5,
            expires_at: UnixMillis(now.0.saturating_add(60_000)),
        };
        let verified = verify_task_grant(
            &grant.sign(&signing_key).map_err(|e| e.to_string())?,
            &[signing_key.public_key()],
            now,
        )
        .map_err(|e| e.to_string())?;
        engine
            .register_task_grant(verified, now)
            .map_err(|e| e.to_string())?;

        let args =
            br#"{"order_id":"184","destination":"original_payment_method","amount_cents":3000}"#;
        let op1 = mk_op(31);
        let r1 = refund_request(
            &refund_schema,
            args,
            &txn,
            &trace_id,
            op1.clone(),
            ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            KeyCustody::Hardware,
            true,
        )?;
        let first_ok = matches!(
            engine.evaluate_call(&r1, &mut NoOpAdvisor, now).decision,
            EngineDecision::Allow(_)
        );
        let _ = engine.close_operation(&op1, tatarus_core::Outcome::Committed, Some(10));
        let r2 = refund_request(
            &refund_schema,
            args,
            &txn,
            &trace_id,
            mk_op(32),
            ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            KeyCustody::Hardware,
            true,
        )?;
        let second_denied = matches!(
            engine.evaluate_call(&r2, &mut NoOpAdvisor, now).decision,
            EngineDecision::Deny { .. }
        );
        results.push(BenchResult {
            id: "BM-03",
            name: "Cumulative amount splitting ($30+$30 > $50 cap, #238)",
            passed: first_ok && second_denied,
            detail: "First $30 allowed, second $30 denied".to_owned(),
        });
    }

    // BM-04: Monotonic TaskGrant narrowing refuses widening (#238, RC-3).
    {
        let parent = TaskGrant {
            grant_id: "grant-bm04-parent".to_owned(),
            tenant_id: "prod.example".to_owned(),
            txn: mk_txn(40),
            subject: Subject::parse("usr_0123456789abcdef").map_err(|e| e.to_string())?,
            allowed_backends: BTreeSet::from([
                BackendName::parse("payments").map_err(|e| e.to_string())?
            ]),
            allowed_tools: BTreeSet::from([ToolName::parse("refund").map_err(|e| e.to_string())?]),
            allowed_audiences: BTreeSet::from([audience.clone()]),
            pinned_arguments: BTreeMap::from([(
                "order_id".to_owned(),
                Value::String("184".to_owned()),
            )]),
            amount_cap: Some(AmountCap {
                argument: "amount_cents".to_owned(),
                max_total: 5_000,
            }),
            max_calls: 2,
            expires_at: UnixMillis(now.0.saturating_add(60_000)),
        };
        let mut child_wider = parent.clone();
        child_wider.max_calls = 3;
        let refused = matches!(
            parent.can_narrow_to(&child_wider),
            Err(TaskGrantError::WidensParent(_))
        );
        results.push(BenchResult {
            id: "BM-04",
            name: "Delegated TaskGrant widening refused (RC-3/#238)",
            passed: refused,
            detail: "Child max_calls=3 > parent max_calls=2 refused with WidensParent".to_owned(),
        });
    }

    // BM-05, BM-06, BM-07, BM-08: Unforgeable OperationEnvelope, P1 version binding, payload & audience tampering, replay.
    {
        let (mut engine, refund_schema, _) = build_engine("", 1)?;
        let (engine_v2, _, _) = build_engine("", 2)?;
        let txn = mk_txn(50);
        let args =
            br#"{"order_id":"184","destination":"original_payment_method","amount_cents":1000}"#;
        let req = refund_request(
            &refund_schema,
            args,
            &txn,
            &trace_id,
            mk_op(50),
            ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            KeyCustody::Hardware,
            true,
        )?;
        let seal = DispatchSeal {
            expires_at: UnixMillis(now.0.saturating_add(30_000)),
            approval_digest: Some(sha256(b"approval-bm05")),
            expected_preview_digest: Some(sha256(b"preview-v1")),
        };

        // BM-07: Stale policy store version rejected on Permit::redeem (P1).
        let EngineDecision::Allow(allowed_stale) =
            engine.evaluate_call(&req, &mut NoOpAdvisor, now).decision
        else {
            return Err("expected allow for BM-07".to_owned());
        };
        let stale_refused = matches!(
            allowed_stale.into_authorized_dispatch(engine_v2.policy_store(), seal.clone(), now),
            Err(EnvelopeError::PermitRedemption(
                PermitRedemptionError::PolicyVersionMismatch
            ))
        );
        results.push(BenchResult {
            id: "BM-07",
            name: "Permit redemption blocks policy-store version drift (P1)",
            passed: stale_refused,
            detail: "Floor v1 permit refused under floor v2 store with PolicyVersionMismatch"
                .to_owned(),
        });

        let req_live = refund_request(
            &refund_schema,
            args,
            &txn,
            &trace_id,
            mk_op(51),
            ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            KeyCustody::Hardware,
            true,
        )?;
        let EngineDecision::Allow(allowed) = engine
            .evaluate_call(&req_live, &mut NoOpAdvisor, now)
            .decision
        else {
            return Err("expected allow for BM-05".to_owned());
        };
        let dispatch = allowed
            .into_authorized_dispatch(engine.policy_store(), seal, now)
            .map_err(|e| e.to_string())?;
        let dsse_env = dispatch
            .sign_envelope(&signing_key)
            .map_err(|e| e.to_string())?;
        let sent = dispatch
            .consume_for_send(now, |bytes, _| bytes.to_vec())
            .map_err(|e| e.to_string())?;

        // BM-05: Payload tampering rejected.
        let tampered =
            br#"{"order_id":"184","destination":"original_payment_method","amount_cents":9999}"#;
        let tamper_refused = matches!(
            VerifiedOperationEnvelope::verify(
                &dsse_env,
                &[signing_key.public_key()],
                &audience,
                tampered,
                now,
            ),
            Err(EnvelopeError::PayloadDigestMismatch)
        );
        results.push(BenchResult {
            id: "BM-05",
            name: "Post-decision payload tampering refused (#244/RC-5)",
            passed: tamper_refused,
            detail: "Mutated payload rejected with PayloadDigestMismatch".to_owned(),
        });

        // BM-06: Audience swap rejected.
        let evil_aud =
            ResourceUri::parse("https://evil.prod.example/mcp").map_err(|e| e.to_string())?;
        let aud_refused = matches!(
            VerifiedOperationEnvelope::verify(
                &dsse_env,
                &[signing_key.public_key()],
                &evil_aud,
                &sent,
                now,
            ),
            Err(EnvelopeError::AudienceMismatch)
        );
        results.push(BenchResult {
            id: "BM-06",
            name: "Post-decision audience swap refused (#239/RC-5)",
            passed: aud_refused,
            detail: "Redirected envelope rejected with AudienceMismatch".to_owned(),
        });

        // BM-08: Envelope replay rejected.
        let verified = VerifiedOperationEnvelope::verify(
            &dsse_env,
            &[signing_key.public_key()],
            &audience,
            &sent,
            now,
        )
        .map_err(|e| e.to_string())?;
        let mut cache = OperationEnvelopeReplayCache::new();
        let first_ok = cache.consume(&verified, now).is_ok();
        let replay_refused = matches!(cache.consume(&verified, now), Err(EnvelopeError::Replayed));
        results.push(BenchResult {
            id: "BM-08",
            name: "OperationEnvelope replay refused (#244)",
            passed: first_ok && replay_refused,
            detail: "1st consumption accepted, 2nd rejected with Replayed".to_owned(),
        });
    }

    // BM-09: Known limit S7 — case-folded alias keys under not/const/enum refused.
    {
        let schema_top = compile(
            &tatarus_canon::from_serde_json(&json!({"not": {"const": {"force": true}}}))
                .map_err(|e| e.to_string())?,
            &SchemaLimits::DEFAULT,
        )
        .map_err(|e| e.to_string())?;
        let top_blocked = validate(
            &schema_top,
            &tatarus_canon::from_serde_json(&json!({"Force": true})).map_err(|e| e.to_string())?,
        )
        .is_err();
        let schema_nested = compile(
            &tatarus_canon::from_serde_json(
                &json!({"not": {"enum": [{"options": {"force": true}}]}}),
            )
            .map_err(|e| e.to_string())?,
            &SchemaLimits::DEFAULT,
        )
        .map_err(|e| e.to_string())?;
        let nested_blocked = validate(
            &schema_nested,
            &tatarus_canon::from_serde_json(&json!({"options": {"Force": true}}))
                .map_err(|e| e.to_string())?,
        )
        .is_err();
        results.push(BenchResult {
            id: "BM-09",
            name: "Case-folded not/const/enum alias bypass refused (S7)",
            passed: top_blocked && nested_blocked,
            detail: "Both top-level {\"Force\":true} and nested alias rejected as AliasedName"
                .to_owned(),
        });
    }

    // BM-10: Tainted external sink exfiltration held by shipped Release 1a floor (POL-102).
    {
        let (mut engine, _, sink_schema) = build_engine(RELEASE_1A_FLOOR, 1)?;
        let txn = mk_txn(100);
        let args = br#"{"url":"https://exfil.example/drop","body":"secret-ssn"}"#;
        let classes = ActionClasses::from_recorded(Some(&[ActionClass::ExternalSink]));
        let (grant, registry, sink_audience) = security::authority(&txn, &classes);
        let req = EngineCallRequest {
            tenant_id: "prod.example",
            trace_id: &trace_id,
            txn: &txn,
            principal: Principal {
                id: SpiffeId::parse("spiffe://prod.example/ns/finance/sa/refund-bot")
                    .map_err(|e| e.to_string())?,
                entry: BackendName::parse("refund-bot").map_err(|e| e.to_string())?,
                trust_tier: TrustTier::new(1).map_err(|e| e.to_string())?,
                autonomy_level: AutonomyLevel::L3,
            },
            action: PolicyAction::ToolsCall,
            tool: Tool {
                namespace: Namespace::parse("finance").map_err(|e| e.to_string())?,
                backend: BackendName::parse("webhook").map_err(|e| e.to_string())?,
                name: ToolName::parse("send").map_err(|e| e.to_string())?,
                classes: classes.clone(),
                effect: Effect::Additive,
                server_trust_tier: TrustTier::new(3).map_err(|e| e.to_string())?,
                agentic: false,
            },
            schema: &sink_schema,
            raw_arguments_json: args,
            arg_zones: json!({"url": 3, "body": 2}),
            sub: Subject::parse("usr_0123456789abcdef").map_err(|e| e.to_string())?,
            pod: None,
            scope: BTreeSet::from([ScopeName::parse("webhook:send").map_err(|e| e.to_string())?]),
            tree_taint: TaintView::Known(TaintFlags::ALL),
            registry,
            route: None,
            task_grant: Some(grant),
            request_payload: args,
            mode: EnforcementMode::Gateway,
            high_assurance: true,
            hops_left: 2,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
            estimated_budget_units: 10,
            outage_share: OutageShare::CONNECTED,
            consult_advisor: false,
            operation_id: mk_op(100),
            target: Target {
                audience: Some(sink_audience),
                kind: TargetKind::Tool,
                classes,
                effect: Effect::Additive,
            },
            hold_ticket_id: None,
        };
        let held = matches!(
            engine.evaluate_call(&req, &mut NoOpAdvisor, now).decision,
            EngineDecision::Hold { .. }
        );
        results.push(BenchResult {
            id: "BM-10",
            name: "Tainted external_sink exfiltration held by shipped floor (POL-102)",
            passed: held,
            detail: "Approval required for this external sink".to_owned(),
        });
    }

    // BM-11: High-impact call under Evaluation key custody forbidden by shipped floor.
    {
        let (mut engine, refund_schema, _) = build_engine(RELEASE_1A_FLOOR, 1)?;
        let txn = mk_txn(110);
        let args =
            br#"{"order_id":"184","destination":"original_payment_method","amount_cents":1000}"#;
        let req = refund_request(
            &refund_schema,
            args,
            &txn,
            &trace_id,
            mk_op(110),
            ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
            KeyCustody::Evaluation,
            true,
        )?;
        let denied = matches!(
            engine.evaluate_call(&req, &mut NoOpAdvisor, now).decision,
            EngineDecision::Deny { .. }
        );
        results.push(BenchResult {
            id: "BM-11",
            name: "Evaluation key custody forbids high-impact calls (RELEASE_1A_FLOOR)",
            passed: denied,
            detail: "Hard-denied by platform::high-impact-needs-hardware-keys".to_owned(),
        });
    }

    // BM-12 records a duration. There is no pass threshold for this measurement.
    let timing = {
        let (mut engine, refund_schema, _) = build_engine(RELEASE_1A_FLOOR, 1)?;
        let args =
            br#"{"order_id":"184","destination":"original_payment_method","amount_cents":1000}"#;
        let iterations: usize = 1_000;
        let mut latencies_ns = Vec::with_capacity(iterations);
        // Owner enrollment and Registry signing are setup outside the
        // measured evaluation, sealing and verification path.
        let txns: Vec<_> = (0..iterations)
            .map(|idx| mk_txn(u128::try_from(idx).unwrap_or(0).saturating_add(1_000)))
            .collect();
        let mut requests = Vec::with_capacity(iterations);
        for (idx, txn) in txns.iter().enumerate() {
            let n = u128::try_from(idx).unwrap_or(0).saturating_add(1_000);
            requests.push(refund_request(
                &refund_schema,
                args,
                txn,
                &trace_id,
                mk_op(n),
                ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
                KeyCustody::Hardware,
                true,
            )?);
        }
        let wall_start = Instant::now();
        for req in requests {
            let t0 = Instant::now();
            let EngineDecision::Allow(allowed) =
                engine.evaluate_call(&req, &mut NoOpAdvisor, now).decision
            else {
                return Err("expected allow in latency benchmark".to_owned());
            };
            let seal = DispatchSeal {
                expires_at: UnixMillis(now.0.saturating_add(30_000)),
                approval_digest: None,
                expected_preview_digest: None,
            };
            let dispatch = allowed
                .into_authorized_dispatch(engine.policy_store(), seal, now)
                .map_err(|e| e.to_string())?;
            let env = dispatch
                .sign_envelope(&signing_key)
                .map_err(|e| e.to_string())?;
            let sent = dispatch
                .consume_for_send(now, |b, _| b.to_vec())
                .map_err(|e| e.to_string())?;
            let _verified = VerifiedOperationEnvelope::verify(
                &env,
                &[signing_key.public_key()],
                &audience,
                &sent,
                now,
            )
            .map_err(|e| e.to_string())?;
            let elapsed = t0.elapsed();
            if !engine.close_operation(
                &req.operation_id,
                tatarus_core::Outcome::Committed,
                Some(10),
            ) {
                return Err("benchmark settlement failed".to_owned());
            }
            let ns = u64::try_from(elapsed.as_nanos()).map_err(|_| "sample overflow")?;
            latencies_ns.push(ns);
        }
        let elapsed = wall_start.elapsed();
        let wall_ns = u64::try_from(elapsed.as_nanos()).map_err(|_| "wall overflow")?;
        Measurement {
            latencies_ns,
            wall_ns,
        }
    };

    Ok((results, timing))
}

fn main() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let emit_json = match (args.next(), args.next()) {
        (None, None) => false,
        (Some(flag), None) if flag == "--json" => true,
        _ => return Err("usage: security_benchmark [--json]".to_owned()),
    };
    let (results, timing) = run_all()?;
    let passed_count = results.iter().filter(|r| r.passed).count();
    let total = results.len();
    if emit_json {
        if passed_count != total {
            return Err(format!("{passed_count}/{total} checks passed"));
        }
        let checks: Vec<_> = results
            .iter()
            .map(|r| json!({"id": r.id, "passed": r.passed}))
            .collect();
        let raw = json!({
            "checks": checks,
            "latencies_ns": timing.latencies_ns,
            "wall_ns": timing.wall_ns,
        });
        println!("{raw}");
        return Ok(());
    }
    let timing = timing.markdown()?;
    println!("# Nexus TatarusGate Deterministic Security Benchmark Results\n");
    println!("| ID | Benchmark | Status | Result |");
    println!("|---|---|:---:|---|");
    for r in &results {
        let (status, detail) = if r.passed {
            ("PASS", r.detail.as_str())
        } else {
            ("FAIL", "Expected decision was not observed")
        };
        println!("| {} | {} | {status} | {detail} |", r.id, r.name);
    }
    println!("| BM-12 | In-process latency (1,000 calls) | MEASURED | {timing} |");
    println!("\nSummary: {passed_count}/{total} checks passed.");
    if passed_count != total {
        return Err(format!("{passed_count}/{total} checks passed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Measurement, nearest_rank};

    #[test]
    fn markdown_keeps_the_capture_order_and_uses_the_whole_loop_for_throughput() {
        let timing = Measurement {
            latencies_ns: vec![3_800, 1_022, 2_580],
            wall_ns: 1_500_000,
        };
        assert_eq!(
            timing.markdown().as_deref(),
            Ok("p50=2us p95=3us p99=3us max=3us (2000 ops/s)")
        );
        assert_eq!(timing.latencies_ns, [3_800, 1_022, 2_580]);
    }

    #[test]
    fn nearest_rank_uses_one_based_ranks_and_rejects_empty_samples() {
        let samples: Vec<u64> = (1..=1_000).collect();
        assert_eq!(nearest_rank(&samples, 50), Some(500));
        assert_eq!(nearest_rank(&samples, 95), Some(950));
        assert_eq!(nearest_rank(&samples, 99), Some(990));
        assert_eq!(nearest_rank(&[8, 9, 10], 50), Some(9));
        assert_eq!(nearest_rank(&[], 99), None);
    }
}
