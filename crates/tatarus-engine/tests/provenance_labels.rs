//! Per-value provenance in the Engine (`CR-20`). Every declared argument carries a
//! label derived from the tree's index; the bundle's sink policy decides which sinks
//! a label may reach, independent of the tree's taint booleans; a verified approval
//! releases an argument and is recorded; and a bundle that opts in lets a call made
//! only of trusted values proceed on a tree whose coarse taint says it has read
//! untrusted content. With the default rules nothing changes: the existing suites
//! are the oracle for that, and the default-rules cases here pin the same outcomes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::collections::BTreeSet;

use serde_json::{Value as JsonValue, json};
use support::{TRUSTED_MEMO, UNTRUSTED_MEMO, make_request, single_class, zone_index, zone_key};
use tatarus_core::provenance::{Approver, Origin, Provenance, SensitiveClass, SinkClass};
use tatarus_core::{
    ActionClass, DataZone, Effect, Namespace, OperationId, Reason, RuleId, Stage, TaintFlags,
    TaintView, ToolName, TraceId, TrustDomain, Txn, UnixMillis,
};
use tatarus_crypto::HmacKey;
use tatarus_engine::{
    BudgetLedger, CoarseTaintCheck, DecisionEngine, EngineAllowed, EngineDecision,
    EvaluationOutput, NoOpAdvisor, ProvenanceRules, RecordedOutcome, SINK_DENIAL_REASON,
    tool_sinks,
};
use tatarus_inspection::{ArgZoneIndex, ValueKind};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleOwner, BundleSource, BundleVersion, PlatformFloor,
    PolicySchema, PolicyStore, TeamPolicy, VerifiedApprovals, compile_rules,
};
use tatarus_schema::{CompiledSchema, Limits as SchemaLimits, compile, policy_type, to_cedar_type};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

/// A refund with an amount and a memo.
fn memo_schema() -> CompiledSchema {
    let raw = r#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["amount_usd"],
        "properties": {
            "amount_usd": { "type": "number", "minimum": 0 },
            "memo": { "type": "string" }
        }
    }"#;
    let value = tatarus_canon::parse(raw.as_bytes(), &tatarus_canon::Limits::DEFAULT).unwrap();
    compile(&value, &SchemaLimits::DEFAULT).unwrap()
}

/// A store whose team permits a memo from Zone 2 or better and, when `hold_on_taint`
/// is set, holds every call on a tree that has read untrusted content: the coarse
/// check as a bundle writes it today.
fn store(schema: &CompiledSchema, hold_on_taint: bool) -> PolicyStore {
    let cedar_type = to_cedar_type(&policy_type(schema));
    let schema_text = BASE_SCHEMA
        .replace("input: {},", &format!("input: {cedar_type},"))
        .replace(
            "arg_zones: {},",
            "arg_zones: { amount_usd?: Long, memo?: Long },",
        );
    let parsed = PolicySchema::parse(&schema_text).unwrap();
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
    let namespace = Namespace::parse("payments").unwrap();
    let mut team_text = String::from(
        r#"
@id("payments.team-permit-refund")
permit (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.scope.contains("payments:write") &&
    (if context.input has memo then
        (context.arg_zones has memo && context.arg_zones.memo <= 2)
    else
        true)
};
"#,
    );
    if hold_on_taint {
        let json_rules = r#"[
            {
                "id": "team-json-hold-tainted-tree",
                "action_class": "financial_transaction",
                "match": { "tool": "issue_refund" },
                "when": { "tree.untrusted_content": { "eq": true } },
                "effect": "require_approval",
                "approvers": { "group": "finance-leads", "rota": "finance-oncall" }
            }
        ]"#;
        team_text
            .push_str(&compile_rules(&BundleOwner::Team(namespace.clone()), json_rules).unwrap());
    }
    let team = TeamPolicy::load(
        namespace,
        &BundleSource {
            policies: &team_text,
            version: BundleVersion(1),
            schema: &parsed,
            annotation_semantics: ANNOTATION_SEMANTICS,
        },
    )
    .unwrap();
    PolicyStore::new(TrustDomain::parse("corp.example").unwrap(), floor, [team]).unwrap()
}

fn page_origin() -> Origin {
    Origin::ToolResult {
        tool: ToolName::parse("fetch_page").unwrap(),
        call: OperationId::parse("op-00000000-0000-4000-8000-0000000000aa").unwrap(),
    }
}

struct Fixture {
    schema: CompiledSchema,
    engine: DecisionEngine,
    trace: TraceId,
    txn: Txn,
    index: ArgZoneIndex,
    key: HmacKey,
    calls: u32,
}

struct Call<'a> {
    arguments: &'a [u8],
    narrowing: Option<JsonValue>,
    rules: ProvenanceRules,
    classes: ActionClass,
    tree: TaintView,
    approvals: VerifiedApprovals,
}

impl Call<'_> {
    fn new(arguments: &[u8]) -> Call<'_> {
        Call {
            arguments,
            narrowing: None,
            rules: ProvenanceRules::default(),
            classes: ActionClass::FinancialTransaction,
            tree: TaintView::Known(TaintFlags::CLEAN),
            approvals: VerifiedApprovals::none(),
        }
    }
}

impl Fixture {
    fn new(hold_on_taint: bool, with_untrusted: bool) -> Self {
        let schema = memo_schema();
        let engine = DecisionEngine::new(store(&schema, hold_on_taint), BudgetLedger::default());
        let key = zone_key();
        let index = zone_index(&key, with_untrusted);
        Self {
            schema,
            engine,
            trace: TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
            txn: Txn::parse("del-00000000-0000-4000-8000-000000000301").unwrap(),
            index,
            key,
            calls: 0,
        }
    }

    fn call(&mut self, call: Call<'_>) -> EvaluationOutput {
        self.calls = self.calls.saturating_add(1);
        let operation =
            OperationId::parse(&format!("op-00000000-0000-4000-8000-{:012}", self.calls)).unwrap();
        let mut request = make_request(
            &self.schema,
            &self.trace,
            &self.txn,
            "usr_0000000000000001",
            "tenant-a",
            call.arguments,
            single_class(call.classes),
            Effect::Additive,
            false,
        );
        request.zone_index = &self.index;
        request.zone_key = &self.key;
        request.narrowed_arg_zones = call.narrowing;
        request.provenance = call.rules;
        request.tree_taint = call.tree;
        request.approved_rules = call.approvals;
        request.operation_id = operation;
        self.engine.evaluate_call(&request, &mut NoOpAdvisor, T0)
    }
}

fn trusted_memo_args() -> Vec<u8> {
    format!(r#"{{"amount_usd": 100.00, "memo": "{TRUSTED_MEMO}"}}"#).into_bytes()
}

fn untrusted_memo_args() -> Vec<u8> {
    format!(r#"{{"amount_usd": 100.00, "memo": "{UNTRUSTED_MEMO}"}}"#).into_bytes()
}

fn expect_allow(out: EvaluationOutput) -> (Box<EngineAllowed>, tatarus_engine::ProvenanceRecord) {
    assert_eq!(out.record.outcome, RecordedOutcome::Allow);
    match out.decision {
        EngineDecision::Allow(allowed) => (allowed, out.record.provenance),
        EngineDecision::Deny { refusal, .. }
        | EngineDecision::Hold { refusal, .. }
        | EngineDecision::BudgetDenied { refusal, .. }
        | EngineDecision::Outage { refusal, .. } => panic!("expected Allow, got {refusal:?}"),
    }
}

fn expect_hold(out: &EvaluationOutput) {
    assert_eq!(out.record.outcome, RecordedOutcome::Hold);
    assert!(matches!(out.decision, EngineDecision::Hold { .. }));
    assert!(out.record.provenance.coarse_taint_relaxed.is_none());
}

fn tainted() -> TaintView {
    TaintView::Known(TaintFlags {
        untrusted_content: true,
        sensitive_data: false,
    })
}

#[test]
fn an_untrusted_argument_to_a_disallowed_sink_is_denied_with_the_fixed_reason() {
    let mut fx = Fixture::new(false, false);

    // Control, default rules: a Zone 3 amount reaches a financial sink because Cedar's
    // rules do not read it. This is the pre-`CR-20` outcome the existing suite pins.
    let (allowed, record) = expect_allow(fx.call(Call {
        narrowing: Some(json!({"amount_usd": 3})),
        ..Call::new(&trusted_memo_args())
    }));
    assert_eq!(allowed.decision_input.context.arg_zones["amount_usd"], 3);
    assert!(record.arguments["amount_usd"].has_untrusted_content());
    assert!(record.arguments["amount_usd"].allowed_sinks().is_all());
    assert!(record.sink_denial.is_none() && record.sink_declassification.is_none());

    // The strict bundle: the same call is refused by the label alone, after Cedar
    // allowed it and with the tree's taint clean. The reason is fixed and the record
    // names the argument and the sink.
    let out = fx.call(Call {
        narrowing: Some(json!({"amount_usd": 3})),
        rules: ProvenanceRules::strict_per_value(),
        ..Call::new(&trusted_memo_args())
    });
    assert_eq!(out.record.outcome, RecordedOutcome::Deny);
    assert!(
        out.record.input_digest.is_some(),
        "Cedar ran and allowed first"
    );
    let EngineDecision::Deny {
        refusal,
        policy_denial,
        sink_denial,
    } = out.decision
    else {
        panic!("expected a sink denial");
    };
    assert_eq!(refusal.reason, SINK_DENIAL_REASON);
    assert_eq!(refusal.reason, Reason::PolicyDenied);
    assert_eq!(refusal.stage, Stage::Authorize);
    assert!(policy_denial.is_none());
    let denial = sink_denial.unwrap();
    assert_eq!(denial.argument, "amount_usd");
    assert_eq!(denial.sink, SinkClass::FinancialTransaction);
    assert!(denial.label.has_untrusted_content());
    assert_eq!(out.record.provenance.sink_denial.as_ref(), Some(&*denial));
    let json = serde_json::to_string(&out.record.provenance).unwrap();
    assert!(!json.contains(TRUSTED_MEMO), "no value text on the record");

    // The same untrusted argument may reach a sink the policy allows it.
    let (_, record) = expect_allow(fx.call(Call {
        narrowing: Some(json!({"amount_usd": 3})),
        rules: ProvenanceRules::strict_per_value(),
        classes: ActionClass::InternalRecord,
        ..Call::new(&trusted_memo_args())
    }));
    assert!(record.sink_denial.is_none());
    assert!(record.arguments["amount_usd"].allows_sink(SinkClass::InternalRecord));
    assert!(!record.arguments["amount_usd"].allows_sink(SinkClass::ExternalSink));

    // A trusted argument reaches every sink under the strict bundle too.
    let (allowed, record) = expect_allow(fx.call(Call {
        rules: ProvenanceRules::strict_per_value(),
        ..Call::new(&trusted_memo_args())
    }));
    assert_eq!(
        allowed.decision_input.context.arg_zones,
        json!({"amount_usd": 2, "memo": 2})
    );
    assert!(record.arguments.values().all(Provenance::is_trusted));

    // Cedar's own denial comes first and is reported as Cedar's: a Zone 3 memo.
    let mut untrusted = Fixture::new(false, true);
    let out = untrusted.call(Call {
        rules: ProvenanceRules::strict_per_value(),
        ..Call::new(&untrusted_memo_args())
    });
    assert!(matches!(
        out.decision,
        EngineDecision::Deny { ref refusal, ref policy_denial, ref sink_denial }
            if refusal.reason == Reason::PolicyDenied && policy_denial.is_some() && sink_denial.is_none()
    ));
}

#[test]
fn a_sensitive_argument_is_kept_from_an_external_sink_and_an_approval_releases_it() {
    let mut fx = Fixture::new(false, false);
    // The memo was typed by the user and was also found to carry a secret.
    let mut label = Provenance::trusted(Origin::User);
    label.mark_sensitive(SensitiveClass::Secret);
    assert!(
        fx.index
            .index_labeled(&fx.key, TRUSTED_MEMO, ValueKind::Generic, &label, false)
    );

    // Zone 2, so Cedar permits; strict sinks keep a secret away from an external sink.
    let out = fx.call(Call {
        rules: ProvenanceRules::strict_per_value(),
        classes: ActionClass::ExternalSink,
        ..Call::new(&trusted_memo_args())
    });
    let EngineDecision::Deny { sink_denial, .. } = out.decision else {
        panic!("expected a sink denial");
    };
    let denial = sink_denial.unwrap();
    assert_eq!(denial.argument, "memo");
    assert_eq!(denial.sink, SinkClass::ExternalSink);
    assert!(denial.label.sensitive().contains(&SensitiveClass::Secret));
    assert!(!denial.label.has_untrusted_content());
    assert!(denial.label.origins().contains(&Origin::User));

    // A verified approval for this exact request releases it, and the release is on
    // the record with the rules it satisfied.
    let rule = RuleId::parse("payments::team-release-secret-memo").unwrap();
    let (allowed, record) = expect_allow(fx.call(Call {
        rules: ProvenanceRules::strict_per_value(),
        classes: ActionClass::ExternalSink,
        approvals: VerifiedApprovals::from_verified_assertions([rule.clone()]),
        ..Call::new(&trusted_memo_args())
    }));
    assert!(allowed.permit.covers(&allowed.decision_input));
    let released = record.sink_declassification.expect("recorded");
    assert_eq!(
        released.approver,
        Approver::VerifiedApproval {
            rules: BTreeSet::from([rule])
        }
    );
    assert_eq!(released.from_zone, DataZone::Zone2);
    assert!(
        released
            .released_sensitive
            .contains(&SensitiveClass::Secret)
    );
    assert!(released.origins.contains(&Origin::User));
    assert!(record.sink_denial.is_none());

    // The same secret may reach an internal record without release.
    let (_, record) = expect_allow(fx.call(Call {
        rules: ProvenanceRules::strict_per_value(),
        classes: ActionClass::InternalRecord,
        ..Call::new(&trusted_memo_args())
    }));
    assert!(record.sink_declassification.is_none());

    // Default rules: the secret reaches the external sink as before `CR-20`.
    let (_, record) = expect_allow(fx.call(Call {
        classes: ActionClass::ExternalSink,
        ..Call::new(&trusted_memo_args())
    }));
    assert!(
        record.arguments["memo"]
            .sensitive()
            .contains(&SensitiveClass::Secret)
    );
    assert!(record.sink_denial.is_none() && record.sink_declassification.is_none());
}

#[test]
fn a_trusted_only_call_on_a_tainted_tree_proceeds_only_when_the_bundle_opts_in() {
    // The bundle holds every call once the tree has read untrusted content.
    let mut fx = Fixture::new(true, false);

    // Clean tree: allowed either way.
    let (allowed, _) = expect_allow(fx.call(Call::new(&trusted_memo_args())));
    assert_eq!(
        allowed.decision_input.context.tree,
        TaintView::Known(TaintFlags::CLEAN)
    );

    // Tainted tree, default rules: held, as before `CR-20`.
    let out = fx.call(Call {
        tree: tainted(),
        ..Call::new(&trusted_memo_args())
    });
    expect_hold(&out);
    assert_eq!(out.record.provenance.arguments.len(), 2);

    // Tainted tree, opt-in, every argument trusted: Cedar sees the flag cleared, the
    // call proceeds, and the relaxation is on the record as the bundle's
    // declassification.
    let (allowed, record) = expect_allow(fx.call(Call {
        tree: tainted(),
        rules: ProvenanceRules {
            coarse_taint: CoarseTaintCheck::PerValueWhenTrusted,
            ..ProvenanceRules::default()
        },
        ..Call::new(&trusted_memo_args())
    }));
    assert_eq!(
        allowed.decision_input.context.tree,
        TaintView::Known(TaintFlags::CLEAN)
    );
    let relaxed = record.coarse_taint_relaxed.expect("recorded");
    assert_eq!(
        relaxed.approver,
        Approver::Bundle {
            namespace: Namespace::parse("payments").unwrap()
        }
    );
    assert_eq!(relaxed.from_zone, DataZone::Zone3);
    assert!(relaxed.released_sensitive.is_empty());

    // `sensitive_data` is never relaxed, and reaches Cedar as it was.
    let (allowed, record) = expect_allow(fx.call(Call {
        tree: TaintView::Known(TaintFlags::ALL),
        rules: ProvenanceRules {
            coarse_taint: CoarseTaintCheck::PerValueWhenTrusted,
            ..ProvenanceRules::default()
        },
        ..Call::new(&trusted_memo_args())
    }));
    assert_eq!(
        allowed.decision_input.context.tree,
        TaintView::Known(TaintFlags {
            untrusted_content: false,
            sensitive_data: true,
        })
    );
    assert!(record.coarse_taint_relaxed.is_some());

    // Opt-in, but one argument narrowed to Zone 3: not relaxed, held.
    let out = fx.call(Call {
        tree: tainted(),
        narrowing: Some(json!({"amount_usd": 3})),
        rules: ProvenanceRules {
            coarse_taint: CoarseTaintCheck::PerValueWhenTrusted,
            ..ProvenanceRules::default()
        },
        ..Call::new(&trusted_memo_args())
    });
    expect_hold(&out);

    // Opt-in, but the taint record could not be read: never relaxed, held.
    let out = fx.call(Call {
        tree: TaintView::Unknown,
        rules: ProvenanceRules {
            coarse_taint: CoarseTaintCheck::PerValueWhenTrusted,
            ..ProvenanceRules::default()
        },
        ..Call::new(&trusted_memo_args())
    });
    expect_hold(&out);

    // Opt-in on a tree whose index has seen Zone 3: the number argument is unmatched
    // and so Zone 3, nothing is relaxed, and the untrusted memo is Cedar's to deny.
    let mut seen_untrusted = Fixture::new(true, true);
    let out = seen_untrusted.call(Call {
        tree: tainted(),
        rules: ProvenanceRules {
            coarse_taint: CoarseTaintCheck::PerValueWhenTrusted,
            ..ProvenanceRules::default()
        },
        ..Call::new(&trusted_memo_args())
    });
    expect_hold(&out);
    assert!(out.record.provenance.arguments["amount_usd"].has_untrusted_content());
    let out = seen_untrusted.call(Call {
        tree: tainted(),
        rules: ProvenanceRules {
            coarse_taint: CoarseTaintCheck::PerValueWhenTrusted,
            ..ProvenanceRules::default()
        },
        ..Call::new(&untrusted_memo_args())
    });
    assert_eq!(out.record.outcome, RecordedOutcome::Deny);
    assert!(out.record.provenance.coarse_taint_relaxed.is_none());
}

#[test]
fn labels_name_their_origin_on_the_record_and_the_default_rules_are_the_old_behaviour() {
    let defaults = ProvenanceRules::default();
    assert_eq!(defaults.coarse_taint, CoarseTaintCheck::Required);
    let mut probe = Provenance::from_zone(DataZone::Zone3);
    probe.mark_sensitive(SensitiveClass::Secret);
    probe.apply_sink_policy(&defaults.sinks);
    assert!(
        probe.allowed_sinks().is_all(),
        "default sinks add no restriction"
    );

    let mut fx = Fixture::new(false, false);
    let approved = Provenance::at_ingestion(
        Origin::ToolResult {
            tool: ToolName::parse("crm_lookup").unwrap(),
            call: OperationId::parse("op-00000000-0000-4000-8000-0000000000bb").unwrap(),
        },
        DataZone::Zone2,
    );
    assert!(
        fx.index
            .index_labeled(&fx.key, TRUSTED_MEMO, ValueKind::Generic, &approved, false)
    );
    let (_, record) = expect_allow(fx.call(Call::new(&trusted_memo_args())));
    let memo = &record.arguments["memo"];
    assert_eq!(memo.zone(), DataZone::Zone2);
    assert_eq!(
        memo.origins().len(),
        1,
        "the user sighting came through index_value with no origin"
    );
    assert!(
        memo.origins()
            .iter()
            .any(|origin| matches!(origin, Origin::ToolResult { .. }))
    );
    assert!(record.arguments["amount_usd"].origins().is_empty());

    // A memo from an unreviewed tool is Zone 3 by origin; Cedar denies it, and the
    // record still shows where it came from.
    let mut page = Fixture::new(false, false);
    let web = Provenance::at_ingestion(page_origin(), DataZone::Zone3);
    assert!(
        page.index
            .index_labeled(&page.key, UNTRUSTED_MEMO, ValueKind::Generic, &web, false)
    );
    let out = page.call(Call::new(&untrusted_memo_args()));
    assert_eq!(out.record.outcome, RecordedOutcome::Deny);
    let memo = &out.record.provenance.arguments["memo"];
    assert!(memo.has_untrusted_content());
    assert!(memo.origins().contains(&page_origin()));

    // The sinks of a tool are its classes, plus the agent sink for an agent.
    let request = make_request(
        &fx.schema,
        &fx.trace,
        &fx.txn,
        "usr_0000000000000001",
        "tenant-a",
        b"{}",
        single_class(ActionClass::ExternalSink),
        Effect::Additive,
        false,
    );
    let sinks = tool_sinks(&request.tool);
    assert!(sinks.contains(SinkClass::ExternalSink) && !sinks.contains(SinkClass::Agent));
    let mut agent = request.tool.clone();
    agent.agentic = true;
    assert!(tool_sinks(&agent).contains(SinkClass::Agent));
}
