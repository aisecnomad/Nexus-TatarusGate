//! Per-value provenance in the Engine (`CR-20`). Every declared argument carries a
//! label derived from the tree's index; the bundle's sink policy decides which sinks
//! a label may reach, independent of the tree's taint booleans; a verified approval
//! releases an argument and is recorded; and a bundle that opts in lets a call made
//! only of trusted values proceed on a tree whose coarse taint says it has read
//! untrusted content. With the default rules nothing changes: the existing suites
//! are the oracle for that, and the default-rules cases here pin the same outcomes.
//!
//! The opt-in clears the flag for the rules alone: the user is still never the
//! approver on such a tree (C-5, `INV-11`). A declared argument that policy cannot
//! read is labelled and checked like any other, a value the index has not seen is
//! untrusted content on a tree whose taint says so, the sink check reads the target
//! the call is forwarded to, and every refusing argument is recorded.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::collections::BTreeSet;

use serde_json::{Value as JsonValue, json};
use support::{TRUSTED_MEMO, UNTRUSTED_MEMO, make_request, single_class, zone_index, zone_key};
use tatarus_core::provenance::{Approver, Origin, Provenance, SensitiveClass, SinkClass};
use tatarus_core::{
    ActionClass, ActionClasses, DataZone, Effect, Namespace, OperationId, Reason, RuleId, Stage,
    TaintFlags, TaintView, ToolName, TraceId, TrustDomain, Txn, UnixMillis,
};
use tatarus_crypto::HmacKey;
use tatarus_engine::{
    BudgetLedger, CoarseTaintCheck, DecisionEngine, EngineAllowed, EngineDecision,
    EvaluationOutput, NoOpAdvisor, ProvenanceRules, RecordedOutcome, SINK_DENIAL_REASON,
    target_sinks, tool_sinks,
};
use tatarus_inspection::{ArgZoneIndex, ValueKind};
use tatarus_pep::{Target, TargetKind};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, Approvers, BASE_SCHEMA, BundleOwner, BundleSource, BundleVersion,
    DenialDetail, PlatformFloor, PolicySchema, PolicyStore, TeamPolicy, VerifiedApprovals,
    compile_rules,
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

/// A call with one string argument, `memo`.
fn note_schema() -> CompiledSchema {
    let raw = r#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["memo"],
        "properties": {
            "memo": { "type": "string" }
        }
    }"#;
    let value = tatarus_canon::parse(raw.as_bytes(), &tatarus_canon::Limits::DEFAULT).unwrap();
    compile(&value, &SchemaLimits::DEFAULT).unwrap()
}

/// A mail with a recipient that policy reads and three members that it cannot: a body
/// of any type, a name that is not a Cedar identifier, and an array of objects.
fn mail_schema() -> CompiledSchema {
    let raw = r#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": ["to"],
        "properties": {
            "to": { "type": "string" },
            "body": {},
            "reply-to": { "type": "string" },
            "headers": { "type": "array", "items": { "type": "object" } }
        }
    }"#;
    let value = tatarus_canon::parse(raw.as_bytes(), &tatarus_canon::Limits::DEFAULT).unwrap();
    compile(&value, &SchemaLimits::DEFAULT).unwrap()
}

/// A store for `schema` with an empty floor and the team rules `team`; `zones` is the
/// Cedar record type of `context.arg_zones`.
fn team_store(schema: &CompiledSchema, zones: &str, team: &str) -> PolicyStore {
    let cedar_type = to_cedar_type(&policy_type(schema));
    let schema_text = BASE_SCHEMA
        .replace("input: {},", &format!("input: {cedar_type},"))
        .replace("arg_zones: {},", &format!("arg_zones: {zones},"));
    let parsed = PolicySchema::parse(&schema_text).unwrap();
    let floor = PlatformFloor::load(&BundleSource {
        policies: "",
        version: BundleVersion(1),
        schema: &parsed,
        annotation_semantics: ANNOTATION_SEMANTICS,
    })
    .unwrap();
    let team = TeamPolicy::load(
        Namespace::parse("payments").unwrap(),
        &BundleSource {
            policies: team,
            version: BundleVersion(1),
            schema: &parsed,
            annotation_semantics: ANNOTATION_SEMANTICS,
        },
    )
    .unwrap();
    PolicyStore::new(TrustDomain::parse("corp.example").unwrap(), floor, [team]).unwrap()
}

/// Permits every call with the scope.
const PERMIT_ALL: &str = r#"
@id("team-permit")
permit (principal, action == Tatarus::Action::"tools/call", resource)
when { context.scope.contains("payments:write") };
"#;

/// Holds every call on a tree that has read untrusted content, for a group.
const HOLD_ON_TAINT: &str = r#"
@id("hold-tainted-tree")
@effect("require_approval")
@approvers("group:finance-leads")
@rota("finance-oncall")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
when { context.tree.untrusted_content }
unless { context.approved_rules.contains("payments::hold-tainted-tree") };
"#;

/// Holds every call for the user's own approval.
const OWN_CALLS: &str = r#"
@id("own-calls")
@effect("require_approval")
@approvers("self")
forbid (principal, action == Tatarus::Action::"tools/call", resource)
unless { context.approved_rules.contains("payments::own-calls") };
"#;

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
    /// The target the enforcement point forwards to, when not the tool's own.
    target: Option<Target>,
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
            target: None,
        }
    }
}

impl Fixture {
    fn new(hold_on_taint: bool, with_untrusted: bool) -> Self {
        let schema = memo_schema();
        let store = store(&schema, hold_on_taint);
        Self::with(schema, store, with_untrusted)
    }

    /// A fixture over `schema` and `store`, whose index has seen [`TRUSTED_MEMO`] as
    /// Zone 2 and, with `with_untrusted`, [`UNTRUSTED_MEMO`] as Zone 3.
    fn with(schema: CompiledSchema, store: PolicyStore, with_untrusted: bool) -> Self {
        let engine = DecisionEngine::new(store, BudgetLedger::default());
        let key = zone_key();
        let txn = Txn::parse("del-00000000-0000-4000-8000-000000000301").unwrap();
        let index = zone_index(&key, &txn, with_untrusted);
        Self {
            schema,
            engine,
            trace: TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
            txn,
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
        if let Some(target) = call.target {
            request.target = target;
        }
        self.engine.evaluate_call(&request, &mut NoOpAdvisor, T0)
    }
}

fn note_args(memo: &str) -> Vec<u8> {
    format!(r#"{{"memo": "{memo}"}}"#).into_bytes()
}

fn opt_in() -> ProvenanceRules {
    ProvenanceRules {
        coarse_taint: CoarseTaintCheck::PerValueWhenTrusted,
        ..ProvenanceRules::default()
    }
}

fn rule(id: &str) -> RuleId {
    RuleId::parse(id).unwrap()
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
    // The bundle holds every call once the tree has read untrusted content. The
    // tree's index has seen that content, as the index of a tainted tree has, and
    // the call carries one value: a memo the user typed, which the index saw as
    // Zone 2.
    let schema = note_schema();
    let store = team_store(
        &schema,
        "{ memo?: Long }",
        &format!("{PERMIT_ALL}{HOLD_ON_TAINT}"),
    );
    let mut fx = Fixture::with(schema, store, true);
    let args = note_args(TRUSTED_MEMO);

    // Clean tree: allowed either way.
    let (allowed, _) = expect_allow(fx.call(Call::new(&args)));
    assert_eq!(
        allowed.decision_input.context.tree,
        TaintView::Known(TaintFlags::CLEAN)
    );

    // Tainted tree, default rules: held, as before `CR-20`.
    let out = fx.call(Call {
        tree: tainted(),
        ..Call::new(&args)
    });
    expect_hold(&out);
    assert_eq!(out.record.provenance.arguments.len(), 1);

    // Tainted tree, opt-in, every argument trusted: the rules read the flag cleared,
    // the call proceeds, and the relaxation is on the record as the bundle's
    // declassification. The input keeps the tree's own taint: the permit records and
    // covers it, and the advisor and the self-approval check read it.
    let (allowed, record) = expect_allow(fx.call(Call {
        tree: tainted(),
        rules: opt_in(),
        ..Call::new(&args)
    }));
    assert_eq!(allowed.decision_input.context.tree, tainted());
    assert_eq!(allowed.permit.taint(), tainted().effective());
    assert!(allowed.permit.covers(&allowed.decision_input));
    let relaxed = record.coarse_taint_relaxed.expect("recorded");
    assert_eq!(
        relaxed.approver,
        Approver::Bundle {
            namespace: Namespace::parse("payments").unwrap()
        }
    );
    assert_eq!(relaxed.from_zone, DataZone::Zone3);
    assert!(relaxed.released_sensitive.is_empty());

    // `sensitive_data` is never relaxed.
    let (allowed, record) = expect_allow(fx.call(Call {
        tree: TaintView::Known(TaintFlags::ALL),
        rules: opt_in(),
        ..Call::new(&args)
    }));
    assert_eq!(
        allowed.decision_input.context.tree,
        TaintView::Known(TaintFlags::ALL)
    );
    assert!(record.coarse_taint_relaxed.is_some());

    // Opt-in, but the argument narrowed to Zone 3: not relaxed, held.
    let out = fx.call(Call {
        tree: tainted(),
        narrowing: Some(json!({"memo": 3})),
        rules: opt_in(),
        ..Call::new(&args)
    });
    expect_hold(&out);

    // Opt-in, but the taint record could not be read: never relaxed, held.
    let out = fx.call(Call {
        tree: TaintView::Unknown,
        rules: opt_in(),
        ..Call::new(&args)
    });
    expect_hold(&out);

    // Opt-in, but a value the index never saw: untrusted content on this tree, not
    // relaxed, held.
    let out = fx.call(Call {
        tree: tainted(),
        rules: opt_in(),
        ..Call::new(&note_args("a-memo-nobody-has-seen-before-77"))
    });
    expect_hold(&out);
    assert!(out.record.provenance.arguments["memo"].has_untrusted_content());

    // Opt-in on a call with a number (known limit ENG-4): the number is unmatched and
    // so Zone 3 on a tainted tree, nothing is relaxed, and the untrusted memo is
    // Cedar's to deny.
    let mut with_amount = Fixture::new(true, true);
    let out = with_amount.call(Call {
        tree: tainted(),
        rules: opt_in(),
        ..Call::new(&trusted_memo_args())
    });
    expect_hold(&out);
    assert!(out.record.provenance.arguments["amount_usd"].has_untrusted_content());
    let out = with_amount.call(Call {
        tree: tainted(),
        rules: opt_in(),
        ..Call::new(&untrusted_memo_args())
    });
    assert_eq!(out.record.outcome, RecordedOutcome::Deny);
    assert!(out.record.provenance.coarse_taint_relaxed.is_none());
}

#[test]
fn an_unseen_value_on_a_tainted_tree_is_untrusted_even_when_the_index_never_saw_zone_3() {
    // The index never saw the content that tainted the tree (a fresh index, or the
    // taint came from another node), so on its own it gives a value it has not seen
    // Zone 2. The tree's taint record says the tree has read untrusted content, and
    // that decides: such a value is Zone 3.
    let unseen = br#"{"amount_usd": 100.00, "memo": "a-memo-nobody-has-seen-before-77"}"#;
    let mut fx = Fixture::new(false, false);

    // Clean tree: Zone 2 as before, and the memo rule permits.
    let (allowed, _) = expect_allow(fx.call(Call::new(unseen)));
    assert_eq!(
        allowed.decision_input.context.arg_zones,
        json!({"amount_usd": 2, "memo": 2})
    );

    // Tainted, or unreadable: Zone 3, and Cedar's memo rule denies.
    for tree in [tainted(), TaintView::Unknown] {
        let out = fx.call(Call {
            tree,
            ..Call::new(unseen)
        });
        assert_eq!(out.record.outcome, RecordedOutcome::Deny, "{tree:?}");
        assert!(
            matches!(out.decision, EngineDecision::Deny { ref policy_denial, .. } if policy_denial.is_some()),
            "{tree:?}"
        );
        let arguments = &out.record.provenance.arguments;
        assert!(arguments["memo"].has_untrusted_content(), "{tree:?}");
        assert!(arguments["amount_usd"].has_untrusted_content(), "{tree:?}");
    }

    // A value the index saw as Zone 2 keeps it on the tainted tree.
    let (allowed, _) = expect_allow(fx.call(Call {
        tree: tainted(),
        ..Call::new(&trusted_memo_args())
    }));
    assert_eq!(
        allowed.decision_input.context.arg_zones,
        json!({"amount_usd": 3, "memo": 2})
    );

    // And the opt-in does not clear the flag for a call that carries the unseen
    // number: the bundle that holds on the flag holds.
    let mut held = Fixture::new(true, false);
    let out = held.call(Call {
        tree: tainted(),
        rules: opt_in(),
        ..Call::new(&trusted_memo_args())
    });
    expect_hold(&out);
}

#[test]
fn a_self_hold_on_a_tainted_tree_is_refused_even_when_the_bundle_relaxes_the_coarse_flag() {
    // Every call needs the user's own approval. The call carries only a value the
    // user typed, so the strict opt-in clears `untrusted_content` for the rules. The
    // user is still the user the content that tainted the tree would deceive, so the
    // hold is refused, and the user's approval does not lift it (C-5, `INV-11`).
    let schema = note_schema();
    let store = team_store(
        &schema,
        "{ memo?: Long }",
        &format!("{PERMIT_ALL}{OWN_CALLS}"),
    );
    let mut fx = Fixture::with(schema, store, true);
    let args = note_args(TRUSTED_MEMO);
    let own = rule("payments::own-calls");

    // The control: on a clean tree the call is held for the user, and the user's
    // approval lifts the hold.
    let out = fx.call(Call {
        rules: ProvenanceRules::strict_per_value(),
        ..Call::new(&args)
    });
    let EngineDecision::Hold {
        refusal,
        cedar_holds,
        ..
    } = out.decision
    else {
        panic!("expected a hold");
    };
    assert_eq!(refusal.reason, Reason::ApprovalRequired);
    assert_eq!(
        cedar_holds.unwrap().first().approvers(),
        &Approvers::SelfUser
    );
    expect_allow(fx.call(Call {
        rules: ProvenanceRules::strict_per_value(),
        approvals: VerifiedApprovals::from_verified_assertions([own.clone()]),
        ..Call::new(&args)
    }));

    for tree in [tainted(), TaintView::Known(TaintFlags::ALL)] {
        for approvals in [
            VerifiedApprovals::none(),
            VerifiedApprovals::from_verified_assertions([own.clone()]),
        ] {
            let out = fx.call(Call {
                tree,
                rules: ProvenanceRules::strict_per_value(),
                approvals,
                ..Call::new(&args)
            });
            assert!(
                out.record.provenance.coarse_taint_relaxed.is_some(),
                "the rules read the flag cleared: {tree:?}"
            );
            assert_eq!(out.record.outcome, RecordedOutcome::Deny, "{tree:?}");
            let EngineDecision::Deny {
                refusal,
                policy_denial,
                ..
            } = out.decision
            else {
                panic!("expected a deny: {tree:?}");
            };
            assert_eq!(refusal.reason, Reason::PolicyError);
            let denial = policy_denial.expect("policy decided");
            assert_eq!(
                denial.detail(),
                &DenialDetail::SelfApprovalUnderUntrustedContent
            );
            assert_eq!(denial.deciding_rule(), Some(&own));
        }
    }
}

#[test]
fn a_declared_argument_that_policy_cannot_read_is_labelled_and_checked() {
    // The attack: a tainted tree and the strict opt-in, a recipient the user typed,
    // and the page text in a member that policy cannot read. Its label is untrusted
    // content, so the flag is not cleared for the rules and the sink check refuses it.
    let schema = mail_schema();
    let permit = team_store(&schema, "{ to?: Long }", PERMIT_ALL);
    let mut fx = Fixture::with(schema, permit, true);
    let attacks = [
        (
            "body",
            format!(r#"{{"to": "{TRUSTED_MEMO}", "body": "{UNTRUSTED_MEMO}"}}"#),
        ),
        (
            "body",
            format!(r#"{{"to": "{TRUSTED_MEMO}", "body": "page text nobody typed here"}}"#),
        ),
        (
            "body",
            format!(r#"{{"to": "{TRUSTED_MEMO}", "body": {{"quoted": ["{UNTRUSTED_MEMO}"]}}}}"#),
        ),
        (
            "reply-to",
            format!(r#"{{"to": "{TRUSTED_MEMO}", "reply-to": "{UNTRUSTED_MEMO}"}}"#),
        ),
        (
            "headers",
            format!(r#"{{"to": "{TRUSTED_MEMO}", "headers": [{{"x-note": "{UNTRUSTED_MEMO}"}}]}}"#),
        ),
    ];
    for (argument, args) in &attacks {
        let out = fx.call(Call {
            tree: tainted(),
            rules: ProvenanceRules::strict_per_value(),
            classes: ActionClass::ExternalSink,
            ..Call::new(args.as_bytes())
        });
        let record = &out.record.provenance;
        assert!(record.coarse_taint_relaxed.is_none(), "{argument}");
        assert!(
            record.arguments[*argument].has_untrusted_content(),
            "{argument}"
        );
        let EngineDecision::Deny { sink_denial, .. } = out.decision else {
            panic!("expected a sink denial for {argument}");
        };
        let denial = sink_denial.expect("the sink check refused it");
        assert_eq!(denial.argument, *argument);
        assert_eq!(denial.sink, SinkClass::ExternalSink);
    }

    // A bundle that holds on the coarse flag keeps holding: the call is not one made
    // only of trusted values.
    let schema = mail_schema();
    let hold = team_store(
        &schema,
        "{ to?: Long }",
        &format!("{PERMIT_ALL}{HOLD_ON_TAINT}"),
    );
    let mut held = Fixture::with(schema, hold, true);
    for (argument, args) in &attacks {
        let out = held.call(Call {
            tree: tainted(),
            rules: opt_in(),
            classes: ActionClass::ExternalSink,
            ..Call::new(args.as_bytes())
        });
        assert_eq!(out.record.outcome, RecordedOutcome::Hold, "{argument}");
        expect_hold(&out);
    }

    // The control: the same member with a value the user typed is trusted. The flag
    // is cleared, the call proceeds, and the member has a label on the record and no
    // zone for Cedar.
    let typed = format!(r#"{{"to": "{TRUSTED_MEMO}", "body": "{TRUSTED_MEMO}"}}"#);
    let (allowed, record) = expect_allow(held.call(Call {
        tree: tainted(),
        rules: ProvenanceRules::strict_per_value(),
        classes: ActionClass::ExternalSink,
        ..Call::new(typed.as_bytes())
    }));
    assert!(record.coarse_taint_relaxed.is_some());
    assert_eq!(allowed.decision_input.context.arg_zones, json!({"to": 2}));
    assert_eq!(record.arguments.keys().collect::<Vec<_>>(), ["body", "to"]);
    assert!(record.arguments["body"].is_trusted());
}

#[test]
fn the_sink_check_reads_the_target_the_call_is_forwarded_to() {
    let mut fx = Fixture::new(false, false);
    let untrusted_amount = || Call {
        narrowing: Some(json!({"amount_usd": 3})),
        rules: ProvenanceRules::strict_per_value(),
        classes: ActionClass::InternalRecord,
        ..Call::new(&[])
    };
    let args = trusted_memo_args();

    // Untrusted content may reach an internal record: allowed.
    expect_allow(fx.call(Call {
        arguments: &args,
        ..untrusted_amount()
    }));

    // The enforcement point forwards the call with an external sink class added to
    // the Registry's: the arguments reach that sink, and the label refuses it.
    let external = Target {
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[
            ActionClass::InternalRecord,
            ActionClass::ExternalSink,
        ])),
        effect: Effect::Additive,
    };
    assert!(target_sinks(&external).contains(SinkClass::ExternalSink));
    let out = fx.call(Call {
        arguments: &args,
        target: Some(external),
        ..untrusted_amount()
    });
    let EngineDecision::Deny { sink_denial, .. } = out.decision else {
        panic!("expected a sink denial");
    };
    let denial = sink_denial.unwrap();
    assert_eq!(denial.argument, "amount_usd");
    assert_eq!(denial.sink, SinkClass::ExternalSink);

    // Forwarded to an agent: the agent sink, which untrusted content may not reach.
    let agent = Target {
        kind: TargetKind::Agent,
        classes: single_class(ActionClass::InternalRecord),
        effect: Effect::Additive,
    };
    let out = fx.call(Call {
        arguments: &args,
        target: Some(agent),
        ..untrusted_amount()
    });
    let EngineDecision::Deny { sink_denial, .. } = out.decision else {
        panic!("expected a sink denial");
    };
    assert_eq!(sink_denial.unwrap().sink, SinkClass::Agent);
}

#[test]
fn every_argument_that_refuses_a_sink_is_recorded_and_a_release_names_them_all() {
    let mut fx = Fixture::new(false, false);
    // The memo was typed by the user and carries a secret; the amount is narrowed to
    // untrusted content. Both refuse an external sink, for different reasons.
    let mut label = Provenance::trusted(Origin::User);
    label.mark_sensitive(SensitiveClass::Secret);
    assert!(
        fx.index
            .index_labeled(&fx.key, TRUSTED_MEMO, ValueKind::Generic, &label, false)
    );
    let call = |approvals| Call {
        narrowing: Some(json!({"amount_usd": 3})),
        rules: ProvenanceRules::strict_per_value(),
        classes: ActionClass::ExternalSink,
        approvals,
        ..Call::new(&[])
    };
    let args = trusted_memo_args();

    let out = fx.call(Call {
        arguments: &args,
        ..call(VerifiedApprovals::none())
    });
    let record = &out.record.provenance;
    let refused: Vec<&str> = record
        .sink_refusals
        .iter()
        .map(|refusal| refusal.argument.as_str())
        .collect();
    assert_eq!(refused, ["amount_usd", "memo"]);
    assert_eq!(
        record.sink_denial.as_ref().map(|d| d.argument.as_str()),
        Some("amount_usd")
    );
    assert!(matches!(out.decision, EngineDecision::Deny { .. }));

    // One approval releases both, and the release says so: the least trusted zone,
    // and the secret the memo carried.
    let (_, record) = expect_allow(fx.call(Call {
        arguments: &args,
        ..call(VerifiedApprovals::from_verified_assertions([rule(
            "payments::team-release",
        )]))
    }));
    assert_eq!(record.sink_refusals.len(), 2);
    let released = record.sink_declassification.expect("recorded");
    assert_eq!(released.from_zone, DataZone::Zone3);
    assert!(
        released
            .released_sensitive
            .contains(&SensitiveClass::Secret)
    );
    assert!(released.reason.contains("argument amount_usd"));
    assert!(released.reason.contains("argument memo"));
    assert!(record.sink_denial.is_none());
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
