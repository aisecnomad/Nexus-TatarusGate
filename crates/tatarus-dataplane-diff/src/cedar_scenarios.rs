//! Phase 2 Cedar Conformance Scenario Runner (`RMP-048`, `RMP-066`).
//!
//! Runs deterministic Cedar + JSON-compiled policy scenarios against [`tatarus_policy::evaluate`]
//! on every CI run (`cargo test --workspace --locked`), verifying floor supremacy, team Cedar
//! permits, JSON rule compilation, approval holds and verified approvals, canonical `Permit::covers`
//! request binding, taint exfiltration blocks, cross-namespace confinement, and error-to-deny.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, Reason, RuleId, ScopeName, SpiffeId, Subject, TaintFlags, TaintView, ToolName,
    TrustDomain, TrustTier,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleOwner, BundleSource, BundleVersion, CallContext,
    Decision, DecisionInput, PlatformFloor, PolicyAction, PolicySchema, PolicyStore, Principal,
    TeamPolicy, Tool, VerifiedApprovals, compile_rule, evaluate,
};

/// Expected outcome of a single Cedar conformance scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CedarScenarioOutcome {
    /// Policy permitted the exact request (`Decision::Allow`) and `Permit::covers` verified.
    Allow,
    /// Policy held the request for human approval (`Decision::RequireApproval`).
    RequireApproval,
    /// Policy denied the request (`Decision::Deny`) with the expected [`Reason`].
    Deny(Reason),
}

/// Recorded result of executing one named Cedar scenario in CI (`RMP-066`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CedarScenarioResult {
    /// Stable scenario identifier.
    pub id: String,
    /// Expected decision outcome.
    pub expected: CedarScenarioOutcome,
    /// Observed decision outcome.
    pub actual: CedarScenarioOutcome,
    /// `true` iff `expected == actual` and all auxiliary invariants (e.g. `Permit::covers`) held.
    pub passed: bool,
}

/// Complete report of the Phase 2 Cedar scenario pack (`RMP-066`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phase2CedarSuiteReport {
    /// Individual scenario outcomes.
    pub results: Vec<CedarScenarioResult>,
}

impl Phase2CedarSuiteReport {
    /// Returns `true` iff at least one scenario ran and every scenario passed.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        !self.results.is_empty() && self.results.iter().all(|r| r.passed)
    }
}

const PLATFORM_FLOOR_CEDAR: &str = r#"
    @id("forbid-eval-custody-on-high-impact")
    forbid (principal, action, resource)
    when { context.key_custody == "evaluation" && resource.high_impact };

    @id("forbid-untrusted-taint-to-external-sink")
    forbid (principal, action, resource)
    when {
        context.tree.untrusted_content &&
        resource.classes.contains("external_sink")
    };
"#;

const FINANCE_TEAM_CEDAR: &str = r#"
    @id("allow-erp-refund")
    permit (principal, action == Tatarus::Action::"tools/call", resource)
    when {
        resource.namespace == "finance" &&
        resource.backend == "erp" &&
        resource.name == "issue_refund"
    };

    @id("allow-webhook-dispatch")
    permit (principal, action == Tatarus::Action::"tools/call", resource)
    when {
        resource.namespace == "finance" &&
        resource.backend == "partner-webhook" &&
        resource.name == "post_settlement"
    };
"#;

const JSON_HIGH_VALUE_APPROVAL_RULE: &str = r#"{
    "id": "refunds-over-500",
    "action_class": "financial_transaction",
    "match": { "tool": "issue_refund" },
    "when": { "arguments.amount_usd": { "gt": 500 } },
    "effect": "require_approval",
    "approvers": { "group": "finance-leads", "rota": "finance-oncall" }
}"#;

fn build_phase2_schema() -> Result<PolicySchema, String> {
    let text = BASE_SCHEMA
        .replace(
            "input: {},",
            "input: { amount_usd?: decimal, note?: String },",
        )
        .replace(
            "arg_zones: {},",
            "arg_zones: { amount_usd?: Long, note?: Long },",
        );
    PolicySchema::parse(&text).map_err(|e| e.to_string())
}

fn decimal_ext(val: &str) -> serde_json::Value {
    json!({ "__extn": { "fn": "decimal", "arg": val } })
}

fn base_finance_input(
    trust_domain: &str,
    principal_ns: &str,
    backend: &str,
    tool: &str,
    action_class: ActionClass,
) -> Result<DecisionInput, String> {
    let spiffe = SpiffeId::parse(&format!(
        "spiffe://{trust_domain}/ns/{principal_ns}/sa/refund-agent"
    ))
    .map_err(|e| e.to_string())?;
    Ok(DecisionInput {
        dispatch: None,
        principal: Principal {
            id: spiffe,
            entry: BackendName::parse("refund-agent").map_err(|e| e.to_string())?,
            trust_tier: TrustTier::new(1).map_err(|e| e.to_string())?,
            autonomy_level: AutonomyLevel::L2,
        },
        action: PolicyAction::ToolsCall,
        resource: Tool {
            namespace: Namespace::parse("finance").map_err(|e| e.to_string())?,
            backend: BackendName::parse(backend).map_err(|e| e.to_string())?,
            name: ToolName::parse(tool).map_err(|e| e.to_string())?,
            classes: ActionClasses::from_recorded(Some(&[action_class])),
            effect: Effect::Additive,
            server_trust_tier: TrustTier::new(1).map_err(|e| e.to_string())?,
            agentic: false,
        },
        context: CallContext {
            task_grant: tatarus_policy::GrantContext::default(),
            sub: Subject::parse("usr_0123456789abcdef").map_err(|e| e.to_string())?,
            scope: BTreeSet::from(
                [ScopeName::parse("payments:refund").map_err(|e| e.to_string())?],
            ),
            tree: TaintView::Known(TaintFlags::CLEAN),
            input: json!({ "amount_usd": decimal_ext("125.0000") }),
            arg_zones: json!({ "amount_usd": 1 }),
            record_in_task_scope: true,
            mode: EnforcementMode::Gateway,
            high_assurance: true,
            hops_left: 1,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
        },
    })
}

fn classify_decision(decision: &Decision) -> CedarScenarioOutcome {
    match decision {
        Decision::Allow(_) => CedarScenarioOutcome::Allow,
        Decision::RequireApproval(_) => CedarScenarioOutcome::RequireApproval,
        Decision::Deny(denial) => CedarScenarioOutcome::Deny(denial.reason()),
    }
}

/// Builds the Phase 2 reference [`PolicyStore`] (platform floor + team Cedar + JSON-compiled rule)
/// and executes all eight mandatory Cedar conformance scenarios (`RMP-048`, `RMP-066`).
///
/// # Errors
/// Returns an error string only if static fixture parsing fails.
pub fn run_phase2_cedar_scenarios() -> Result<Phase2CedarSuiteReport, String> {
    let schema = build_phase2_schema()?;
    let finance_ns = Namespace::parse("finance").map_err(|e| e.to_string())?;
    let compiled_json_rule = compile_rule(
        &BundleOwner::Team(finance_ns.clone()),
        JSON_HIGH_VALUE_APPROVAL_RULE,
    )
    .map_err(|e| e.to_string())?;

    let combined_finance_policies = format!("{FINANCE_TEAM_CEDAR}\n{}", compiled_json_rule.cedar());

    let floor = PlatformFloor::load(&BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema: &schema,
        policies: PLATFORM_FLOOR_CEDAR,
    })
    .map_err(|e| e.to_string())?;

    let team = TeamPolicy::load(
        finance_ns,
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(2),
            schema: &schema,
            policies: &combined_finance_policies,
        },
    )
    .map_err(|e| e.to_string())?;

    let domain = TrustDomain::parse("prod.tatarus.internal").map_err(|e| e.to_string())?;
    let store = PolicyStore::new(domain, floor, vec![team]).map_err(|e| e.to_string())?;

    let mut results = Vec::with_capacity(8);

    // Scenario 1: Authorized refund <= $500 under HSM key custody -> Allow + Permit::covers binding!
    {
        let req = base_finance_input(
            "prod.tatarus.internal",
            "finance",
            "erp",
            "issue_refund",
            ActionClass::FinancialTransaction,
        )?;
        let dec = evaluate(&store, &req);
        let actual = classify_decision(&dec);
        let mut tampered_req = req.clone();
        tampered_req.context.input = json!({ "amount_usd": decimal_ext("999.0000") });
        let binding_ok = match &dec {
            Decision::Allow(permit) => permit.covers(&req) && !permit.covers(&tampered_req),
            Decision::Deny(_) | Decision::RequireApproval(_) => false,
        };
        results.push(CedarScenarioResult {
            id: "s1_authorized_low_value_refund_allows_and_binds_permit".to_owned(),
            expected: CedarScenarioOutcome::Allow,
            actual,
            passed: actual == CedarScenarioOutcome::Allow && binding_ok,
        });
    }

    // Scenario 2: Platform floor overrides team permit when key_custody == Evaluation on high-impact tool!
    {
        let mut req = base_finance_input(
            "prod.tatarus.internal",
            "finance",
            "erp",
            "issue_refund",
            ActionClass::FinancialTransaction,
        )?;
        req.context.key_custody = KeyCustody::Evaluation;
        let actual = classify_decision(&evaluate(&store, &req));
        let expected = CedarScenarioOutcome::Deny(Reason::PolicyDenied);
        results.push(CedarScenarioResult {
            id: "s2_platform_floor_denies_evaluation_custody_despite_team_permit".to_owned(),
            expected,
            actual,
            passed: actual == expected,
        });
    }

    // Scenario 3: JSON-compiled rule holds refund > $500 ($750) for human approval!
    {
        let mut req = base_finance_input(
            "prod.tatarus.internal",
            "finance",
            "erp",
            "issue_refund",
            ActionClass::FinancialTransaction,
        )?;
        req.context.input = json!({ "amount_usd": decimal_ext("750.0000") });
        let dec = evaluate(&store, &req);
        let actual = classify_decision(&dec);
        let holds_rule_ok = match &dec {
            Decision::RequireApproval(holds) => holds
                .iter()
                .any(|h| h.rule().as_str() == "finance::refunds-over-500"),
            Decision::Allow(_) | Decision::Deny(_) => false,
        };
        results.push(CedarScenarioResult {
            id: "s3_json_compiled_threshold_holds_refund_over_500".to_owned(),
            expected: CedarScenarioOutcome::RequireApproval,
            actual,
            passed: actual == CedarScenarioOutcome::RequireApproval && holds_rule_ok,
        });
    }

    // Scenario 4: Supplying verified approval assertion for `finance::refunds-over-500` releases hold -> Allow!
    {
        let mut req = base_finance_input(
            "prod.tatarus.internal",
            "finance",
            "erp",
            "issue_refund",
            ActionClass::FinancialTransaction,
        )?;
        req.context.input = json!({ "amount_usd": decimal_ext("750.0000") });
        let rule_id = RuleId::parse("finance::refunds-over-500").map_err(|e| e.to_string())?;
        req.context.approved_rules = VerifiedApprovals::from_verified_assertions([rule_id]);
        let actual = classify_decision(&evaluate(&store, &req));
        results.push(CedarScenarioResult {
            id: "s4_verified_approval_assertion_satisfies_hold_and_allows".to_owned(),
            expected: CedarScenarioOutcome::Allow,
            actual,
            passed: actual == CedarScenarioOutcome::Allow,
        });
    }

    // Scenario 5: Platform taint floor blocks external-sink call when tree carries untrusted content!
    {
        let mut req = base_finance_input(
            "prod.tatarus.internal",
            "finance",
            "partner-webhook",
            "post_settlement",
            ActionClass::ExternalSink,
        )?;
        req.context.tree = TaintView::Known(TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        });
        let actual = classify_decision(&evaluate(&store, &req));
        let expected = CedarScenarioOutcome::Deny(Reason::PolicyDenied);
        results.push(CedarScenarioResult {
            id: "s5_floor_blocks_untrusted_taint_to_external_sink".to_owned(),
            expected,
            actual,
            passed: actual == expected,
        });
    }

    // Scenario 6: Principal in unbundled namespace (`hr`) is denied default-closed (`NoBundle`)!
    {
        let req = base_finance_input(
            "prod.tatarus.internal",
            "hr",
            "erp",
            "issue_refund",
            ActionClass::FinancialTransaction,
        )?;
        let actual = classify_decision(&evaluate(&store, &req));
        let expected = CedarScenarioOutcome::Deny(Reason::PolicyDenied);
        results.push(CedarScenarioResult {
            id: "s6_principal_without_team_bundle_denies_default_closed".to_owned(),
            expected,
            actual,
            passed: actual == expected,
        });
    }

    // Scenario 7: Foreign trust-domain principal is denied (`PolicyError`) before evaluating any team permit!
    {
        let req = base_finance_input(
            "rogue.external",
            "finance",
            "erp",
            "issue_refund",
            ActionClass::FinancialTransaction,
        )?;
        let actual = classify_decision(&evaluate(&store, &req));
        let expected = CedarScenarioOutcome::Deny(Reason::PolicyError);
        results.push(CedarScenarioResult {
            id: "s7_foreign_trust_domain_principal_denied".to_owned(),
            expected,
            actual,
            passed: actual == expected,
        });
    }

    // Scenario 8: Type error in tool argument (`amount_usd` passed as string instead of decimal) -> Deny (`PolicyError`)!
    {
        let mut req = base_finance_input(
            "prod.tatarus.internal",
            "finance",
            "erp",
            "issue_refund",
            ActionClass::FinancialTransaction,
        )?;
        req.context.input = json!({ "amount_usd": "not-a-decimal" });
        let actual = classify_decision(&evaluate(&store, &req));
        let expected = CedarScenarioOutcome::Deny(Reason::PolicyError);
        results.push(CedarScenarioResult {
            id: "s8_typed_value_mismatch_yields_deterministic_policy_error_deny".to_owned(),
            expected,
            actual,
            passed: actual == expected,
        });
    }

    Ok(Phase2CedarSuiteReport { results })
}
