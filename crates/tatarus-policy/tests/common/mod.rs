//! Fixtures shared by the integration tests. Everything here goes through the
//! public interface of the crate.

// Each test binary uses its own part of this module.
#![allow(dead_code)]
// See the note in the test files: this makes clippy treat the helpers as tests.
#![cfg(test)]

use std::collections::BTreeSet;

use serde_json::{Value, json};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, RuleId, ScopeName, SpiffeId, Subject, TaintFlags, TaintView, ToolName, TrustDomain,
    TrustTier,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, CallContext, Decision,
    DecisionInput, Denial, Holds, Permit, PlatformFloor, PolicyAction, PolicySchema, PolicyStore,
    Principal, TeamPolicy, Tool, VerifiedApprovals,
};

/// The base schema with the arguments of the tools used in the tests.
pub(crate) fn schema() -> PolicySchema {
    PolicySchema::parse(
        &BASE_SCHEMA
            .replace(
                "input: {},",
                "input: { amount_usd?: decimal, note?: String, dry_run?: Bool, count?: Long },",
            )
            .replace(
                "arg_zones: {},",
                "arg_zones: { amount_usd?: Long, note?: Long, dry_run?: Long, count?: Long },",
            ),
    )
    .unwrap()
}

pub(crate) fn source<'a>(
    schema: &'a PolicySchema,
    policies: &'a str,
    version: u64,
) -> BundleSource<'a> {
    BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(version),
        schema,
        policies,
    }
}

/// The trust domain of the principals in these tests, and of the stores.
pub(crate) fn trust_domain() -> TrustDomain {
    TrustDomain::parse("prod.example").unwrap()
}

pub(crate) fn namespace(name: &str) -> Namespace {
    Namespace::parse(name).unwrap()
}

pub(crate) fn rule(id: &str) -> RuleId {
    RuleId::parse(id).unwrap()
}

/// Builds a store: the floor has version 1, and the teams have versions 2, 3
/// and so on in the order given.
pub(crate) fn store(floor: &str, teams: &[(&str, &str)]) -> PolicyStore {
    let schema = schema();
    let floor = PlatformFloor::load(&source(&schema, floor, 1))
        .unwrap_or_else(|e| panic!("floor does not load: {e}"));
    let teams: Vec<TeamPolicy> = teams
        .iter()
        .zip(2..)
        .map(|((name, policies), version)| {
            TeamPolicy::load(namespace(name), &source(&schema, policies, version))
                .unwrap_or_else(|e| panic!("team {name} does not load: {e}"))
        })
        .collect();
    PolicyStore::new(trust_domain(), floor, teams).unwrap()
}

/// A decimal in the JSON form Cedar expects for extension values.
pub(crate) fn decimal(text: &str) -> Value {
    json!({ "__extn": { "fn": "decimal", "arg": text } })
}

pub(crate) fn approved(rules: &[&str]) -> VerifiedApprovals {
    VerifiedApprovals::from_verified_assertions(rules.iter().map(|id| rule(id)))
}

pub(crate) fn classes(classes: &[ActionClass]) -> ActionClasses {
    ActionClasses::from_recorded(Some(classes))
}

/// An agent of the finance team calling the finance team's refund tool for a
/// user, with a clean tree and no arguments.
pub(crate) fn input() -> DecisionInput {
    DecisionInput {
        dispatch: None,
        principal: Principal {
            id: SpiffeId::parse("spiffe://prod.example/ns/finance/sa/refund-bot").unwrap(),
            entry: BackendName::parse("refund-bot").unwrap(),
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsCall,
        resource: Tool {
            namespace: namespace("finance"),
            backend: BackendName::parse("erp").unwrap(),
            name: ToolName::parse("issue_refund").unwrap(),
            classes: classes(&[ActionClass::FinancialTransaction]),
            effect: Effect::Additive,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        },
        context: CallContext {
            sub: Subject::parse("usr_3f9a1c2b7d4e5f60").unwrap(),
            scope: BTreeSet::from([ScopeName::parse("ledger:write").unwrap()]),
            tree: TaintView::Known(TaintFlags::CLEAN),
            input: json!({}),
            arg_zones: json!({}),
            task_grant: Default::default(),
            record_in_task_scope: true,
            mode: EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: 2,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
        },
    }
}

/// The same call with a refund amount.
pub(crate) fn refund(amount: &str) -> DecisionInput {
    let mut input = input();
    input.context.input = json!({ "amount_usd": decimal(amount) });
    input.context.arg_zones = json!({ "amount_usd": 2 });
    input
}

pub(crate) fn expect_allow(decision: Decision) -> Permit {
    match decision {
        Decision::Allow(permit) => permit,
        Decision::Deny(_) | Decision::RequireApproval(_) => panic!("expected allow: {decision:?}"),
    }
}

pub(crate) fn expect_deny(decision: Decision) -> Denial {
    match decision {
        Decision::Deny(denial) => denial,
        Decision::Allow(_) | Decision::RequireApproval(_) => panic!("expected deny: {decision:?}"),
    }
}

pub(crate) fn expect_holds(decision: Decision) -> Holds {
    match decision {
        Decision::RequireApproval(holds) => holds,
        Decision::Allow(_) | Decision::Deny(_) => panic!("expected holds: {decision:?}"),
    }
}

pub(crate) fn held_rules(holds: &Holds) -> Vec<&str> {
    holds.iter().map(|hold| hold.rule().as_str()).collect()
}

pub(crate) const PERMIT_REFUNDS: &str = r#"
    @id("allow-refunds")
    permit (principal, action == Tatarus::Action::"tools/call", resource)
    when { resource.backend == "erp" && resource.name == "issue_refund" };
"#;

pub(crate) const HOLD_OVER_500: &str = r#"
    @id("refunds-over-500")
    @effect("require_approval")
    @approvers("group:finance-leads")
    @rota("finance-oncall")
    forbid (principal, action == Tatarus::Action::"tools/call", resource)
    when {
      if context.input has amount_usd
      then context.input.amount_usd.greaterThan(decimal("500.0000"))
      else true
    }
    unless { context.approved_rules.contains("finance::refunds-over-500") };
"#;
