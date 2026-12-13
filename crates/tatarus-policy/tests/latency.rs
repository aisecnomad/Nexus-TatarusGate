//! How long one policy decision takes, measured through the public interface
//! of this crate.
//!
//! The specification makes "policy evaluation at most 600 µs" a release gate
//! for this component, and the roadmap lists it in the exit gate of Phase 2.
//! The figure was "under 100 µs" until ADR 0028. This file is the
//! measurement.
//!
//! - `every_measured_request_decides_as_its_name_says` runs with every
//!   `cargo test`. It checks that each request in the table below still gets
//!   the decision its name states, so that the timing test cannot quietly
//!   start timing a request that fails early.
//! - `policy_evaluation_meets_the_release_gate` is ignored by default,
//!   because a time measured in a debug build or on a busy shared runner
//!   says nothing. Run it on a quiet machine with:
//!
//!   ```text
//!   cargo test --release -p tatarus-policy --test latency -- --ignored --nocapture
//!   ```
//!
//!   It prints one line per bundle size and request, and fails if the 99th
//!   percentile of any gated line is over the budget.
//!
//! Three environment variables change the run: `TATARUS_POLICY_BUDGET_US`
//! (the budget in microseconds, default 600), `TATARUS_POLICY_ITERATIONS`
//! (timed decisions per line, default 20000) and `TATARUS_POLICY_GATE`
//! (`typical`, the default, gates the small and the typical bundle; `all`
//! gates the large bundle too).
//!
//! What is timed is one call to [`evaluate`] with a request that is already
//! built: building the Cedar request, checking it against the schema,
//! evaluating the floor and each team's rules, and, for an allow, the digest
//! that binds the permit to the request. Verifying tokens, reading the taint
//! record and writing the receipt are other components' time.

// See the note in `permit_binding.rs`.
#![cfg(test)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::hint::black_box;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, RuleId, ScopeName, SpiffeId, Subject, TaintFlags, TaintView, ToolName, TrustDomain,
    TrustTier,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, CallContext, Decision,
    DecisionInput, Denial, DenialDetail, PlatformFloor, PolicyAction, PolicySchema, PolicyStore,
    Principal, TeamPolicy, Tool, VerifiedApprovals, evaluate,
};

/// A bundle size: how many rules the floor has, and how many each team has.
#[derive(Debug, Clone, Copy)]
struct Size {
    name: &'static str,
    floor_rules: usize,
    team_rules: usize,
    /// Whether the release gate applies to this size by default.
    gated: bool,
}

/// The sizes measured. The specification gives the figure and no bundle
/// size. `typical` is this file's reading of a production bundle: a floor of
/// a few dozen forbids and a team with a few dozen rules. `large` is there
/// to show how the time grows, and is gated only on request.
const SIZES: [Size; 3] = [
    Size {
        name: "small",
        floor_rules: 4,
        team_rules: 8,
        gated: true,
    },
    Size {
        name: "typical",
        floor_rules: 24,
        team_rules: 48,
        gated: true,
    },
    Size {
        name: "large",
        floor_rules: 96,
        team_rules: 384,
        gated: false,
    },
];

/// What a request must come out as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    Allow,
    Deny,
    Hold,
}

fn schema() -> PolicySchema {
    PolicySchema::parse(
        &BASE_SCHEMA
            .replace("input: {},", "input: { amount_usd?: decimal },")
            .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },"),
    )
    .unwrap()
}

/// The floor: one rule that the "taint unknown" request trips, and filler
/// forbids that every request has to be evaluated against and none trips.
fn floor_text(rules: usize) -> String {
    let classes = [
        "code_execution",
        "financial_transaction",
        "production_filesystem",
        "production_database",
        "external_sink",
    ];
    let mut text = String::from(
        r#"
        @id("no-code-on-untrusted-content")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.classes.contains("code_execution") && context.tree.untrusted_content };
        "#,
    );
    for (index, class) in (1..rules).zip(classes.iter().cycle()) {
        let tier = index % 3;
        write!(
            text,
            r#"
            @id("floor-{index}")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when {{
              resource.classes.contains("{class}") &&
              context.tree.sensitive_data &&
              resource.server_trust_tier > {tier} &&
              context.hops_left < 1
            }};
            "#
        )
        .unwrap();
    }
    text
}

/// The finance team's bundle: the five rules the requests below are written
/// for, and filler rules up to `rules`.
fn finance_text(rules: usize) -> String {
    let mut text = String::from(
        r#"
        @id("allow-reads")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.namespace == principal.namespace && resource.effect == "read_only" };

        @id("allow-ticket-reads")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.backend == "tickets" && resource.effect == "read_only" };

        @id("allow-refunds")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when { resource.backend == "erp" && resource.name == "issue_refund" };

        @id("refund-limit")
        forbid (
          principal,
          action == Tatarus::Action::"tools/call",
          resource == Tatarus::Tool::"erp/issue_refund"
        )
        when {
          if context.input has amount_usd
          then context.input.amount_usd.greaterThan(decimal("10000.0000"))
          else true
        };

        @id("refunds-over-500")
        @effect("require_approval")
        @approvers("group:finance-leads")
        @rota("finance-oncall")
        forbid (
          principal,
          action == Tatarus::Action::"tools/call",
          resource == Tatarus::Tool::"erp/issue_refund"
        )
        when {
          if context.input has amount_usd
          then context.input.amount_usd.greaterThan(decimal("500.0000"))
          else true
        }
        unless { context.approved_rules.contains("finance::refunds-over-500") };
        "#,
    );
    filler(&mut text, 5, rules);
    text
}

/// The support team's bundle: the rule that lets finance agents read
/// tickets, and filler rules up to `rules`.
fn support_text(rules: usize) -> String {
    let mut text = String::from(
        r#"
        @id("finance-may-read-tickets")
        permit (principal, action == Tatarus::Action::"tools/call", resource)
        when {
          principal.namespace == "finance" &&
          resource.backend == "tickets" &&
          resource.effect == "read_only"
        };
        "#,
    );
    filler(&mut text, 1, rules);
    text
}

/// Rules about other tools, in the three shapes a team bundle mostly holds:
/// a forbid scoped to one tool, a forbid on a class of tools, and a permit
/// for one backend. None of them matches a request in this file, and the
/// evaluator has to consider each one for every request.
fn filler(text: &mut String, from: usize, to: usize) {
    for index in from..to {
        match index % 3 {
            0 => write!(
                text,
                r#"
                @id("filler-{index}")
                forbid (
                  principal,
                  action == Tatarus::Action::"tools/call",
                  resource == Tatarus::Tool::"svc{index}/op{index}"
                )
                when {{ context.tree.sensitive_data }};
                "#
            ),
            1 => write!(
                text,
                r#"
                @id("filler-{index}")
                forbid (principal, action == Tatarus::Action::"tools/call", resource)
                when {{
                  resource.classes.contains("external_sink") &&
                  context.tree.sensitive_data &&
                  principal.trust_tier > 2
                }};
                "#
            ),
            _ => write!(
                text,
                r#"
                @id("filler-{index}")
                permit (principal, action == Tatarus::Action::"tools/call", resource)
                when {{ resource.backend == "svc{index}" && resource.effect == "read_only" }};
                "#
            ),
        }
        .unwrap();
    }
}

fn store(size: Size) -> PolicyStore {
    let schema = schema();
    let source = |policies: &'_ str, version| {
        let source = BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(version),
            schema: &schema,
            policies,
        };
        (
            PlatformFloor::load(&source).map_err(|e| format!("{e:?}")),
            source.version,
        )
    };
    // The floor and the two teams are loaded from text of the sizes asked
    // for, and the number of rules each ends up with is checked, so that a
    // line of the report cannot name a size the store does not have.
    let floor_text = floor_text(size.floor_rules);
    let (floor, _) = source(&floor_text, 1);
    let floor = floor.unwrap_or_else(|e| panic!("{}: the floor does not load: {e}", size.name));
    assert_eq!(floor.rule_ids().count(), size.floor_rules, "{}", size.name);

    let team = |name: &str, text: &str, version| {
        let bundle = TeamPolicy::load(
            Namespace::parse(name).unwrap(),
            &BundleSource {
                annotation_semantics: ANNOTATION_SEMANTICS,
                version: BundleVersion(version),
                schema: &schema,
                policies: text,
            },
        )
        .unwrap_or_else(|e| panic!("{}: team {name} does not load: {e:?}", size.name));
        assert_eq!(bundle.rule_ids().count(), size.team_rules, "{}", size.name);
        bundle
    };
    let finance = team("finance", &finance_text(size.team_rules), 2);
    let support = team("support", &support_text(size.team_rules), 3);
    PolicyStore::new(
        TrustDomain::parse("prod.example").unwrap(),
        floor,
        vec![finance, support],
    )
    .unwrap()
}

fn decimal(text: &str) -> Value {
    json!({ "__extn": { "fn": "decimal", "arg": text } })
}

/// An agent of the finance team reading one of its own team's records for a
/// user, on a clean tree.
fn read() -> DecisionInput {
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
            namespace: Namespace::parse("finance").unwrap(),
            backend: BackendName::parse("ledger").unwrap(),
            name: ToolName::parse("get_entry").unwrap(),
            classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            effect: Effect::ReadOnly,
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

fn refund(amount: &str) -> DecisionInput {
    let mut input = read();
    input.resource.backend = BackendName::parse("erp").unwrap();
    input.resource.name = ToolName::parse("issue_refund").unwrap();
    input.resource.classes =
        ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction]));
    input.resource.effect = Effect::Additive;
    input.context.input = json!({ "amount_usd": decimal(amount) });
    input.context.arg_zones = json!({ "amount_usd": 2 });
    input
}

/// The requests that are timed, each with the decision it must get. Between
/// them they take every way through [`evaluate`] that evaluates rules: one
/// team and two, a clean allow, each kind of deny, and a hold, which
/// evaluates every rule twice.
fn requests() -> Vec<(&'static str, Expected, DecisionInput)> {
    let approved = {
        let mut input = refund("600.0000");
        input.context.approved_rules =
            VerifiedApprovals::from_verified_assertions([RuleId::parse(
                "finance::refunds-over-500",
            )
            .unwrap()]);
        input
    };
    let no_permit = {
        let mut input = read();
        input.resource.backend = BackendName::parse("crm").unwrap();
        input.resource.name = ToolName::parse("update_contact").unwrap();
        input.resource.effect = Effect::Additive;
        input
    };
    let taint_unknown = {
        let mut input = read();
        input.resource.classes = ActionClasses::from_recorded(Some(&[ActionClass::CodeExecution]));
        input.context.tree = TaintView::Unknown;
        input
    };
    let other_team = {
        let mut input = read();
        input.resource.namespace = Namespace::parse("support").unwrap();
        input.resource.backend = BackendName::parse("tickets").unwrap();
        input.resource.name = ToolName::parse("get_ticket").unwrap();
        input
    };
    vec![
        ("read, allowed", Expected::Allow, read()),
        (
            "refund with a typed amount, allowed",
            Expected::Allow,
            refund("120.0000"),
        ),
        (
            "refund held for approval",
            Expected::Hold,
            refund("600.0000"),
        ),
        ("refund allowed after approval", Expected::Allow, approved),
        (
            "refund over the team's limit, denied",
            Expected::Deny,
            refund("20000.0000"),
        ),
        ("no permit matches, denied", Expected::Deny, no_permit),
        (
            "taint unknown, denied by the floor",
            Expected::Deny,
            taint_unknown,
        ),
        (
            "read of another team's tool, allowed by both teams",
            Expected::Allow,
            other_team,
        ),
    ]
}

fn kind(decision: &Decision) -> Expected {
    match decision {
        Decision::Allow(_) => Expected::Allow,
        Decision::Deny(_) => Expected::Deny,
        Decision::RequireApproval(_) => Expected::Hold,
    }
}

#[test]
fn every_measured_request_decides_as_its_name_says() {
    for size in SIZES {
        let store = store(size);
        for (name, expected, input) in requests() {
            let decision = evaluate(&store, &input);
            assert_eq!(
                kind(&decision),
                expected,
                "{}: {name}: {decision:?}",
                size.name
            );
        }
    }
}

#[test]
fn the_denials_that_are_timed_are_decisions_and_not_errors() {
    // A request that failed before any rule was evaluated would also be a
    // deny, and a fast one. Each timed denial names the rule that made it,
    // or the team none of whose permits matched.
    let store = store(SIZES[0]);
    let denial_of = |name: &str| -> Denial {
        let (_, _, input) = requests()
            .into_iter()
            .find(|(request, _, _)| *request == name)
            .unwrap();
        match evaluate(&store, &input) {
            Decision::Deny(denial) => denial,
            other @ (Decision::Allow(_) | Decision::RequireApproval(_)) => {
                panic!("{name}: {other:?}")
            }
        }
    };
    let denied_by = |name: &str| format!("{:?}", denial_of(name));
    assert!(
        denied_by("refund over the team's limit, denied").contains("refund-limit"),
        "{}",
        denied_by("refund over the team's limit, denied")
    );
    assert!(
        denied_by("taint unknown, denied by the floor").contains("no-code-on-untrusted-content"),
        "{}",
        denied_by("taint unknown, denied by the floor")
    );
    // The detail is required, not only the absence of an error: a request
    // that never reached a rule, for a namespace with no bundle say, is also
    // a deny, and it takes a fraction of the time.
    let no_permit = denial_of("no permit matches, denied");
    assert!(
        matches!(no_permit.detail(), DenialDetail::NoPermit { .. }),
        "{no_permit:?}"
    );
}

fn setting(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Ok(text) => text
            .parse()
            .unwrap_or_else(|_| panic!("{name} must be a whole number, got {text:?}")),
        Err(_) => default,
    }
}

/// The value at `per_mille` thousandths of the way through `sorted`.
fn percentile(sorted: &[Duration], per_mille: usize) -> Duration {
    let last = sorted.len().saturating_sub(1);
    sorted[last.saturating_mul(per_mille).div_ceil(1000)]
}

fn micros(time: Duration) -> String {
    format!("{:>8.1}", time.as_secs_f64() * 1_000_000.0)
}

/// The release gate of ADR 0028, `DEP-275` and `RMP-062`: one policy decision
/// takes at most this many microseconds. The comparison below is inclusive.
const DEFAULT_BUDGET_US: u64 = 600;

#[test]
#[ignore = "a timing: run it in a release build on a quiet machine"]
fn policy_evaluation_meets_the_release_gate() {
    if cfg!(debug_assertions) {
        panic!("this is a debug build: its times say nothing. Run with --release");
    }
    let budget = Duration::from_micros(setting("TATARUS_POLICY_BUDGET_US", DEFAULT_BUDGET_US));
    let iterations = usize::try_from(setting("TATARUS_POLICY_ITERATIONS", 20_000)).unwrap();
    assert!(
        iterations >= 1_000,
        "too few iterations for a 99th percentile"
    );
    let gate_all = match std::env::var("TATARUS_POLICY_GATE").as_deref() {
        Ok("all") => true,
        Ok("typical") | Err(_) => false,
        Ok(other) => panic!("TATARUS_POLICY_GATE must be typical or all, got {other:?}"),
    };

    println!(
        "policy evaluation, microseconds per decision, {iterations} decisions per line, \
         budget {} at the 99th percentile",
        budget.as_micros()
    );
    println!(
        "{:<8} {:>5} {:>5}  {:<52} {:>8} {:>8} {:>8} {:>8}  gate",
        "bundle", "floor", "team", "request", "p50", "p99", "p99.9", "max"
    );
    let mut over = Vec::new();
    for size in SIZES {
        let store = store(size);
        let gated = size.gated || gate_all;
        for (name, expected, input) in requests() {
            // Warm the caches and the allocator before anything is timed.
            for _ in 0..iterations / 10 {
                assert_eq!(
                    kind(&evaluate(black_box(&store), black_box(&input))),
                    expected
                );
            }
            let mut times = Vec::with_capacity(iterations);
            for _ in 0..iterations {
                let start = Instant::now();
                let decision = evaluate(black_box(&store), black_box(&input));
                times.push(start.elapsed());
                // Checked on every timed decision: a time counts only for
                // the decision the line is named after.
                assert_eq!(kind(&decision), expected, "{}: {name}", size.name);
                drop(black_box(decision));
            }
            times.sort_unstable();
            let p99 = percentile(&times, 990);
            let verdict = match (gated, p99 <= budget) {
                (true, true) => "ok",
                (true, false) => "OVER",
                (false, _) => "-",
            };
            println!(
                "{:<8} {:>5} {:>5}  {:<52} {} {} {} {}  {verdict}",
                size.name,
                size.floor_rules,
                size.team_rules,
                name,
                micros(percentile(&times, 500)),
                micros(p99),
                micros(percentile(&times, 999)),
                micros(percentile(&times, 1000)),
            );
            if gated && p99 > budget {
                over.push(format!(
                    "{} bundle, {name}: p99 {}",
                    size.name,
                    micros(p99).trim()
                ));
            }
        }
    }
    assert!(
        over.is_empty(),
        "over the budget of {} µs at the 99th percentile:\n{}",
        budget.as_micros(),
        over.join("\n")
    );
}
