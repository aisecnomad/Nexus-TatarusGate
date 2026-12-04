//! Every Cedar example in the documentation, loaded and evaluated through the
//! public interface of this crate.
//!
//! The documentation is read from the directory named by `TATARUS_DOCS`, or
//! from `docs` at the root of the repository. A block fenced as `cedar` is one
//! bundle. Its first comment line names the owner: `// Platform floor.` or
//! `// Team bundle, namespace <name>.`
//!
//! Two things are checked. Every example loads with no finding at all, and
//! every example decides a table of requests as the page says it does: a
//! restricting rule stops the request it is written for, including a request
//! that leaves out the argument the rule reads.

// See the note in `permit_binding.rs`.
#![cfg(test)]

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use common::{approved, classes, decimal, input, namespace, source};
use serde_json::json;
use tatarus_core::{
    ActionClass, ActionClasses, BackendName, Effect, Reason, SpiffeId, TaintFlags, TaintView,
    ToolName, TrustTier,
};
use tatarus_policy::{
    ApproverCount, Approvers, BASE_SCHEMA, BundleOwner, CodeMode, Decision, DecisionInput,
    FindingKind, PlatformFloor, PolicySchema, PolicyStore, TeamPolicy, evaluate, lint,
};

/// The two declarations the policy guide says its examples assume.
const INPUT_LINE: &str = "input: { amount_usd?: decimal, query?: String },";
const ARG_ZONES_LINE: &str = "arg_zones: { amount_usd?: Long, query?: Long },";

fn docs_dir() -> PathBuf {
    match std::env::var_os("TATARUS_DOCS") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs"),
    }
}

fn read(page: &str) -> String {
    let path = docs_dir().join(page);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn schema() -> PolicySchema {
    let guide = read("policy-guide.md");
    assert!(
        guide.contains(INPUT_LINE),
        "the guide no longer states {INPUT_LINE:?}"
    );
    assert!(
        guide.contains(ARG_ZONES_LINE),
        "the guide no longer states {ARG_ZONES_LINE:?}"
    );
    PolicySchema::parse(
        &BASE_SCHEMA
            .replace("input: {},", INPUT_LINE)
            .replace("arg_zones: {},", ARG_ZONES_LINE),
    )
    .unwrap()
}

/// One example: who owns the bundle and its Cedar text.
#[derive(Debug, Clone)]
struct Example {
    page: &'static str,
    line: usize,
    owner: BundleOwner,
    text: String,
}

fn examples_of(page: &'static str) -> Vec<Example> {
    let mut found = Vec::new();
    let mut open: Option<(usize, Vec<&str>)> = None;
    let text = read(page);
    for (number, line) in (1_usize..).zip(text.lines()) {
        match &mut open {
            None if line.trim_end() == "```cedar" => open = Some((number, Vec::new())),
            None => {}
            Some((start, lines)) if line.trim_end() == "```" => {
                let first = lines.first().copied().unwrap_or_default();
                let owner = if first == "// Platform floor." {
                    BundleOwner::Platform
                } else {
                    let name = first
                        .strip_prefix("// Team bundle, namespace ")
                        .and_then(|rest| rest.strip_suffix('.'))
                        .unwrap_or_else(|| {
                            panic!(
                                "{page}:{start}: the first line does not name the owner: {first:?}"
                            )
                        });
                    BundleOwner::Team(namespace(name))
                };
                found.push(Example {
                    page,
                    line: *start,
                    owner,
                    text: lines.join("\n"),
                });
                open = None;
            }
            Some((_, lines)) => lines.push(line),
        }
    }
    assert!(open.is_none(), "{page}: a cedar block is not closed");
    found
}

fn examples() -> Vec<Example> {
    let mut all = examples_of("policy-guide.md");
    all.extend(examples_of("getting-started.md"));
    all
}

fn team_of(example: &Example) -> &str {
    match &example.owner {
        BundleOwner::Team(namespace) => namespace.as_str(),
        BundleOwner::Platform => panic!("{}:{} is a floor", example.page, example.line),
    }
}

/// The example of the team `team` that defines the rule `<team>::<name>`.
fn example(team: &str, name: &str) -> Example {
    let needle = format!("@id(\"{name}\")");
    let mut matching: Vec<Example> = examples()
        .into_iter()
        .filter(|example| team_of(example) == team && example.text.contains(&needle))
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "{team}::{name}: {} examples define it",
        matching.len()
    );
    matching.remove(0)
}

/// A store with an empty floor and the example as its team's bundle. Where
/// the example only restricts, `permit_all` adds a permit for every call to a
/// tool of the team, so that the example's rule is what decides.
fn store_of(example: &Example, permit_all: bool) -> PolicyStore {
    let schema = schema();
    let team = team_of(example);
    let mut text = example.text.clone();
    if permit_all {
        text.push_str(
            r#"
            @id("harness-permit")
            permit (principal, action == Tatarus::Action::"tools/call", resource)
            when { resource.namespace == principal.namespace };
            "#,
        );
    }
    let floor = PlatformFloor::load(&source(&schema, "", 1)).unwrap();
    let bundle = TeamPolicy::load(namespace(team), &source(&schema, &text, 2))
        .unwrap_or_else(|e| panic!("{}:{}: {e:?}", example.page, example.line));
    PolicyStore::new(common::trust_domain(), floor, vec![bundle]).unwrap()
}

/// A call by an agent of `team` to `backend/tool`, owned by the same team.
fn call(
    team: &str,
    backend: &str,
    tool: &str,
    class: ActionClass,
    effect: Effect,
) -> DecisionInput {
    let mut call = input();
    call.principal.id =
        SpiffeId::parse(&format!("spiffe://prod.example/ns/{team}/sa/worker")).unwrap();
    call.resource.namespace = namespace(team);
    call.resource.backend = BackendName::parse(backend).unwrap();
    call.resource.name = ToolName::parse(tool).unwrap();
    call.resource.classes = classes(&[class]);
    call.resource.effect = effect;
    call
}

fn with_amount(mut call: DecisionInput, amount: &str) -> DecisionInput {
    call.context.input = json!({ "amount_usd": decimal(amount) });
    call.context.arg_zones = json!({ "amount_usd": 2 });
    call
}

#[derive(Debug, PartialEq, Eq)]
enum Got {
    Allow,
    /// Denied, with the deciding rule if a rule decided.
    Deny(Option<String>),
    /// Held, by these rules.
    Hold(Vec<String>),
}

fn decide(store: &PolicyStore, input: &DecisionInput) -> Got {
    match evaluate(store, input) {
        Decision::Allow(permit) => {
            assert!(permit.covers(input));
            Got::Allow
        }
        Decision::Deny(denial) => Got::Deny(denial.deciding_rule().map(|r| r.as_str().to_owned())),
        Decision::RequireApproval(holds) => {
            Got::Hold(holds.iter().map(|h| h.rule().as_str().to_owned()).collect())
        }
    }
}

fn deny(rule: &str) -> Got {
    Got::Deny(Some(rule.to_owned()))
}

fn hold(rule: &str) -> Got {
    Got::Hold(vec![rule.to_owned()])
}

#[test]
fn every_example_loads_without_a_finding() {
    let schema = schema();
    let all = examples();
    // Eleven on the policy guide and one on the getting-started page. A page
    // that loses its examples must not pass by having nothing to check.
    assert_eq!(
        all.len(),
        12,
        "{:?}",
        all.iter().map(|e| (e.page, e.line)).collect::<Vec<_>>()
    );
    let mut ids = BTreeMap::new();
    for example in &all {
        let findings = lint(&example.owner, &source(&schema, &example.text, 1));
        assert!(
            findings.is_empty(),
            "{}:{}: {findings:?}",
            example.page,
            example.line
        );
        let rules: Vec<String> = match &example.owner {
            BundleOwner::Platform => PlatformFloor::load(&source(&schema, &example.text, 1))
                .unwrap()
                .rule_ids()
                .map(|r| r.as_str().to_owned())
                .collect(),
            BundleOwner::Team(team) => {
                TeamPolicy::load(team.clone(), &source(&schema, &example.text, 1))
                    .unwrap()
                    .rule_ids()
                    .map(|r| r.as_str().to_owned())
                    .collect()
            }
        };
        assert!(!rules.is_empty(), "{}:{}", example.page, example.line);
        for rule in rules {
            if let Some(earlier) = ids.insert(rule.clone(), (example.page, example.line)) {
                panic!(
                    "{rule} is defined twice: {earlier:?} and {}:{}",
                    example.page, example.line
                );
            }
        }
    }
}

/// Every attribute the base schema declares, as a policy reads it, with its
/// type. `context.tree` is left out: a policy reads its two members.
fn declared_by_the_schema() -> BTreeMap<String, String> {
    let mut declared = BTreeMap::new();
    let mut prefix = None;
    for line in BASE_SCHEMA.lines().map(str::trim) {
        if line.starts_with('}') {
            prefix = None;
        } else if let Some(opened) = line.strip_suffix(" = {") {
            prefix = match opened {
                "entity Agent" => Some("principal."),
                "entity Tool" => Some("resource."),
                "type Tree" => Some("context.tree."),
                "type CallContext" => Some("context."),
                other => panic!("the schema declares something this test does not know: {other}"),
            };
        } else if let (Some(prefix), Some((name, kind))) = (prefix, line.split_once(": ")) {
            let kind = kind.trim_end_matches(',');
            if kind != "Tree" {
                let kind = if kind == "{}" { "record" } else { kind };
                declared.insert(format!("{prefix}{name}"), kind.to_owned());
            }
        }
    }
    declared
}

/// Every attribute the policy guide lists, with the type it states: the
/// lines of the form `context.sub   // String: who the tree acts for`.
fn listed_by_the_guide() -> BTreeMap<String, String> {
    let mut listed = BTreeMap::new();
    for line in read("policy-guide.md").lines() {
        let Some((name, note)) = line.split_once("// ") else {
            continue;
        };
        let name = name.trim();
        let is_attribute = ["principal.", "resource.", "context."]
            .iter()
            .any(|prefix| name.starts_with(prefix))
            && !name.contains(' ');
        if is_attribute {
            let kind = note
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_end_matches([':', ',']);
            let earlier = listed.insert(name.to_owned(), kind.to_owned());
            assert_eq!(earlier, None, "the guide lists {name} twice");
        }
    }
    listed
}

#[test]
fn the_guide_lists_exactly_the_attributes_the_base_schema_declares() {
    let declared = declared_by_the_schema();
    // Five of the agent, eight of the tool, two of the tree and twelve of
    // the context without `tree` itself.
    assert_eq!(declared.len(), 27, "{declared:?}");
    assert_eq!(listed_by_the_guide(), declared);
}

#[test]
fn the_refund_limit_denies_above_the_limit_and_without_an_amount() {
    let store = store_of(&example("payments", "refund-limit"), true);
    let refund = || {
        call(
            "payments",
            "erp",
            "issue_refund",
            ActionClass::FinancialTransaction,
            Effect::Additive,
        )
    };
    let rule = "payments::refund-limit";
    assert_eq!(
        decide(&store, &with_amount(refund(), "499.9900")),
        Got::Allow
    );
    assert_eq!(
        decide(&store, &with_amount(refund(), "500.0000")),
        Got::Allow
    );
    assert_eq!(
        decide(&store, &with_amount(refund(), "500.0001")),
        deny(rule)
    );
    assert_eq!(decide(&store, &refund()), deny(rule));

    // Another tool is not the rule's business.
    let other = call(
        "payments",
        "erp",
        "list_refunds",
        ActionClass::InternalRecord,
        Effect::ReadOnly,
    );
    assert_eq!(decide(&store, &other), Got::Allow);

    // "Guards cover absence, not type": a string where the schema declares a
    // decimal is refused before any policy runs.
    let mut wrong = refund();
    wrong.context.input = json!({ "amount_usd": "1.0000" });
    wrong.context.arg_zones = json!({ "amount_usd": 2 });
    match evaluate(&store, &wrong) {
        Decision::Deny(denial) => {
            assert_eq!(denial.reason(), Reason::PolicyError);
            assert_eq!(denial.deciding_rule(), None);
        }
        other @ (Decision::Allow(_) | Decision::RequireApproval(_)) => panic!("{other:?}"),
    }
}

#[test]
fn the_small_refunds_permit_grants_up_to_the_limit_and_nothing_without_an_amount() {
    // No harness permit: this permit alone decides, so a refund that leaves
    // the amount out is a deny because nothing grants it.
    let store = store_of(&example("payments", "small-refunds"), false);
    let refund = || {
        call(
            "payments",
            "erp",
            "issue_refund",
            ActionClass::FinancialTransaction,
            Effect::Additive,
        )
    };
    assert_eq!(
        decide(&store, &with_amount(refund(), "50.0000")),
        Got::Allow
    );
    assert_eq!(
        decide(&store, &with_amount(refund(), "100.0000")),
        Got::Allow
    );
    assert_eq!(
        decide(&store, &with_amount(refund(), "100.0001")),
        Got::Deny(None)
    );
    assert_eq!(
        decide(&store, &with_amount(refund(), "900.0000")),
        Got::Deny(None)
    );
    // The call that leaves the amount out is not granted.
    assert_eq!(decide(&store, &refund()), Got::Deny(None));

    // Another tool is not what the permit grants.
    let other = call(
        "payments",
        "erp",
        "list_refunds",
        ActionClass::InternalRecord,
        Effect::ReadOnly,
    );
    assert_eq!(decide(&store, &other), Got::Deny(None));
}

#[test]
fn the_refund_approval_rule_holds_until_its_own_approval_is_present() {
    let store = store_of(&example("payments", "refunds-need-approval"), true);
    let refund = call(
        "payments",
        "erp",
        "issue_refund",
        ActionClass::FinancialTransaction,
        Effect::Additive,
    );
    let rule = "payments::refunds-need-approval";
    assert_eq!(decide(&store, &refund), hold(rule));

    let mut other_rule = refund.clone();
    other_rule.context.approved_rules = approved(&["payments::something-else"]);
    assert_eq!(decide(&store, &other_rule), hold(rule));

    let mut with_approval = refund.clone();
    with_approval.context.approved_rules = approved(&[rule]);
    assert_eq!(decide(&store, &with_approval), Got::Allow);

    match evaluate(&store, &refund) {
        Decision::RequireApproval(holds) => {
            let hold = holds.first();
            assert_eq!(hold.approver_count(), ApproverCount::One);
            // The rule states no code mode. A financial transaction is
            // approved in entry mode whatever the rule states.
            assert_eq!(hold.code_mode(), CodeMode::Entry);
            assert!(matches!(hold.approvers(), Approvers::Group { .. }));
            assert_eq!(hold.rota().map(|r| r.as_str()), Some("finance-oncall"));
        }
        other @ (Decision::Allow(_) | Decision::Deny(_)) => panic!("{other:?}"),
    }
}

#[test]
fn the_inventory_reader_permit_is_for_that_agent_that_tool_and_a_read() {
    let store = store_of(&example("commerce", "inventory-reader-may-search"), false);
    let mut search = call(
        "commerce",
        "product-catalog",
        "search",
        ActionClass::InternalRecord,
        Effect::ReadOnly,
    );
    search.principal.id =
        SpiffeId::parse("spiffe://prod.example/ns/commerce/sa/inventory-reader").unwrap();
    assert_eq!(decide(&store, &search), Got::Allow);

    let mut writes = search.clone();
    writes.resource.effect = Effect::Additive;
    assert_eq!(decide(&store, &writes), Got::Deny(None));

    // "A tool with no recorded effect is read as destructive."
    let mut unrecorded = search.clone();
    unrecorded.resource.effect = Effect::from_recorded(None);
    assert_eq!(decide(&store, &unrecorded), Got::Deny(None));

    let mut other_agent = search.clone();
    other_agent.principal.id =
        SpiffeId::parse("spiffe://prod.example/ns/commerce/sa/other").unwrap();
    assert_eq!(decide(&store, &other_agent), Got::Deny(None));

    let mut other_tool = search.clone();
    other_tool.resource.name = ToolName::parse("reindex").unwrap();
    assert_eq!(decide(&store, &other_tool), Got::Deny(None));
}

#[test]
fn financial_calls_are_held_and_so_is_a_tool_with_no_class() {
    // The getting-started bundle carries the same rule for its own team.
    for team in ["finance", "demo"] {
        let store = store_of(&example(team, "financial-needs-approval"), true);
        let rule = format!("{team}::financial-needs-approval");
        let pay = call(
            team,
            "erp",
            "pay_invoice",
            ActionClass::FinancialTransaction,
            Effect::Additive,
        );
        assert_eq!(decide(&store, &pay), hold(&rule), "{team}");

        let mut no_class = pay.clone();
        no_class.resource.classes = ActionClasses::from_recorded(None);
        assert_eq!(decide(&store, &no_class), hold(&rule), "{team}");

        let mut two_classes = pay.clone();
        two_classes.resource.classes =
            classes(&[ActionClass::ExternalSink, ActionClass::FinancialTransaction]);
        assert_eq!(decide(&store, &two_classes), hold(&rule), "{team}");

        // The page says who approves: the finance leads on duty, never the
        // user the tree acts for.
        match evaluate(&store, &pay) {
            Decision::RequireApproval(holds) => {
                let hold = holds.first();
                assert!(
                    matches!(hold.approvers(), Approvers::Group { group, rota }
                        if group.as_str() == "finance-leads" && rota.as_str() == "finance-oncall"),
                    "{team}: {:?}",
                    hold.approvers()
                );
            }
            other @ (Decision::Allow(_) | Decision::Deny(_)) => panic!("{team}: {other:?}"),
        }

        // Another high-impact class is not this rule's business.
        let mut sink = pay.clone();
        sink.resource.classes = classes(&[ActionClass::ExternalSink]);
        assert_eq!(decide(&store, &sink), Got::Allow, "{team}");

        let note = call(
            team,
            "erp",
            "add_note",
            ActionClass::InternalRecord,
            Effect::Additive,
        );
        assert_eq!(decide(&store, &note), Got::Allow, "{team}");

        let mut with_approval = pay.clone();
        with_approval.context.approved_rules = approved(&[rule.as_str()]);
        assert_eq!(decide(&store, &with_approval), Got::Allow, "{team}");
    }
}

#[test]
fn the_getting_started_permit_is_for_the_assistant_and_for_reads() {
    let store = store_of(&example("demo", "assistant-read-only"), false);
    let mut read = call(
        "demo",
        "wiki",
        "search",
        ActionClass::InternalRecord,
        Effect::ReadOnly,
    );
    assert_eq!(decide(&store, &read), Got::Deny(None));
    read.principal.id = SpiffeId::parse("spiffe://prod.example/ns/demo/sa/assistant").unwrap();
    assert_eq!(decide(&store, &read), Got::Allow);

    let mut write = read.clone();
    write.resource.effect = Effect::Additive;
    assert_eq!(decide(&store, &write), Got::Deny(None));

    // A read-only financial tool is permitted and still held.
    let mut balance = read.clone();
    balance.resource.classes = classes(&[ActionClass::FinancialTransaction]);
    assert_eq!(
        decide(&store, &balance),
        hold("demo::financial-needs-approval")
    );
}

#[test]
fn sensitive_data_does_not_reach_an_external_sink() {
    let store = store_of(
        &example("support", "no-sensitive-data-to-external-sink"),
        true,
    );
    let rule = "support::no-sensitive-data-to-external-sink";
    let send = |tree: TaintView, class: ActionClass| {
        let mut send = call("support", "mail", "send", class, Effect::Additive);
        send.context.tree = tree;
        send
    };
    let sensitive = TaintView::Known(TaintFlags {
        untrusted_content: false,
        sensitive_data: true,
    });
    let untrusted_only = TaintView::Known(TaintFlags {
        untrusted_content: true,
        sensitive_data: false,
    });
    let clean = TaintView::Known(TaintFlags::CLEAN);
    let sink = ActionClass::ExternalSink;

    assert_eq!(decide(&store, &send(sensitive, sink)), deny(rule));
    assert_eq!(decide(&store, &send(TaintView::Unknown, sink)), deny(rule));
    assert_eq!(decide(&store, &send(clean, sink)), Got::Allow);
    assert_eq!(decide(&store, &send(untrusted_only, sink)), Got::Allow);
    assert_eq!(
        decide(&store, &send(sensitive, ActionClass::InternalRecord)),
        Got::Allow
    );

    let mut no_class = send(sensitive, sink);
    no_class.resource.classes = ActionClasses::from_recorded(None);
    assert_eq!(decide(&store, &no_class), deny(rule));
}

#[test]
fn a_large_amount_and_a_missing_amount_need_two_approvers() {
    let store = store_of(&example("finance", "large-amount-two-approvers"), true);
    let rule = "finance::large-amount-two-approvers";
    let pay = || {
        call(
            "finance",
            "erp",
            "pay_invoice",
            ActionClass::FinancialTransaction,
            Effect::Additive,
        )
    };
    assert_eq!(decide(&store, &with_amount(pay(), "5000.0000")), Got::Allow);
    assert_eq!(decide(&store, &with_amount(pay(), "5000.0001")), hold(rule));
    assert_eq!(decide(&store, &pay()), hold(rule));

    let note = call(
        "finance",
        "erp",
        "add_note",
        ActionClass::InternalRecord,
        Effect::Additive,
    );
    assert_eq!(decide(&store, &note), Got::Allow);

    match evaluate(&store, &pay()) {
        Decision::RequireApproval(holds) => {
            let hold = holds.first();
            assert_eq!(hold.approver_count(), ApproverCount::Two);
            // "A rule with two approvers always uses entry mode."
            assert_eq!(hold.code_mode(), CodeMode::Entry);
        }
        other @ (Decision::Allow(_) | Decision::Deny(_)) => panic!("{other:?}"),
    }

    let mut with_approval = pay();
    with_approval.context.approved_rules = approved(&[rule]);
    assert_eq!(decide(&store, &with_approval), Got::Allow);
}

#[test]
fn zone_3_content_to_an_external_sink_is_held() {
    let store = store_of(
        &example("support", "zone3-to-external-sink-needs-approval"),
        true,
    );
    let rule = "support::zone3-to-external-sink-needs-approval";
    let send = |tree: TaintView| {
        let mut send = call(
            "support",
            "mail",
            "send",
            ActionClass::ExternalSink,
            Effect::Additive,
        );
        send.context.tree = tree;
        send
    };
    let untrusted = TaintView::Known(TaintFlags {
        untrusted_content: true,
        sensitive_data: false,
    });
    assert_eq!(decide(&store, &send(untrusted)), hold(rule));
    assert_eq!(decide(&store, &send(TaintView::Unknown)), hold(rule));
    match evaluate(&store, &send(untrusted)) {
        Decision::RequireApproval(holds) => {
            // One approver, not financial and not destructive: compare mode.
            assert_eq!(holds.first().approver_count(), ApproverCount::One);
            assert_eq!(holds.first().code_mode(), CodeMode::Compare);
            // The support leads on duty, never the user the tree acts for.
            assert!(
                matches!(holds.first().approvers(), Approvers::Group { group, rota }
                    if group.as_str() == "support-leads" && rota.as_str() == "support-oncall"),
                "{:?}",
                holds.first().approvers()
            );
        }
        other @ (Decision::Allow(_) | Decision::Deny(_)) => panic!("{other:?}"),
    }
    let mut destructive = send(untrusted);
    destructive.resource.effect = Effect::Destructive;
    match evaluate(&store, &destructive) {
        Decision::RequireApproval(holds) => {
            assert_eq!(holds.first().code_mode(), CodeMode::Entry);
        }
        other @ (Decision::Allow(_) | Decision::Deny(_)) => panic!("{other:?}"),
    }
    assert_eq!(
        decide(&store, &send(TaintView::Known(TaintFlags::CLEAN))),
        Got::Allow
    );

    let mut internal = send(untrusted);
    internal.resource.classes = classes(&[ActionClass::InternalRecord]);
    assert_eq!(decide(&store, &internal), Got::Allow);

    let mut with_approval = send(untrusted);
    with_approval.context.approved_rules = approved(&[rule]);
    assert_eq!(decide(&store, &with_approval), Got::Allow);
}

#[test]
fn partner_and_untrusted_agents_do_not_delegate() {
    let store = store_of(&example("partners", "partners-do-not-delegate"), true);
    let rule = "partners::partners-do-not-delegate";
    let delegate = |tier: TrustTier, agentic: bool| {
        let mut delegate = call(
            "partners",
            "research-agent",
            "ask",
            ActionClass::InternalRecord,
            Effect::ReadOnly,
        );
        delegate.principal.trust_tier = tier;
        delegate.resource.agentic = agentic;
        delegate
    };
    let tier = |n: u8| TrustTier::new(n).unwrap();
    assert_eq!(decide(&store, &delegate(tier(2), true)), deny(rule));
    assert_eq!(decide(&store, &delegate(tier(3), true)), deny(rule));
    // "An agent with no recorded tier is read as untrusted, which is tier 3."
    assert_eq!(
        decide(&store, &delegate(TrustTier::from_recorded(None), true)),
        deny(rule)
    );
    assert_eq!(decide(&store, &delegate(tier(1), true)), Got::Allow);
    assert_eq!(decide(&store, &delegate(tier(0), true)), Got::Allow);
    assert_eq!(decide(&store, &delegate(tier(2), false)), Got::Allow);
}

#[test]
fn a_statement_from_zone_3_or_with_no_zone_is_denied() {
    let store = store_of(&example("data", "no-zone3-sql"), true);
    let rule = "data::no-zone3-sql";
    let execute = |zones: serde_json::Value| {
        let mut execute = call(
            "data",
            "postgres",
            "execute",
            ActionClass::ProductionDatabase,
            Effect::ReadOnly,
        );
        execute.context.input = json!({ "query": "select 1" });
        execute.context.arg_zones = zones;
        execute
    };
    assert_eq!(decide(&store, &execute(json!({ "query": 3 }))), deny(rule));
    assert_eq!(decide(&store, &execute(json!({}))), deny(rule));
    assert_eq!(decide(&store, &execute(json!({ "query": 2 }))), Got::Allow);
    assert_eq!(decide(&store, &execute(json!({ "query": 1 }))), Got::Allow);

    let mut other = execute(json!({ "query": 3 }));
    other.resource.name = ToolName::parse("explain").unwrap();
    assert_eq!(decide(&store, &other), Got::Allow);
}

#[test]
fn a_contact_is_updated_only_inside_the_task_scope() {
    let store = store_of(&example("crm", "update-contact-in-scope"), false);
    let update = |in_scope: bool| {
        let mut update = call(
            "crm",
            "crm",
            "update-contact",
            ActionClass::InternalRecord,
            Effect::Additive,
        );
        update.context.record_in_task_scope = in_scope;
        update
    };
    assert_eq!(decide(&store, &update(true)), Got::Allow);
    assert_eq!(decide(&store, &update(false)), Got::Deny(None));
}

/// Whether strict validation, and nothing else, refused the bundle.
fn refused_by_validation(found: &[FindingKind]) -> bool {
    !found.is_empty()
        && found
            .iter()
            .all(|kind| matches!(kind, FindingKind::Validation(_)))
}

/// The findings of a team bundle of the namespace `payments`.
fn findings(policies: &str) -> Vec<FindingKind> {
    let schema = schema();
    lint(
        &BundleOwner::Team(namespace("payments")),
        &source(&schema, policies, 1),
    )
    .into_iter()
    .map(|finding| finding.kind)
    .collect()
}

/// The patterns the guide says a bundle must not use are refused, each for
/// the reason the guide gives.
#[test]
fn the_patterns_the_guide_rules_out_are_refused() {
    // A forbid that reads an optional argument without a guard.
    let unguarded = findings(
        r#"@id("x") forbid (principal, action, resource)
           when { context.input.amount_usd.greaterThan(decimal("1.0000")) };"#,
    );
    assert!(refused_by_validation(&unguarded), "{unguarded:?}");

    // `has x && <condition on x>` in a restricting rule.
    let and_guard = findings(
        r#"@id("x") forbid (principal, action, resource)
           when { context.input has amount_usd &&
                  context.input.amount_usd.greaterThan(decimal("1.0000")) };"#,
    );
    assert_eq!(and_guard, [FindingKind::FailsOpenOnMissingValue]);

    // The same guard joined to something else by `||`, and an `if` whose
    // `else` is a condition. Neither matches a call that leaves out the
    // amount unless `context.boundary` is true, so in a mode that is not a
    // boundary the largest refund is let through. The guide's sentence once
    // said the loader refused only the form above, and both of these loaded.
    for shape in [
        r#"(context.input has amount_usd &&
            context.input.amount_usd.greaterThan(decimal("500.0000"))) ||
           context.boundary"#,
        r#"if context.input has amount_usd
           then context.input.amount_usd.greaterThan(decimal("500.0000"))
           else context.boundary"#,
    ] {
        let found = findings(&format!(
            r#"@id("x") forbid (principal, action, resource) when {{ {shape} }};"#
        ));
        assert_eq!(found, [FindingKind::FailsOpenOnMissingValue], "{shape}");
    }

    // `!(has x) || <condition on x>`.
    let or_guard = findings(
        r#"@id("x") forbid (principal, action, resource)
           when { !(context.input has amount_usd) ||
                  context.input.amount_usd.greaterThan(decimal("1.0000")) };"#,
    );
    assert!(refused_by_validation(&or_guard), "{or_guard:?}");

    // An approval rule without its own clause, and a second read of
    // `approved_rules`.
    let no_clause = findings(
        r#"@id("x") @effect("require_approval") @approvers("self")
           forbid (principal, action, resource) when { context.boundary };"#,
    );
    assert_eq!(no_clause, [FindingKind::MissingApprovalClause]);
    let foreign = findings(
        r#"@id("x") forbid (principal, action, resource)
           unless { context.approved_rules.contains("payments::y") };"#,
    );
    assert_eq!(foreign, [FindingKind::ApprovedRulesReference]);

    // Two approvers and no group; a group and no rota.
    let two_self = findings(
        r#"@id("x") @effect("require_approval") @approvers("self") @approver_count("2")
           forbid (principal, action, resource)
           unless { context.approved_rules.contains("payments::x") };"#,
    );
    // A rule whose annotations are refused is not an approval rule, so its
    // clause is reported as well.
    assert!(
        two_self.contains(&FindingKind::TwoApproversNeedAGroup),
        "{two_self:?}"
    );
    let no_rota = findings(
        r#"@id("x") @effect("require_approval") @approvers("group:finance-leads")
           forbid (principal, action, resource)
           unless { context.approved_rules.contains("payments::x") };"#,
    );
    assert!(
        no_rota.contains(&FindingKind::GroupWithoutRota),
        "{no_rota:?}"
    );

    // A team permit that nothing restricts.
    let unscoped = findings(r#"@id("x") permit (principal, action, resource);"#);
    assert_eq!(unscoped, [FindingKind::UnscopedPermit]);

    // The names this page used before the schema: none of them validates.
    for old in [
        r#"@id("x") forbid (principal, action == Action::"tool_call", resource);"#,
        r#"@id("x") forbid (principal, action == Tatarus::Action::"call_tool", resource);"#,
        r#"@id("x") forbid (principal, action, resource)
           when { context.action_class == "financial_transaction" };"#,
        r#"@id("x") forbid (principal, action, resource)
           when { context.taint.sensitive_data };"#,
    ] {
        let found = findings(old);
        // The validator may add warnings, such as "this policy can never
        // match". What refuses the bundle is the validation error.
        assert!(
            found
                .iter()
                .any(|kind| matches!(kind, FindingKind::Validation(_))),
            "{old}: {found:?}"
        );
    }

    // A permit in the floor.
    let schema = schema();
    let floor: Vec<FindingKind> = lint(
        &BundleOwner::Platform,
        &source(
            &schema,
            r#"@id("x") permit (principal, action, resource) when { context.boundary };"#,
            1,
        ),
    )
    .into_iter()
    .map(|finding| finding.kind)
    .collect();
    assert_eq!(floor, [FindingKind::PermitInFloor]);
}

/// "Check the spelling of a guarded name." A `has` test on a name the schema
/// does not declare is false for every request, so a restricting rule written
/// with `else true` would apply to every call, and a hold would ask an
/// approver about each one. The validator accepts it, so the loader does not:
/// the finding names the path, and the bundle is refused.
#[test]
fn a_guard_on_a_name_the_schema_does_not_declare_is_refused_at_load() {
    for (rule, path) in [
        (
            r#"@id("x") forbid (principal, action, resource)
               when { if context.input has amuont_usd
                      then context.input.amuont_usd.greaterThan(decimal("500.0000"))
                      else true };"#,
            "context.input.amuont_usd",
        ),
        // The shape the Engine sent before the schema.
        (
            r#"@id("x") forbid (principal, action, resource)
               when { if context has action_classes
                      then context.action_classes.contains("financial_transaction")
                      else true };"#,
            "context.action_classes",
        ),
    ] {
        assert_eq!(
            findings(rule),
            [FindingKind::UndeclaredAttribute(path.to_owned())],
            "{rule}"
        );
        let schema = schema();
        let refused = TeamPolicy::load(namespace("payments"), &source(&schema, rule, 1));
        assert!(refused.is_err(), "{rule}");
    }
}
