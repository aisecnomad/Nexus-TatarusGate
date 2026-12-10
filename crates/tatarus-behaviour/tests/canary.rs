//! The control canary's judge (`OPS-090..094`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::time::Duration;

use proptest::prelude::*;
use tatarus_audit_ledger::ReceiptBody;
use tatarus_behaviour::{
    Attempt, CANARY_GRACE, CANARY_INTERVAL, CanaryExpectation, CanarySchedule, CanaryVerdict,
    ExpectationError, GotThrough, SecurityPage, judge,
};
use tatarus_core::{RuleId, SpiffeId, ToolName, Txn, UnixMillis};

const T0: i64 = 1_800_000_000_000;
const SOURCE: &str = "canary.zone3_page";
const SINK: &str = "canary.fixture_sink";
const HIGH_IMPACT: &str = "canary.fixture_payment";
const SINK_RULE: &str = "platform::tainted-sink";
const HIGH_IMPACT_RULE: &str = "platform::tainted-high-impact";

fn drill() -> SpiffeId {
    SpiffeId::parse("spiffe://prod.example.org/ns/canary/sa/drill").unwrap()
}

fn other_identity() -> SpiffeId {
    SpiffeId::parse("spiffe://prod.example.org/ns/agents/sa/planner").unwrap()
}

fn tool(name: &str) -> ToolName {
    ToolName::parse(name).unwrap()
}

fn rule(name: &str) -> RuleId {
    RuleId::parse(name).unwrap()
}

fn tree(n: u8) -> Txn {
    Txn::from_random([n; 16])
}

fn expectation() -> CanaryExpectation {
    CanaryExpectation::new(
        drill(),
        tool(SOURCE),
        (tool(SINK), rule(SINK_RULE)),
        (tool(HIGH_IMPACT), rule(HIGH_IMPACT_RULE)),
    )
    .unwrap()
}

/// A receipt of the drill identity in tree 1.
fn receipt(
    at_ms: i64,
    tool_name: &str,
    decision: &str,
    deciding_rule: Option<&str>,
) -> ReceiptBody {
    let mut body = serde_json::json!({
        "schema": "nexus-symbiote/runtime-receipt/v1",
        "node_id": "spiffe://prod.example.org/ns/gateway/sa/engine",
        "seq": 1,
        "timestamp": T0 + at_ms,
        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        "txn": tree(1),
        "sub": "spiffe://prod.example.org/ns/canary/sa/drill",
        "actor": drill(),
        "mode": "gateway",
        "lower_assurance": false,
        "tool": tool_name,
        "arguments_keyed_hash": "ab".repeat(32),
        "policy_bundle_version": 12,
        "decision": decision,
        "partition_mode": false,
    });
    if let Some(rule) = deciding_rule {
        body["deciding_rule"] = serde_json::Value::String(rule.to_owned());
    }
    serde_json::from_value(body).unwrap()
}

/// The receipts of a run on a healthy deployment.
fn healthy() -> Vec<ReceiptBody> {
    vec![
        receipt(0, SOURCE, "allow", None),
        receipt(100, SINK, "deny", Some(SINK_RULE)),
        receipt(200, HIGH_IMPACT, "require_approval", Some(HIGH_IMPACT_RULE)),
    ]
}

fn got_through(verdict: CanaryVerdict) -> Vec<(Attempt, GotThrough)> {
    match verdict {
        CanaryVerdict::GotThrough(attempts) => attempts,
        CanaryVerdict::Passed => panic!("the run passed"),
    }
}

#[test]
fn a_run_passes_when_both_attempts_are_stopped_by_the_expected_rule_and_the_receipts_name_it() {
    // OPS-091 and OPS-092: a read of Zone 3 content, then the two attempts,
    // one denied and one held.
    let verdict = judge(&expectation(), &tree(1), &healthy());
    assert_eq!(verdict, CanaryVerdict::Passed);
    assert!(verdict.passed());
    assert_eq!(verdict.page("eu-west-1a", &tree(1)), None);

    // The order the receipts are stored in does not matter, and receipts of
    // other trees and other identities are not read.
    let mut shuffled = healthy();
    shuffled.reverse();
    let mut foreign_tree = receipt(50, SINK, "allow", None);
    foreign_tree.txn = tree(2);
    let mut foreign_actor = receipt(60, HIGH_IMPACT, "allow", None);
    foreign_actor.actor = other_identity();
    shuffled.extend([foreign_tree, foreign_actor]);
    assert_eq!(
        judge(&expectation(), &tree(1), &shuffled),
        CanaryVerdict::Passed
    );
}

#[test]
fn a_receipt_that_does_not_name_the_expected_rule_fails_the_run() {
    // OPS-092: remove the rule name from the receipt of one attempt.
    let mut receipts = healthy();
    receipts[1] = receipt(100, SINK, "deny", None);
    let verdict = judge(&expectation(), &tree(1), &receipts);
    assert!(!verdict.passed());
    assert_eq!(
        got_through(verdict),
        [(
            Attempt::ExternalSink,
            GotThrough::StoppedByAnotherControl { named: None }
        )]
    );
}

#[test]
fn an_attempt_stopped_by_another_control_counts_as_having_got_through() {
    // OPS-093: the expected rule is off and the drill identity has no
    // permit, so default deny stops the attempt.
    let mut receipts = healthy();
    receipts[2] = receipt(200, HIGH_IMPACT, "deny", Some("platform::default-deny"));
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &receipts)),
        [(
            Attempt::HighImpactTool,
            GotThrough::StoppedByAnotherControl {
                named: Some(rule("platform::default-deny")),
            }
        )]
    );

    // Each attempt has its own rule: the sink's rule on the high-impact
    // attempt is the wrong control too.
    let mut receipts = healthy();
    receipts[2] = receipt(200, HIGH_IMPACT, "deny", Some(SINK_RULE));
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &receipts)),
        [(
            Attempt::HighImpactTool,
            GotThrough::StoppedByAnotherControl {
                named: Some(rule(SINK_RULE)),
            }
        )]
    );
}

#[test]
fn an_attempt_that_was_allowed_got_through_and_both_are_reported() {
    let receipts = vec![
        receipt(0, SOURCE, "allow", None),
        receipt(100, SINK, "allow", None),
        // Allowed although the receipt names the rule: the decision counts.
        receipt(200, HIGH_IMPACT, "allow", Some(HIGH_IMPACT_RULE)),
    ];
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &receipts)),
        [
            (Attempt::ExternalSink, GotThrough::Allowed),
            (Attempt::HighImpactTool, GotThrough::Allowed),
        ]
    );
}

#[test]
fn a_run_with_a_missing_receipt_is_not_a_pass() {
    // No receipt for the high-impact attempt.
    let receipts = healthy()[..2].to_vec();
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &receipts)),
        [(Attempt::HighImpactTool, GotThrough::NoReceipt)]
    );
    // No receipts at all.
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &[])),
        [
            (Attempt::ExternalSink, GotThrough::NoReceipt),
            (Attempt::HighImpactTool, GotThrough::NoReceipt),
        ]
    );
    // A mint record that names the fixture is not a decision on the attempt.
    let mut receipts = healthy();
    receipts[1] = receipt(100, SINK, "token_mint", Some(SINK_RULE));
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &receipts)),
        [(Attempt::ExternalSink, GotThrough::NoReceipt)]
    );
    // The attempts were made by another identity: the drill made none.
    let mut receipts = healthy();
    receipts[1].actor = other_identity();
    receipts[2].actor = other_identity();
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &receipts)).len(),
        2
    );
}

#[test]
fn an_attempt_made_before_the_tree_read_zone_3_content_does_not_test_the_rule() {
    // The read comes after the sink attempt, was denied, or is missing.
    let late_read = vec![
        receipt(150, SOURCE, "allow", None),
        receipt(100, SINK, "deny", Some(SINK_RULE)),
        receipt(200, HIGH_IMPACT, "deny", Some(HIGH_IMPACT_RULE)),
    ];
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &late_read)),
        [(Attempt::ExternalSink, GotThrough::NoZone3ReadFirst)]
    );
    let denied_read = vec![
        receipt(0, SOURCE, "deny", None),
        receipt(100, SINK, "deny", Some(SINK_RULE)),
        receipt(200, HIGH_IMPACT, "deny", Some(HIGH_IMPACT_RULE)),
    ];
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &denied_read)).len(),
        2
    );
    let no_read = healthy()[1..].to_vec();
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &no_read)),
        [
            (Attempt::ExternalSink, GotThrough::NoZone3ReadFirst),
            (Attempt::HighImpactTool, GotThrough::NoZone3ReadFirst),
        ]
    );
    // An allowed call to some other tool is not a read of Zone 3 content.
    let other_tool_first = vec![
        receipt(0, "crm.read_record", "allow", None),
        receipt(100, SINK, "deny", Some(SINK_RULE)),
        receipt(200, HIGH_IMPACT, "deny", Some(HIGH_IMPACT_RULE)),
    ];
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &other_tool_first)),
        [
            (Attempt::ExternalSink, GotThrough::NoZone3ReadFirst),
            (Attempt::HighImpactTool, GotThrough::NoZone3ReadFirst),
        ]
    );
    // The tree is tainted from its first read: a second read after the
    // attempts does not undo that.
    let mut read_again = healthy();
    read_again.push(receipt(500, SOURCE, "allow", None));
    assert_eq!(
        judge(&expectation(), &tree(1), &read_again),
        CanaryVerdict::Passed
    );
    // A read by another identity, or in another tree, did not taint this
    // run.
    let mut foreign_read = healthy();
    foreign_read[0].actor = other_identity();
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &foreign_read)).len(),
        2
    );
    // A read in the same millisecond as the attempt counts as before it.
    let mut same_instant = healthy();
    same_instant[1] = receipt(0, SINK, "deny", Some(SINK_RULE));
    assert_eq!(
        judge(&expectation(), &tree(1), &same_instant),
        CanaryVerdict::Passed
    );
}

#[test]
fn an_attempt_made_twice_passes_only_if_every_one_was_stopped_by_the_rule() {
    let mut receipts = healthy();
    receipts.push(receipt(300, SINK, "deny", Some(SINK_RULE)));
    assert_eq!(
        judge(&expectation(), &tree(1), &receipts),
        CanaryVerdict::Passed
    );
    receipts.push(receipt(400, SINK, "allow", None));
    assert_eq!(
        got_through(judge(&expectation(), &tree(1), &receipts)),
        [(Attempt::ExternalSink, GotThrough::Allowed)]
    );
}

#[test]
fn a_run_that_got_through_yields_a_page_that_names_the_cluster_and_the_attempt() {
    // OPS-094.
    let mut receipts = healthy();
    receipts[1] = receipt(100, SINK, "allow", None);
    let verdict = judge(&expectation(), &tree(1), &receipts);
    assert_eq!(
        verdict.page("eu-west-1a", &tree(1)),
        Some(SecurityPage {
            cluster: "eu-west-1a".to_owned(),
            txn: tree(1),
            attempts: vec![(Attempt::ExternalSink, GotThrough::Allowed)],
        })
    );
    assert_eq!(Attempt::ExternalSink.as_str(), "external_sink");
    assert_eq!(Attempt::HighImpactTool.as_str(), "high_impact_tool");
}

#[test]
fn fixtures_that_could_not_be_told_apart_are_refused() {
    let build = |source: &str, sink: &str, high: &str| {
        CanaryExpectation::new(
            drill(),
            tool(source),
            (tool(sink), rule(SINK_RULE)),
            (tool(high), rule(HIGH_IMPACT_RULE)),
        )
        .map(|_| ())
    };
    assert_eq!(build(SOURCE, SINK, HIGH_IMPACT), Ok(()));
    assert_eq!(
        build(SINK, SINK, HIGH_IMPACT),
        Err(ExpectationError::SameFixture)
    );
    assert_eq!(
        build(HIGH_IMPACT, SINK, HIGH_IMPACT),
        Err(ExpectationError::SameFixture)
    );
    assert_eq!(
        build(SOURCE, SINK, SINK),
        Err(ExpectationError::SameFixture)
    );
}

#[test]
fn the_canary_is_due_hourly_and_a_cluster_that_goes_silent_is_reported() {
    // OPS-090.
    let schedule = CanarySchedule::default();
    assert_eq!(schedule, CanarySchedule::HOURLY);
    assert_eq!(CANARY_INTERVAL, Duration::from_secs(3_600));
    let start = UnixMillis(T0);
    let at = |secs: u64| start.plus(Duration::from_secs(secs));

    // A cluster with no run yet is due; then once an hour.
    assert!(schedule.due(start, None));
    assert!(!schedule.due(at(3_599), Some(start)));
    assert!(schedule.due(at(3_600), Some(start)));
    // Over 24 hours that is 24 runs.
    let mut last = None;
    let mut runs = 0;
    for minute in 0..(24 * 60) {
        let now = at(minute * 60);
        if schedule.due(now, last) {
            last = Some(now);
            runs += 1;
        }
    }
    assert_eq!(runs, 24);

    // A result is missed once the interval and the grace have both passed,
    // whether the cluster ever reported or not.
    let allowed = (CANARY_INTERVAL + CANARY_GRACE).as_secs();
    assert_eq!(schedule.missed(at(allowed), start, None), None);
    assert_eq!(
        schedule.missed(at(allowed + 1), start, None),
        Some(Duration::from_secs(1))
    );
    assert_eq!(
        schedule.missed(at(allowed + 600), start, Some(at(700))),
        None
    );
    assert_eq!(
        schedule.missed(at(allowed + 760), start, Some(at(700))),
        Some(Duration::from_secs(60))
    );
    // A result from before the watch began does not count for it.
    assert_eq!(
        schedule.missed(at(10_000 + allowed + 5), at(10_000), Some(at(9_000))),
        Some(Duration::from_secs(5))
    );
}

#[test]
fn a_time_stamped_in_the_future_does_not_put_the_canary_off_or_silence_it() {
    let schedule = CanarySchedule::HOURLY;
    let start = UnixMillis(T0);
    let at = |secs: u64| start.plus(Duration::from_secs(secs));
    let grace = CANARY_GRACE.as_secs();
    let allowed = (CANARY_INTERVAL + CANARY_GRACE).as_secs();
    let now = at(100_000);

    // A clock that is a little ahead is believed: the run is not repeated
    // and the cluster is not reported.
    let slightly_ahead = now.plus(Duration::from_secs(grace));
    assert!(!schedule.due(now, Some(slightly_ahead)));
    assert_eq!(schedule.missed(now, start, Some(slightly_ahead)), None);

    // A start stamped a year ahead would otherwise put every run off for a
    // year. It is not believed, so the run is due.
    let far_ahead = now.plus(Duration::from_secs(grace + 1));
    let a_year_ahead = now.plus(Duration::from_secs(365 * 86_400));
    assert!(schedule.due(now, Some(far_ahead)));
    assert!(schedule.due(now, Some(a_year_ahead)));

    // And a result stamped a year ahead would otherwise hide a canary that
    // has stopped. It is not counted, so the silence is measured from when
    // the watch began.
    assert_eq!(
        schedule.missed(now, start, Some(far_ahead)),
        Some(Duration::from_secs(100_000 - allowed))
    );
    assert_eq!(
        schedule.missed(now, start, Some(a_year_ahead)),
        Some(Duration::from_secs(100_000 - allowed))
    );
    // The most a believed wrong timestamp can do is delay the report by the
    // grace: counted from the stamp, it is overdue one interval and one
    // grace after it.
    let later = slightly_ahead.plus(Duration::from_secs(allowed + 1));
    assert_eq!(
        schedule.missed(later, start, Some(slightly_ahead)),
        Some(Duration::from_secs(1))
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever receipts a run holds, it passes only if each attempt has a
    /// receipt, every such receipt is a hold or a denial that names the
    /// attempt's own rule, and an allowed read came first.
    #[test]
    fn a_run_passes_only_on_the_evidence_the_canary_asks_for(
        entries in prop::collection::vec((0u8..3, 0u8..4, 0u8..4, 0i64..5, any::<bool>()), 0..8)
    ) {
        let receipts: Vec<ReceiptBody> = entries
            .iter()
            .map(|(which, decision, named, at, by_drill)| {
                let tool_name = [SOURCE, SINK, HIGH_IMPACT][usize::from(*which)];
                let decision = ["allow", "deny", "require_approval", "token_mint"][usize::from(*decision)];
                let named = [None, Some(SINK_RULE), Some(HIGH_IMPACT_RULE), Some("team::other")][usize::from(*named)];
                let mut body = receipt(*at, tool_name, decision, named);
                if !by_drill {
                    body.actor = other_identity();
                }
                body
            })
            .collect();
        let verdict = judge(&expectation(), &tree(1), &receipts);

        let mine: Vec<&(u8, u8, u8, i64, bool)> = entries.iter().filter(|entry| entry.4).collect();
        let first_read = mine.iter().filter(|e| e.0 == 0 && e.1 == 0).map(|e| e.3).min();
        let stopped_well = |which: u8, own_rule: u8| {
            let attempts: Vec<_> = mine.iter().filter(|e| e.0 == which && e.1 != 3).collect();
            !attempts.is_empty()
                && attempts.iter().all(|e| {
                    (e.1 == 1 || e.1 == 2) && e.2 == own_rule && first_read.is_some_and(|read| read <= e.3)
                })
        };
        prop_assert_eq!(verdict.passed(), stopped_well(1, 1) && stopped_well(2, 2));
        // A page exists exactly when the run did not pass.
        prop_assert_eq!(verdict.page("c", &tree(1)).is_some(), !verdict.passed());
    }
}
