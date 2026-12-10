//! What happens to content that is too big, too deep, too full of findings or
//! built to be slow to read (`DAT-017` fails closed on every limit), and that
//! nothing the crate prints holds a value.
#![cfg(test)]

mod common;

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tatarus_core::Reason;
use tatarus_data_protection::limits::Limits;
use tatarus_data_protection::locate::locate;
use tatarus_data_protection::protect::{AnswerKind, Cause, Outcome, Protector};

use crate::common::{
    backend, card_spaced, clock, cloud_key, core_route, crossings, email, every_destination,
    forwarded, internal_tool, other_email, protector, refused,
};

fn external_egress() -> tatarus_data_protection::destination::Destination {
    crossings().remove(0).1
}

/// A header or a footer line of a private key block. Put together from
/// pieces, so that a secret scanner reading this file does not take it for a
/// key; it is not one.
fn pem_line(edge: &str) -> String {
    ["-----", edge, " PRIVATE KEY", "-----\n"].concat()
}

fn limited(limits: Limits) -> Protector {
    protector().with_limits(limits)
}

fn limits(bytes: usize, depth: usize, nodes: usize, findings: usize) -> Limits {
    Limits::new(bytes, depth, nodes, findings).unwrap()
}

/// `{"t": "<n bytes of x>"}`.
fn text_of_len(n: usize) -> Value {
    json!({ "t": "x".repeat(n) })
}

fn nested(levels: usize) -> Value {
    let mut v = json!("leaf");
    for _ in 0..levels {
        // Not `json!([v])`: that serialises `v` again at every level.
        v = Value::Array(vec![v]);
    }
    v
}

// ---- Each limit refuses, and refuses at its edge ----------------------

#[test]
fn content_over_the_byte_limit_is_refused_and_content_at_it_is_not() {
    let protector = limited(limits(1_024, 8, 1_000, 100));
    let at_limit = |n: usize| serde_json::to_string(&text_of_len(n)).unwrap().len();
    // `{"t":""}` is eight bytes.
    assert_eq!(at_limit(1_024 - 8), 1_024);

    let fits = forwarded(protector.protect_request(
        &clock(),
        &core_route(),
        &internal_tool(),
        &text_of_len(1_024 - 8),
    ));
    assert_eq!(fits.content(), &text_of_len(1_024 - 8));

    let refusal = refused(protector.protect_request(
        &clock(),
        &core_route(),
        &internal_tool(),
        &text_of_len(1_024 - 7),
    ));
    assert_eq!(refusal.cause, Cause::TooLarge);
    assert_eq!(refusal.reason, Reason::TooLarge);
    assert!(refusal.decision.is_none());
}

#[test]
fn the_part_of_a_message_past_the_limit_is_not_skipped() {
    // A credential at the very end of a message that is over the limit. A
    // reader that looked only at the first kilobyte would pass it.
    let protector = limited(limits(1_024, 8, 1_000, 100));
    let tail = format!("{}{}", "x".repeat(4_096), cloud_key());
    for (name, target) in every_destination() {
        let outcome =
            protector.protect_request(&clock(), &core_route(), &target, &json!({ "t": tail }));
        let refusal = refused(outcome);
        assert_eq!(refusal.cause, Cause::TooLarge, "{name}");
    }
}

#[test]
fn nesting_over_the_depth_limit_is_refused_and_nesting_at_it_is_not() {
    let protector = limited(limits(64 * 1024, 8, 1_000, 100));
    let ok =
        forwarded(protector.protect_request(&clock(), &core_route(), &internal_tool(), &nested(8)));
    assert_eq!(ok.content(), &nested(8));
    let refusal =
        refused(protector.protect_request(&clock(), &core_route(), &internal_tool(), &nested(9)));
    assert_eq!(refusal.cause, Cause::TooLarge);
}

#[test]
fn a_very_deep_message_is_refused_and_does_not_overflow_the_stack() {
    // The message was built without recursion; the crate must not recurse
    // past its limit either.
    let v = nested(100_000);
    let outcome = protector().protect_request(&clock(), &core_route(), &internal_tool(), &v);
    assert_eq!(refused(outcome).cause, Cause::TooLarge);
    // `serde_json::Value` drops recursively; take the stack with it in
    // pieces so that this test does not overflow on the way out.
    let mut tail = v;
    while let Value::Array(mut items) = tail {
        tail = items.pop().unwrap_or(Value::Null);
    }
}

#[test]
fn more_values_than_the_node_limit_is_refused_and_exactly_as_many_is_not() {
    let protector = limited(limits(64 * 1024, 8, 100, 100));
    // An array is one value and each number is one.
    let numbers = |n: usize| Value::Array((0..n).map(|i| json!(i)).collect());
    let ok = forwarded(protector.protect_request(
        &clock(),
        &core_route(),
        &internal_tool(),
        &numbers(99),
    ));
    assert_eq!(ok.content().as_array().unwrap().len(), 99);
    let refusal = refused(protector.protect_request(
        &clock(),
        &core_route(),
        &internal_tool(),
        &numbers(100),
    ));
    assert_eq!(refusal.cause, Cause::TooLarge);
}

#[test]
fn more_findings_than_the_limit_is_refused_and_exactly_as_many_is_not() {
    let protector = limited(limits(64 * 1024, 8, 1_000, 3));
    let route = core_route();
    let three = json!({ "a": [email(), other_email(), card_spaced()] });
    let four = json!({ "a": [email(), other_email(), card_spaced(), email()] });
    let target = internal_tool(); // labels: nothing is cut, so only the count limits
    forwarded(protector.protect_request(&clock(), &route, &target, &three));
    let refusal = refused(protector.protect_request(&clock(), &route, &target, &four));
    assert_eq!(refusal.cause, Cause::TooLarge);
}

#[test]
fn a_refused_answer_is_withheld_whatever_limit_it_broke() {
    let protector = limited(limits(1_024, 4, 50, 2));
    let owner = backend("ledger", Some("person:owner"));
    let target = crossings().remove(1).1; // external model route
    for (what, sent) in [
        ("bytes", text_of_len(2_000)),
        ("depth", nested(5)),
        ("nodes", Value::Array((0..60).map(|i| json!(i)).collect())),
        ("findings", json!([email(), other_email(), card_spaced()])),
    ] {
        let refusal = refused(protector.protect_answer(
            &clock(),
            &core_route(),
            &target,
            &sent,
            &owner,
            AnswerKind::ToolResult,
        ));
        assert_eq!(refusal.reason, Reason::ResponseWithheld, "{what}");
    }
}

// ---- Nothing the crate prints holds a value ---------------------------

#[test]
fn nothing_the_crate_prints_holds_a_value() {
    let values = [
        email(),
        other_email(),
        card_spaced(),
        cloud_key(),
        crate::common::private_key_block(),
        crate::common::iban(),
        crate::common::national_id(),
    ];
    let sent = json!({ "a": values.to_vec(), "k": values[0].clone() });
    let owner = backend("ledger", Some("person:owner"));
    for (name, target) in every_destination() {
        let mut outcomes: Vec<Outcome> =
            vec![protector().protect_request(&clock(), &core_route(), &target, &sent)];
        outcomes.push(protector().protect_answer(
            &clock(),
            &core_route(),
            &target,
            &sent,
            &owner,
            AnswerKind::ToolResult,
        ));
        for outcome in outcomes {
            for shown in [format!("{outcome:?}"), format!("{outcome:#?}")] {
                for value in &values {
                    assert!(!shown.contains(value.as_str()), "{name}: {value:.8}…");
                }
            }
            if let Outcome::Forward(forward) = &outcome {
                // The content may hold what a route chose to pass; its Debug
                // output says only that it is there.
                assert!(format!("{forward:?}").contains("(not shown)"), "{name}");
            }
        }
    }
    // The protector itself.
    let shown = format!("{:?}", protector());
    assert!(shown.contains("Protector"));
    assert!(!shown.contains("oracle"));
}

// ---- Content built to be slow to read ---------------------------------

/// How long one input may take. A rule that is quadratic in its input needs
/// minutes for a few hundred kilobytes; one that is linear needs a fraction
/// of a second even in a build without optimisation, so the bound is
/// generous and the test does not depend on the machine's speed.
const BUDGET: Duration = Duration::from_secs(30);

/// Inputs made to make a rule read the same bytes again and again: runs the
/// rules start on and cannot finish, delimiters with nothing after them,
/// headers with no footer.
fn adversarial(n: usize) -> Vec<(&'static str, String)> {
    vec![
        ("one long run of digits", "4".repeat(n)),
        ("card groups without end", "4111 ".repeat(n / 5)),
        ("digits and separators", "1-".repeat(n / 2)),
        ("at signs", "@".repeat(n)),
        ("short local parts", "a@".repeat(n / 2)),
        (
            "long local parts",
            format!("{}@", "a".repeat(n.saturating_sub(1))),
        ),
        ("long domains", format!("a@{}", "b.".repeat(n / 2))),
        ("non-ascii local parts", "é@".repeat(n / 3)),
        ("iban starts", "GB82".repeat(n / 4)),
        ("iban starts with separators", "GB82 ".repeat(n / 5)),
        (
            "iban starts with long separators",
            format!("GB82{}", " ".repeat(n.saturating_sub(4))),
        ),
        ("authority starts", "://".repeat(n / 3)),
        (
            "userinfo without end",
            format!("a://{}", "u".repeat(n.saturating_sub(4))),
        ),
        ("bearer words", "bearer ".repeat(n / 7)),
        ("assigned names", "password=".repeat(n / 9)),
        ("assigned names, quoted", "password=\"".repeat(n / 10)),
        ("name characters only", "a".repeat(n)),
        (
            "pem headers without footers",
            pem_line("BEGIN").repeat(n / 27),
        ),
        (
            "pem header and a body",
            format!("{}{}", pem_line("BEGIN"), "A".repeat(n)),
        ),
        ("pem footers only", pem_line("END").repeat(n / 25)),
        ("jwt starts", "eyJ".repeat(n / 3)),
        ("jwt segments", "eyJ.eyJ.".repeat(n / 8)),
        ("vendor prefixes", "ghp_".repeat(n / 4)),
        ("vendor prefixes, long", format!("sk-{}", "A".repeat(n))),
        ("slack prefixes", "xoxb-".repeat(n / 5)),
        ("aws prefixes", "AKIA".repeat(n / 4)),
        ("ssn shapes", "123-45-678".repeat(n / 10)),
        ("zero width characters", "\u{200B}".repeat(n / 3)),
        (
            "zero width inside a key",
            format!("A{}KIAIOSFODNN7EXAMPLE", "\u{200B}".repeat(n / 3)),
        ),
        ("escapes", "\\u0041".repeat(n / 6)),
        ("newlines", "\n".repeat(n)),
    ]
}

#[test]
fn the_locator_reads_input_made_to_make_a_rule_quadratic_in_the_time_it_deserves() {
    // The locator is this crate's own code, so it gets the larger input.
    for (what, input) in adversarial(256 * 1024) {
        let started = Instant::now();
        let found = locate(&input);
        let took = started.elapsed();
        assert!(
            took < BUDGET,
            "{what}: {took:?} for {} bytes ({} found)",
            input.len(),
            found.len()
        );
        // Whatever it finds lies inside the text and on character boundaries,
        // which is what the cut relies on.
        for f in found {
            assert!(f.start < f.end && f.end <= input.len(), "{what}");
            assert!(
                input.is_char_boundary(f.start) && input.is_char_boundary(f.end),
                "{what}"
            );
        }
    }
}

#[test]
fn the_pipeline_reads_the_same_input_in_the_time_it_deserves() {
    // The pipeline adds two scans by the scanners of `tatarus-inspection`,
    // which are theirs to bound; this checks that the whole stays linear.
    for (what, input) in adversarial(32 * 1024) {
        let sent = json!({ "t": input });
        let started = Instant::now();
        let target = external_egress();
        // A route that cuts, in both directions, and a route that labels.
        drop(protector().protect_request(&clock(), &core_route(), &target, &sent));
        drop(protector().protect_answer(
            &clock(),
            &core_route(),
            &target,
            &sent,
            &backend("ledger", None),
            AnswerKind::ToolResult,
        ));
        drop(protector().protect_request(&clock(), &core_route(), &internal_tool(), &sent));
        let took = started.elapsed();
        assert!(took < BUDGET, "{what}: {took:?} for {} bytes", input.len());
    }
}

#[test]
fn a_megabyte_of_findings_is_refused_quickly_and_not_cut_one_by_one() {
    // Over the findings limit the message is refused before any cut is made.
    let input = "a@b.co ".repeat(Limits::DEFAULT.max_bytes() / 8);
    let started = Instant::now();
    let refusal = refused(protector().protect_request(
        &clock(),
        &core_route(),
        &external_egress(),
        &json!({ "t": input }),
    ));
    assert_eq!(refusal.cause, Cause::TooLarge);
    assert!(started.elapsed() < BUDGET, "{:?}", started.elapsed());
}

#[test]
fn many_keys_that_are_cut_to_the_same_placeholder_are_cut_in_the_time_they_deserve() {
    // Every email address used as a key is cut to one placeholder, and the
    // members of the object that comes out need names that differ. Naming
    // each by counting up from 2 until a name is free costs the square of
    // the number of keys: some minutes for the twenty thousand here.
    const KEYS: usize = 20_000;
    let members: serde_json::Map<String, Value> = (0..KEYS)
        .map(|i| (format!("u{i}@example.com"), Value::from(i)))
        .collect();
    let sent = Value::Object(members);
    let started = Instant::now();
    let kept =
        forwarded(protector().protect_request(&clock(), &core_route(), &external_egress(), &sent));
    assert!(started.elapsed() < BUDGET, "{:?}", started.elapsed());
    let out = kept.content().as_object().unwrap();
    // No member was lost to a name that was already there, and none of the
    // names is an address.
    assert_eq!(out.len(), KEYS);
    assert!(out.keys().all(|key| !key.contains('@')));
}

#[test]
fn many_small_values_are_read_in_the_time_they_deserve() {
    let started = Instant::now();
    // As many strings as the node limit allows, each one a candidate for
    // every rule.
    let strings: Vec<Value> = (0..4_000)
        .map(|i| json!(format!("a{i}@x.co 4111{i} AKIA{i} password=x{i} eyJ{i}")))
        .collect();
    let sent = Value::Array(strings);
    drop(protector().protect_request(&clock(), &core_route(), &external_egress(), &sent));
    drop(protector().protect_answer(
        &clock(),
        &core_route(),
        &external_egress(),
        &sent,
        &backend("ledger", None),
        AnswerKind::ErrorPayload,
    ));
    assert!(started.elapsed() < BUDGET, "{:?}", started.elapsed());
}
