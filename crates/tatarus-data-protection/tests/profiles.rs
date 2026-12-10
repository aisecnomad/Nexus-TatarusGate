//! Which detection profiles run on a message (`DAT-004`, `DAT-009`,
//! `DAT-010`), and what happens when the one that policy asks for cannot
//! answer.
//!
//! The crate runs no named-entity model. These tests supply stand-ins that
//! find the names they are given, so what they show is how the crate asks for
//! the profile and what it does with the answer, and nothing about how well
//! any engine finds names.
#![cfg(test)]

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tatarus_core::Reason;
use tatarus_data_protection::destination::Boundary;
use tatarus_data_protection::limits::Limits;
use tatarus_data_protection::locate::Kind;
use tatarus_data_protection::profile::{
    EntitySpan, NamedEntityProfile, NamedEntitySetting, ProfileUnavailable,
};
use tatarus_data_protection::protect::{AnswerKind, Cause, Protector, Route};
use tatarus_data_protection::setting::{Edition, PersonalAction, Setting};

use crate::common::{
    NameFinder, backend, card, clock, core_route, crossings, default_route, destination,
    every_destination, external_model, forwarded, in_clear, inside, internal_model, internal_tool,
    protector, refused, tier,
};

const NAME: &str = "Alicia Examplesdottir";

fn with_engine(names: &[&str]) -> (Protector, Arc<std::sync::atomic::AtomicUsize>) {
    let (engine, calls) = NameFinder::new(names);
    (
        protector().with_named_entity_engine(Box::new(engine)),
        calls,
    )
}

fn route(edition: Edition, named_entity: NamedEntitySetting) -> Route {
    Route {
        setting: Setting::defaults(edition),
        named_entity,
    }
}

fn message() -> Value {
    json!({ "note": format!("Ask {NAME} to call back"), "card": card() })
}

// ---- The pattern profile (DAT-004) -------------------------------------

#[test]
fn the_pattern_profile_runs_on_every_message_whatever_the_route() {
    let (protector, _) = with_engine(&[NAME]);
    for setting in [
        NamedEntitySetting::Default,
        NamedEntitySetting::On,
        NamedEntitySetting::Off,
    ] {
        for (name, target) in every_destination() {
            let outcome = protector.protect_request(
                &clock(),
                &route(Edition::Core, setting),
                &target,
                &message(),
            );
            let report = outcome.report();
            assert!(report.pattern_ran(), "{name} {setting:?}");
            assert!(report.plan().pattern(), "{name} {setting:?}");
            // The card number, which has a valid checksum, is reported on
            // every route.
            assert_eq!(
                report.found().get(&Kind::PaymentCard),
                Some(&1),
                "{name} {setting:?}"
            );
        }
    }
}

#[test]
fn a_number_that_only_has_the_shape_of_a_card_is_not_reported() {
    // The checksum is part of the profile.
    let near_miss = format!("{}2", &card()[..15]);
    assert_ne!(near_miss, card());
    let sent = json!({ "n": near_miss });
    for (name, target) in every_destination() {
        let forward =
            forwarded(protector().protect_request(&clock(), &core_route(), &target, &sent));
        assert!(forward.report().found().is_empty(), "{name}");
        assert_eq!(forward.content(), &sent, "{name}");
    }
}

// ---- The named-entity profile (DAT-009, DAT-010) -----------------------

#[test]
fn the_named_entity_profile_does_not_run_where_policy_does_not_ask_for_it() {
    // DAT-009: an internal tool route with no override. The name passes.
    let (protector, calls) = with_engine(&[NAME]);
    let forward = forwarded(protector.protect_request(
        &clock(),
        &default_route(Edition::Core),
        &internal_tool(),
        &message(),
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!forward.report().named_entity_ran());
    assert!(!forward.report().plan().named_entity());
    assert!(in_clear(forward.content(), NAME));
    assert!(forward.report().found().get(&Kind::NamedEntity).is_none());
}

#[test]
fn when_policy_asks_for_it_the_profile_runs_and_reports_the_name() {
    // DAT-009, second half: the same message on the same route, with the
    // policy changed.
    let (protector, calls) = with_engine(&[NAME]);
    let forward = forwarded(protector.protect_request(
        &clock(),
        &route(Edition::Core, NamedEntitySetting::On),
        &internal_tool(),
        &message(),
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(forward.report().named_entity_ran());
    assert_eq!(forward.report().found().get(&Kind::NamedEntity), Some(&1));
    // Inside an approved domain the route labels: the name is reported and
    // stays, and the tree is tainted.
    assert!(in_clear(forward.content(), NAME));
    assert_eq!(
        forward.decision().personal(),
        Some(PersonalAction::LabelAndTaint)
    );
    assert!(forward.taint().sensitive_data);
}

#[test]
fn by_default_it_runs_toward_external_destinations_and_memory_writes() {
    // DAT-010. The destinations where the profile runs with no override: an
    // external egress, an external model route, a tier 2 and a tier 3
    // destination and a memory write.
    let wanted = [
        "external egress",
        "external model route",
        "tier 2 destination",
        "tier 3 destination",
        "memory write",
    ];
    for (name, target) in crossings() {
        let (protector, calls) = with_engine(&[NAME]);
        let outcome =
            protector.protect_request(&clock(), &default_route(Edition::Core), &target, &message());
        if wanted.contains(&name) {
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{name}");
            let forward = forwarded(outcome);
            assert!(forward.report().named_entity_ran(), "{name}");
            // And the name is detected: Core redacts it here.
            assert!(!in_clear(forward.content(), NAME), "{name}");
            assert_eq!(
                forward.report().found().get(&Kind::NamedEntity),
                Some(&1),
                "{name}"
            );
        } else {
            // A model route inside the deployment in a domain that is not
            // approved crosses a boundary, but it is neither outside the
            // deployment nor a memory store, so the profile does not run by
            // default. That is a reading, recorded in the crate docs.
            assert_eq!(calls.load(Ordering::SeqCst), 0, "{name}");
            assert!(!forwarded(outcome).report().named_entity_ran(), "{name}");
        }
    }
}

#[test]
fn on_an_internal_tool_route_no_named_entity_analysis_runs_by_default() {
    // DAT-010, last sentence.
    for (name, target) in inside() {
        let (protector, calls) = with_engine(&[NAME]);
        drop(protector.protect_request(
            &clock(),
            &default_route(Edition::Core),
            &target,
            &message(),
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0, "{name}");
    }
}

#[test]
fn off_declines_the_profile_where_the_default_would_run_it() {
    let (protector, calls) = with_engine(&[NAME]);
    let target = every_destination().remove(3).1; // external egress
    let forward = forwarded(protector.protect_request(
        &clock(),
        &route(Edition::Core, NamedEntitySetting::Off),
        &target,
        &message(),
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // The name passes undetected, as the specification says it does where the
    // profile does not run, and the card number is still cut.
    assert!(in_clear(forward.content(), NAME));
    assert!(!in_clear(forward.content(), &card()));
}

#[test]
fn the_engine_is_asked_once_per_message_not_once_per_string() {
    // It costs tens of milliseconds a call, so it gets the whole message.
    let (protector, calls) = with_engine(&[NAME]);
    let sent = json!({
        "a": [format!("{NAME} one"), format!("{NAME} two"), "three"],
        "b": { "c": format!("{NAME} four"), "d": 5 },
    });
    let forward = forwarded(protector.protect_request(
        &clock(),
        &route(Edition::Core, NamedEntitySetting::On),
        &crossings().remove(0).1,
        &sent,
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(forward.report().found().get(&Kind::NamedEntity), Some(&3));
    assert!(!in_clear(forward.content(), NAME));
    assert_eq!(
        forward.content(),
        &json!({
            "a": ["[redacted:named_entity] one", "[redacted:named_entity] two", "three"],
            "b": { "c": "[redacted:named_entity] four", "d": 5 },
        })
    );
}

#[test]
fn an_answer_gets_the_same_profile_plan_as_a_request() {
    let (protector, calls) = with_engine(&[NAME]);
    let forward = forwarded(protector.protect_answer(
        &clock(),
        &default_route(Edition::Core),
        &external_model(),
        &message(),
        &backend("crm", None),
        AnswerKind::ToolResult,
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!in_clear(forward.content(), NAME));

    let (protector, calls) = with_engine(&[NAME]);
    drop(protector.protect_answer(
        &clock(),
        &default_route(Edition::Core),
        &internal_model(),
        &message(),
        &backend("crm", None),
        AnswerKind::ToolResult,
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

// ---- When the profile cannot answer ------------------------------------

#[test]
fn without_an_engine_a_route_that_asks_for_the_profile_is_refused_as_an_outage() {
    // Passing the message on without the profile that policy asked for would
    // be a quiet downgrade. It is refused, and the caller is told that a
    // dependency is unavailable.
    let bare = protector();
    for (name, target) in crossings() {
        let outcome =
            bare.protect_request(&clock(), &default_route(Edition::Core), &target, &message());
        let wanted = !matches!(name, "unapproved model route");
        if wanted {
            let refusal = refused(outcome);
            assert_eq!(refusal.cause, Cause::ProfileUnavailable, "{name}");
            assert_eq!(refusal.reason, Reason::DependencyUnavailable, "{name}");
            assert!(refusal.decision.is_none(), "{name}");
            assert!(!format!("{refusal:?}").contains(NAME), "{name}");
        } else {
            let _ = forwarded(outcome);
        }
    }
    // An answer that cannot be inspected as policy asks is withheld.
    let refusal = refused(bare.protect_answer(
        &clock(),
        &default_route(Edition::Core),
        &external_model(),
        &message(),
        &backend("crm", None),
        AnswerKind::ToolResult,
    ));
    assert_eq!(refusal.cause, Cause::ProfileUnavailable);
    assert_eq!(refusal.reason, Reason::ResponseWithheld);
}

#[test]
fn declining_the_profile_is_how_a_deployment_without_an_engine_says_so() {
    // Pattern profile only: the card is cut where the boundary says so and
    // passes where it says to label, and the named-entity profile never ran.
    let bare = protector();
    for (name, target) in every_destination() {
        let forward = forwarded(bare.protect_request(&clock(), &core_route(), &target, &message()));
        assert!(!forward.report().named_entity_ran(), "{name}");
        assert!(in_clear(forward.content(), NAME), "{name}");
        let inside = Boundary::of(&target).is_internal();
        assert_eq!(in_clear(forward.content(), &card()), inside, "{name}");
    }
}

#[derive(Debug)]
struct Failing;

impl NamedEntityProfile for Failing {
    fn find(&self, _text: &str) -> Result<Vec<EntitySpan>, ProfileUnavailable> {
        Err(ProfileUnavailable)
    }
}

#[test]
fn an_engine_that_fails_refuses_the_message() {
    let protector = protector().with_named_entity_engine(Box::new(Failing));
    let refusal = refused(protector.protect_request(
        &clock(),
        &default_route(Edition::Core),
        &crossings().remove(0).1,
        &message(),
    ));
    assert_eq!(refusal.cause, Cause::ProfileUnavailable);
    assert_eq!(refusal.reason, Reason::DependencyUnavailable);
}

/// An engine that answers with whatever spans it was given, whatever the
/// text.
#[derive(Debug)]
struct Fixed(Vec<EntitySpan>);

impl NamedEntityProfile for Fixed {
    fn find(&self, _text: &str) -> Result<Vec<EntitySpan>, ProfileUnavailable> {
        Ok(self.0.clone())
    }
}

#[test]
fn spans_that_cannot_be_trusted_refuse_the_message_and_never_panic() {
    // The text the engine is given is "naïve café"; offsets 3 and 11 fall in
    // the middle of a character or past the end, and the others are empty or
    // backwards.
    let sent = json!("naïve café");
    for spans in [
        vec![EntitySpan { start: 3, end: 5 }],
        vec![EntitySpan { start: 0, end: 99 }],
        vec![EntitySpan { start: 4, end: 4 }],
        vec![EntitySpan { start: 6, end: 2 }],
        vec![
            EntitySpan { start: 0, end: 2 },
            EntitySpan {
                start: usize::MAX,
                end: usize::MAX,
            },
        ],
    ] {
        let protector = protector().with_named_entity_engine(Box::new(Fixed(spans.clone())));
        let refusal = refused(protector.protect_request(
            &clock(),
            &default_route(Edition::Core),
            &crossings().remove(0).1,
            &sent,
        ));
        assert_eq!(refusal.cause, Cause::ProfileUnavailable, "{spans:?}");
    }
}

#[test]
fn a_span_that_covers_the_whole_text_cuts_every_string_in_it() {
    // A span across the separator between strings is filed under each
    // string it covers, and under no more.
    let protector = protector().with_named_entity_engine(Box::new(Fixed(vec![EntitySpan {
        start: 0,
        end: "a\nb\nc".len(),
    }])));
    // The text the engine is given holds the three strings (the key and the
    // two values) joined by newlines.
    let sent = json!({ "a": "b", "c": "d" });
    let forward = forwarded(protector.protect_request(
        &clock(),
        &default_route(Edition::Core),
        &crossings().remove(0).1,
        &sent,
    ));
    // The text handed to the engine is "a\nb\nc\nd" (keys "a" and "c", values
    // "b" and "d", in that order). The span covers the first three strings
    // whole and none of the fourth.
    assert_eq!(
        forward.content(),
        &json!({
            "[redacted:named_entity]": "[redacted:named_entity]",
            "[redacted:named_entity]#2": "d",
        })
    );
}

#[test]
fn too_many_findings_refuse_the_message() {
    let limits = Limits::new(1_024, 8, 1_000, 2).unwrap();
    let (engine, _) = NameFinder::new(&[NAME]);
    let protector = protector()
        .with_limits(limits)
        .with_named_entity_engine(Box::new(engine));
    let sent = json!({ "t": format!("{NAME} {NAME} {NAME}") });
    let refusal = refused(protector.protect_request(
        &clock(),
        &route(Edition::Core, NamedEntitySetting::On),
        &internal_tool(),
        &sent,
    ));
    assert_eq!(refusal.cause, Cause::TooLarge);
}

#[test]
fn an_engine_that_answers_with_more_spans_than_the_limit_is_refused_at_the_limit() {
    // Three strings are joined with newlines into "a\nb\nc\nd\ne\nf" (the keys
    // and the values of three members). Each span below covers one newline
    // and so lands in no string and becomes no finding. The number of spans is
    // bounded all the same, because the crate walks every one of them.
    let sent = json!({ "a": "b", "c": "d", "e": "f" });
    let newlines = |n: usize| -> Vec<EntitySpan> {
        [1usize, 3, 5, 7, 9]
            .into_iter()
            .take(n)
            .map(|at| EntitySpan {
                start: at,
                end: at.saturating_add(1),
            })
            .collect()
    };
    let limits = Limits::new(1_024, 8, 1_000, 3).unwrap();
    let ask = |spans: Vec<EntitySpan>| {
        protector()
            .with_limits(limits)
            .with_named_entity_engine(Box::new(Fixed(spans)))
            .protect_request(
                &clock(),
                &route(Edition::Core, NamedEntitySetting::On),
                &internal_tool(),
                &sent,
            )
    };
    // At the limit the answer is acted on, and it found nothing in any string.
    let forward = forwarded(ask(newlines(3)));
    assert_eq!(forward.content(), &sent);
    assert!(forward.report().named_entity_ran());
    assert_eq!(forward.report().found().get(&Kind::NamedEntity), None);
    // One more is refused.
    assert_eq!(refused(ask(newlines(4))).cause, Cause::TooLarge);
}

/// An engine that records the text it was given.
#[derive(Debug, Clone, Default)]
struct Recording(Arc<Mutex<Vec<String>>>);

impl NamedEntityProfile for Recording {
    fn find(&self, text: &str) -> Result<Vec<EntitySpan>, ProfileUnavailable> {
        self.0.lock().unwrap().push(text.to_owned());
        Ok(Vec::new())
    }
}

#[test]
fn the_engine_is_given_the_text_of_the_message_and_nothing_about_where_it_goes() {
    let recording = Recording::default();
    let protector = protector().with_named_entity_engine(Box::new(recording.clone()));
    drop(protector.protect_request(
        &clock(),
        &default_route(Edition::Core),
        &destination(
            tatarus_data_protection::destination::Target::ExternalEgress,
            true,
            tier(3),
        ),
        &json!({ "to": "x", "body": ["one", "two"], "n": 7 }),
    ));
    let seen = recording.0.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let lines: Vec<&str> = seen[0].split('\n').collect();
    // Keys and strings and numbers, one per line, in the order of the walk.
    // Which member of an object comes first is up to `serde_json` (sorted by
    // key, or in the order of insertion when some crate in the build switches
    // on `preserve_order`, as the workspace does), so the test checks the set
    // of lines, that a key comes before what is in its value, and that an
    // array is read in order.
    let mut sorted = lines.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, ["7", "body", "n", "one", "to", "two", "x"]);
    let at = |line: &str| lines.iter().position(|l| *l == line).unwrap();
    assert!(at("body") < at("one") && at("one") < at("two"));
    assert!(at("to") < at("x"));
    assert!(at("n") < at("7"));
}
