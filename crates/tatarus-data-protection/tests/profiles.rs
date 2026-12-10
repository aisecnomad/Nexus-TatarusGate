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
use tatarus_inspection::DataClass;

use crate::common::{
    NameFinder, backend, card, clock, cloud_key, core_route, crossings, default_route, destination,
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

// ---- A credential is not handed to the engine ---------------------------
//
// The engine runs wherever the deployment put it, which can be another
// service. A request that holds a credential is refused whatever else is in
// it, so the engine is not asked about it; an answer's credential is cut
// after the engine has run, so the engine is shown the answer with the
// credentials that were placed overwritten.

/// A name and a credential, in one string, and something else.
fn message_with_a_credential() -> Value {
    json!({
        "note": format!("Ask {NAME} to call back, key {}", cloud_key()),
        "other": "text",
    })
}

/// An engine that finds the name wherever it occurs in the text it is given,
/// and records that text.
#[derive(Debug, Clone, Default)]
struct RecordingFinder(Arc<Mutex<Vec<String>>>);

impl NamedEntityProfile for RecordingFinder {
    fn find(&self, text: &str) -> Result<Vec<EntitySpan>, ProfileUnavailable> {
        self.0.lock().unwrap().push(text.to_owned());
        Ok(text
            .match_indices(NAME)
            .map(|(start, found)| EntitySpan {
                start,
                end: start.saturating_add(found.len()),
            })
            .collect())
    }
}

#[test]
fn a_request_with_a_credential_is_refused_for_it_and_the_engine_is_never_asked() {
    for setting in [NamedEntitySetting::Default, NamedEntitySetting::On] {
        for (name, target) in crossings() {
            let recording = Recording::default();
            let asking = protector().with_named_entity_engine(Box::new(recording.clone()));
            let refusal = refused(asking.protect_request(
                &clock(),
                &route(Edition::Core, setting),
                &target,
                &message_with_a_credential(),
            ));
            assert_eq!(refusal.cause, Cause::Credential, "{name} {setting:?}");
            assert_eq!(
                refusal.reason,
                Reason::InspectionBlocked,
                "{name} {setting:?}"
            );
            assert!(
                recording.0.lock().unwrap().is_empty(),
                "{name} {setting:?}: the engine was handed the request"
            );
            // Where policy asks for the profile, the report says that it was
            // asked for and did not run.
            if setting == NamedEntitySetting::On {
                assert!(refusal.report.plan().named_entity(), "{name} {setting:?}");
            }
            assert!(!refusal.report.named_entity_ran(), "{name} {setting:?}");
            // What was found before the refusal is what the refusal says.
            assert!(refusal.taint.sensitive_data, "{name} {setting:?}");
            assert_eq!(
                refusal.data_classes,
                [DataClass::Secret],
                "{name} {setting:?}"
            );
        }
    }
}

#[test]
fn without_an_engine_a_request_with_a_credential_is_refused_for_the_credential_not_as_an_outage() {
    // The caller of a refused request with a credential must not be told
    // that a dependency is down and be invited to try again.
    for (name, target) in every_destination() {
        let refusal = refused(protector().protect_request(
            &clock(),
            &default_route(Edition::Core),
            &target,
            &message_with_a_credential(),
        ));
        assert_eq!(refusal.cause, Cause::Credential, "{name}");
        assert_eq!(refusal.reason, Reason::InspectionBlocked, "{name}");
    }
}

#[test]
fn an_answer_is_shown_to_the_engine_with_its_credentials_overwritten() {
    let key = cloud_key();
    let finder = RecordingFinder::default();
    let asking = protector().with_named_entity_engine(Box::new(finder.clone()));
    let forward = forwarded(asking.protect_answer(
        &clock(),
        &default_route(Edition::Core),
        &external_model(),
        &message_with_a_credential(),
        &backend("crm", Some("owner")),
        AnswerKind::ToolResult,
    ));

    let seen = finder.0.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let shown = &seen[0];
    // The credential is not in what the engine was given; the name is; and
    // what stands in the credential's place is as long as it was.
    assert!(!shown.contains(&key[1..]), "{shown:?}");
    assert!(shown.contains(NAME));
    assert_eq!(shown.matches('*').count(), key.len());

    // The engine's spans were offsets in the text it was shown. They are the
    // same offsets in the text as it is, so the name is cut where it was,
    // although a credential comes after it in the same string.
    assert_eq!(
        forward.content()["note"],
        "Ask [redacted:named_entity] to call back, key [removed:credential]"
    );
    assert!(forward.report().named_entity_ran());
    assert!(forward.page().is_some());
}

#[test]
fn an_answer_with_a_credential_in_front_of_a_name_has_the_name_cut_where_it_is() {
    // The other way round: the credential comes first, so a name after it
    // sits at an offset that a shorter stand-in for the credential would move.
    let finder = RecordingFinder::default();
    let asking = protector().with_named_entity_engine(Box::new(finder.clone()));
    let sent = json!({ "note": format!("key {} then {NAME} and {NAME}", cloud_key()) });
    let forward = forwarded(asking.protect_answer(
        &clock(),
        &default_route(Edition::Core),
        &external_model(),
        &sent,
        &backend("crm", Some("owner")),
        AnswerKind::ToolResult,
    ));
    assert_eq!(
        forward.content()["note"],
        "key [removed:credential] then [redacted:named_entity] and [redacted:named_entity]"
    );
    assert_eq!(
        forward.report().cut().get(&Kind::NamedEntity).copied(),
        Some(2)
    );
}

#[test]
fn an_answer_with_a_credential_the_locator_cannot_place_is_refused_before_the_engine_is_asked() {
    // A key with a zero-width space inside it: the scanners read through it
    // and the locator does not place it, so it cannot be overwritten. The
    // answer is refused at once, as it would be after the cut, and the
    // engine is never given the credential.
    let hidden = format!("A\u{200B}{}", &cloud_key()[1..]);
    let finder = RecordingFinder::default();
    let asking = protector().with_named_entity_engine(Box::new(finder.clone()));
    let refusal = refused(asking.protect_answer(
        &clock(),
        &default_route(Edition::Core),
        &external_model(),
        &json!({ "note": format!("Ask {NAME}, key {hidden}") }),
        &backend("crm", Some("owner")),
        AnswerKind::ToolResult,
    ));
    assert_eq!(refusal.cause, Cause::ResidueAfterCut);
    assert_eq!(refusal.reason, Reason::ResponseWithheld);
    assert!(refusal.page.is_some());
    assert!(refusal.taint.sensitive_data);
    assert!(finder.0.lock().unwrap().is_empty(), "the engine was asked");
}

#[test]
fn a_credential_that_the_locator_placed_but_not_all_of_it_is_not_enough_to_ask_the_engine() {
    // One credential is placed and overwritten; a second, with a zero-width
    // space in it, is not. The scanners still see the second after the first
    // is overwritten, so the engine is not asked.
    let hidden = format!("A\u{200B}{}", &cloud_key()[1..]);
    let finder = RecordingFinder::default();
    let asking = protector().with_named_entity_engine(Box::new(finder.clone()));
    let refusal = refused(asking.protect_answer(
        &clock(),
        &default_route(Edition::Core),
        &external_model(),
        &json!({ "a": format!("one {} {NAME}", cloud_key()), "b": format!("two {hidden}") }),
        &backend("crm", Some("owner")),
        AnswerKind::ToolResult,
    ));
    assert_eq!(refusal.cause, Cause::ResidueAfterCut);
    assert!(finder.0.lock().unwrap().is_empty(), "the engine was asked");
}

// ---- A refusal says what had been found when it was made ---------------

#[test]
fn a_message_refused_after_its_card_was_found_still_raises_the_taint_of_a_card() {
    // The engine is down: no decision was made. The tree that read the
    // message held the card, so the refusal says so (`DAT-014`).
    struct Down;
    impl NamedEntityProfile for Down {
        fn find(&self, _: &str) -> Result<Vec<EntitySpan>, ProfileUnavailable> {
            Err(ProfileUnavailable)
        }
    }
    let down = protector().with_named_entity_engine(Box::new(Down));
    for bare in [protector(), down] {
        let refusal = refused(bare.protect_request(
            &clock(),
            &default_route(Edition::Core),
            &crossings().remove(0).1,
            &message(),
        ));
        assert_eq!(refusal.cause, Cause::ProfileUnavailable);
        assert!(refusal.decision.is_none());
        assert!(refusal.taint.sensitive_data);
        assert_eq!(refusal.data_classes, [DataClass::PersonalData]);
    }
}

#[test]
fn a_message_refused_before_anything_was_read_in_it_raises_nothing() {
    let limits = Limits::new(64, 4, 100, 10).unwrap();
    let refusal = refused(protector().with_limits(limits).protect_request(
        &clock(),
        &default_route(Edition::Core),
        &crossings().remove(0).1,
        &json!({ "t": "x".repeat(200), "card": card() }),
    ));
    assert_eq!(refusal.cause, Cause::TooLarge);
    assert!(!refusal.taint.sensitive_data);
    assert!(refusal.data_classes.is_empty());
}
