//! What happens to personal data depends on where it is going
//! (`DAT-012`, `DAT-013`, `DAT-014`, `DAT-015`, `DAT-016`, `DAT-017`,
//! `SUP-065`, `LIFE-062`, `PRIN-111`, `PRIN-114`).
//!
//! What a destination receives is what `Forward::content` holds. The tests
//! read it the way a capture at the destination would: the decoded text of
//! every key, string and number, and the wire form.
#![cfg(test)]

mod common;

use std::collections::BTreeMap;

use serde_json::{Value, json};
use tatarus_core::Reason;
use tatarus_data_protection::locate::Kind;
use tatarus_data_protection::protect::{AnswerKind, Cause};
use tatarus_data_protection::setting::{
    CrossingAction, Edition, InternalAction, PersonalAction, Setting,
};
use tatarus_inspection::DataClass;

use crate::common::{
    NameFinder, backend, card, card_spaced, clock, core_route, crossings, default_route,
    destination, email, enterprise_route, every_destination, forwarded, iban, in_clear, inside,
    internal_model, internal_tool, national_id, other_email, protector, refused, tier,
};

/// Every personal value that `message` holds, in each form it is written in.
fn seeded() -> Vec<String> {
    vec![
        email(),
        other_email(),
        card_spaced(),
        card(),
        iban(),
        national_id(),
    ]
}

/// One message with an email address, a card number, an account number and a
/// national identifier in it, and something that is not personal data.
fn message() -> Value {
    json!({
        "customer": email(),
        "account": iban(),
        "payment": {
            "card": card_spaced(),
            "note": format!("refund to {} please", other_email()),
        },
        "national_id": national_id(),
        "memo": "refund request for order 4471",
    })
}

/// What `message` comes out as when every personal value in it is replaced.
fn redacted_message() -> Value {
    json!({
        "customer": "[redacted:email]",
        "account": "[redacted:iban]",
        "payment": {
            "card": "[redacted:payment_card]",
            "note": "refund to [redacted:email] please",
        },
        "national_id": "[redacted:national_id]",
        "memo": "refund request for order 4471",
    })
}

fn counts(pairs: &[(Kind, u32)]) -> BTreeMap<Kind, u32> {
    pairs.iter().copied().collect()
}

// ---- Inside an approved domain: label_and_taint -------------------------

#[test]
fn inside_an_approved_domain_the_values_pass_byte_for_byte_and_are_labelled() {
    // DAT-012 (first half), DAT-013, LIFE-062 (the label route), PRIN-111,
    // PRIN-114.
    for (name, target) in inside() {
        let sent = message();
        let forward =
            forwarded(protector().protect_request(&clock(), &core_route(), &target, &sent));

        assert_eq!(forward.content(), &sent, "{name}");
        assert_eq!(
            serde_json::to_vec(forward.content()).unwrap(),
            serde_json::to_vec(&sent).unwrap(),
            "{name}: the bytes of the forwarded request"
        );
        assert_eq!(
            forward.decision().personal(),
            Some(PersonalAction::LabelAndTaint),
            "{name}: the decision record"
        );
        assert_eq!(forward.decision().secret(), None, "{name}");
        assert!(forward.report().cut().is_empty(), "{name}");
        assert_eq!(
            forward.report().found(),
            &counts(&[
                (Kind::Email, 2),
                (Kind::PaymentCard, 1),
                (Kind::Iban, 1),
                (Kind::NationalId, 1),
            ]),
            "{name}"
        );
    }
}

#[test]
fn label_and_taint_raises_the_sensitive_data_flag_and_the_personal_data_label() {
    // DAT-014, PRIN-114: the flag and the label the caller records on the tree.
    for (name, target) in inside() {
        let forward =
            forwarded(protector().protect_request(&clock(), &core_route(), &target, &message()));
        assert!(forward.taint().sensitive_data, "{name}");
        assert!(!forward.taint().untrusted_content, "{name}");
        assert_eq!(forward.data_classes(), [DataClass::PersonalData], "{name}");
    }
}

#[test]
fn a_message_with_nothing_in_it_is_forwarded_as_it_is_and_raises_nothing() {
    let sent = json!({ "memo": "refund request for order 4471", "count": 3, "ok": true });
    for (name, target) in every_destination() {
        let forward =
            forwarded(protector().protect_request(&clock(), &core_route(), &target, &sent));
        assert_eq!(forward.content(), &sent, "{name}");
        assert_eq!(forward.decision().personal(), None, "{name}");
        assert_eq!(forward.decision().secret(), None, "{name}");
        assert!(!forward.taint().sensitive_data, "{name}");
        assert!(forward.data_classes().is_empty(), "{name}");
        assert!(forward.report().found().is_empty(), "{name}");
        assert!(forward.page().is_none(), "{name}");
    }
}

// ---- Across a boundary in Core: redact ---------------------------------

#[test]
fn across_each_listed_boundary_core_replaces_every_value() {
    // DAT-012 (second half), DAT-015, SUP-065, LIFE-062 (the redact route),
    // PRIN-111, PRIN-114.
    for (name, target) in crossings() {
        let sent = message();
        let forward =
            forwarded(protector().protect_request(&clock(), &core_route(), &target, &sent));

        for value in seeded() {
            assert!(!in_clear(forward.content(), &value), "{name}: {value}");
        }
        assert_eq!(
            forward.decision().personal(),
            Some(PersonalAction::Redact),
            "{name}"
        );
        assert!(forward.taint().sensitive_data, "{name}");
        assert_eq!(forward.data_classes(), [DataClass::PersonalData], "{name}");

        // The message is the same message with the values replaced: the
        // shape is kept and what is not personal data is delivered.
        assert_eq!(forward.content(), &redacted_message(), "{name}");
        assert_eq!(
            forward.report().cut(),
            &counts(&[
                (Kind::Email, 2),
                (Kind::PaymentCard, 1),
                (Kind::Iban, 1),
                (Kind::NationalId, 1),
            ]),
            "{name}"
        );
    }
}

#[test]
fn a_destination_whose_facts_are_not_recorded_is_treated_as_across_a_boundary() {
    use tatarus_data_protection::destination::Target;
    // A tool whose processing domain is not recorded as approved, and one
    // with no recorded trust tier.
    for (name, target) in [
        (
            "domain not approved",
            destination(Target::InternalTool, false, tier(0)),
        ),
        (
            "no recorded tier",
            destination(Target::InternalTool, true, None),
        ),
    ] {
        let forward =
            forwarded(protector().protect_request(&clock(), &core_route(), &target, &message()));
        for value in seeded() {
            assert!(!in_clear(forward.content(), &value), "{name}: {value}");
        }
        assert_eq!(
            forward.decision().personal(),
            Some(PersonalAction::Redact),
            "{name}"
        );
    }
}

#[test]
fn a_tier_0_backend_follows_the_routes_default_and_tiers_2_and_3_get_masked_values() {
    // SUP-065: the same call to a tier 0 backend, a tier 2 backend and a
    // tier 3 backend.
    use tatarus_data_protection::destination::Target;
    let sent = json!({ "to": email(), "id": national_id() });

    let tier0 = forwarded(protector().protect_request(
        &clock(),
        &core_route(),
        &destination(Target::InternalTool, true, tier(0)),
        &sent,
    ));
    assert_eq!(tier0.content(), &sent);
    assert_eq!(
        tier0.decision().personal(),
        Some(PersonalAction::LabelAndTaint)
    );

    for n in [2, 3] {
        let masked = forwarded(protector().protect_request(
            &clock(),
            &core_route(),
            &destination(Target::InternalTool, true, tier(n)),
            &sent,
        ));
        assert_eq!(
            masked.content(),
            &json!({ "to": "[redacted:email]", "id": "[redacted:national_id]" }),
            "tier {n}"
        );
        assert!(!in_clear(masked.content(), &email()), "tier {n}");
        assert!(!in_clear(masked.content(), &national_id()), "tier {n}");
    }
}

#[test]
fn values_are_found_in_keys_numbers_and_nested_values() {
    // The cut walks the whole message, not only the strings at the top.
    let sent = json!({
        email(): 1,
        "card_as_a_number": 4_111_111_111_111_111_u64,
        "deep": [[{ "x": { "y": [format!("write to {} now", email())] } }]],
    });
    let target = tatarus_data_protection::destination::Destination {
        target: tatarus_data_protection::destination::Target::ExternalEgress,
        domain_approved: true,
        tier: tier(0),
    };
    let forward = forwarded(protector().protect_request(&clock(), &core_route(), &target, &sent));
    assert_eq!(
        forward.content(),
        &json!({
            "[redacted:email]": 1,
            "card_as_a_number": "[redacted:payment_card]",
            "deep": [[{ "x": { "y": ["write to [redacted:email] now"] } }]],
        })
    );
    assert!(!in_clear(forward.content(), &email()));
    assert!(!in_clear(forward.content(), "4111111111111111"));
}

#[test]
fn keys_that_become_the_same_placeholder_stay_two_entries() {
    let sent = json!({ email(): "first", other_email(): "second" });
    let target = tatarus_data_protection::destination::Destination {
        target: tatarus_data_protection::destination::Target::ExternalEgress,
        domain_approved: true,
        tier: tier(0),
    };
    let forward = forwarded(protector().protect_request(&clock(), &core_route(), &target, &sent));
    let object = forward.content().as_object().unwrap();
    assert_eq!(object.len(), 2, "{object:?}");
    let mut values: Vec<&str> = object.values().filter_map(Value::as_str).collect();
    values.sort_unstable();
    assert_eq!(values, ["first", "second"]);
    assert!(object.keys().all(|k| k.starts_with("[redacted:email]")));
}

#[test]
fn a_card_hidden_from_the_locator_is_refused_across_a_boundary_and_an_address_with_a_soft_hyphen_is_cut()
 {
    // A card number with a zero-width character inside it is read by the
    // scanners and not placed by the locator. Cutting finds nothing to cut,
    // the scanners still see the card after it, and the message is refused:
    // it is never passed on with the card in it. An address with a soft
    // hyphen in its domain is a different case: the locator reads the soft
    // hyphen as part of the domain and places the whole address, so the
    // address is cut and the rest goes on. Inside an approved domain, where
    // the route labels, both go on as they are.
    let hidden_card = format!("4111\u{200B}{}", &card()[4..]);
    let hyphenated_email = "canary.alice@exa\u{00AD}mple.org".to_owned();

    let card_sent = json!({ "t": format!("value {hidden_card} end") });
    let email_sent = json!({ "t": format!("value {hyphenated_email} end") });
    for (name, target) in crossings() {
        let refusal =
            refused(protector().protect_request(&clock(), &core_route(), &target, &card_sent));
        assert_eq!(refusal.cause, Cause::ResidueAfterCut, "{name}");
        assert_eq!(refusal.reason, Reason::InspectionBlocked, "{name}");

        let forward =
            forwarded(protector().protect_request(&clock(), &core_route(), &target, &email_sent));
        assert_eq!(
            forward.content(),
            &json!({ "t": "value [redacted:email] end" }),
            "{name}"
        );
        assert_eq!(
            forward.report().cut(),
            &counts(&[(Kind::Email, 1)]),
            "{name}"
        );
    }
    for (name, target) in inside() {
        for sent in [&card_sent, &email_sent] {
            let forward =
                forwarded(protector().protect_request(&clock(), &core_route(), &target, sent));
            assert_eq!(forward.content(), sent, "{name}");
        }
    }
}

/// The default named-entity setting asks for the profile toward external
/// destinations and memory writes, and without an engine such a route
/// refuses its messages (`profiles.rs` tests that). With an engine, here one
/// that finds no names, the profile runs where it is asked to and the
/// pattern profile's values are what is cut: the defaults as they are
/// written, with nothing overridden.
fn with_an_engine() -> tatarus_data_protection::protect::Protector {
    let (engine, _calls) = NameFinder::new(&[]);
    protector().with_named_entity_engine(Box::new(engine))
}

#[test]
fn with_the_default_named_entity_setting_and_an_engine_core_replaces_every_value_across_each_boundary()
 {
    // DAT-012, DAT-015, RMP-085: `Route::new(Setting::defaults(Core))`.
    for (name, target) in crossings() {
        let forward = forwarded(with_an_engine().protect_request(
            &clock(),
            &default_route(Edition::Core),
            &target,
            &message(),
        ));
        assert_eq!(forward.content(), &redacted_message(), "{name}");
        assert_eq!(
            forward.decision().personal(),
            Some(PersonalAction::Redact),
            "{name}"
        );
        assert!(forward.taint().sensitive_data, "{name}");
        // The profile ran where it was planned to, and only there.
        assert_eq!(
            forward.report().named_entity_ran(),
            forward.report().plan().named_entity(),
            "{name}"
        );
    }
}

#[test]
fn with_the_default_named_entity_setting_and_an_engine_enterprise_blocks_across_each_boundary() {
    // DAT-016, DAT-017, RMP-085: `Route::new(Setting::defaults(Enterprise))`.
    for (name, target) in crossings() {
        let refusal = refused(with_an_engine().protect_request(
            &clock(),
            &default_route(Edition::Enterprise),
            &target,
            &message(),
        ));
        assert_eq!(refusal.cause, Cause::PersonalData, "{name}");
        assert_eq!(refusal.reason, Reason::InspectionBlocked, "{name}");
        assert_eq!(
            refusal.decision.map(|d| d.personal()),
            Some(Some(PersonalAction::Block)),
            "{name}"
        );
    }
}

#[test]
fn an_answer_follows_the_same_defaults_with_an_engine() {
    // DAT-015 for a tool result on its way to an external or an unapproved
    // model route: the values are replaced and the rest is delivered.
    for (name, target) in crossings() {
        let forward = forwarded(with_an_engine().protect_answer(
            &clock(),
            &default_route(Edition::Core),
            &target,
            &message(),
            &backend("crm", None),
            AnswerKind::ToolResult,
        ));
        assert_eq!(forward.content(), &redacted_message(), "{name}");
    }
}

// ---- Enterprise: block, because nothing here tokenises ------------------

#[test]
fn enterprise_by_default_blocks_across_each_listed_boundary() {
    // DAT-016, DAT-017: nothing tokenises here, so the default is the other
    // of the two the specification allows.
    for (name, target) in crossings() {
        let refusal = refused(protector().protect_request(
            &clock(),
            &enterprise_route(),
            &target,
            &message(),
        ));
        assert_eq!(refusal.cause, Cause::PersonalData, "{name}");
        assert_eq!(refusal.reason, Reason::InspectionBlocked, "{name}");
        assert_eq!(
            refusal.decision.map(|d| d.personal()),
            Some(Some(PersonalAction::Block)),
            "{name}"
        );
        // The refused message still raises the taint: the tree held the data.
        assert!(refusal.taint.sensitive_data, "{name}");
        assert_eq!(refusal.data_classes, [DataClass::PersonalData], "{name}");
        // And nothing of the message is in the refusal.
        let shown = format!("{refusal:?}");
        for value in seeded() {
            assert!(!shown.contains(&value), "{name}: {value}");
        }
    }
}

#[test]
fn enterprise_inside_an_approved_domain_labels_as_core_does() {
    for (name, target) in inside() {
        let sent = message();
        let forward =
            forwarded(protector().protect_request(&clock(), &enterprise_route(), &target, &sent));
        assert_eq!(forward.content(), &sent, "{name}");
        // Equal as JSON is not enough when the map keeps the order of
        // insertion: the bytes that would go on the wire are compared too.
        assert_eq!(
            serde_json::to_vec(forward.content()).unwrap(),
            serde_json::to_vec(&sent).unwrap(),
            "{name}: the bytes of the forwarded request"
        );
        assert_eq!(
            forward.decision().personal(),
            Some(PersonalAction::LabelAndTaint),
            "{name}"
        );
        assert!(forward.report().cut().is_empty(), "{name}");
    }
}

// ---- No setting lets a value cross in clear -----------------------------

#[test]
fn no_setting_lets_a_value_cross_a_boundary_in_clear() {
    // DAT-017: every setting the types allow, on every destination that is
    // across a boundary. Whatever comes out has none of the values in it.
    let internal = [
        InternalAction::LabelAndTaint,
        InternalAction::Redact,
        InternalAction::Block,
    ];
    let across = [CrossingAction::Redact, CrossingAction::Block];
    for internal in internal {
        for across in across {
            for (name, target) in crossings() {
                let mut route = core_route();
                route.setting = Setting::new(internal, across);
                let outcome = protector().protect_request(&clock(), &route, &target, &message());
                match outcome {
                    tatarus_data_protection::protect::Outcome::Forward(forward) => {
                        for value in seeded() {
                            assert!(
                                !in_clear(forward.content(), &value),
                                "{name} {internal:?} {across:?}: {value}"
                            );
                        }
                    }
                    tatarus_data_protection::protect::Outcome::Refuse(refusal) => {
                        assert_eq!(refusal.cause, Cause::PersonalData, "{name}");
                    }
                }
            }
        }
    }
}

// ---- Three routes, three treatments -------------------------------------

#[test]
fn three_routes_three_treatments_for_the_same_message() {
    // PRIN-111, LIFE-062: label, redact and block (the tokenise route is
    // Enterprise's and is not built).
    let target = internal_tool();
    let sent = message();

    let label = Setting::new(InternalAction::LabelAndTaint, CrossingAction::Redact);
    let redact = Setting::new(InternalAction::Redact, CrossingAction::Redact);
    let block = Setting::new(InternalAction::Block, CrossingAction::Redact);
    let mut route = core_route();

    route.setting = label;
    let labelled = forwarded(protector().protect_request(&clock(), &route, &target, &sent));
    assert_eq!(labelled.content(), &sent);
    assert_eq!(
        labelled.decision().personal(),
        Some(PersonalAction::LabelAndTaint)
    );

    route.setting = redact;
    let redacted = forwarded(protector().protect_request(&clock(), &route, &target, &sent));
    for value in seeded() {
        assert!(!in_clear(redacted.content(), &value), "{value}");
    }
    assert_eq!(redacted.decision().personal(), Some(PersonalAction::Redact));

    route.setting = block;
    let blocked = refused(protector().protect_request(&clock(), &route, &target, &sent));
    assert_eq!(blocked.cause, Cause::PersonalData);
    assert_eq!(blocked.reason, Reason::InspectionBlocked);
}

// ---- Answers follow the same boundaries ---------------------------------

#[test]
fn a_tool_result_bound_for_the_model_follows_the_model_routes_boundary() {
    let sent = message();
    let owner = backend("crm", Some("person:owner-crm"));

    // An internal model route in an approved domain: label_and_taint.
    let inside = forwarded(protector().protect_answer(
        &clock(),
        &core_route(),
        &internal_model(),
        &sent,
        &owner,
        AnswerKind::ToolResult,
    ));
    assert_eq!(inside.content(), &sent);
    assert!(inside.taint().sensitive_data);
    assert!(inside.page().is_none(), "personal data pages nobody");

    // An external one: redact.
    let external = tatarus_data_protection::destination::Destination {
        target: tatarus_data_protection::destination::Target::ModelRoute { external: true },
        domain_approved: true,
        tier: tier(0),
    };
    let across = forwarded(protector().protect_answer(
        &clock(),
        &core_route(),
        &external,
        &sent,
        &owner,
        AnswerKind::ToolResult,
    ));
    for value in seeded() {
        assert!(!in_clear(across.content(), &value), "{value}");
    }
    assert!(across.page().is_none());
}

#[test]
fn an_answer_withheld_for_personal_data_says_that_it_was_withheld() {
    let external = tatarus_data_protection::destination::Destination {
        target: tatarus_data_protection::destination::Target::ModelRoute { external: true },
        domain_approved: true,
        tier: tier(0),
    };
    let refusal = refused(protector().protect_answer(
        &clock(),
        &enterprise_route(),
        &external,
        &message(),
        &backend("crm", None),
        AnswerKind::ErrorPayload,
    ));
    assert_eq!(refusal.cause, Cause::PersonalData);
    assert_eq!(refusal.reason, Reason::ResponseWithheld);
}

// ---- The defaults, with no configuration --------------------------------

#[test]
fn with_no_route_configuration_each_message_gets_the_documented_default() {
    // RMP-085: Core and Enterprise, the same message, the defaults as they
    // are written down. The named-entity profile is on by default toward
    // external destinations and no engine is supplied, so the destinations
    // where it would run are tested with an engine in `profiles.rs`; here the
    // ones where it does not.
    for edition in [Edition::Core, Edition::Enterprise] {
        let route = default_route(edition);
        for (name, target) in inside() {
            let sent = message();
            let forward = forwarded(protector().protect_request(&clock(), &route, &target, &sent));
            assert_eq!(forward.content(), &sent, "{edition:?} {name}");
        }
    }
}

#[test]
fn two_cards_written_together_are_never_passed_on_in_clear() {
    // Two card numbers with nothing between them are one run of digits. The
    // locator finds the first and the check after the cut finds the second, so
    // across a boundary the message is refused rather than cut whole. What
    // matters here is that neither is forwarded in clear.
    let second = ["5555", "5555", "5555", "4444"].concat();
    let sent = json!({ "n": format!("{}{}", card(), second) });
    for (name, target) in crossings() {
        let outcome = protector().protect_request(&clock(), &core_route(), &target, &sent);
        match (outcome.forward(), outcome.refusal()) {
            (Some(forward), None) => {
                assert!(!in_clear(forward.content(), &card()), "{name}");
                assert!(!in_clear(forward.content(), &second), "{name}");
            }
            (None, Some(refusal)) => assert_eq!(refusal.cause, Cause::ResidueAfterCut, "{name}"),
            other => panic!("{name}: an outcome is a forward or a refusal, got {other:?}"),
        }
    }
}
