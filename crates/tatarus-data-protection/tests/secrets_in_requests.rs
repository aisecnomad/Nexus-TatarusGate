//! A credential in a request blocks it (`DAT-034`, `PRIN-115`).
//!
//! Secrets are handled more strictly than personal data, the route has no say,
//! and the destination does not matter: `PRIN-115` says content in which a
//! secret is detected "is stopped and is not passed on".
#![cfg(test)]

mod common;

use serde_json::{Value, json};
use tatarus_core::Reason;
use tatarus_data_protection::decide::SecretAction;
use tatarus_data_protection::protect::{Cause, Outcome};
use tatarus_data_protection::setting::{CrossingAction, InternalAction, Setting};
use tatarus_inspection::DataClass;

use crate::common::{
    bearer_token, clock, cloud_key, core_route, credential_values, credentials, email,
    enterprise_route, every_destination, forwarded, github_token, private_key_block, protector,
    refused,
};

#[test]
fn every_kind_of_credential_blocks_a_request_to_every_destination() {
    // DAT-034: an external destination, a model provider (inside the
    // deployment or not) and a memory store. PRIN-115: toward a model and
    // toward an external tool. And the destinations the first leaves out.
    for (what, text) in credentials() {
        for (name, target) in every_destination() {
            let sent = json!({ "arguments": { "text": text } });
            let refusal =
                refused(protector().protect_request(&clock(), &core_route(), &target, &sent));
            assert_eq!(refusal.cause, Cause::Credential, "{what} -> {name}");
            assert_eq!(
                refusal.reason,
                Reason::InspectionBlocked,
                "{what} -> {name}"
            );
            assert_eq!(
                refusal.decision.and_then(|d| d.secret()),
                Some(SecretAction::Block),
                "{what} -> {name}"
            );
            assert!(refusal.taint.sensitive_data, "{what} -> {name}");
            assert!(
                refusal.data_classes.contains(&DataClass::Secret),
                "{what} -> {name}"
            );
            assert!(
                refusal.page.is_none(),
                "a request pages nobody: {what} -> {name}"
            );
        }
    }
}

#[test]
fn no_route_setting_and_no_edition_lets_a_credential_through() {
    let settings = [
        core_route().setting,
        enterprise_route().setting,
        Setting::new(InternalAction::LabelAndTaint, CrossingAction::Redact),
        Setting::new(InternalAction::Redact, CrossingAction::Block),
    ];
    for setting in settings {
        let mut route = core_route();
        route.setting = setting;
        for (what, text) in credentials() {
            for (name, target) in every_destination() {
                let sent = json!({ "text": text });
                let outcome = protector().protect_request(&clock(), &route, &target, &sent);
                assert!(
                    matches!(&outcome, Outcome::Refuse(r) if r.cause == Cause::Credential),
                    "{what} -> {name}: {outcome:?}"
                );
            }
        }
    }
}

#[test]
fn nothing_of_a_blocked_request_is_in_what_the_caller_gets_back() {
    for (what, text) in credentials() {
        let sent = json!({ "text": text });
        for (name, target) in every_destination() {
            let refusal =
                refused(protector().protect_request(&clock(), &core_route(), &target, &sent));
            let shown = format!("{refusal:?}");
            for value in credential_values() {
                assert!(!shown.contains(&value), "{what} -> {name}: {value}");
            }
        }
    }
}

#[test]
fn a_credential_in_the_same_message_as_personal_data_still_blocks_and_both_are_labelled() {
    let sent = json!({ "text": format!("mail {} the key {}", email(), cloud_key()) });
    for (name, target) in every_destination() {
        let refusal = refused(protector().protect_request(&clock(), &core_route(), &target, &sent));
        assert_eq!(refusal.cause, Cause::Credential, "{name}");
        assert_eq!(
            refusal.data_classes,
            [DataClass::PersonalData, DataClass::Secret],
            "{name}"
        );
    }
}

#[test]
fn a_credential_is_found_wherever_the_message_keeps_it() {
    let target = every_destination().remove(0).1;
    let key = cloud_key();
    // In a key, in a deep array, behind JSON escapes (the parse decodes them),
    // and as a whole value of a number-free message.
    let escaped: Value = serde_json::from_str(r#"{"k": "AKIAIOSFODNN7EXAMPLE"}"#).unwrap();
    let messages = [
        json!({ key.clone(): 1 }),
        json!({ "a": [[[{ "b": [format!("x {key} y")] }]]] }),
        escaped,
        json!([key.clone()]),
        json!(key.clone()),
    ];
    for sent in messages {
        let outcome = protector().protect_request(&clock(), &core_route(), &target, &sent);
        assert!(
            matches!(&outcome, Outcome::Refuse(r) if r.cause == Cause::Credential),
            "{sent}: {outcome:?}"
        );
    }
}

#[test]
fn every_format_has_a_second_example_the_rules_find() {
    // A few more shapes of the families, so that a rule narrowed to the one
    // example in `common` would fail here.
    let examples = [
        "ASIA".to_owned() + "IOSFODNN7EXAMPLE",
        ["gho", "_", &"Zq9X".repeat(9)].concat(),
        ["github", "_pat_", &"a1b2C3d4".repeat(5)].concat(),
        ["xox", "b-", "1234567890-abcdefghijklmnopqrst"].concat(),
        ["sk", "-", &"Ab12Cd34".repeat(4)].concat(),
        ["AIza", &"Sy".repeat(3), &"A1b2C3d4E5".repeat(3), "xyz"].concat(),
        ["sk_", "live_", "4eC39HqLyjWDarjtT1zdp7dc"].concat(),
        private_key_block().replace("RSA ", "EC "),
        private_key_block().replace("RSA ", ""),
    ];
    let target = every_destination().remove(0).1;
    for example in examples {
        let sent = json!({ "text": format!("value: {example}") });
        let outcome = protector().protect_request(&clock(), &core_route(), &target, &sent);
        assert!(
            matches!(&outcome, Outcome::Refuse(r) if r.cause == Cause::Credential),
            "{example:.12}…: {outcome:?}"
        );
    }
}

#[test]
fn a_credential_the_scanners_see_and_the_locator_cannot_place_still_blocks_the_request() {
    // The scanners of `tatarus-inspection` read through zero-width characters
    // and through URL and JSON escapes. The locator, which has to put a span
    // in the text as it is, does not. What only the scanners see is still a
    // credential, and the request does not go on.
    let key = cloud_key();
    let hidden = [
        format!("A\u{200B}{}", &key[1..]),
        format!("{}\u{2060}{}", &key[..4], &key[4..]),
        format!("{}\u{00AD}{}", &key[..8], &key[8..]),
        format!("{}%49{}", &key[..4], &key[5..]),
    ];
    for text in hidden {
        for (name, target) in every_destination() {
            let sent = json!({ "t": format!("use {text} now") });
            let outcome = protector().protect_request(&clock(), &core_route(), &target, &sent);
            assert!(
                matches!(&outcome, Outcome::Refuse(r) if r.cause == Cause::Credential),
                "{text:?} -> {name}: {outcome:?}"
            );
        }
    }
}

#[test]
fn a_request_that_only_looks_like_it_holds_a_credential_goes_on() {
    // What the rules are for is credentials, not the words near them. None of
    // these is one.
    let sent = json!({
        "prose": "Please reset your password; the token budget is 4096 and the bearer of bad news left.",
        "ids": ["3f2b8c1e-9d4a-4e7b-8a61-5c0d2f9e7a11", "9fceb02d0ae598e95dc970b74767f19372d61af8"],
        "paths": ["/etc/ssh/ssh_host_rsa_key.pub", "s3://bucket/keys/AKIA-notes.txt"],
        "placeholders": [
            "password=${DB_PASSWORD}",
            "token: <your-token-here>",
            "secret = \"********\"",
            "secret = \"xxxxxxxxxxxx\"",
            "api_key: {{ api_key }}",
        ],
        "short": "key=abc123",
        "empty": { "password": "" },
    });
    for (name, target) in every_destination() {
        // A destination across a boundary has no personal data to cut here
        // either: the message has none.
        let forward =
            forwarded(protector().protect_request(&clock(), &core_route(), &target, &sent));
        assert_eq!(forward.content(), &sent, "{name}");
        assert!(forward.data_classes().is_empty(), "{name}");
        assert!(!forward.taint().sensitive_data, "{name}");
    }
}

#[test]
fn the_values_the_tests_use_are_not_written_out_in_the_source() {
    // The tests assemble their synthetic credentials from pieces. If a whole
    // one were pasted into a source file, a secret scanner reading this
    // repository would report it and a reader could not tell a fake from a
    // leak.
    for source in [
        include_str!("common/mod.rs"),
        include_str!("secrets_in_requests.rs"),
    ] {
        for whole in [github_token(), bearer_token(), private_key_block()] {
            assert!(!source.contains(&whole));
        }
    }
}
