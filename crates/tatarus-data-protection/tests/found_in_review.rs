//! What an independent review found that the first suites did not, as
//! messages that must not leave (`DAT-017`, `DAT-034`, `DAT-038`).
//!
//! Each case is a message that went through the pipeline unchanged, or with
//! part of a value left, before the fix. They are put together at run time
//! from pieces: none of them is a real credential or a real person.
#![cfg(test)]

mod common;

use serde_json::{Value, json};
use tatarus_data_protection::protect::{AnswerKind, Outcome};

use crate::common::{
    backend, bearer_token, card, card_spaced, clock, cloud_key, core_route, crossings, email,
    enterprise_route, github_token, in_clear, jwt, private_key_block, protector,
};

fn password() -> String {
    ["Zx9!k", "Lm2#pQr7"].concat()
}

/// Every way of sending `message` across a boundary, in Core: the request
/// and the answer to every crossing. The content that goes on, or `None`
/// for a refusal.
fn sent_across(message: &Value) -> Vec<(String, Option<Value>)> {
    let mut all = Vec::new();
    for (name, target) in crossings() {
        let request = protector().protect_request(&clock(), &core_route(), &target, message);
        let answer = protector().protect_answer(
            &clock(),
            &core_route(),
            &target,
            message,
            &backend("tool", None),
            AnswerKind::ToolResult,
        );
        for (way, outcome) in [("request", request), ("answer", answer)] {
            let content = match outcome {
                Outcome::Forward(forward) => Some(forward.content().clone()),
                Outcome::Refuse(_) => None,
            };
            all.push((format!("{way} to {name}"), content));
        }
    }
    all
}

/// The message does not leave with `needle` in it, by any way across.
fn never_leaves_with(message: &Value, needle: &str) {
    for (way, content) in sent_across(message) {
        if let Some(content) = content {
            assert!(!in_clear(&content, needle), "{way}: {content}");
        }
    }
}

#[test]
fn a_credential_in_a_member_of_an_object_does_not_leave() {
    let pw = password();
    for message in [
        json!({ "password": pw }),
        json!({ "client_secret": pw, "api_key": pw }),
        json!({ "outer": { "inner": [ { "db_password": pw } ] } }),
        json!({ "passwords": [pw] }),
        // The name and the value are two members of one object.
        json!([{ "name": "DB_PASSWORD", "value": pw }]),
        json!({ "key": "api_token", "value": pw }),
        json!({ "variable": "DB_PASSWORD", "val": pw }),
    ] {
        never_leaves_with(&message, &pw);
        // A request with one is refused, wherever it goes.
        for (name, target) in crossings() {
            let outcome = protector().protect_request(&clock(), &core_route(), &target, &message);
            assert!(matches!(outcome, Outcome::Refuse(_)), "{name}: {message}");
        }
    }
}

#[test]
fn a_member_that_is_not_a_secret_is_not_made_one() {
    let pw = password();
    for message in [
        json!({ "title": pw }),
        json!({ "password": "hunter2" }),
        json!({ "password": "${DB_PASSWORD}" }),
        json!({ "name": "title", "value": pw }),
    ] {
        for (name, target) in crossings() {
            let outcome = protector().protect_request(&clock(), &core_route(), &target, &message);
            assert!(matches!(outcome, Outcome::Forward(_)), "{name}: {message}");
        }
    }
}

#[test]
fn a_credential_with_a_character_glued_to_it_does_not_leave() {
    for glued in [
        format!("Z{}", github_token()),
        format!("1{}", cloud_key()),
        format!("{}Z", cloud_key()),
        format!("_{}", jwt()),
        format!("Z{}", jwt()),
        format!("{}.x", jwt()),
        format!("Z{}", bearer_token_line()),
    ] {
        let message = json!({ "text": glued });
        for (name, target) in crossings() {
            let outcome = protector().protect_request(&clock(), &core_route(), &target, &message);
            assert!(matches!(outcome, Outcome::Refuse(_)), "{name}: {glued}");
        }
        for (way, content) in sent_across(&message) {
            if let Some(content) = content {
                let text = content.to_string();
                assert!(!text.contains("ghp_"), "{way}: {text}");
                assert!(!text.contains("IOSFODNN"), "{way}: {text}");
                assert!(!text.contains("eyJ"), "{way}: {text}");
                assert!(!text.contains(&bearer_token()), "{way}: {text}");
            }
        }
    }
}

fn bearer_token_line() -> String {
    format!("Bearer {}", bearer_token())
}

#[test]
fn an_address_followed_by_punctuation_or_letters_is_cut() {
    let address = email();
    for tail in ["。谢谢", "-thanks", "123", "—thanks", "」", "،", "»"] {
        let message = json!({ "text": format!("请发送到{address}{tail}") });
        never_leaves_with(&message, &address);
        let message = json!({ "text": format!("write to {address}{tail}") });
        never_leaves_with(&message, &address);
    }
}

#[test]
fn an_address_with_the_specials_of_the_standard_is_cut_whole() {
    for address in [
        "sean.o'brien@example.org",
        "r&d.canary@example.org",
        "canary.alice=bob@example.org",
    ] {
        let local = address.split('@').next().unwrap();
        let message = json!({ "text": format!("write to {address} soon") });
        never_leaves_with(&message, local);
    }
}

#[test]
fn a_card_after_a_group_of_digits_is_cut_whole() {
    for lead in ["ref 10000000 ", "100000000006 ", "2024-01-15 / "] {
        let message = json!({ "text": format!("{lead}{} please", card_spaced()) });
        for (way, content) in sent_across(&message) {
            let text = content.map(|c| c.to_string()).unwrap_or_default();
            assert!(!text.contains("1111"), "{lead:?} {way}: {text}");
        }
    }
    // A card with letters glued to the end of its groups.
    let message = json!({ "text": format!("{}No.", card_spaced()) });
    never_leaves_with(&message, "1111");
    let _ = card();
}

#[test]
fn a_cut_that_exposes_a_value_of_the_other_class_does_not_leave() {
    // An address glued to the header of a private key, and a card glued to
    // a key: in the original each is part of a longer word, and once the
    // key is cut the other is not.
    let message = json!({ "text": format!("owner {}{}", email(), private_key_block()) });
    never_leaves_with(&message, &email());
    let message = json!({ "text": format!("{}{}", card(), cloud_key()) });
    never_leaves_with(&message, &card());
    never_leaves_with(&message, "IOSFODNN");
    // A card whose digits are glued to a digit on either side is read as
    // a longer run of digits until the credentials around it are cut. The
    // check after the cut finds it then, and the answer is withheld.
    let message = json!({ "text": format!("{}1{}1{}", cloud_key(), card_spaced(), cloud_key()) });
    never_leaves_with(&message, "1111 1111");
    // A short-prefix token (`sk-` needs a boundary in front of it) after a
    // card: the card's last digit is the boundary until the card is cut.
    let token = format!("sk-{}", "Ab3".repeat(10));
    let message = json!({ "text": format!("{}{token}", card()) });
    never_leaves_with(&message, &token);
    // Enterprise refuses what Core redacts.
    let enterprise = protector().protect_answer(
        &clock(),
        &enterprise_route(),
        &crossings().remove(0).1,
        &json!({ "text": format!("owner {}{}", email(), private_key_block()) }),
        &backend("tool", None),
        AnswerKind::ToolResult,
    );
    assert!(matches!(enterprise, Outcome::Refuse(_)));
}

#[test]
fn a_password_with_a_delimiter_in_it_is_cut_whole() {
    for text in [
        "DB_PASSWORD=Xk9mQvR7;pLw4zAb2 next",
        "DB_PASSWORD=Xk9mQvR7pLw4z)zQ8mN3 next",
        "password=Ab3dE5gH7jK9,mN1pQ3sT5v next",
    ] {
        let tail = text
            .split(['=', ' '])
            .nth(1)
            .unwrap()
            .split([';', ',', ')'])
            .next_back()
            .unwrap();
        let message = json!({ "text": text });
        for (way, content) in sent_across(&message) {
            let shown = content.map(|c| c.to_string()).unwrap_or_default();
            assert!(!shown.contains(tail), "{way}: {shown}");
        }
    }
    // A quote that is escaped does not end the password.
    let message = json!({ "text": r#"{"password":"Xk9\"mQvR7pLw4z!"}"# });
    never_leaves_with(&message, "mQvR7pLw4z!");
}
