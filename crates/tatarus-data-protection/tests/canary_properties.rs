//! Properties of the whole pipeline over generated canaries: values of every
//! kind the crate has a rule for, written the ways people write them, put in
//! generated messages, sent to every kind of destination under every setting
//! (`DAT-017`, `DAT-034`, `DAT-035`, `PRIN-115`).
//!
//! The question each property asks is the one the specification asks of a
//! capture at the destination: is the canary there in clear? A canary is
//! planted and searched for with code that shares nothing with the crate's
//! locator: the digits of a card number are looked for in the digits of the
//! whole message, so a number cut in half or one with its separators changed
//! still counts as there.
#![cfg(test)]
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod common;

use proptest::prelude::*;
use serde_json::{Value, json};
use tatarus_data_protection::cut::{CREDENTIAL_PLACEHOLDER, placeholder};
use tatarus_data_protection::destination::Destination;
use tatarus_data_protection::locate::{Kind, locate};
use tatarus_data_protection::protect::AnswerKind;
use tatarus_data_protection::setting::{CrossingAction, InternalAction, Setting};

use crate::common::{backend, clock, core_route, every_destination, inside, protector, text_of};

// ---- Canaries ------------------------------------------------------------

/// A value that was planted: how it is written, and what must not be left of
/// it.
#[derive(Debug, Clone)]
struct Canary {
    /// The text as it is planted.
    text: String,
    /// What a capture would search for: the text itself, or for a card its
    /// digits.
    needle: Needle,
    /// Whether it is a credential or personal data.
    secret: bool,
}

#[derive(Debug, Clone)]
enum Needle {
    /// This text, in clear.
    Text(String),
    /// These digits, in the digits of the whole message.
    Digits(String),
    /// These letters and digits, in the letters and digits of the whole
    /// message: an IBAN is looked for as the same characters whether it was
    /// written compactly or in groups.
    Alnum(String),
}

impl Needle {
    /// The bytes of `text` that the needle stands for: the needle itself, or
    /// from the first to the last of its kind of character.
    fn range_in(&self, text: &str) -> Option<(usize, usize)> {
        let span_of = |keep: fn(&char) -> bool| {
            let first = text.char_indices().find(|(_, c)| keep(c))?.0;
            let (last, c) = text.char_indices().rev().find(|(_, c)| keep(c))?;
            Some((first, last + c.len_utf8()))
        };
        match self {
            Self::Text(t) => text.find(t.as_str()).map(|lo| (lo, lo + t.len())),
            Self::Digits(_) => span_of(char::is_ascii_digit),
            Self::Alnum(_) => span_of(char::is_ascii_alphanumeric),
        }
    }

    /// Whether the needle is in `text`, as `text` is written.
    fn is_in_text(&self, text: &str) -> bool {
        match self {
            Self::Text(t) => text.contains(t.as_str()),
            Self::Digits(d) => {
                let only: String = text.chars().filter(char::is_ascii_digit).collect();
                only.contains(d.as_str())
            }
            Self::Alnum(a) => {
                let only: String = text.chars().filter(char::is_ascii_alphanumeric).collect();
                only.contains(a.as_str())
            }
        }
    }

    /// Whether a capture of `output` would show it: in the decoded text of
    /// any key, string or number, or (for a needle that is text) in the wire
    /// form.
    fn is_in(&self, output: &Value) -> bool {
        let wire = serde_json::to_string(output).unwrap();
        self.is_in_text(&text_of(output))
            || matches!(self, Self::Text(_) | Self::Alnum(_)) && self.is_in_text(&wire)
    }
}

fn luhn_check_digit(payload: &[u8]) -> u8 {
    let mut sum = 0u32;
    for (j, d) in payload.iter().rev().enumerate() {
        let mut v = u32::from(*d);
        if j % 2 == 0 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    u8::try_from((10 - sum % 10) % 10).unwrap()
}

fn card_digits(network: usize, filler: &[u8]) -> String {
    let (prefix, total): (&[u8], usize) = match network % 4 {
        0 => (&[4], 16),
        1 => (&[5, 1], 16),
        2 => (&[3, 7], 15),
        _ => (&[6, 0, 1, 1], 16),
    };
    let mut digits = prefix.to_vec();
    let need = total - 1 - digits.len();
    digits.extend(filler.iter().copied().cycle().take(need));
    let check = luhn_check_digit(&digits);
    digits.push(check);
    digits.iter().map(|d| char::from(b'0' + d)).collect()
}

fn group(digits: &str, sizes: &[usize], separator: &str) -> String {
    let mut parts = Vec::new();
    let mut at = 0;
    for size in sizes {
        parts.push(&digits[at..at + size]);
        at += size;
    }
    parts.join(separator)
}

fn arb_card() -> impl Strategy<Value = Canary> {
    (0usize..4, proptest::collection::vec(0u8..=9, 16), 0usize..4).prop_map(
        |(network, filler, style)| {
            let digits = card_digits(network, &filler);
            let amex = digits.len() == 15;
            let text = match (style, amex) {
                (0, _) => digits.clone(),
                (1, false) => group(&digits, &[4, 4, 4, 4], " "),
                (2, false) => group(&digits, &[4, 4, 4, 4], "-"),
                (1 | 2, true) => group(&digits, &[4, 6, 5], " "),
                (_, false) => group(&digits, &[4, 4, 4, 4], "."),
                (_, true) => group(&digits, &[4, 6, 5], "-"),
            };
            Canary {
                text,
                needle: Needle::Digits(digits),
                secret: false,
            }
        },
    )
}

fn mod97(digits: &str) -> u32 {
    digits
        .bytes()
        .fold(0u32, |rem, b| (rem * 10 + u32::from(b - b'0')) % 97)
}

fn iban_for(country: &str, bban: &str) -> String {
    let rearranged = format!("{bban}{country}00");
    let numeric: String = rearranged
        .chars()
        .map(|c| match c {
            '0'..='9' => c.to_string(),
            _ => (u32::from(c) - u32::from('A') + 10).to_string(),
        })
        .collect();
    let check = 98 - mod97(&numeric);
    format!("{country}{check:02}{bban}")
}

fn arb_iban() -> impl Strategy<Value = Canary> {
    (
        0usize..4,
        "[A-Z]{4}",
        proptest::collection::vec(0u8..=9, 20),
        proptest::bool::ANY,
    )
        .prop_map(|(country, letters, digits, spaced)| {
            let d = |n: usize| -> String {
                digits
                    .iter()
                    .take(n)
                    .map(|d| char::from(b'0' + d))
                    .collect()
            };
            let iban = match country {
                0 => iban_for("GB", &format!("{letters}{}", d(14))),
                1 => iban_for("DE", &d(18)),
                2 => iban_for("NL", &format!("{letters}{}", d(10))),
                _ => iban_for("ES", &d(20)),
            };
            let text = if spaced {
                iban.as_bytes()
                    .chunks(4)
                    .map(|c| std::str::from_utf8(c).unwrap())
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                iban.clone()
            };
            Canary {
                text,
                needle: Needle::Alnum(iban),
                secret: false,
            }
        })
}

fn arb_email() -> impl Strategy<Value = Canary> {
    (
        "[a-z]{1,8}",
        proptest::collection::vec(("[._+-]", "[a-z0-9]{1,6}"), 0..3),
        "[a-z]{2,8}",
        proptest::collection::vec("[a-z]{2,6}", 1..3),
    )
        .prop_map(|(head, tail, domain, tlds)| {
            let local = tail
                .iter()
                .fold(head, |acc, (sep, part)| format!("{acc}{sep}{part}"));
            let email = format!("{local}@{domain}.{}", tlds.join("."));
            Canary {
                text: email.clone(),
                needle: Needle::Text(email),
                secret: false,
            }
        })
}

fn arb_national_id() -> impl Strategy<Value = Canary> {
    (1u32..=665, 1u32..=99, 1u32..=9999).prop_map(|(area, group, serial)| {
        let text = format!("{area:03}-{group:02}-{serial:04}");
        Canary {
            needle: Needle::Text(text.clone()),
            text,
            secret: false,
        }
    })
}

fn secret(text: String, needle: String) -> Canary {
    Canary {
        text,
        needle: Needle::Text(needle),
        secret: true,
    }
}

fn whole_secret(text: String) -> Canary {
    secret(text.clone(), text)
}

fn arb_credential() -> impl Strategy<Value = Canary> {
    prop_oneof![
        "[A-Z0-9]{16}".prop_map(|t| whole_secret(format!("AKIA{t}"))),
        ("[pous]", "[A-Za-z0-9]{36}").prop_map(|(k, t)| whole_secret(format!("gh{k}_{t}"))),
        ("[bpas]", "[A-Za-z0-9-]{24,40}").prop_map(|(k, t)| whole_secret(format!("xox{k}-{t}"))),
        "[A-Za-z0-9]{32,48}".prop_map(|t| whole_secret(format!("sk-{t}"))),
        "[A-Za-z0-9_-]{35}".prop_map(|t| whole_secret(format!("AIza{t}"))),
        "[A-Za-z0-9]{24}".prop_map(|t| whole_secret(format!("sk_live_{t}"))),
        // The lengths of real tokens: a header of a few dozen characters, a
        // payload of a few dozen to a few hundred, and a signature of 43
        // (HMAC-SHA-256) to a few hundred.
        (
            "[A-Za-z0-9_-]{30,40}",
            "[A-Za-z0-9_-]{20,200}",
            "[A-Za-z0-9_-]{43,342}"
        )
            .prop_map(|(a, b, c)| whole_secret(format!("eyJ{a}.eyJ{b}.{c}"))),
        (
            "(RSA |EC |OPENSSH |)",
            proptest::collection::vec("[A-Za-z0-9+/]{64}", 2..5)
        )
            .prop_map(|(kind, lines)| {
                let body = lines.join("\n");
                secret(
                    format!(
                        "-----BEGIN {kind}PRIVATE KEY-----\n{body}\n-----END {kind}PRIVATE KEY-----"
                    ),
                    lines[0].clone(),
                )
            }),
        ("[A-Za-z]{8}", "[0-9]{4}", "[A-Za-z0-9]{8,20}").prop_map(|(a, b, c)| {
            let token = format!("{a}{b}{c}");
            secret(format!("Bearer {token}"), token)
        }),
        (
            "(postgres|mysql|mongodb|redis|amqp)",
            "[a-z]{3,8}",
            "[A-Za-z0-9]{8,16}",
            "[a-z]{3,8}",
            "[0-9]{4}",
            "[a-z]{3,8}"
        )
            .prop_map(|(scheme, user, pass, host, port, db)| {
                secret(
                    format!("{scheme}://{user}:{pass}@{host}.internal:{port}/{db}"),
                    pass,
                )
            }),
        // A password as a password manager makes one: made of different
        // characters, which is what makes it high in entropy. (A generator
        // that draws characters independently also draws, now and then, a
        // string of two or three symbols repeated, and shrinks to one; that
        // is a weak password, which the entropy rule does not claim to find.)
        (
            "(password|passwd|pwd|secret|api_key|client_secret|auth_token|access_token)",
            "(=|: )",
            proptest::sample::subsequence(
                "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%^&*@+=?"
                    .chars()
                    .collect::<Vec<char>>(),
                12..=24,
            )
            .prop_shuffle()
            .prop_map(|chars| chars.into_iter().collect::<String>())
        )
            .prop_map(|(name, op, value)| { secret(format!("{name}{op}\"{value}\""), value) }),
    ]
}

fn arb_canary() -> impl Strategy<Value = Canary> {
    prop_oneof![
        arb_card(),
        arb_iban(),
        arb_email(),
        arb_national_id(),
        arb_credential(),
    ]
}

// ---- Messages --------------------------------------------------------------

fn arb_separator() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just(" "),
        Just("\n"),
        Just(", "),
        Just(": "),
        Just("("),
        Just(")"),
        Just("\""),
        Just("; "),
        Just(" - "),
    ]
}

/// Text that cannot run into a canary: it ends (or starts) in a separator.
fn arb_context() -> impl Strategy<Value = (String, String)> {
    ("[a-z]{0,8}", arb_separator(), arb_separator(), "[a-z]{0,8}")
        .prop_map(|(before, s1, s2, after)| (format!("{before}{s1}"), format!("{s2}{after}")))
}

#[derive(Debug, Clone)]
enum Placement {
    Whole,
    Embedded(String, String),
    Key,
    Nested(usize),
    Number,
}

fn arb_placement() -> impl Strategy<Value = Placement> {
    prop_oneof![
        Just(Placement::Whole),
        arb_context().prop_map(|(a, b)| Placement::Embedded(a, b)),
        Just(Placement::Key),
        (1usize..5).prop_map(Placement::Nested),
        Just(Placement::Number),
    ]
}

fn place(placement: &Placement, canary: &Canary) -> Value {
    let text = &canary.text;
    match placement {
        Placement::Whole => json!({ "value": text }),
        Placement::Embedded(before, after) => json!({ "note": format!("{before}{text}{after}") }),
        Placement::Key => json!({ text.clone(): "x" }),
        Placement::Nested(depth) => {
            let mut v = json!([format!("a {text} b")]);
            for _ in 0..*depth {
                v = json!({ "k": [v, 1] });
            }
            v
        }
        Placement::Number => match (&canary.needle, text.parse::<u64>()) {
            (Needle::Digits(_), Ok(n)) => json!({ "n": n }),
            _ => json!({ "value": text }),
        },
    }
}

fn arb_setting() -> impl Strategy<Value = Setting> {
    (
        prop_oneof![
            Just(InternalAction::LabelAndTaint),
            Just(InternalAction::Redact),
            Just(InternalAction::Block),
        ],
        prop_oneof![Just(CrossingAction::Redact), Just(CrossingAction::Block)],
    )
        .prop_map(|(i, c)| Setting::new(i, c))
}

fn arb_destination() -> impl Strategy<Value = Destination> {
    (0..every_destination().len()).prop_map(|i| every_destination()[i].1)
}

// ---- The properties -------------------------------------------------------

/// Whether `cut` is `text` with one part of it, a part that covers `value`
/// (a range of bytes in `text`), replaced by a placeholder.
fn is_cut_around(text: &str, value: (usize, usize), cut: &str) -> bool {
    let placeholders = [
        placeholder(Kind::Email),
        placeholder(Kind::PaymentCard),
        placeholder(Kind::Iban),
        placeholder(Kind::NationalId),
        CREDENTIAL_PLACEHOLDER,
    ];
    (0..=value.0)
        .filter(|i| text.is_char_boundary(*i))
        .any(|i| {
            let (head, _) = text.split_at(i);
            cut.strip_prefix(head).is_some_and(|rest| {
                placeholders.iter().any(|p| {
                    rest.strip_prefix(p).is_some_and(|remainder| {
                        text.ends_with(remainder) && text.len() - remainder.len() >= value.1
                    })
                })
            })
        })
}

/// Whether the canary may be in what goes on, by what this test knows of
/// the destination and the setting, and not by what the crate decided: a
/// credential never may; personal data may only where the route labels it,
/// which is inside an approved domain (the destinations of [`inside`]) under
/// a setting that labels. A boundary that the crate misread would not
/// excuse itself here.
fn cleared(canary: &Canary, setting: &Setting, target: &Destination) -> bool {
    !canary.secret
        && inside().iter().any(|(_, inner)| inner == target)
        && setting.internal() == InternalAction::LabelAndTaint
}

/// How many cases each property runs. `DP_PROPTEST_CASES` raises it for a
/// deeper run than the one a commit gets.
fn cases() -> u32 {
    std::env::var("DP_PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(768)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), max_global_rejects: 100_000, failure_persistence: None, ..ProptestConfig::default() })]

    /// DAT-017, DAT-034, DAT-035: no canary that the rules cover is in what
    /// goes on, unless the decision is to let that class pass inside an
    /// approved domain.
    #[test]
    fn a_request_never_carries_a_canary_it_was_not_cleared_to(
        canary in arb_canary(),
        placement in arb_placement(),
        setting in arb_setting(),
        target in arb_destination(),
    ) {
        let sent = place(&placement, &canary);
        let mut route = core_route();
        route.setting = setting;
        let outcome = protector().protect_request(&clock(), &route, &target, &sent);
        if canary.secret {
            // A credential in a request blocks it, wherever it is.
            prop_assert!(outcome.refusal().is_some(), "{canary:?} {placement:?} {target:?}");
        }
        if cleared(&canary, &setting, &target) {
            // Where the route labels, the message goes on as it is.
            prop_assert!(
                outcome.forward().is_some_and(|forward| forward.content() == &sent),
                "{canary:?} {placement:?} {target:?} {setting:?}: {outcome:?}"
            );
        } else if let Some(forward) = outcome.forward() {
            prop_assert!(
                !canary.needle.is_in(forward.content()),
                "{canary:?} {placement:?} {target:?} {setting:?}: {}", forward.content()
            );
        }
        // Nothing of the canary is in the refusal either.
        if let Some(refusal) = outcome.refusal() {
            let shown = format!("{refusal:?}");
            prop_assert!(!canary.needle.is_in_text(&shown));
        }
    }

    /// DAT-035, DAT-036: the same for an answer, where a credential is cut
    /// out and the answer goes on.
    #[test]
    fn an_answer_never_carries_a_canary_it_was_not_cleared_to(
        canary in arb_canary(),
        placement in arb_placement(),
        setting in arb_setting(),
        target in arb_destination(),
        error in proptest::bool::ANY,
    ) {
        let sent = place(&placement, &canary);
        let mut route = core_route();
        route.setting = setting;
        let kind = if error { AnswerKind::ErrorPayload } else { AnswerKind::ToolResult };
        let outcome = protector().protect_answer(
            &clock(), &route, &target, &sent, &backend("ledger", Some("person:owner")), kind,
        );
        if cleared(&canary, &setting, &target) {
            prop_assert!(
                outcome.forward().is_some_and(|forward| forward.content() == &sent),
                "{canary:?} {placement:?} {target:?} {setting:?}: {outcome:?}"
            );
        } else if let Some(forward) = outcome.forward() {
            prop_assert!(
                !canary.needle.is_in(forward.content()),
                "{canary:?} {placement:?} {target:?} {setting:?}: {}", forward.content()
            );
        }
        // A credential in an answer pages the owner whether the answer goes on
        // or is withheld.
        if canary.secret {
            prop_assert!(outcome.page().is_some(), "{canary:?} {placement:?}");
        }
    }

    /// A message that goes on is stable: protecting it again changes nothing.
    /// A cut that left something to find, or made something new to find (as
    /// two halves joined by a cut), would show here.
    #[test]
    fn what_goes_on_is_stable_under_a_second_pass(
        canary in arb_canary(),
        placement in arb_placement(),
        target in arb_destination(),
    ) {
        let sent = place(&placement, &canary);
        let route = core_route();
        let first = protector().protect_answer(
            &clock(), &route, &target, &sent, &backend("ledger", None), AnswerKind::ToolResult,
        );
        if let Some(forward) = first.forward() {
            let again = protector().protect_answer(
                &clock(), &route, &target, forward.content(), &backend("ledger", None), AnswerKind::ToolResult,
            );
            let second = again.forward();
            prop_assert!(second.is_some(), "{canary:?} {placement:?}: {again:?}");
            prop_assert_eq!(second.unwrap().content(), forward.content());
            // And the second pass cut nothing.
            prop_assert!(second.unwrap().report().cut().is_empty());
        }
    }

    /// The cut takes the value and leaves the text around it as it was.
    ///
    /// Two rules are loose on purpose and may stand in the way.
    ///
    /// - A string with the shape of an IBAN (two letters, two digits, and up
    ///   to thirty more characters that may be separated by spaces and
    ///   hyphens) whose checksum comes out right by chance once in 97 tries,
    ///   which a random token with a delimiter in it offers often enough to
    ///   be seen after some hundred thousand cases. The scanners of
    ///   `tatarus-inspection` read an IBAN the same loose way, so the locator
    ///   must (what they flag and it does not is a refusal).
    /// - A value assigned to a name like `pwd`, which is read up to the next
    ///   space, quote, comma or semicolon, and so takes a colon or a
    ///   parenthesis that follows it. Stopping short would leave the end of a
    ///   password that ends in one.
    ///
    /// The cut then takes more than the value, which is the safe way to be
    /// wrong. Any other kind of finding that runs over the edge of the value
    /// is a failure.
    #[test]
    fn the_cut_removes_the_value_and_nothing_else(
        canary in arb_canary(),
        (before, after) in arb_context(),
    ) {
        // Across a boundary in Core a personal value is redacted; in an
        // answer a credential is cut. Either way what is left is the context.
        let target = every_destination().remove(3).1; // external egress
        let text = format!("{before}{}{after}", canary.text);
        let (lo, hi) = (before.len(), before.len() + canary.text.len());
        for found in locate(&text) {
            let over_an_edge = (found.start < lo && found.end > lo) || (found.start < hi && found.end > hi);
            if over_an_edge {
                prop_assert!(
                    matches!(found.kind, Kind::Iban | Kind::AssignedSecret),
                    "{:?} runs over the edge of {:?} {:?} {:?}", found.kind, canary, before, after
                );
                return Err(TestCaseError::reject("a loose rule reads past the value"));
            }
        }
        let sent = json!({ "t": text });
        let outcome = protector().protect_answer(
            &clock(), &core_route(), &target, &sent, &backend("ledger", None), AnswerKind::ToolResult,
        );
        // The value is cut, and the answer goes on: a canary is a value that
        // the rules find, so it is neither passed on nor refused.
        let forward = outcome.forward();
        prop_assert!(forward.is_some(), "{canary:?} {before:?} {after:?}: {outcome:?}");
        if let Some(forward) = forward {
            let t = forward.content()["t"].as_str().unwrap().to_owned();
            // What is left is the text before, the canary's own text with one
            // part of it replaced by a placeholder, and the text after, and
            // nothing else: the context is as it was, and the part that was
            // replaced covers the value. (A credential keeps the words around
            // it: `Bearer` stays when the token goes.)
            let middle = t
                .strip_prefix(before.as_str())
                .and_then(|rest| rest.strip_suffix(after.as_str()));
            let value = canary.needle.range_in(&canary.text);
            prop_assert!(
                matches!((middle, value), (Some(m), Some(v)) if is_cut_around(&canary.text, v, m)),
                "{canary:?} {before:?} {after:?}: {t:?}"
            );
            prop_assert!(!canary.needle.is_in(forward.content()), "{canary:?}: {t:?}");
        }
    }
}
