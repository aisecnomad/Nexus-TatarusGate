//! The public surface of the crate, written down.
//!
//! The guarantees of this crate rest on what code outside it cannot do:
//! build a `Forward` or a `Delivery`, read a payload without dispatching,
//! or mint a tag. Those are properties of visibility, and a `compile_fail`
//! doctest proves only the one misuse it spells out. This test reads the
//! sources and compares every public item, and every field of the types
//! that carry a guarantee, with the lists below. Making a constructor or a
//! field public, or adding a new public way in, fails here until the list
//! is changed on purpose.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

const SOURCES: [(&str, &str); 6] = [
    ("call", include_str!("../src/call.rs")),
    ("freshness", include_str!("../src/freshness.rs")),
    ("obligation", include_str!("../src/obligation.rs")),
    ("pipeline", include_str!("../src/pipeline.rs")),
    ("ports", include_str!("../src/ports.rs")),
    ("verdict", include_str!("../src/verdict.rs")),
];

/// The source of a module up to its unit tests.
fn shipped(source: &str) -> &str {
    source.split("#[cfg(test)]").next().unwrap()
}

/// The name declared on a line that starts with `keyword`, if it does.
fn declared<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = line.trim_start().strip_prefix(keyword)?;
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// Every `pub fn`, as `module::Type::name` or `module::name`.
fn public_functions() -> Vec<String> {
    let mut found = Vec::new();
    for (module, source) in SOURCES {
        let mut owner = String::new();
        for line in shipped(source).lines() {
            if !line.starts_with(' ') {
                // `impl<P> Forward<P> {`, `impl Admitted<'_> {`, `pub trait Ports<P> {`
                let header = line
                    .strip_prefix("impl")
                    .or_else(|| line.strip_prefix("pub trait"));
                if let Some(header) = header {
                    let header = header.trim_start_matches(|c: char| c != ' ').trim();
                    let name = header.split(" for ").last().unwrap();
                    owner = declared(name, "").unwrap().to_owned();
                } else if line.starts_with("pub fn") || line.starts_with("pub const fn") {
                    owner.clear();
                }
            }
            for keyword in ["pub fn ", "pub const fn "] {
                if let Some(name) = declared(line, keyword) {
                    found.push(if owner.is_empty() || !line.starts_with(' ') {
                        format!("{module}::{name}")
                    } else {
                        format!("{module}::{owner}::{name}")
                    });
                }
            }
        }
    }
    found.sort();
    found
}

/// The fields of `name`, each marked `pub` or `private`.
fn fields(name: &str) -> Vec<String> {
    for (_, source) in SOURCES {
        let source = shipped(source);
        for opening in [format!("struct {name} {{"), format!("struct {name}<")] {
            let Some(at) = source.find(&opening) else {
                continue;
            };
            let (_, body) = source[at..].split_once('{').unwrap();
            let (body, _) = body.split_once("\n}").unwrap();
            return body
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with("//"))
                .map(|line| {
                    let (visibility, rest) = match line.strip_prefix("pub ") {
                        Some(rest) => ("pub", rest),
                        None => ("private", line),
                    };
                    format!("{visibility} {}", rest.split(':').next().unwrap())
                })
                .collect();
        }
    }
    panic!("no struct named {name}");
}

#[test]
fn the_public_functions_are_exactly_these() {
    let expected = [
        "call::CallTag::wire",
        "call::EchoedTag::from_wire",
        "call::PresentedToken::expose",
        "call::PresentedToken::new",
        "call::Target::is_high_impact",
        "call::Target::is_new_delegation",
        "call::Target::outcome_must_be_resolved",
        "call::Target::unknown",
        "freshness::Freshness::at_gateway",
        "freshness::Freshness::permits",
        "obligation::Orphan::budget",
        "obligation::Orphan::operation",
        "obligation::Orphan::outcome",
        "obligation::Orphan::tag",
        "obligation::Orphan::trace_id",
        "obligation::abandoned",
        "pipeline::Admitted::abandon",
        "pipeline::Admitted::engine",
        "pipeline::Admitted::freshness",
        "pipeline::Admitted::tag",
        "pipeline::Admitted::token",
        "pipeline::Admitted::tree_is_live",
        "pipeline::Authenticated::needs_token_verification",
        "pipeline::Authenticated::token",
        "pipeline::Cleared::abandon",
        "pipeline::Cleared::operation",
        "pipeline::Cleared::revocation",
        "pipeline::Cleared::target",
        "pipeline::Cleared::token",
        "pipeline::Reserved::abandon",
        "pipeline::Reserved::route_rules",
        "pipeline::Reserved::watched",
        "pipeline::TokenChecked::revocation",
        "pipeline::TokenChecked::token",
        "pipeline::Verified::admit",
        "pipeline::Verified::token",
        "pipeline::authenticate",
        "pipeline::decide",
        "ports::TokenFacts::new",
        "verdict::Answered::operation",
        "verdict::Answered::record",
        "verdict::Answered::tag",
        "verdict::Delivery::into_response",
        "verdict::Delivery::operation",
        "verdict::Delivery::settled",
        "verdict::Dispatched::answered",
        "verdict::Dispatched::no_answer",
        "verdict::Dispatched::not_sent",
        "verdict::Dispatched::operation",
        "verdict::Forward::dispatch",
        "verdict::Forward::operation",
        "verdict::Forward::target",
        "verdict::Forward::watched",
        "verdict::Paused::refusal",
        "verdict::Paused::release",
        "verdict::Paused::ticket",
        "verdict::Refused::budget",
        "verdict::Refused::decider",
        "verdict::Refused::operation",
        "verdict::Refused::outcome",
        "verdict::Refused::refusal",
    ];
    assert_eq!(public_functions(), expected);
}

#[test]
fn nothing_outside_the_crate_can_build_or_open_a_value_that_carries_a_guarantee() {
    // No field of these is public, so none can be built with a struct
    // literal, changed in place, or read except through its methods.
    let sealed = [
        ("CallTag", 2),
        ("Authenticated", 3),
        ("TokenChecked", 3),
        ("Verified", 5),
        ("Reserved", 7),
        ("Admitted", 7),
        ("Cleared", 8),
        ("Forward", 3),
        ("InFlight", 6),
        ("Dispatched", 1),
        ("Answered", 1),
        ("Delivery", 3),
        ("Refused", 6),
        ("Paused", 4),
        ("Obligation", 1),
        ("Duty", 2),
        ("Orphan", 5),
        ("Watch", 2),
    ];
    for (name, count) in sealed {
        let fields = fields(name);
        assert_eq!(fields.len(), count, "{name}: {fields:?}");
        for field in &fields {
            assert!(
                field.starts_with("private "),
                "{name} has a public field: {field}"
            );
        }
    }

    // None of them has a public function that makes one from parts. The
    // functions that return one are the steps, which take the step before.
    let makers: Vec<String> = public_functions()
        .into_iter()
        .filter(|name| {
            let name = name.rsplit("::").next().unwrap();
            name == "new" || name.starts_with("from_") || name == "default"
        })
        .collect();
    assert_eq!(
        makers,
        [
            "call::EchoedTag::from_wire",
            "call::PresentedToken::new",
            "ports::TokenFacts::new",
        ]
    );
}

#[test]
fn no_guarantee_carrying_type_can_be_copied_or_made_from_nothing() {
    for (_, source) in SOURCES {
        let source = shipped(source);
        for name in [
            "Reserved",
            "Admitted",
            "Cleared",
            "Forward",
            "InFlight",
            "Dispatched",
            "Answered",
            "Delivery",
            "Refused",
            "Paused",
            "Obligation",
            "Duty",
        ] {
            let Some(at) = source.find(&format!("struct {name}")) else {
                continue;
            };
            // The attributes directly above the declaration.
            let above: Vec<&str> = source[..at]
                .lines()
                .rev()
                .skip(1)
                .take_while(|line| line.starts_with("#[") || line.starts_with("///"))
                .collect();
            for line in above {
                assert!(
                    !line.contains("Clone") && !line.contains("Default"),
                    "{name}: {line}"
                );
            }
        }
    }
}
