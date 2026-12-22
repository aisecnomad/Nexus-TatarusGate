//! The public surface of the crate, written down.
//!
//! The guarantees of this crate rest on what code outside it cannot do:
//! build a `Forward` or a `Delivery`, read a payload without dispatching,
//! or mint a tag. Those are properties of visibility. The misuses are pinned
//! by trybuild under `tests/ui/`, because a `compile_fail` doctest passes on
//! any error. This test reads every
//! file under `src/` and compares what it finds with the lists below:
//!
//! - the files themselves, so that a new module cannot go unread;
//! - every public function, in every file, `lib.rs` included;
//! - every implementation of a trait, because `From`, `Default` or `Clone`
//!   for a type that carries a guarantee is a constructor by another name;
//! - every name the crate exports;
//! - the fields and the derives of the types that carry a guarantee.
//!
//! Making a constructor or a field public, or adding a new public way in,
//! fails here until the list is changed on purpose.
//!
//! The reader is a line scanner, not a Rust parser. It relies on the
//! sources being formatted by `rustfmt`, which CI enforces, and it refuses
//! what it cannot read: macros that could write items, files pulled in by
//! path, and modules declared inside a file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;

/// The files under `src/`, by module name. A file that is not listed here
/// fails the test.
const MODULES: [&str; 7] = [
    "call",
    "freshness",
    "lib",
    "obligation",
    "pipeline",
    "ports",
    "verdict",
];

/// Every file under `dir`, as (path below `src/` without `.rs`, text).
fn read_into(dir: &Path, prefix: &str, found: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if entry.file_type().unwrap().is_dir() {
            read_into(&entry.path(), &format!("{prefix}{name}/"), found);
        } else {
            let module = name.strip_suffix(".rs").unwrap_or(&name);
            let text = std::fs::read_to_string(entry.path()).unwrap();
            found.push((format!("{prefix}{module}"), text));
        }
    }
}

/// Every file under `src/`, sorted by module name.
fn sources() -> Vec<(String, String)> {
    let mut found = Vec::new();
    read_into(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        "",
        &mut found,
    );
    found.sort();
    found
}

/// The source of a module up to its unit tests.
///
/// The unit tests of a file are one `mod tests` at its end, and nothing
/// else in a file is compiled for tests only. Otherwise an item placed
/// after a `#[cfg(test)]` would not be read.
fn shipped<'a>(module: &str, source: &'a str) -> &'a str {
    let Some((shipped, tests)) = source.split_once("#[cfg(test)]") else {
        return source;
    };
    assert!(
        tests.starts_with("\nmod tests {\n"),
        "{module}: `#[cfg(test)]` on something other than `mod tests`"
    );
    let (_, after) = tests.split_once("\n}\n").unwrap();
    assert!(
        after.is_empty(),
        "{module}: code after the unit tests is not read by this test"
    );
    shipped
}

/// The lines of `source` that are code: no blank lines and no comments.
fn code(source: &str) -> impl Iterator<Item = &str> {
    source.lines().filter(|line| {
        let line = line.trim_start();
        !line.is_empty() && !line.starts_with("//")
    })
}

/// The identifier `text` starts with.
fn identifier(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    &text[..end]
}

/// `text` without the generic parameter list it starts with, if it has one.
fn without_generics(text: &str) -> &str {
    if !text.starts_with('<') {
        return text;
    }
    let mut depth = 0_usize;
    for (at, c) in text.char_indices() {
        match c {
            '<' => depth = depth.saturating_add(1),
            '>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return text[at..].trim_start_matches('>').trim_start();
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced generics: {text}");
}

/// The name of the function a line declares for every caller, if it does:
/// `pub fn`, with any of `const`, `async`, `unsafe` and `extern` between.
fn public_function(line: &str) -> Option<&str> {
    let mut rest = line.trim_start().strip_prefix("pub ")?;
    loop {
        if let Some(name) = rest.strip_prefix("fn ") {
            return Some(identifier(name));
        }
        let (word, after) = rest.split_once(' ')?;
        let qualifier = matches!(word, "const" | "async" | "unsafe" | "extern")
            || (word.starts_with('"') && word.ends_with('"'));
        if !qualifier {
            return None;
        }
        rest = after;
    }
}

/// An `impl` header: the trait, if it implements one, and the type.
struct Implementation {
    of: Option<String>,
    on: String,
}

/// Every `impl` in `source`, in order. A header that `rustfmt` broke over
/// several lines is read up to its opening brace.
fn implementations(source: &str) -> Vec<Implementation> {
    let mut found = Vec::new();
    let mut lines = code(source);
    while let Some(line) = lines.next() {
        let start = line.trim_start();
        if !(start.starts_with("impl<") || start.starts_with("impl ")) {
            continue;
        }
        let mut header = start.to_owned();
        while !header.contains('{') {
            header.push(' ');
            header.push_str(lines.next().unwrap().trim());
        }
        let header = header.split('{').next().unwrap();
        let header = header.split(" where ").next().unwrap();
        let header = without_generics(header.strip_prefix("impl").unwrap().trim_start());
        found.push(match header.rsplit_once(" for ") {
            Some((of, on)) => Implementation {
                of: Some(of.trim().to_owned()),
                on: identifier(on.trim()).to_owned(),
            },
            None => Implementation {
                of: None,
                on: identifier(header).to_owned(),
            },
        });
    }
    found
}

/// Every public function, as `module::Type::name` or `module::name`.
fn public_functions() -> Vec<String> {
    let mut found = Vec::new();
    for (module, source) in sources() {
        let source = shipped(&module, &source);
        let mut owner = String::new();
        let mut owners = implementations(source).into_iter();
        for line in code(source) {
            if !line.starts_with(' ') {
                if line.starts_with("impl<") || line.starts_with("impl ") {
                    owner = owners.next().unwrap().on;
                } else if let Some(name) = line.strip_prefix("pub trait ") {
                    owner = identifier(name).to_owned();
                } else if line != "}" && !line.starts_with(')') && !line.starts_with("where") {
                    owner.clear();
                }
            }
            if let Some(name) = public_function(line) {
                found.push(if owner.is_empty() || !line.starts_with(' ') {
                    format!("{module}::{name}")
                } else {
                    format!("{module}::{owner}::{name}")
                });
            }
        }
    }
    found.sort();
    found
}

/// The declaration of the struct or enum `name`: the module it is in, and
/// the source from the first line of its attributes and comments on.
fn declaration(name: &str) -> (String, String) {
    for (module, source) in sources() {
        let source = shipped(&module, &source);
        let lines: Vec<&str> = source.lines().collect();
        let at = lines.iter().position(|line| {
            ["struct ", "enum "].iter().any(|keyword| {
                line.split_once(keyword).is_some_and(|(before, after)| {
                    matches!(before, "" | "pub " | "pub(crate) ") && identifier(after) == name
                })
            })
        });
        if let Some(at) = at {
            let above = lines[..at]
                .iter()
                .rev()
                .take_while(|line| line.starts_with("#[") || line.starts_with("///"))
                .count();
            return (module, lines[at.saturating_sub(above)..].join("\n"));
        }
    }
    panic!("no type named {name}");
}

/// The fields of the struct `name`, each marked `pub` or `private`.
fn fields(name: &str) -> Vec<String> {
    let (_, declaration) = declaration(name);
    // The comments above a declaration hold braces of their own.
    let (_, body) = declaration.split_once(&format!("struct {name}")).unwrap();
    let (_, body) = body.split_once('{').unwrap();
    let (body, _) = body.split_once("\n}").unwrap();
    code(body)
        .map(|line| {
            let line = line.trim();
            let (visibility, rest) = match line.strip_prefix("pub ") {
                Some(rest) => ("pub", rest),
                None => ("private", line),
            };
            format!("{visibility} {}", rest.split(':').next().unwrap())
        })
        .collect()
}

/// What the type `name` derives, in the order written.
fn derives(name: &str) -> Vec<String> {
    let (_, declaration) = declaration(name);
    declaration
        .lines()
        .take_while(|line| line.starts_with("#[") || line.starts_with("///"))
        .filter_map(|line| line.strip_prefix("#[derive(")?.strip_suffix(")]"))
        .flat_map(|list| list.split(", "))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_sources_are_exactly_these_files_and_hold_nothing_this_test_cannot_read() {
    let sources = sources();
    let names: Vec<&str> = sources.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names, MODULES,
        "a file under src/ that this test does not list"
    );

    for (module, source) in &sources {
        let source = shipped(module, source);
        for line in code(source) {
            let start = line.trim_start();
            // A macro can write a public item or an `impl` that no line of
            // the source shows, and so can a file pulled in from elsewhere.
            for hidden in [
                "macro_rules!",
                "#[macro_export]",
                "include!(",
                "#[path",
                "extern crate",
            ] {
                assert!(!start.contains(hidden), "{module}: {line}");
            }
            // Modules are files, declared in `lib.rs` and private. A module
            // inside a file, or a public one, would open a second path to
            // whatever it holds.
            let declares_module = ["mod ", "pub mod ", "pub(crate) mod "]
                .iter()
                .any(|keyword| start.starts_with(keyword));
            if declares_module {
                let listed = line
                    .strip_prefix("mod ")
                    .and_then(|rest| rest.strip_suffix(';'))
                    .is_some_and(|name| module == "lib" && MODULES.contains(&name));
                assert!(listed, "{module}: {line}");
            }
            // A glob would export whatever a module makes public later.
            assert!(
                !(start.starts_with("pub use") && start.contains('*')),
                "{module}: {line}"
            );
            assert!(!start.contains("unsafe"), "{module}: {line}");
        }
    }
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
        "obligation::Orphan::budget",
        "obligation::Orphan::operation",
        "obligation::Orphan::outcome",
        "obligation::Orphan::tag",
        "obligation::Orphan::trace_id",
        "obligation::abandoned",
        "pipeline::Admitted::abandon",
        "pipeline::Admitted::answered",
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
        "pipeline::decide_watched",
        "ports::TokenFacts::new",
        "ports::TokenFacts::with_actor",
        "ports::TokenFacts::with_session_started_at",
        "verdict::Answered::operation",
        "verdict::Answered::record",
        "verdict::Answered::tag",
        "verdict::AuthorizedDispatch::audience",
        "verdict::AuthorizedDispatch::operation",
        "verdict::AuthorizedDispatch::payload",
        "verdict::AuthorizedDispatch::payload_digest",
        "verdict::AuthorizedDispatch::policy_version",
        "verdict::AuthorizedDispatch::registry_version",
        "verdict::Delivery::into_response",
        "verdict::Delivery::operation",
        "verdict::Delivery::settled",
        "verdict::Dispatched::answered",
        "verdict::Dispatched::no_answer",
        "verdict::Dispatched::not_sent",
        "verdict::Dispatched::operation",
        "verdict::Forward::audience",
        "verdict::Forward::dispatch",
        "verdict::Forward::operation",
        "verdict::Forward::payload_digest",
        "verdict::Forward::policy_version",
        "verdict::Forward::registry_version",
        "verdict::Forward::target",
        "verdict::Forward::watched",
        "verdict::Paused::refusal",
        "verdict::Paused::release",
        "verdict::Paused::take_debt",
        "verdict::Paused::ticket",
        "verdict::Refused::budget",
        "verdict::Refused::decider",
        "verdict::Refused::operation",
        "verdict::Refused::outcome",
        "verdict::Refused::refusal",
        "verdict::Refused::take_debt",
    ];
    assert_eq!(public_functions(), expected);
}

#[test]
fn the_trait_implementations_are_exactly_these() {
    // `impl From<…> for Forward` builds a forward as surely as a public
    // `new` does, and `Clone` or `Default` for a step copies a call or makes
    // one from nothing. Every implementation of a trait is listed, for
    // every type, so that a new one is a decision.
    let expected = [
        "call: fmt::Debug for PresentedToken",
        "freshness: From<&Target> for Operation",
        "obligation: fmt::Debug for Debt",
        "obligation: Drop for Debt",
        "obligation: fmt::Debug for Duty",
        "obligation: Drop for Duty",
        "pipeline: fmt::Debug for Ruling",
        "pipeline: fmt::Debug for Cleared",
        "ports: fmt::Debug for Allowed",
        "ports: fmt::Debug for EngineAnswer",
        "ports: fmt::Debug for EngineReply",
        "ports: fmt::Debug for ResponseAnswer",
        "ports: fmt::Debug for ResponseReply",
        "verdict: fmt::Debug for AuthorizedDispatch",
        "verdict: fmt::Debug for Forward",
        "verdict: fmt::Debug for Delivery",
        "verdict: fmt::Debug for Completion",
        "verdict: fmt::Debug for Verdict",
    ];
    let mut found = Vec::new();
    for (module, source) in sources() {
        for implementation in implementations(shipped(&module, &source)) {
            if let Some(of) = implementation.of {
                found.push(format!("{module}: {of} for {}", implementation.on));
            }
        }
    }
    assert_eq!(found, expected);
}

#[test]
fn the_crate_exports_exactly_these_names() {
    let expected = [
        "AdmissionAnswer",
        "Admitted",
        "Allowed",
        "Answered",
        "Authenticated",
        "AuthorizedDispatch",
        "Budget",
        "Call",
        "CallTag",
        "Caller",
        "Cleared",
        "Completion",
        "Decider",
        "Delivery",
        "Dispatched",
        "EchoedTag",
        "EngineAnswer",
        "EngineReply",
        "Forward",
        "Freshness",
        "Orphan",
        "OrphanSink",
        "Paused",
        "Pending",
        "Port",
        "PortFailure",
        "Ports",
        "PresentedToken",
        "Refused",
        "Reservation",
        "Reserved",
        "ResponseAnswer",
        "ResponseReply",
        "RevocationView",
        "RouteRules",
        "Ruling",
        "Target",
        "TargetKind",
        "TokenAnswer",
        "TokenChecked",
        "TokenFacts",
        "Verdict",
        "Verified",
        "abandoned",
        "authenticate",
        "decide",
        "decide_watched",
    ];
    let sources = sources();
    let (_, lib) = sources.iter().find(|(name, _)| name == "lib").unwrap();
    let mut found = Vec::new();
    let mut exports = shipped("lib", lib).split("pub use ").skip(1);
    for export in &mut exports {
        let (export, _) = export.split_once(';').unwrap();
        let (_, names) = export.split_once("::").unwrap();
        found.extend(
            names
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
        );
    }
    found.sort();
    assert_eq!(found, expected);

    // A `pub use` inside a module exports nothing by itself: every module is
    // private, so a name leaves the crate only through the list above.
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
        ("AuthorizedDispatch", 6),
        ("InFlight", 6),
        ("Ended", 6),
        ("Dispatched", 1),
        ("Answered", 1),
        ("Delivery", 3),
        ("Refused", 6),
        ("Paused", 4),
        ("Debtor", 3),
        ("Owed", 2),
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
fn the_types_that_carry_a_guarantee_derive_exactly_this() {
    // A step, a forward, a result or a debt that could be cloned would let
    // one call be continued, ended or paid twice, and one with a default
    // could be made from nothing. A tag is a number and may be copied.
    let expected: [(&str, &[&str]); 24] = [
        (
            "CallTag",
            &["Debug", "Clone", "Copy", "PartialEq", "Eq", "Hash"],
        ),
        ("Authenticated", &["Debug"]),
        ("TokenChecked", &["Debug"]),
        ("Verified", &["Debug"]),
        ("Reserved", &["Debug"]),
        ("Admitted", &["Debug"]),
        ("Ruling", &[]),
        ("Cleared", &[]),
        ("Forward", &[]),
        ("AuthorizedDispatch", &[]),
        ("InFlight", &["Debug"]),
        ("Ended", &[]),
        ("Dispatched", &["Debug"]),
        ("Answered", &["Debug"]),
        ("Delivery", &[]),
        ("Refused", &["Debug"]),
        ("Paused", &["Debug"]),
        ("Debtor", &[]),
        ("Owed", &[]),
        ("Debt", &[]),
        ("Duty", &[]),
        ("Handoff", &[]),
        ("Orphan", &["Debug", "PartialEq", "Eq"]),
        ("Watch", &[]),
    ];
    for (name, expected) in expected {
        assert_eq!(derives(name), expected, "{name}");
    }
}

#[test]
fn the_reader_reads_what_it_claims_to() {
    // The lists above are only as good as the scanner. These are the shapes
    // it has to see through.
    assert_eq!(public_function("    pub fn plain(self) {"), Some("plain"));
    assert_eq!(
        public_function("pub const fn fixed() -> u8 {"),
        Some("fixed")
    );
    assert_eq!(
        public_function("    pub const unsafe fn raw<T>() {"),
        Some("raw")
    );
    assert_eq!(
        public_function("    pub async fn waits(&self) {"),
        Some("waits")
    );
    assert_eq!(
        public_function("pub unsafe extern \"C\" fn exported() {"),
        Some("exported")
    );
    assert_eq!(public_function("    pub(crate) fn inside() {"), None);
    assert_eq!(public_function("    fn private() {"), None);
    assert_eq!(public_function("pub struct Thing {"), None);

    let source = "\
impl<P> Forward<P> {
}
impl<P> From<(Allowed<P>, TraceId)> for Forward<P> {
}
impl<'c, P: Send> Clone for Cleared<'c, P>
where
    P: Clone,
{
}
    impl Default for Duty {
    }
impl<T: Into<Forward<()>>> Trait<T> for Wrapper<T> {
}
";
    let read: Vec<(Option<String>, String)> = implementations(source)
        .into_iter()
        .map(|implementation| (implementation.of, implementation.on))
        .collect();
    let trait_of = |name: &str| Some(name.to_owned());
    assert_eq!(
        read,
        [
            (None, "Forward".to_owned()),
            (
                trait_of("From<(Allowed<P>, TraceId)>"),
                "Forward".to_owned()
            ),
            (trait_of("Clone"), "Cleared".to_owned()),
            (trait_of("Default"), "Duty".to_owned()),
            (trait_of("Trait<T>"), "Wrapper".to_owned()),
        ]
    );
}
