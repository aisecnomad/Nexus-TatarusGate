//! Policy text that reads differently from what it is.
//!
//! A reviewer reads a platform-floor forbid and sees `resource.name ==
//! "issue_refund"`. If the text holds a character that the reviewer cannot
//! see, or one that looks like a letter of another script, the forbid never
//! matches the tool and any team permit for refunds wins. The loader must
//! refuse such a bundle, not load it with a warning (Trojan Source,
//! CVE-2021-42574).

// See the note in `permit_binding.rs`.
#![cfg(test)]

mod common;

use common::{PERMIT_REFUNDS, expect_deny, input, schema, source, store};
use tatarus_policy::{BundleOwner, PlatformFloor, Severity, evaluate, lint};

/// The honest rule: no refunds, whatever a team permits.
const NO_REFUNDS: &str = r#"
    @id("no-refunds")
    forbid (principal, action, resource) when { resource.name == "issue_refund" };
"#;

/// The characters of the review of the kernel, and others of the same kinds:
/// invisible, a control, a bidirectional override, and a look-alike letter.
const HIDDEN: [(&str, char); 14] = [
    ("zero-width space", '\u{200b}'),
    ("word joiner", '\u{2060}'),
    ("right-to-left override", '\u{202e}'),
    ("left-to-right isolate", '\u{2066}'),
    ("Cyrillic small i", '\u{0456}'),
    ("no-break space", '\u{00a0}'),
    ("byte order mark", '\u{feff}'),
    ("soft hyphen", '\u{00ad}'),
    ("line separator", '\u{2028}'),
    ("NUL", '\u{0000}'),
    ("ESC", '\u{001b}'),
    ("DEL", '\u{007f}'),
    ("next line", '\u{0085}'),
    ("accented letter", '\u{00e9}'),
];

fn errors(text: &str) -> usize {
    lint(&BundleOwner::Platform, &source(&schema(), text, 1))
        .iter()
        .filter(|finding| finding.severity() == Severity::Error)
        .count()
}

#[test]
fn the_honest_forbid_stops_a_refund_that_a_team_permits() {
    // The baseline: without it the tests below would pass for a rule that
    // never stopped anything.
    let store = store(NO_REFUNDS, &[("finance", PERMIT_REFUNDS)]);
    let denial = expect_deny(evaluate(&store, &input()));
    assert_eq!(
        denial.deciding_rule().map(ToString::to_string).as_deref(),
        Some("platform::no-refunds")
    );
    assert_eq!(errors(NO_REFUNDS), 0);
}

#[test]
fn a_character_that_hides_in_the_name_of_the_tool_is_refused() {
    for (label, hidden) in HIDDEN {
        // Inserted into the string, and in place of its first letter.
        for text in [
            NO_REFUNDS.replace("issue_refund", &format!("issue{hidden}_refund")),
            NO_REFUNDS.replace("issue_refund", &format!("{hidden}ssue_refund")),
        ] {
            let schema = schema();
            let source = source(&schema, &text, 1);
            assert!(
                PlatformFloor::load(&source).is_err(),
                "{label}: the floor loads"
            );
            assert!(errors(&text) > 0, "{label}: lint finds no error");
        }
    }
}

#[test]
fn a_character_that_hides_in_a_comment_or_an_annotation_is_refused() {
    for (label, hidden) in HIDDEN {
        for text in [
            format!("// no refunds{hidden}\n{NO_REFUNDS}"),
            NO_REFUNDS.replace("no-refunds", &format!("no{hidden}-refunds")),
            NO_REFUNDS.replace("forbid (", &format!("forbid{hidden} (")),
        ] {
            let schema = schema();
            assert!(
                PlatformFloor::load(&source(&schema, &text, 1)).is_err(),
                "{label}: loads in {text:?}"
            );
        }
    }
}

#[test]
fn a_team_bundle_is_held_to_the_same_rule() {
    use tatarus_policy::TeamPolicy;
    let schema = schema();
    for (label, hidden) in HIDDEN {
        let text = PERMIT_REFUNDS.replace("issue_refund", &format!("issue{hidden}_refund"));
        assert!(
            TeamPolicy::load(common::namespace("finance"), &source(&schema, &text, 2)).is_err(),
            "{label}"
        );
    }
}

#[test]
fn tab_newline_and_carriage_return_with_newline_are_text() {
    for text in [
        NO_REFUNDS.replace("    ", "\t"),
        NO_REFUNDS.replace('\n', "\r\n"),
        NO_REFUNDS.replace(' ', "  "),
    ] {
        assert_eq!(errors(&text), 0, "{text:?}");
        let schema = schema();
        assert!(PlatformFloor::load(&source(&schema, &text, 1)).is_ok());
    }
    // A carriage return that does not end a line moves the cursor back on a
    // terminal, so what is printed is not what is there.
    let lone = NO_REFUNDS.replace("when {", "when\r{");
    assert!(errors(&lone) > 0);
}

#[test]
fn another_character_is_written_as_a_visible_escape() {
    // `\u{e9}` is a letter of the same script as the rest: it reads as what
    // it is in the text, and Cedar has nothing to warn about.
    let text = NO_REFUNDS.replace("issue_refund", r"caf\u{e9}_refund");
    assert_eq!(errors(&text), 0);
    let schema = schema();
    assert!(PlatformFloor::load(&source(&schema, &text, 1)).is_ok());
}

#[test]
fn an_escape_that_cedar_warns_about_is_refused_as_well() {
    // Written as escapes, so the text is plain ASCII. The string that results
    // has a bidirectional control, or mixes Latin and Cyrillic letters, and
    // Cedar only warns about it. A warning does not stop a bundle from
    // loading, so these are refused by kind.
    for escaped in [
        r"issue\u{202e}_refund",
        r"\u{456}ssue_refund",
        r"issue_refund\u{2067}",
    ] {
        let text = NO_REFUNDS.replace("issue_refund", escaped);
        let schema = schema();
        assert!(
            PlatformFloor::load(&source(&schema, &text, 1)).is_err(),
            "{escaped}: the floor loads"
        );
        assert!(errors(&text) > 0, "{escaped}: lint finds no error");
    }
}
