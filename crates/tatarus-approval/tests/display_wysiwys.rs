//! "What you see is what you sign" for the signing page and the notice (EM-03a, ledger T-020).
//!
//! `H` covers the tool, the target and every argument byte. These tests hold the display
//! model to the rule that follows: a signed value is shown in full and in one unambiguous
//! spelling, or no display model is built and the request cannot be registered or signed.
#![cfg(test)]

mod common;

use proptest::prelude::*;
// `DisplayRefusal`, `MAX_DISPLAY_TOTAL_CHARS` and `ensure_displayable` are new with EM-03a
// and are reached through the `display` module: `lib.rs` is unchanged.
use tatarus_approval::display::{DisplayRefusal, MAX_DISPLAY_TOTAL_CHARS, ensure_displayable};
use tatarus_approval::{
    ApprovalError, ArgumentMetadata, CodeMode, DisplayInput, ExclusionContext,
    MAX_DISPLAY_ARGUMENTS, MAX_DISPLAY_FIELD_CHARS, PreviewBanner, PreviewBinding, Ticket,
    TicketSpec, render_views, sanitize_display_text,
};
use tatarus_canon::{Limits, Object, Value, parse, to_canonical_string};
use tatarus_core::{ActionClass, ActionClasses, DataZone, Effect, ResourceUri};
use tatarus_crypto::sha256;

use crate::common::{TestWorld, self_hold};

/// A compare-mode, self-approved spec whose arguments are `arguments`.
fn spec_with(world: &TestWorld, arguments: Value) -> TicketSpec {
    let mut spec = world.default_spec(vec![self_hold("personal::confirm", CodeMode::Compare)]);
    spec.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    spec.effect = Effect::Additive;
    spec.subject.arguments = arguments;
    spec.subject.preview = PreviewBinding::NotRequired;
    spec
}

fn register(world: &TestWorld, arguments: Value) -> Result<Ticket, ApprovalError> {
    Ticket::register(
        spec_with(world, arguments),
        &world.registry,
        &ExclusionContext::default(),
    )
}

fn object(members: &[(&str, Value)]) -> Value {
    let mut out = Object::new();
    for (name, value) in members {
        out.insert(*name, value.clone()).unwrap();
    }
    Value::Object(out)
}

fn json(text: &str) -> Value {
    parse(text.as_bytes(), &Limits::DEFAULT).unwrap()
}

/// The value a displayed argument denotes: the display is JSON, so it is parsed.
fn shown_value(display: &str) -> Value {
    parse(display.as_bytes(), &Limits::DEFAULT).unwrap()
}

/// The text a displayed label (a name, a record name, a summary) denotes. A label is
/// shown as the inside of a JSON string, with quotation marks left as they are.
fn shown_label(display: &str) -> String {
    let quoted = format!("\"{}\"", display.replace('"', "\\\""));
    let read = parse(quoted.as_bytes(), &Limits::DEFAULT).unwrap();
    let Value::String(text) = read else {
        panic!("a label must read back as a string, got {read:?}");
    };
    text
}

/// Whether a browser would show every character of `text` as written: nothing invisible,
/// nothing that reorders or breaks the line, and no run of spaces it could collapse.
fn every_character_is_visible(text: &str) -> bool {
    let no_hidden = text.chars().all(|c| {
        !(c.is_control()
            || (c.is_whitespace() && c != ' ')
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{FEFF}'
                    | '\u{E0000}'..='\u{E0FFF}'
            ))
    });
    no_hidden && !text.contains("  ")
}

#[test]
fn a_value_of_513_characters_is_shown_in_full() {
    // One character past the old 512-character cut (`MAX_DISPLAY_FIELD_CHARS` before EM-03a).
    let world = TestWorld::new();
    let memo = "a".repeat(513);
    let arguments = object(&[("memo", Value::from(memo.as_str()))]);
    let ticket = register(&world, arguments).unwrap();
    let (page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();

    let row = &page.arguments[0];
    assert_eq!(row.name.as_str(), "memo");
    assert_eq!(row.canonical_value.as_str(), format!("\"{memo}\""));
    assert_eq!(
        shown_value(row.canonical_value.as_str()),
        Value::from(memo.as_str())
    );
    assert!(!row.canonical_value.truncated());
    assert_eq!(page.total_truncated_fields, 0);

    assert_eq!(notice.key_arguments[0].as_str(), format!("memo=\"{memo}\""));
    assert!(!notice.key_arguments[0].truncated());
    assert_eq!(notice.total_truncated_fields, 0);
}

#[test]
fn a_multi_kilobyte_value_is_shown_in_full_and_reads_back_exactly() {
    let world = TestWorld::new();
    // An ordinary long e-mail body: paragraphs, quotation marks, a path, accents, an emoji.
    let paragraph = "Dear Zoë,\n\nPlease find the \"Q3 forecast\" under C:\\finance\\q3 — \
                     naïve totals are ¥1,250,000 and €9.80 per unit. Thanks 🙂\n";
    let mut body = String::new();
    while body.chars().count() < 6_000 {
        body.push_str(paragraph);
    }
    body.push_str("Final line: wire to acct_991 only.");
    let arguments = object(&[
        ("body", Value::from(body.as_str())),
        ("to", Value::from("zoe@example.com")),
    ]);
    let ticket = register(&world, arguments.clone()).unwrap();
    let (page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();

    let row = page
        .arguments
        .iter()
        .find(|a| a.name.as_str() == "body")
        .unwrap();
    assert_eq!(
        shown_value(row.canonical_value.as_str()),
        Value::from(body.as_str())
    );
    assert!(
        row.canonical_value
            .as_str()
            .ends_with("Final line: wire to acct_991 only.\"")
    );
    assert!(every_character_is_visible(row.canonical_value.as_str()));

    // The whole page reads back as the signed arguments, member for member.
    let mut shown = Object::new();
    for row in &page.arguments {
        shown
            .insert(
                shown_label(row.name.as_str()),
                shown_value(row.canonical_value.as_str()),
            )
            .unwrap();
    }
    assert_eq!(Value::Object(shown), arguments);

    // The notice carries the same text, not a shortened one.
    let line = notice
        .key_arguments
        .iter()
        .find(|l| l.as_str().starts_with("body="))
        .unwrap();
    assert_eq!(
        line.as_str(),
        format!("body={}", row.canonical_value.as_str())
    );
}

#[test]
fn nested_long_values_are_shown_in_full() {
    let world = TestWorld::new();
    let inner_a = "x".repeat(600);
    let inner_b = "y".repeat(700);
    let arguments = json(&format!(
        r#"{{"payload":{{"rows":["{inner_a}",{{"note":"{inner_b}","n":[1,2,{{"deep":"{inner_a}"}}]}}]}}}}"#
    ));
    let ticket = register(&world, arguments.clone()).unwrap();
    let (page, _notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();

    let row = &page.arguments[0];
    assert_eq!(row.name.as_str(), "payload");
    let payload = arguments.get("payload").unwrap();
    assert_eq!(row.canonical_value.as_str(), to_canonical_string(payload));
    assert_eq!(&shown_value(row.canonical_value.as_str()), payload);
    assert!(!row.canonical_value.truncated());
}

#[test]
fn a_value_too_large_to_show_cannot_be_registered() {
    let world = TestWorld::new();
    let huge = "x".repeat(100_000);
    let refused = register(&world, object(&[("body", Value::from(huge.as_str()))]));
    assert!(
        matches!(refused, Err(ApprovalError::Invalid(_))),
        "a request that cannot be shown in full must not become a ticket: {refused:?}"
    );

    // The same holds for a long value nested inside an argument.
    let nested = json(&format!(
        r#"{{"payload":{{"rows":[1,{{"note":"{huge}"}}]}}}}"#
    ));
    assert!(matches!(
        register(&world, nested),
        Err(ApprovalError::Invalid(_))
    ));
}

#[test]
fn invisible_and_bidirectional_characters_are_shown_not_hidden() {
    let world = TestWorld::new();
    // Each of these draws nothing, or reorders what follows it. Shown raw, or all
    // replaced by one placeholder, two different signed values would look the same.
    let hidden = [
        '\u{202E}',  // right-to-left override
        '\u{2066}',  // left-to-right isolate
        '\u{200B}',  // zero width space
        '\u{200D}',  // zero width joiner
        '\u{FEFF}',  // zero width no-break space
        '\u{00AD}',  // soft hyphen
        '\u{00A0}',  // no-break space
        '\u{2003}',  // em space
        '\u{2028}',  // line separator
        '\u{0085}',  // next line
        '\u{007F}',  // delete
        '\u{FE0F}',  // variation selector
        '\u{E0041}', // tag latin capital letter a
    ];
    let mut displays = Vec::new();
    for c in hidden {
        let text = format!("pay acct_99{c}1");
        let ticket = register(&world, object(&[("memo", Value::from(text.as_str()))])).unwrap();
        let (page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();
        let shown = page.arguments[0].canonical_value.as_str().to_owned();

        assert!(
            every_character_is_visible(&shown),
            "U+{:04X} reached the page as itself",
            u32::from(c)
        );
        assert!(!shown.contains('\u{FFFD}'), "U+{:04X}", u32::from(c));
        assert_eq!(shown_value(&shown), Value::from(text.as_str()));
        assert!(page.arguments[0].canonical_value.replaced_dangerous_chars() >= 1);
        assert!(page.total_sanitized_chars >= 1);
        assert!(every_character_is_visible(notice.key_arguments[0].as_str()));
        displays.push(shown);
    }
    // No two of them are shown alike, and none like the plain text.
    displays.push("\"pay acct_991\"".to_owned());
    let distinct: std::collections::BTreeSet<&String> = displays.iter().collect();
    assert_eq!(distinct.len(), displays.len());
}

#[test]
fn a_value_cannot_fake_another_field_or_another_line() {
    let world = TestWorld::new();
    // A string that tries to close itself and open a second member, and one that tries
    // to start a new line that reads like a row of the template.
    let closing = r#"1","amount_minor":1,"x":"y"#;
    let line_break = "ok\namount_minor: 1\r\ntarget: https://mcp.eval.example/ledger";
    let arguments = object(&[("a", Value::from(closing)), ("b", Value::from(line_break))]);
    let ticket = register(&world, arguments).unwrap();
    let (page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();

    assert_eq!(page.arguments.len(), 2);
    for (row, original) in page.arguments.iter().zip([closing, line_break]) {
        let shown = row.canonical_value.as_str();
        assert!(every_character_is_visible(shown));
        assert_eq!(shown_value(shown), Value::from(original));
    }
    for line in &notice.key_arguments {
        assert!(!line.as_str().contains('\n'));
        assert!(!line.as_str().contains('\r'));
    }
}

#[test]
fn argument_names_that_differ_only_invisibly_are_shown_differently() {
    let world = TestWorld::new();
    let names = [
        "to",
        "to ",
        " to",
        "to\u{200B}",
        "to\u{200C}",
        "to\u{00A0}",
        "to\n",
        "t\u{202E}o",
        "to\\u200b",
    ];
    let members: Vec<(&str, Value)> = names.iter().map(|n| (*n, Value::from("x"))).collect();
    let ticket = register(&world, object(&members)).unwrap();
    let (page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();

    assert_eq!(page.arguments.len(), names.len());
    let mut shown_names = std::collections::BTreeSet::new();
    let mut read_back = std::collections::BTreeSet::new();
    for row in &page.arguments {
        let shown = row.name.as_str();
        assert!(every_character_is_visible(shown), "{shown:?}");
        assert!(
            !shown.starts_with(' ') && !shown.ends_with(' '),
            "{shown:?}"
        );
        assert!(!shown.contains('\u{FFFD}'));
        shown_names.insert(shown.to_owned());
        read_back.insert(shown_label(shown));
    }
    assert_eq!(shown_names.len(), names.len());
    assert_eq!(
        read_back,
        names
            .iter()
            .map(|n| (*n).to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    );
    for line in &notice.key_arguments {
        assert!(every_character_is_visible(line.as_str()));
    }
}

#[test]
fn a_long_target_is_shown_in_full() {
    let world = TestWorld::new();
    // `ResourceUri` admits up to 2,048 characters, and `H` covers all of them.
    let mut uri = String::from("https://mcp.eval.example");
    while uri.len() < 1_900 {
        uri.push_str("/segment-0123456789");
    }
    uri.push_str("/the-real-ledger");
    let mut spec = spec_with(&world, json(r#"{"n":1}"#));
    spec.subject.target = ResourceUri::parse(&uri).unwrap();
    let ticket = Ticket::register(spec, &world.registry, &ExclusionContext::default()).unwrap();
    let (page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();
    assert_eq!(page.target.as_str(), uri);
    assert_eq!(notice.target.as_str(), uri);
    assert!(!page.target.truncated());
}

#[test]
fn a_long_preview_summary_and_long_record_names_are_shown_in_full() {
    let world = TestWorld::new();
    let summary = format!("{}\nlast row: acct_991 -> acct_666", "row\n".repeat(300));
    let mut spec = spec_with(&world, json(r#"{"account":"acct_991"}"#));
    spec.subject.preview = PreviewBinding::Digest {
        digest: sha256(summary.as_bytes()),
        enforced_at_commit: true,
    };
    let ticket = Ticket::register(spec, &world.registry, &ExclusionContext::default()).unwrap();
    let record_name = format!("{} (closed 2019)", "Operating Account ".repeat(40));
    let source_label = format!("mcp:{}", "crm-".repeat(150));
    let input = DisplayInput {
        argument_metadata: vec![ArgumentMetadata {
            name: "account".to_owned(),
            referenced_record_name: Some(record_name.clone()),
            source_label: source_label.clone(),
            zones: vec![DataZone::Zone2],
            pasted_or_unattested: false,
        }],
        preview_summary: Some(summary.clone()),
        ..DisplayInput::default()
    };
    let (page, _notice) = render_views(&ticket, &input, None).unwrap();

    let PreviewBanner::EnforcedAtCommit { summary: shown, .. } = &page.preview else {
        panic!("unexpected preview banner: {:?}", page.preview);
    };
    assert!(!shown.truncated());
    assert!(every_character_is_visible(shown.as_str()));
    assert_eq!(shown_label(shown.as_str()), summary);

    let row = &page.arguments[0];
    let shown_record = row.referenced_record_name.as_ref().unwrap();
    assert_eq!(shown_label(shown_record.as_str()), record_name);
    assert!(shown_record.as_str().ends_with("(closed 2019)"));
    assert_eq!(shown_label(row.source_label.as_str()), source_label);
    assert_eq!(page.total_truncated_fields, 0);
}

#[test]
fn two_provenance_entries_for_one_argument_are_refused() {
    // The first entry used to win and the second was dropped, so a warning carried by
    // the second ("pasted", zone 3) never reached the page.
    let world = TestWorld::new();
    let ticket = register(&world, json(r#"{"memo":"hello"}"#)).unwrap();
    let entry = |zone: DataZone, pasted: bool| ArgumentMetadata {
        name: "memo".to_owned(),
        referenced_record_name: None,
        source_label: "user_prompt".to_owned(),
        zones: vec![zone],
        pasted_or_unattested: pasted,
    };
    let input = DisplayInput {
        argument_metadata: vec![entry(DataZone::Zone1, false), entry(DataZone::Zone3, true)],
        ..DisplayInput::default()
    };
    assert_eq!(
        render_views(&ticket, &input, None),
        Err(ApprovalError::Invalid(
            DisplayRefusal::DuplicateArgumentMetadata.message()
        ))
    );

    // One entry is shown; an entry that names no argument of the request shows nothing.
    let single = DisplayInput {
        argument_metadata: vec![entry(DataZone::Zone3, true), {
            let mut other = entry(DataZone::Zone1, false);
            other.name = "memo ".to_owned();
            other
        }],
        ..DisplayInput::default()
    };
    let (page, _notice) = render_views(&ticket, &single, None).unwrap();
    assert_eq!(page.arguments[0].zones, vec![DataZone::Zone3]);
    assert!(page.arguments[0].pasted_or_unattested);
}

/// The length of `texts` together, in characters.
fn chars_of<'a>(texts: impl IntoIterator<Item = &'a str>) -> usize {
    texts.into_iter().map(|text| text.chars().count()).sum()
}

/// What the backend, the tool and the target of `spec` take of the page.
fn fixed_chars(spec: &TicketSpec) -> usize {
    chars_of([
        spec.subject.backend.as_str(),
        spec.subject.tool.as_str(),
        spec.subject.target.as_str(),
    ])
}

/// The length of every signed text field of `page`, as written.
fn signed_chars(page: &tatarus_approval::SigningPageView) -> usize {
    let fixed = [
        page.backend.as_str(),
        page.tool.as_str(),
        page.target.as_str(),
    ];
    let rows = page
        .arguments
        .iter()
        .flat_map(|row| [row.name.as_str(), row.canonical_value.as_str()]);
    chars_of(fixed.into_iter().chain(rows))
}

#[test]
fn the_field_bound_is_exact_and_over_it_the_refusal_is_typed() {
    let world = TestWorld::new();

    // A value written in exactly `MAX_DISPLAY_FIELD_CHARS` characters, quotation marks
    // included, is shown whole.
    let at_bound = "v".repeat(MAX_DISPLAY_FIELD_CHARS - 2);
    let ticket = register(&world, object(&[("body", Value::from(at_bound.as_str()))])).unwrap();
    let (page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();
    let shown = page.arguments[0].canonical_value.as_str();
    assert_eq!(shown.chars().count(), MAX_DISPLAY_FIELD_CHARS);
    assert_eq!(shown, format!("\"{at_bound}\""));
    assert_eq!(notice.key_arguments[0].as_str(), format!("body={shown}"));

    // One character more and there is no ticket. The refusal is typed, and reaches the
    // caller of `Ticket::register` as `Invalid` with that refusal's own message.
    let over = object(&[("body", Value::from("v".repeat(MAX_DISPLAY_FIELD_CHARS - 1)))]);
    let spec = spec_with(&world, over);
    assert_eq!(
        ensure_displayable(&spec.subject),
        Err(DisplayRefusal::FieldTooLong)
    );
    assert_eq!(
        Ticket::register(spec, &world.registry, &ExclusionContext::default()),
        Err(ApprovalError::Invalid(
            DisplayRefusal::FieldTooLong.message()
        ))
    );

    // The bound counts what is written. A value of far fewer characters is over it when
    // they are invisible, because each is written as a six-character escape: 1,365 of
    // them and the two quotation marks fill the field, and 1,366 do not fit.
    let fills_the_field = MAX_DISPLAY_FIELD_CHARS / 6;
    assert_eq!(fills_the_field * 6 + 2, MAX_DISPLAY_FIELD_CHARS);
    let invisible = "\u{200B}".repeat(fills_the_field);
    let spec = spec_with(&world, object(&[("body", Value::from(invisible.as_str()))]));
    assert_eq!(ensure_displayable(&spec.subject), Ok(()));
    let invisible = "\u{200B}".repeat(fills_the_field + 1);
    let spec = spec_with(&world, object(&[("body", Value::from(invisible.as_str()))]));
    assert_eq!(
        ensure_displayable(&spec.subject),
        Err(DisplayRefusal::FieldTooLong)
    );

    // An argument name is a field like any other.
    let name_at_bound = "n".repeat(MAX_DISPLAY_FIELD_CHARS);
    let spec = spec_with(&world, object(&[(name_at_bound.as_str(), json("1"))]));
    assert_eq!(ensure_displayable(&spec.subject), Ok(()));
    let name_over = "n".repeat(MAX_DISPLAY_FIELD_CHARS + 1);
    let spec = spec_with(&world, object(&[(name_over.as_str(), json("1"))]));
    assert_eq!(
        ensure_displayable(&spec.subject),
        Err(DisplayRefusal::FieldTooLong)
    );
}

#[test]
fn the_page_bound_is_exact_and_over_it_the_refusal_is_typed() {
    let world = TestWorld::new();
    let fixed = fixed_chars(&spec_with(&world, json("{}")));

    // Three values of full length, and a fourth that takes exactly what is left.
    let full = Value::from("v".repeat(MAX_DISPLAY_FIELD_CHARS - 2));
    let names = ["a", "b", "c", "d"];
    let left = MAX_DISPLAY_TOTAL_CHARS - fixed - names.len() - 3 * MAX_DISPLAY_FIELD_CHARS;
    assert!(left < MAX_DISPLAY_FIELD_CHARS);
    let page_with_last = |written: usize| {
        object(&[
            ("a", full.clone()),
            ("b", full.clone()),
            ("c", full.clone()),
            ("d", Value::from("w".repeat(written - 2))),
        ])
    };

    // Exactly at the bound the request registers, and what registers has a page: the
    // source label each argument gets at render time does not count against it.
    let ticket = register(&world, page_with_last(left)).unwrap();
    let (page, _notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();
    assert_eq!(signed_chars(&page), MAX_DISPLAY_TOTAL_CHARS);
    assert_eq!(page.arguments.len(), 4);
    assert!(
        page.arguments
            .iter()
            .all(|row| row.source_label.as_str() == "unattributed")
    );

    // One character more, in a value that is itself well under the field bound.
    let spec = spec_with(&world, page_with_last(left + 1));
    assert_eq!(
        ensure_displayable(&spec.subject),
        Err(DisplayRefusal::PageTooLong)
    );
    assert_eq!(
        Ticket::register(spec, &world.registry, &ExclusionContext::default()),
        Err(ApprovalError::Invalid(
            DisplayRefusal::PageTooLong.message()
        ))
    );
}

#[test]
fn annotations_that_do_not_fit_refuse_the_page_and_are_never_cut() {
    let world = TestWorld::new();
    let summary_at_bound = "s".repeat(MAX_DISPLAY_FIELD_CHARS);
    let summary_over = "s".repeat(MAX_DISPLAY_FIELD_CHARS + 1);
    let ticket_with_preview = |summary: &str| {
        let mut spec = spec_with(&world, json(r#"{"a":1,"b":2,"c":3,"d":4}"#));
        spec.subject.preview = PreviewBinding::Digest {
            digest: sha256(summary.as_bytes()),
            enforced_at_commit: false,
        };
        Ticket::register(spec, &world.registry, &ExclusionContext::default()).unwrap()
    };
    let metadata = |name: &str, record: String, source: String| ArgumentMetadata {
        name: name.to_owned(),
        referenced_record_name: Some(record),
        source_label: source,
        zones: vec![DataZone::Zone1],
        pasted_or_unattested: false,
    };

    // A preview summary at the field bound is shown whole; one character over it, the
    // page is refused.
    let ticket = ticket_with_preview(&summary_at_bound);
    let input = DisplayInput {
        preview_summary: Some(summary_at_bound.clone()),
        ..DisplayInput::default()
    };
    let (page, _notice) = render_views(&ticket, &input, None).unwrap();
    let PreviewBanner::UnenforcedAfterDispatchWarning { summary, .. } = &page.preview else {
        panic!("unexpected preview banner: {:?}", page.preview);
    };
    assert_eq!(summary.as_str(), summary_at_bound);
    let over = DisplayInput {
        preview_summary: Some(summary_over.clone()),
        ..DisplayInput::default()
    };
    assert_eq!(
        render_views(&ticket_with_preview(&summary_over), &over, None),
        Err(ApprovalError::Invalid(
            DisplayRefusal::FieldTooLong.message()
        ))
    );

    // A record name and a source label over the field bound: the same.
    let long = "r".repeat(MAX_DISPLAY_FIELD_CHARS + 1);
    for (record, source) in [
        (long.clone(), "crm".to_owned()),
        ("Operating Account".to_owned(), long.clone()),
    ] {
        let input = DisplayInput {
            argument_metadata: vec![metadata("a", record, source)],
            preview_summary: Some(summary_at_bound.clone()),
            ..DisplayInput::default()
        };
        assert_eq!(
            render_views(&ticket, &input, None),
            Err(ApprovalError::Invalid(
                DisplayRefusal::FieldTooLong.message()
            ))
        );
    }

    // Annotations each within the field bound, together exactly at the page bound, are
    // all shown. The summary and two record names are of full length. The third record
    // name leaves room for the three source labels and for the label of the argument
    // that has no metadata.
    assert_eq!(MAX_DISPLAY_TOTAL_CHARS, 4 * MAX_DISPLAY_FIELD_CHARS);
    let full = "r".repeat(MAX_DISPLAY_FIELD_CHARS);
    let room = 3 * "crm".len() + "unattributed".len();
    let shorter = "r".repeat(MAX_DISPLAY_FIELD_CHARS - room);
    let fits = DisplayInput {
        argument_metadata: vec![
            metadata("a", full.clone(), "crm".to_owned()),
            metadata("b", full.clone(), "crm".to_owned()),
            metadata("c", shorter.clone(), "crm".to_owned()),
        ],
        preview_summary: Some(summary_at_bound.clone()),
        ..DisplayInput::default()
    };
    let (page, _notice) = render_views(&ticket, &fits, None).unwrap();
    assert_eq!(
        page.arguments[2]
            .referenced_record_name
            .as_ref()
            .unwrap()
            .as_str(),
        shorter
    );
    assert_eq!(page.arguments[3].source_label.as_str(), "unattributed");

    // One character more among them and the page is refused, with its own typed reason.
    let over = DisplayInput {
        argument_metadata: vec![
            metadata("a", full.clone(), "crm".to_owned()),
            metadata("b", full, "crm".to_owned()),
            metadata("c", format!("{shorter}r"), "crm".to_owned()),
        ],
        preview_summary: Some(summary_at_bound),
        ..DisplayInput::default()
    };
    assert_eq!(
        render_views(&ticket, &over, None),
        Err(ApprovalError::Invalid(
            DisplayRefusal::AnnotationsTooLong.message()
        ))
    );
}

#[test]
fn more_than_sixty_four_arguments_are_still_refused() {
    let world = TestWorld::new();
    let arguments_of = |count: usize| {
        let members: Vec<String> = (0..count).map(|i| format!(r#""k{i:02}":{i}"#)).collect();
        json(&format!("{{{}}}", members.join(",")))
    };

    let at_limit = spec_with(&world, arguments_of(MAX_DISPLAY_ARGUMENTS));
    assert_eq!(ensure_displayable(&at_limit.subject), Ok(()));
    let ticket = Ticket::register(at_limit, &world.registry, &ExclusionContext::default()).unwrap();
    let (page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();
    // Every argument has its row and its line: none is folded into a count.
    assert_eq!(page.arguments.len(), MAX_DISPLAY_ARGUMENTS);
    assert_eq!(notice.key_arguments.len(), MAX_DISPLAY_ARGUMENTS);

    let over = spec_with(&world, arguments_of(MAX_DISPLAY_ARGUMENTS + 1));
    assert_eq!(
        ensure_displayable(&over.subject),
        Err(DisplayRefusal::TooManyArguments)
    );
    assert!(matches!(
        Ticket::register(over, &world.registry, &ExclusionContext::default()),
        Err(ApprovalError::Invalid(_))
    ));

    // Arguments that are not an object have no rows to show.
    let not_an_object = spec_with(&world, json("[1,2,3]"));
    assert_eq!(
        ensure_displayable(&not_an_object.subject),
        Err(DisplayRefusal::ArgumentsNotAnObject)
    );
    assert!(matches!(
        Ticket::register(not_an_object, &world.registry, &ExclusionContext::default()),
        Err(ApprovalError::Invalid(_))
    ));
}

#[test]
fn the_backend_the_tool_and_the_target_are_shown_exactly_as_signed() {
    let world = TestWorld::new();
    let ticket = register(&world, json(r#"{"n":1}"#)).unwrap();
    let (page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();
    let subject = ticket.subject();
    assert_eq!(page.backend.as_str(), subject.backend.as_str());
    assert_eq!(page.tool.as_str(), subject.tool.as_str());
    assert_eq!(page.target.as_str(), subject.target.as_str());
    assert_eq!(notice.tool.as_str(), subject.tool.as_str());
    assert_eq!(notice.target.as_str(), subject.target.as_str());
    assert_eq!(page.total_sanitized_chars, 0);
}

#[test]
fn an_equals_sign_in_a_name_cannot_move_the_separator_of_a_notice_line() {
    let world = TestWorld::new();
    // Read carelessly, both of these could be "amount=1,note=x".
    let in_the_name = object(&[("amount=1,note", Value::from("x"))]);
    let in_the_value = object(&[("amount", Value::from("1,note=x"))]);
    let line_of = |arguments: Value| {
        let ticket = register(&world, arguments).unwrap();
        let (_page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();
        notice.key_arguments[0].as_str().to_owned()
    };
    let first = line_of(in_the_name);
    let second = line_of(in_the_value);
    assert_eq!(first, "amount\\u003d1,note=\"x\"");
    assert_eq!(second, "amount=\"1,note=x\"");

    // The first `=` of a line is the separator, and each side reads back as signed.
    for (line, name, value) in [
        (first, "amount=1,note", "x"),
        (second, "amount", "1,note=x"),
    ] {
        let (shown_name, shown) = line.split_once('=').unwrap();
        assert_eq!(shown_label(shown_name), name);
        assert_eq!(shown_value(shown), Value::from(value));
    }
}

#[test]
fn hidden_characters_in_nested_names_and_values_are_shown() {
    let world = TestWorld::new();
    let mut inner = Object::new();
    inner
        .insert("to\u{200B}", Value::from("acct_991\u{202E}666"))
        .unwrap();
    inner.insert("note", Value::from("a  b   c")).unwrap();
    let payload = Value::Array(vec![Value::Object(inner), Value::from("\u{FEFF}")]);
    let arguments = object(&[("payload", payload.clone())]);
    let ticket = register(&world, arguments).unwrap();
    let (page, _notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();

    let shown = page.arguments[0].canonical_value.as_str();
    assert_eq!(
        shown,
        r#"[{"note":"a \u0020b \u0020\u0020c","to\u200b":"acct_991\u202e666"},"\ufeff"]"#
    );
    assert_eq!(shown_value(shown), payload);
    // Three hidden characters; the spaces written as escapes are not counted as hidden.
    assert_eq!(
        page.arguments[0].canonical_value.replaced_dangerous_chars(),
        3
    );
    assert_eq!(page.total_sanitized_chars, 3);
}

#[test]
fn every_character_the_page_neutralised_before_is_still_written_as_an_escape() {
    // The set replaced by U+FFFD before EM-03a. The change must not let one of them
    // through as itself.
    let before: Vec<std::ops::RangeInclusive<u32>> = vec![
        0x0000..=0x001F,
        0x007F..=0x009F,
        0x00AD..=0x00AD,
        0x034F..=0x034F,
        0x061C..=0x061C,
        0x115F..=0x1160,
        0x17B4..=0x17B5,
        0x180B..=0x180F,
        0x200B..=0x200F,
        0x2028..=0x202E,
        0x2060..=0x206F,
        0x2800..=0x2800,
        0x3164..=0x3164,
        0xFE00..=0xFE0F,
        0xFEFF..=0xFEFF,
        0xFFA0..=0xFFA0,
        0x1BCA0..=0x1BCA3,
        0xE0000..=0xE007F,
        0xE0100..=0xE01EF,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for c in before.into_iter().flatten().filter_map(char::from_u32) {
        let text = format!("a{c}b");
        let shown = sanitize_display_text(&text, 64).unwrap();
        assert!(
            every_character_is_visible(shown.as_str()) && shown.as_str().is_ascii(),
            "U+{:04X} is shown as itself",
            u32::from(c)
        );
        assert_eq!(shown.replaced_dangerous_chars(), 1);
        assert_eq!(shown_label(shown.as_str()), text);
        assert!(
            seen.insert(shown.as_str().to_owned()),
            "U+{:04X}",
            u32::from(c)
        );
    }
}

#[test]
fn each_kind_of_invisible_character_is_escaped_and_ordinary_text_is_not() {
    let world = TestWorld::new();
    // Members of every group the display writes as escapes, with the ends of each range.
    let hidden: &[(&str, &[char])] = &[
        (
            "controls: C0, DEL, C1",
            &[
                '\u{0000}', '\u{0009}', '\u{000A}', '\u{001B}', '\u{001F}', '\u{007F}', '\u{0080}',
                '\u{0085}', '\u{009F}',
            ],
        ),
        (
            "spaces other than U+0020, and the line and paragraph separators",
            &[
                '\u{00A0}', '\u{1680}', '\u{2000}', '\u{2003}', '\u{200A}', '\u{2028}', '\u{2029}',
                '\u{202F}', '\u{205F}', '\u{3000}',
            ],
        ),
        (
            "soft hyphen and combining grapheme joiner",
            &['\u{00AD}', '\u{034F}'],
        ),
        (
            "bidirectional marks, embeddings, overrides and isolates",
            &[
                '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
                '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
            ],
        ),
        (
            "zero-width and invisible format characters",
            &[
                '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{2061}', '\u{2064}', '\u{2065}',
                '\u{206A}', '\u{206F}', '\u{FEFF}',
            ],
        ),
        (
            "fillers that draw as a blank",
            &[
                '\u{115F}', '\u{1160}', '\u{17B4}', '\u{17B5}', '\u{180B}', '\u{180E}', '\u{180F}',
                '\u{2800}', '\u{3164}', '\u{FFA0}',
            ],
        ),
        (
            "variation selectors and tags",
            &[
                '\u{FE00}',
                '\u{FE0F}',
                '\u{E0000}',
                '\u{E0001}',
                '\u{E0041}',
                '\u{E007F}',
                '\u{E0080}',
                '\u{E0100}',
                '\u{E01EF}',
                '\u{E0FFF}',
            ],
        ),
        (
            "interlinear annotation and object replacement",
            &['\u{FFF0}', '\u{FFF9}', '\u{FFFA}', '\u{FFFB}', '\u{FFFC}'],
        ),
        (
            "noncharacters",
            &[
                '\u{FDD0}',
                '\u{FDEF}',
                '\u{FFFE}',
                '\u{FFFF}',
                '\u{1FFFE}',
                '\u{1FFFF}',
                '\u{EFFFF}',
                '\u{10FFFE}',
                '\u{10FFFF}',
            ],
        ),
        (
            "private use",
            &[
                '\u{E000}',
                '\u{F8FF}',
                '\u{F0000}',
                '\u{FFFFD}',
                '\u{100000}',
                '\u{10FFFD}',
            ],
        ),
        (
            "format controls of other scripts",
            &[
                '\u{13430}',
                '\u{1343F}',
                '\u{16FE4}',
                '\u{1BCA0}',
                '\u{1BCA3}',
                '\u{1D159}',
                '\u{1D173}',
                '\u{1D17A}',
            ],
        ),
    ];
    for (group, members) in hidden {
        for &c in *members {
            let text = format!("a{c}b");
            let shown = sanitize_display_text(&text, 64).unwrap();
            assert!(
                shown.as_str().is_ascii() && shown.as_str().len() > 3,
                "{group}: U+{:04X} is shown as itself",
                u32::from(c)
            );
            assert_eq!(shown.replaced_dangerous_chars(), 1);
            assert_eq!(shown_label(shown.as_str()), text);
            // The same character inside a signed value, on the page.
            let signed = Value::from(text.as_str());
            let ticket = register(&world, object(&[("memo", signed.clone())])).unwrap();
            let (page, _notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();
            let value = &page.arguments[0].canonical_value;
            assert!(
                value.as_str().is_ascii(),
                "{group}: U+{:04X} is shown as itself in a value",
                u32::from(c)
            );
            assert_eq!(shown_value(value.as_str()), signed);
        }
    }

    // Text a person can see is left as it is: letters of any script, digits,
    // punctuation, a combining accent, an emoji, U+FFFD itself, and the neighbours of
    // every escaped range. A quotation mark is not special in plain text.
    let ordinary: &[char] = &[
        '\u{0061}',
        '\u{005A}',
        '\u{0030}',
        '\u{0022}',
        '\u{0027}',
        '\u{003D}',
        '\u{002F}',
        '\u{003C}',
        '\u{003E}',
        '\u{0026}',
        '\u{007E}',
        '\u{00A1}',
        '\u{00E9}',
        '\u{00DF}',
        '\u{0416}',
        '\u{05D0}',
        '\u{0627}',
        '\u{4E2D}',
        '\u{AC00}',
        '\u{20AC}',
        '\u{2014}',
        '\u{2026}',
        '\u{0301}',
        '\u{1F642}',
        '\u{FFFD}',
        '\u{007E}',
        '\u{00A1}',
        '\u{00AC}',
        '\u{00AE}',
        '\u{034E}',
        '\u{0350}',
        '\u{061B}',
        '\u{061D}',
        '\u{115E}',
        '\u{1161}',
        '\u{17B3}',
        '\u{17B6}',
        '\u{180A}',
        '\u{1810}',
        '\u{1FFF}',
        '\u{2010}',
        '\u{2027}',
        '\u{2030}',
        '\u{205E}',
        '\u{2070}',
        '\u{27FF}',
        '\u{2801}',
        '\u{2FFF}',
        '\u{3001}',
        '\u{3163}',
        '\u{3165}',
        '\u{D7FF}',
        '\u{F900}',
        '\u{FDCF}',
        '\u{FDF0}',
        '\u{FDFF}',
        '\u{FE10}',
        '\u{FEFE}',
        '\u{FF01}',
        '\u{FF9F}',
        '\u{FFA1}',
        '\u{FFEE}',
        '\u{1342F}',
        '\u{13440}',
        '\u{16FE3}',
        '\u{1BC9F}',
        '\u{1D158}',
        '\u{1D15A}',
        '\u{1D172}',
        '\u{1D17B}',
        '\u{1FFFD}',
        '\u{20000}',
        '\u{DFFFD}',
        '\u{E1000}',
        '\u{EFFFD}',
    ];
    for &c in ordinary {
        let text = format!("a{c}b");
        let shown = sanitize_display_text(&text, 64).unwrap();
        assert_eq!(
            shown.as_str(),
            text,
            "U+{:04X} is not shown as itself",
            u32::from(c)
        );
        assert_eq!(shown.replaced_dangerous_chars(), 0);
    }
}

/// Characters for the properties below: mostly the ones a display can get wrong.
fn awkward_char() -> impl Strategy<Value = char> {
    prop_oneof![
        3 => any::<char>(),
        2 => prop::sample::select(vec![
            ' ', ' ', '\\', '"', '=', '/', 'u', '0', '\n', '\r', '\t', '\u{0000}', '\u{001B}',
            '\u{007F}', '\u{0085}', '\u{00A0}', '\u{00AD}', '\u{061C}', '\u{200B}', '\u{200E}',
            '\u{2028}', '\u{202E}', '\u{2066}', '\u{2069}', '\u{3000}', '\u{FE0F}', '\u{FEFF}',
            '\u{FFFD}', '\u{FFFF}', '\u{E000}', '\u{1F642}', '\u{E0041}', '\u{10FFFF}',
        ]),
        2 => prop::char::range('a', 'z'),
    ]
}

fn awkward_text() -> impl Strategy<Value = String> {
    prop::collection::vec(awkward_char(), 0..40).prop_map(|chars| chars.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    /// Whatever the text, a label shows every character, reads back exactly, and is
    /// never shortened: over the bound it is refused.
    #[test]
    fn any_plain_text_is_shown_whole_and_reads_back(text in awkward_text(), bound in 0_usize..300) {
        match sanitize_display_text(&text, bound) {
            Ok(shown) => {
                prop_assert!(every_character_is_visible(shown.as_str()));
                prop_assert!(!shown.as_str().starts_with(' ') && !shown.as_str().ends_with(' '));
                prop_assert_eq!(shown_label(shown.as_str()), text);
                prop_assert!(shown.as_str().chars().count() <= bound);
                prop_assert!(!shown.truncated());
            }
            Err(refusal) => {
                prop_assert_eq!(refusal, DisplayRefusal::FieldTooLong);
                // Refused only when it truly does not fit.
                let whole = sanitize_display_text(&text, usize::MAX).unwrap();
                prop_assert!(whole.as_str().chars().count() > bound);
            }
        }
    }

    /// Whatever the arguments, the page shows each name and each value whole and in a
    /// spelling that reads back as exactly what was signed, and the notice says the same.
    #[test]
    fn any_arguments_are_shown_whole_and_read_back(
        members in prop::collection::btree_map(awkward_text(), (awkward_text(), awkward_text()), 0..6)
    ) {
        let world = TestWorld::new();
        let mut signed = Object::new();
        for (name, (text, nested_name)) in &members {
            let mut nested = Object::new();
            nested.insert(nested_name.as_str(), Value::from(text.as_str())).unwrap();
            let value = Value::Array(vec![Value::from(text.as_str()), Value::Object(nested)]);
            signed.insert(name.as_str(), value).unwrap();
        }
        let signed = Value::Object(signed);
        let ticket = register(&world, signed.clone()).unwrap();
        let (page, notice) = render_views(&ticket, &DisplayInput::default(), None).unwrap();

        let mut shown = Object::new();
        for (row, line) in page.arguments.iter().zip(&notice.key_arguments) {
            prop_assert!(every_character_is_visible(row.name.as_str()));
            prop_assert!(every_character_is_visible(row.canonical_value.as_str()));
            prop_assert!(every_character_is_visible(line.as_str()));
            let (line_name, line_value) = line.as_str().split_once('=').unwrap();
            prop_assert_eq!(shown_label(line_name), shown_label(row.name.as_str()));
            prop_assert_eq!(line_value, row.canonical_value.as_str());
            shown
                .insert(
                    shown_label(row.name.as_str()),
                    shown_value(row.canonical_value.as_str()),
                )
                .unwrap();
        }
        prop_assert_eq!(Value::Object(shown), signed);
        prop_assert_eq!(page.total_truncated_fields, 0);
    }
}
