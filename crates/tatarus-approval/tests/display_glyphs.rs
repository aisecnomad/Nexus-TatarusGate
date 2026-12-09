//! "What you see is what you sign" at the level of glyphs (EM-03a review: H1, H2, M1, M2,
//! M3, M4, L1, L3, L4).
//!
//! Byte-level injectivity is not enough: a page can show two different signed texts with
//! the same glyphs, because right-to-left characters reorder their neighbours, canonically
//! equivalent spellings draw alike, letters of other scripts copy ASCII letters, and a
//! combining mark or a format character changes nothing a reader can see. The display rule
//! these tests state is the one `display.rs` documents: a field is written in printable
//! ASCII (`U+0020..=U+007E`) only, and every other code point is written as an escape.
#![cfg(test)]

mod common;

use proptest::prelude::*;
use tatarus_approval::display::{
    DisplayRefusal, MAX_DISPLAY_FIELD_ESCAPES, MAX_DISPLAY_PAGE_ESCAPES, MAX_DISPLAY_TOTAL_CHARS,
    ensure_displayable,
};
use tatarus_approval::{
    ApprovalError, ArgumentDisplay, ArgumentMetadata, CodeMode, ExclusionContext,
    IndependentNoticeView, MAX_DISPLAY_ARGUMENTS, MAX_DISPLAY_FIELD_CHARS, PreviewBanner,
    PreviewBinding, SanitizedText, SigningPageView, Ticket, TicketSpec, render_views,
    sanitize_display_text,
};
use tatarus_canon::{Limits, Object, Value, parse};
use tatarus_core::{ActionClass, ActionClasses, Effect};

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

fn register_spec(world: &TestWorld, spec: TicketSpec) -> Result<Ticket, ApprovalError> {
    Ticket::register(spec, &world.registry, &ExclusionContext::default())
}

fn register(world: &TestWorld, arguments: Value) -> Result<Ticket, ApprovalError> {
    register_spec(world, spec_with(world, arguments))
}

/// Both views of a registered ticket, from what it stored at registration.
fn render(ticket: &Ticket) -> (SigningPageView, IndependentNoticeView) {
    render_views(ticket, None).unwrap()
}

/// Whether `spec` can be shown, as registration decides it.
fn displayable(spec: &TicketSpec) -> Result<(), DisplayRefusal> {
    ensure_displayable(&spec.subject, &spec.display)
}

/// Asserts that `spec` is refused with `refusal`, both by the check and by registration.
fn refused_as(world: &TestWorld, spec: TicketSpec, refusal: DisplayRefusal) {
    assert_eq!(displayable(&spec), Err(refusal));
    assert_eq!(
        register_spec(world, spec).err(),
        Some(ApprovalError::Invalid(refusal.message()))
    );
}

/// An annotation of the argument `name`, in no zone and attested.
fn metadata(name: &str, record: Option<&str>, source: &str) -> ArgumentMetadata {
    ArgumentMetadata {
        name: name.to_owned(),
        referenced_record_name: record.map(str::to_owned),
        source_label: source.to_owned(),
        zones: Vec::new(),
        pasted_or_unattested: false,
    }
}

/// `count` arguments `k00`, `k01`, ..., each the string `x` with `extra` more `x`s shared
/// out among them as evenly as they go.
fn many(count: usize, extra: usize) -> Value {
    let members: Vec<(String, Value)> = (0..count)
        .map(|i| {
            let more = extra
                .checked_div(count)
                .unwrap()
                .checked_add(usize::from(i < extra.checked_rem(count).unwrap()))
                .unwrap();
            (
                format!("k{i:02}"),
                Value::from("x".repeat(more.checked_add(1).unwrap())),
            )
        })
        .collect();
    object_of(&members)
}

fn json(text: &str) -> Value {
    parse(text.as_bytes(), &Limits::DEFAULT).unwrap()
}

fn object(members: &[(&str, Value)]) -> Value {
    let mut out = Object::new();
    for (name, value) in members {
        out.insert(*name, value.clone()).unwrap();
    }
    Value::Object(out)
}

fn object_of(members: &[(String, Value)]) -> Value {
    let borrowed: Vec<(&str, Value)> = members
        .iter()
        .map(|(name, value)| (name.as_str(), value.clone()))
        .collect();
    object(&borrowed)
}

/// Characters of a written field.
fn chars(text: &SanitizedText) -> usize {
    text.as_str().chars().count()
}

/// Characters of the text of a signing page with no preview summary: what
/// `MAX_DISPLAY_TOTAL_CHARS` bounds.
fn page_chars(page: &SigningPageView) -> usize {
    assert_eq!(page.preview, PreviewBanner::NotApplicable);
    let rows: usize = page
        .arguments
        .iter()
        .flat_map(|row| {
            [
                chars(&row.name),
                chars(&row.canonical_value),
                chars(&row.source_label),
                row.referenced_record_name.as_ref().map_or(0, chars),
            ]
        })
        .sum();
    [
        chars(&page.backend),
        chars(&page.tool),
        chars(&page.target),
        rows,
    ]
    .into_iter()
    .sum()
}

/// Characters of the text of a notice.
fn notice_chars(notice: &IndependentNoticeView) -> usize {
    [chars(&notice.tool), chars(&notice.target)]
        .into_iter()
        .chain(notice.key_arguments.iter().map(chars))
        .sum()
}

/// The name an argument row shows, read back from its JSON string.
fn shown_name(row: &ArgumentDisplay) -> String {
    let Value::String(name) = parse(row.name.as_str().as_bytes(), &Limits::DEFAULT).unwrap() else {
        panic!("a name must read back as a JSON string");
    };
    name
}

/// The rule, stated independently of the implementation: a character is shown as itself
/// only if it is printable ASCII.
fn shown_raw_by_the_rule(c: char) -> bool {
    matches!(c, '\u{0020}'..='\u{007E}')
}

/// Every character of `text` is one the rule allows raw, and no two spaces are adjacent
/// (a page collapses a run of spaces).
fn obeys_the_rule(text: &str) -> bool {
    text.chars().all(shown_raw_by_the_rule) && !text.contains("  ")
}

/// The non-space characters of `text`, in order: what a reader sees even where a template
/// renders spaces narrowly.
fn visible(text: &str) -> String {
    text.chars().filter(|c| *c != ' ').collect()
}

/// `a` and `b` are both written by the rule, and differ in a character a reader can see.
fn assert_visibly_different(a: &str, b: &str) {
    assert!(obeys_the_rule(a), "not printable ASCII: {a:?}");
    assert!(obeys_the_rule(b), "not printable ASCII: {b:?}");
    assert_ne!(visible(a), visible(b), "{a:?} and {b:?} look alike");
}

/// The text a displayed plain-text field denotes: the inside of a JSON string, with
/// quotation marks left as they are.
fn shown_label(display: &str) -> String {
    let quoted = format!("\"{}\"", display.replace('"', "\\\""));
    let Value::String(text) = parse(quoted.as_bytes(), &Limits::DEFAULT).unwrap() else {
        panic!("a label must read back as a string");
    };
    text
}

/// The signing-page row of the only argument of `arguments`: (name, value), as written.
fn only_row(world: &TestWorld, arguments: Value) -> (String, String) {
    let ticket = register(world, arguments).unwrap();
    let (page, _notice) = render(&ticket);
    assert_eq!(page.arguments.len(), 1);
    let row = &page.arguments[0];
    (
        row.name.as_str().to_owned(),
        row.canonical_value.as_str().to_owned(),
    )
}

/// The argument rows of a page, as written: name, a space, value.
fn rows_of(world: &TestWorld, arguments: Value) -> Vec<String> {
    let ticket = register(world, arguments).unwrap();
    let (page, _notice) = render(&ticket);
    page.arguments
        .iter()
        .map(|row| format!("{} {}", row.name.as_str(), row.canonical_value.as_str()))
        .collect()
}

#[test]
fn right_to_left_text_cannot_reorder_digits_or_punctuation() {
    // H1 (confirmed by running before the fix). No control character is involved: a strong
    // right-to-left letter makes the neighbouring digits, spaces and JSON punctuation
    // display in an order other than the signed one.
    let world = TestWorld::new();
    let pairs = [
        (r#"{"memo":"אב 12 34"}"#, r#"{"memo":"34 12 אב"}"#),
        (r#"{"memo":"ILא 100 200"}"#, r#"{"memo":"IL200 100 א"}"#),
        (r#"{"memo":"٣٤ ١٢"}"#, r#"{"memo":"١٢ ٣٤"}"#),
        (r#"{"memo":"۱۲ ۳۴"}"#, r#"{"memo":"۳۴ ۱۲"}"#),
    ];
    for (a, b) in pairs {
        let (_, shown_a) = only_row(&world, json(a));
        let (_, shown_b) = only_row(&world, json(b));
        assert_visibly_different(&shown_a, &shown_b);
    }

    // In a nested object a key and a value trade places.
    let (_, nested_a) = only_row(&world, json(r#"{"payload":{"1":"1","2":"א"}}"#));
    let (_, nested_b) = only_row(&world, json(r#"{"payload":{"1":"1","א":"2"}}"#));
    assert_visibly_different(&nested_a, &nested_b);

    // Every right-to-left range, at both ends, is written as an escape.
    for c in concat!(
        "\u{0590}\u{05D0}\u{0600}\u{0627}\u{0660}\u{0669}\u{06F0}\u{06F9}\u{07C0}\u{0800}",
        "\u{08FF}\u{FB1D}\u{FDFF}\u{FE70}\u{FEFC}\u{10800}\u{10FFF}\u{1E800}\u{1E900}",
        "\u{1EFFF}"
    )
    .chars()
    {
        let text = format!("12 {c} 34");
        let shown = sanitize_display_text(&text, 64).unwrap();
        assert!(
            obeys_the_rule(shown.as_str()),
            "U+{:04X} is shown as itself",
            u32::from(c)
        );
        assert_eq!(shown_label(shown.as_str()), text);
    }
}

#[test]
fn canonically_equivalent_and_confusable_spellings_are_shown_differently() {
    // H2 (confirmed before the fix): each pair is two different signed texts that most
    // fonts draw alike.
    let world = TestWorld::new();
    let pairs: &[(&str, &str)] = &[
        // Precomposed and decomposed: canonically equivalent.
        ("Jos\u{00E9}", "Jose\u{0301}"),
        // Cyrillic small a in a Latin word.
        ("paypal", "p\u{0430}ypal"),
        // Kelvin sign.
        ("K", "\u{212A}"),
        // Greek question mark, canonically equivalent to the semicolon.
        ("a;b", "a\u{037E}b"),
        // Dotless i, fullwidth a, fraction slash, division slash.
        ("bit", "b\u{0131}t"),
        ("a", "\u{FF41}"),
        ("1/2", "1\u{2044}2"),
        ("1/2", "1\u{2215}2"),
        // Greek capital alpha and omicron.
        ("AO", "\u{0391}\u{039F}"),
    ];
    for (a, b) in pairs {
        // As a plain-text field.
        let shown_a = sanitize_display_text(a, 64).unwrap();
        let shown_b = sanitize_display_text(b, 64).unwrap();
        assert_visibly_different(shown_a.as_str(), shown_b.as_str());
        // As a signed value.
        let (_, value_a) = only_row(&world, object(&[("to", Value::from(*a))]));
        let (_, value_b) = only_row(&world, object(&[("to", Value::from(*b))]));
        assert_visibly_different(&value_a, &value_b);
        // As an argument name.
        let (name_a, _) = only_row(&world, object(&[(*a, json("1"))]));
        let (name_b, _) = only_row(&world, object(&[(*b, json("1"))]));
        assert_visibly_different(&name_a, &name_b);
    }
}

#[test]
fn combining_marks_format_characters_and_unassigned_code_points_are_escaped() {
    // M1 and M2: the display is an allowlist, so a character nobody listed is escaped.
    let world = TestWorld::new();
    let escaped: &[(&str, &str)] = &[
        (
            "combining marks",
            concat!(
                "\u{0300}\u{0301}\u{036F}\u{0483}\u{0591}\u{064B}\u{0E31}\u{1AB0}\u{1DC0}",
                "\u{20D0}\u{20E3}\u{FE20}\u{101FD}\u{1D165}\u{E0100}"
            ),
        ),
        (
            "format characters (Cf)",
            concat!(
                "\u{0600}\u{0605}\u{06DD}\u{070F}\u{0890}\u{08E2}\u{110BD}\u{110CD}",
                "\u{13430}\u{1BCA0}\u{1D173}\u{E0001}\u{FFF9}"
            ),
        ),
        (
            "unassigned",
            concat!(
                "\u{0378}\u{0379}\u{0380}\u{038B}\u{05C8}\u{0BFB}\u{2B74}\u{50000}",
                "\u{E0080}\u{2FFFD}"
            ),
        ),
        (
            "symbols and letters outside ASCII",
            "\u{00A1}\u{00E9}\u{0416}\u{4E2D}\u{AC00}\u{20AC}\u{2014}\u{1F642}\u{FFFD}",
        ),
    ];
    for (group, members) in escaped {
        for c in members.chars() {
            let text = format!("a{c}b");
            let shown = sanitize_display_text(&text, 64).unwrap();
            assert!(
                obeys_the_rule(shown.as_str()),
                "{group}: U+{:04X} is shown as itself",
                u32::from(c)
            );
            assert_eq!(shown_label(shown.as_str()), text);
            let (_, value) = only_row(&world, object(&[("memo", Value::from(text.as_str()))]));
            assert!(
                obeys_the_rule(&value),
                "{group}: U+{:04X} is shown as itself in a value",
                u32::from(c)
            );
        }
    }

    // A mark at the very start of a field, and an unlimited stack of marks, are escapes
    // like any other mark: nothing combines with the quotation mark or the label before it.
    let stacked = format!("\u{0301}a{}", "\u{0301}".repeat(40));
    let shown = sanitize_display_text(&stacked, 1_024).unwrap();
    assert!(obeys_the_rule(shown.as_str()));
    assert!(shown.as_str().starts_with("\\u0301a\\u0301"));
    let (_, value) = only_row(&world, object(&[("memo", Value::from(stacked.as_str()))]));
    assert!(obeys_the_rule(&value));
    assert!(value.starts_with("\"\\u0301a"));
}

#[test]
fn ascii_text_is_still_shown_as_itself() {
    // The rule costs nothing for the text approvals mostly carry.
    let printable: String = ('\u{0021}'..='\u{007E}').filter(|c| *c != '\\').collect();
    let shown = sanitize_display_text(&printable, 256).unwrap();
    assert_eq!(shown.as_str(), printable);
    assert_eq!(shown.replaced_dangerous_chars(), 0);
    let sentence = "Wire 2,500.00 USD to acct_991 (ref: INV-2026/12) - approved by \"ops\"?";
    assert_eq!(
        sanitize_display_text(sentence, 256).unwrap().as_str(),
        sentence
    );
}

#[test]
fn argument_names_are_quoted_and_cannot_imitate_the_template() {
    // L3: a name is a JSON string like a value, so a quotation mark, a colon or a word the
    // template uses as a label stays inside the quotes of one name.
    let world = TestWorld::new();
    for (name, shown) in [
        ("target", r#""target""#),
        ("source: user_prompt", r#""source: user_prompt""#),
        (r#"amount":"1","to"#, r#""amount\":\"1\",\"to""#),
        ("a\\b", r#""a\\b""#),
    ] {
        let (shown_name, _) = only_row(&world, object(&[(name, json("1"))]));
        assert_eq!(shown_name, shown);
        let Value::String(read) = parse(shown_name.as_bytes(), &Limits::DEFAULT).unwrap() else {
            panic!("a name must read back as a JSON string");
        };
        assert_eq!(read, name);
    }

    // A name that imitates a second member cannot be mistaken for one: the two pages differ
    // in their rows and in the text of the rows.
    let forged = rows_of(&world, object(&[(r#"amount":"1","to"#, Value::from("x"))]));
    let honest = rows_of(
        &world,
        object(&[("amount", Value::from("1")), ("to", Value::from("x"))]),
    );
    assert!(forged.iter().chain(&honest).all(|row| obeys_the_rule(row)));
    assert_ne!(forged.len(), honest.len());
    assert_ne!(visible(&forged.concat()), visible(&honest.concat()));

    // The empty name has nothing to show and is refused: a request with one never becomes
    // a ticket.
    refused_as(
        &world,
        spec_with(&world, object(&[("", json("1"))])),
        DisplayRefusal::EmptyArgumentName,
    );
}

#[test]
fn the_notice_is_held_to_the_page_bound() {
    // L1 (confirmed before the fix: the request below gave a notice of 53,284 characters,
    // because the notice repeated every name and value with no bound of its own).
    let world = TestWorld::new();
    let name = "=".repeat(MAX_DISPLAY_FIELD_CHARS - 2);
    let value = Value::from("v".repeat(MAX_DISPLAY_FIELD_CHARS / 2));
    let ticket = register(&world, object(&[(name.as_str(), value)])).unwrap();
    let (_page, notice) = render(&ticket);
    assert!(notice_chars(&notice) <= MAX_DISPLAY_TOTAL_CHARS);

    // At the bound exactly. With an empty source label on every argument the page holds no
    // annotation, and the notice is the page without the backend and with one `:` a line,
    // so with 64 arguments the notice is the longer view and the one that binds.
    let arguments = MAX_DISPLAY_ARGUMENTS;
    let build = |extra: usize| {
        let mut spec = spec_with(&world, many(arguments, extra));
        spec.display.argument_metadata = (0..arguments)
            .map(|i| metadata(&format!("k{i:02}"), None, ""))
            .collect();
        spec
    };
    let (page, notice) = render(&register_spec(&world, build(0)).unwrap());
    assert_eq!(
        notice_chars(&notice),
        page_chars(&page) - page.backend.as_str().len() + arguments
    );
    let room = MAX_DISPLAY_TOTAL_CHARS - notice_chars(&notice);
    let (page, notice) = render(&register_spec(&world, build(room)).unwrap());
    assert_eq!(notice_chars(&notice), MAX_DISPLAY_TOTAL_CHARS);
    assert!(page_chars(&page) < MAX_DISPLAY_TOTAL_CHARS);
    // One character more: the page still fits, the notice does not.
    refused_as(&world, build(room + 1), DisplayRefusal::NoticeTooLong);
}

#[test]
fn a_field_of_escapes_is_refused_on_both_sides_of_its_bounds() {
    // M3 (confirmed before the fix: a field of 300 right-to-left overrides was accepted).
    // A field is refused when it writes more than 64 code points as escapes and those
    // escapes are more than a quarter of it.
    let world = TestWorld::new();
    let zero_width = |count: usize| "\u{200B}".repeat(count);
    let memo = |text: String| spec_with(&world, object(&[("memo", Value::from(text))]));

    // The count: 64 escapes are allowed however much of the field they are.
    let at = MAX_DISPLAY_FIELD_ESCAPES;
    let shown = sanitize_display_text(&zero_width(at), MAX_DISPLAY_FIELD_CHARS).unwrap();
    assert_eq!(shown.replaced_dangerous_chars(), at);
    assert_eq!(
        sanitize_display_text(&zero_width(at + 1), MAX_DISPLAY_FIELD_CHARS),
        Err(DisplayRefusal::FieldMostlyEscapes)
    );
    assert_eq!(displayable(&memo(zero_width(at))), Ok(()));
    refused_as(
        &world,
        memo(zero_width(at + 1)),
        DisplayRefusal::FieldMostlyEscapes,
    );

    // The share: 65 escapes are allowed in a field four times their length.
    let escaped = 6 * (at + 1);
    let diluted = |ascii: usize| format!("{}{}", zero_width(at + 1), "x".repeat(ascii));
    assert!(sanitize_display_text(&diluted(3 * escaped), MAX_DISPLAY_FIELD_CHARS).is_ok());
    assert_eq!(
        sanitize_display_text(&diluted(3 * escaped - 1), MAX_DISPLAY_FIELD_CHARS),
        Err(DisplayRefusal::FieldMostlyEscapes)
    );
    // A signed value has its two quotation marks too.
    assert_eq!(displayable(&memo(diluted(3 * escaped - 2))), Ok(()));
    refused_as(
        &world,
        memo(diluted(3 * escaped - 3)),
        DisplayRefusal::FieldMostlyEscapes,
    );

    // Counted are escapes of every origin: the display's own, canonical JSON's `\u00XX`
    // for a control character, and a space after a space (the first space of a run is
    // written as itself).
    for refused in [
        "\u{202E}".repeat(300),
        "\u{0001}".repeat(at + 1),
        format!("a{}b", " ".repeat(at + 2)),
    ] {
        refused_as(&world, memo(refused), DisplayRefusal::FieldMostlyEscapes);
    }
    for allowed in ["\u{0001}".repeat(at), format!("a{}b", " ".repeat(at + 1))] {
        assert_eq!(displayable(&memo(allowed)), Ok(()));
    }
    // A two-character escape reads as what it is and is not counted: a JSON document or a
    // multi-line text carried in a string stays approvable.
    assert_eq!(displayable(&memo("\n".repeat(300))), Ok(()));
    assert_eq!(displayable(&memo("\"".repeat(300))), Ok(()));

    // An argument name is a field like any other.
    let name = zero_width(at + 1);
    refused_as(
        &world,
        spec_with(&world, object(&[(name.as_str(), json("1"))])),
        DisplayRefusal::FieldMostlyEscapes,
    );
}

#[test]
fn a_page_or_a_notice_of_escapes_is_refused_on_both_sides_of_its_bounds() {
    // M3: a view is refused when it writes more than 128 code points as escapes and those
    // escapes are more than a quarter of it, however its fields share them out.
    let world = TestWorld::new();
    let zero_width = |count: usize| "\u{200B}".repeat(count);

    // Six fields each under the field bound, with one token buried among them.
    let spread: Vec<(String, Value)> = (0..6)
        .map(|i| {
            let value = if i == 3 {
                format!("{}acct_666{}", zero_width(30), zero_width(30))
            } else {
                zero_width(60)
            };
            (format!("k{i}"), Value::from(value))
        })
        .collect();
    refused_as(
        &world,
        spec_with(&world, object_of(&spread)),
        DisplayRefusal::PageMostlyEscapes,
    );

    // The count, on the annotations: record names in Hebrew, each within the field bound.
    let bound = MAX_DISPLAY_PAGE_ESCAPES;
    let half = bound / 2;
    let with_records = |third: usize, extra: usize| {
        let mut spec = spec_with(&world, many(3, extra));
        let record = |count: usize| (count > 0).then(|| "\u{05D0}".repeat(count));
        spec.display.argument_metadata = vec![
            metadata("k00", record(half).as_deref(), "s"),
            metadata("k01", record(half).as_deref(), "s"),
            metadata("k02", record(third).as_deref(), "s"),
        ];
        spec
    };
    let (page, notice) = render(&register_spec(&world, with_records(0, 0)).unwrap());
    assert_eq!(page.total_sanitized_chars, bound);
    assert_eq!(notice.key_arguments.len(), 3);
    refused_as(
        &world,
        with_records(1, 0),
        DisplayRefusal::PageMostlyEscapes,
    );

    // The share: 129 escapes are allowed on a page four times their length.
    let escaped = 6 * (bound + 1);
    let extra = 4 * escaped - (page_chars(&page) + 6);
    let (page, _notice) = render(&register_spec(&world, with_records(1, extra)).unwrap());
    assert_eq!(page.total_sanitized_chars, bound + 1);
    assert_eq!(page_chars(&page), 4 * escaped);
    refused_as(
        &world,
        with_records(1, extra - 1),
        DisplayRefusal::PageMostlyEscapes,
    );

    // The notice has neither the backend nor the annotations, so it can be mostly escapes
    // where the page is not: 129 escapes in the values, diluted on the page by two long
    // record names in ASCII.
    let notice_case = |last: usize| {
        let values = [43, 43, last].map(|count| Value::from(zero_width(count)));
        let members: Vec<(String, Value)> = values
            .into_iter()
            .enumerate()
            .map(|(i, value)| (format!("k{i:02}"), value))
            .collect();
        let mut spec = spec_with(&world, object_of(&members));
        let record = "r".repeat(1_150);
        spec.display.argument_metadata = vec![
            metadata("k00", Some(&record), "s"),
            metadata("k01", Some(&record), "s"),
        ];
        spec
    };
    let (page, notice) = render(&register_spec(&world, notice_case(42)).unwrap());
    assert_eq!(page.total_sanitized_chars, bound);
    // With one escape more the page alone would pass and the notice alone would not.
    assert!(page_chars(&page) + 6 >= 4 * escaped);
    assert!(notice_chars(&notice) + 6 < 4 * escaped);
    refused_as(&world, notice_case(43), DisplayRefusal::NoticeMostlyEscapes);
}

#[test]
fn ordinary_text_in_other_scripts_is_still_approvable() {
    // M3: the escape bounds refuse a field or a page that is mostly escapes, not text that
    // is in another script.
    let world = TestWorld::new();
    assert_eq!(
        displayable(&spec_with(
            &world,
            json(r#"{"to":"José García","memo":"café"}"#)
        )),
        Ok(())
    );

    // A long value with escapes spread thinly through ordinary text: more than 64 of them,
    // under a quarter of the field.
    let sentence = "Facture n\u{00B0} 12, r\u{00E8}glement \u{00E0} 30 jours fin de mois. \
                    Merci de votre confiance. ";
    let long = sentence.repeat(22);
    let (_, value) = only_row(&world, object(&[("memo", Value::from(long.as_str()))]));
    let escapes = long.chars().filter(|c| !shown_raw_by_the_rule(*c)).count();
    assert!(escapes > MAX_DISPLAY_FIELD_ESCAPES);
    assert!(value.chars().count() <= MAX_DISPLAY_FIELD_CHARS);
    assert!(4 * 6 * escapes <= value.chars().count());

    // Short texts written wholly in another script.
    for memo in [
        "העברה לספק עבור חשבונית מספר 1234 לחודש דצמבר",
        "تحويل إلى المورد مقابل الفاتورة 1234",
        "請求書番号1234の支払いを承認します",
        "Оплата счёта 1234 поставщику",
    ] {
        let (_, value) = only_row(&world, object(&[("memo", Value::from(memo))]));
        assert!(obeys_the_rule(&value));
        assert_eq!(
            parse(value.as_bytes(), &Limits::DEFAULT).unwrap(),
            Value::from(memo)
        );
    }
}

#[test]
fn right_to_left_text_is_flagged_on_each_field() {
    // H1: right-to-left text is always escaped, and each field says whether it holds any,
    // so a template can offer a decoded view beside the escaped one.
    for (text, right_to_left) in [
        ("\u{05E9}\u{05DC}\u{05D5}\u{05DD}", true),
        ("\u{0645}\u{0631}\u{062D}\u{0628}\u{0627}", true),
        ("total \u{0661}\u{0662}", true),
        ("\u{06F1}", true),
        ("\u{10800}", true),
        ("\u{1E900}", true),
        ("a\u{200F}b", true),
        ("\u{FB1D}", true),
        ("\u{FEFC}", true),
        ("hello", false),
        ("Jos\u{00E9}", false),
        ("\u{202E}abc", false),
        ("\u{0589}\u{0900}", false),
        ("", false),
    ] {
        let shown = sanitize_display_text(text, 256).unwrap();
        assert_eq!(shown.contains_right_to_left(), right_to_left, "{text:?}");
        assert!(obeys_the_rule(shown.as_str()));
    }

    let world = TestWorld::new();
    let mut spec = spec_with(
        &world,
        json(r#"{"שם":"x","memo":"שלום","nested":{"k":["١"]},"plain":"ok"}"#),
    );
    spec.display.argument_metadata = vec![
        metadata(
            "plain",
            Some("\u{05D7}\u{05E9}\u{05D1}\u{05D5}\u{05DF}"),
            "user_prompt",
        ),
        metadata("memo", Some("Invoice"), "user_prompt"),
    ];
    let (page, notice) = render(&register_spec(&world, spec).unwrap());
    let mut flags: Vec<(String, bool, bool, Option<bool>, bool)> = page
        .arguments
        .iter()
        .zip(&notice.key_arguments)
        .map(|(row, line)| {
            assert!(!row.source_label.contains_right_to_left());
            (
                shown_name(row),
                row.name.contains_right_to_left(),
                row.canonical_value.contains_right_to_left(),
                row.referenced_record_name
                    .as_ref()
                    .map(SanitizedText::contains_right_to_left),
                line.contains_right_to_left(),
            )
        })
        .collect();
    flags.sort();
    assert_eq!(
        flags,
        vec![
            ("memo".to_owned(), false, true, Some(false), true),
            ("nested".to_owned(), false, true, None, true),
            ("plain".to_owned(), false, false, Some(true), false),
            ("שם".to_owned(), true, false, None, true),
        ]
    );
    assert!(!page.backend.contains_right_to_left());
    assert!(!page.tool.contains_right_to_left());
    assert!(!page.target.contains_right_to_left());
}

#[test]
fn the_annotations_are_frozen_and_checked_at_registration() {
    // M4 (confirmed before the fix: one ticket rendered two different pages from two
    // inputs, a ticket registered whose record name could not be shown, and a metadata
    // entry for the misspelt argument `acount` was ignored).
    let world = TestWorld::new();
    let annotated = |entries: Vec<ArgumentMetadata>| {
        let mut spec = spec_with(&world, json(r#"{"amount":1,"to":"acct_1"}"#));
        spec.display.argument_metadata = entries;
        spec
    };

    // What registration checked is what the ticket keeps and every rendering shows.
    let spec = annotated(vec![metadata("to", Some("Supplier Ltd"), "user_prompt")]);
    let input = spec.display.clone();
    let ticket = register_spec(&world, spec).unwrap();
    assert_eq!(ticket.display_input(), &input);
    let first = render(&ticket);
    assert_eq!(render(&ticket), first);
    let shown: Vec<Option<&str>> = first
        .0
        .arguments
        .iter()
        .map(|row| {
            row.referenced_record_name
                .as_ref()
                .map(SanitizedText::as_str)
        })
        .collect();
    assert_eq!(shown, vec![None, Some("Supplier Ltd")]);

    // An annotation that cannot be shown keeps the request from becoming a ticket.
    let record = |text: String| annotated(vec![metadata("to", Some(&text), "s")]);
    assert_eq!(
        displayable(&record("r".repeat(MAX_DISPLAY_FIELD_CHARS))),
        Ok(())
    );
    refused_as(
        &world,
        record("r".repeat(MAX_DISPLAY_FIELD_CHARS + 1)),
        DisplayRefusal::FieldTooLong,
    );
    assert_eq!(
        displayable(&record("\u{200B}".repeat(MAX_DISPLAY_FIELD_ESCAPES))),
        Ok(())
    );
    refused_as(
        &world,
        record("\u{200B}".repeat(MAX_DISPLAY_FIELD_ESCAPES + 1)),
        DisplayRefusal::FieldMostlyEscapes,
    );
    refused_as(
        &world,
        annotated(vec![metadata("to", None, &"\u{200B}".repeat(300))]),
        DisplayRefusal::FieldMostlyEscapes,
    );

    // Each entry describes exactly one argument that exists.
    refused_as(
        &world,
        annotated(vec![metadata("acount", None, "user_prompt")]),
        DisplayRefusal::MetadataForUnknownArgument,
    );
    refused_as(
        &world,
        annotated(vec![
            metadata("to", None, "user_prompt"),
            metadata("to", None, "mcp:web-search"),
        ]),
        DisplayRefusal::DuplicateArgumentMetadata,
    );
}

#[test]
fn the_displayability_check_is_the_registration_check() {
    // L4: a caller that holds approval capacity before it registers a request (the
    // throughput governor's admission) asks `ensure_displayable` the question
    // registration asks, and gets the same answer.
    let world = TestWorld::new();
    let annotated = |arguments: Value, entries: Vec<ArgumentMetadata>| {
        let mut spec = spec_with(&world, arguments);
        spec.display.argument_metadata = entries;
        spec
    };
    let cases = vec![
        spec_with(&world, json(r#"{"amount":1,"to":"acct_1"}"#)),
        spec_with(&world, json(r#"{"memo":"José"}"#)),
        spec_with(&world, object(&[("", json("1"))])),
        spec_with(&world, many(3, 3 * MAX_DISPLAY_FIELD_CHARS)),
        spec_with(&world, many(MAX_DISPLAY_ARGUMENTS, MAX_DISPLAY_TOTAL_CHARS)),
        spec_with(
            &world,
            object(&[("memo", Value::from("\u{202E}".repeat(300)))]),
        ),
        annotated(
            json(r#"{"to":"acct_1"}"#),
            vec![metadata("acount", None, "s")],
        ),
        annotated(
            json(r#"{"to":"acct_1"}"#),
            vec![metadata(
                "to",
                Some(&"r".repeat(MAX_DISPLAY_TOTAL_CHARS)),
                "s",
            )],
        ),
    ];
    let mut refusals = Vec::new();
    for spec in cases {
        let verdict = displayable(&spec);
        let registered = register_spec(&world, spec).map(|_| ());
        match verdict {
            Ok(()) => assert_eq!(registered, Ok(())),
            Err(refusal) => {
                assert_eq!(registered, Err(ApprovalError::Invalid(refusal.message())));
                refusals.push(refusal);
            }
        }
    }
    // Arguments that are not an object, or too many of them: both refuse, registration on
    // its own earlier check of the subject.
    for (spec, refusal) in [
        (
            spec_with(&world, json("[]")),
            DisplayRefusal::ArgumentsNotAnObject,
        ),
        (
            spec_with(&world, many(MAX_DISPLAY_ARGUMENTS + 1, 0)),
            DisplayRefusal::TooManyArguments,
        ),
    ] {
        assert_eq!(displayable(&spec), Err(refusal));
        assert!(register_spec(&world, spec).is_err());
    }
    assert_eq!(
        refusals,
        vec![
            DisplayRefusal::EmptyArgumentName,
            DisplayRefusal::FieldTooLong,
            DisplayRefusal::PageTooLong,
            DisplayRefusal::FieldMostlyEscapes,
            DisplayRefusal::MetadataForUnknownArgument,
            DisplayRefusal::FieldTooLong,
        ]
    );
}

/// Characters for the properties below: every kind the rule must handle, astral included.
fn any_unicode_char() -> impl Strategy<Value = char> {
    prop_oneof![
        4 => any::<char>(),
        3 => prop::char::range('\u{0020}', '\u{007E}'),
        1 => prop::char::range('\u{0300}', '\u{036F}'),
        1 => prop::char::range('\u{1AB0}', '\u{1AFF}'),
        1 => prop::char::range('\u{20D0}', '\u{20FF}'),
        1 => prop::char::range('\u{0590}', '\u{08FF}'),
        1 => prop::char::range('\u{FB1D}', '\u{FDFF}'),
        1 => prop::char::range('\u{FE70}', '\u{FEFC}'),
        1 => prop::char::range('\u{10800}', '\u{10FFF}'),
        1 => prop::char::range('\u{1E800}', '\u{1EFFF}'),
        1 => prop::char::range('\u{1F300}', '\u{1FAFF}'),
        2 => prop::sample::select(vec![
            // Format characters.
            '\u{00AD}', '\u{0600}', '\u{061C}', '\u{06DD}', '\u{070F}', '\u{180E}', '\u{200B}',
            '\u{200D}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2060}', '\u{2066}',
            '\u{2069}', '\u{FEFF}', '\u{FFF9}', '\u{110BD}', '\u{1BCA0}', '\u{1D173}',
            '\u{E0001}', '\u{E0041}',
            // Confusables and canonical equivalents of ASCII.
            '\u{0430}', '\u{0435}', '\u{043E}', '\u{0391}', '\u{039F}', '\u{037E}', '\u{0131}',
            '\u{212A}', '\u{FF41}', '\u{2044}', '\u{2215}', '\u{00E9}', '\u{01C3}', '\u{2010}',
            // Unassigned, noncharacters, private use, controls, separators.
            '\u{0378}', '\u{50000}', '\u{FFFF}', '\u{10FFFF}', '\u{E000}', '\u{0000}',
            '\u{001B}', '\u{007F}', '\u{0085}', '\u{00A0}', '\u{2028}', '\u{3000}',
            // What the notation itself uses.
            '\\', '"', 'u', '0', ' ',
        ]),
    ]
}

fn any_unicode_text(max: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(any_unicode_char(), 0..max).prop_map(|chars| chars.into_iter().collect())
}

/// `text` with the character at `at` (modulo its length) replaced by `with`, or `with`
/// appended when `text` is empty.
fn mutate(text: &str, at: usize, with: char) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        chars.push(with);
    } else {
        let index = at.checked_rem(chars.len()).unwrap();
        chars[index] = with;
    }
    chars.into_iter().collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// A plain-text field is written only in characters the rule allows raw, reads back
    /// exactly (so the rendering is injective), and two texts that differ are shown
    /// differently in a character a reader can see.
    #[test]
    fn any_text_is_written_in_printable_ascii_and_injectively(
        text in any_unicode_text(48),
        at in any::<usize>(),
        with in any_unicode_char(),
    ) {
        let shown = sanitize_display_text(&text, usize::MAX).unwrap();
        prop_assert!(obeys_the_rule(shown.as_str()), "{:?}", shown.as_str());
        prop_assert!(!shown.as_str().starts_with(' ') && !shown.as_str().ends_with(' '));
        prop_assert_eq!(shown_label(shown.as_str()), text.clone());

        let other = mutate(&text, at, with);
        if other != text {
            let shown_other = sanitize_display_text(&other, usize::MAX).unwrap();
            prop_assert_ne!(visible(shown.as_str()), visible(shown_other.as_str()));
        }
    }

    /// The same for a signed argument: its name and its value, on the page and in the
    /// notice.
    #[test]
    fn any_argument_is_written_in_printable_ascii_and_injectively(
        name in any_unicode_text(12),
        // At most 12 + 2 * 24 = 60 code points are escapes: under the field bound of 64.
        text in any_unicode_text(24),
        at in any::<usize>(),
        with in any_unicode_char(),
    ) {
        prop_assume!(!name.is_empty());
        let world = TestWorld::new();
        let value = Value::Array(vec![Value::from(text.as_str()), object(&[(name.as_str(), Value::from(text.as_str()))])]);
        let ticket = register(&world, object(&[(name.as_str(), value.clone())])).unwrap();
        let (page, notice) = render(&ticket);
        let row = &page.arguments[0];
        prop_assert!(obeys_the_rule(row.name.as_str()), "{:?}", row.name.as_str());
        prop_assert!(obeys_the_rule(row.canonical_value.as_str()), "{:?}", row.canonical_value.as_str());
        prop_assert!(obeys_the_rule(notice.key_arguments[0].as_str()));
        prop_assert_eq!(parse(row.canonical_value.as_str().as_bytes(), &Limits::DEFAULT).unwrap(), value);

        let other = mutate(&text, at, with);
        if other != text {
            let ticket = register(&world, object(&[(name.as_str(), Value::from(other.as_str()))])).unwrap();
            let shown_other = render(&ticket).0.arguments[0].canonical_value.as_str().to_owned();
            let ticket = register(&world, object(&[(name.as_str(), Value::from(text.as_str()))])).unwrap();
            let shown = render(&ticket).0.arguments[0].canonical_value.as_str().to_owned();
            prop_assert_ne!(visible(&shown), visible(&shown_other));
        }
    }
}
