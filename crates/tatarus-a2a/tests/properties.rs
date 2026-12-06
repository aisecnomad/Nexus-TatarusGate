//! Properties of `classify` over inputs that nobody wrote by hand.
//!
//! * It never panics, whatever the bytes and the headers.
//! * A request that is accepted is read as an independent JSON reader reads
//!   the same bytes, at the place the protocol puts each identifier. This is
//!   the property that matters: it says that no byte string is read one way
//!   by the gateway and another by a different parser. The bodies are made by
//!   editing valid requests (bytes, and the names and values of strings), so
//!   that most of them are close to valid and many are accepted.
//! * What is forwarded reads back as the request it came from.

// Integration tests assert with `unwrap` and `panic`, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Template, envelope, headers_for, pointer, templates};
use http::{HeaderMap, HeaderValue};
use proptest::prelude::*;
use serde_json::Value;
use tatarus_a2a::{Form, VERSION_HEADER, classify};

/// A request body with one of the valid requests of `common` as its source.
fn source_bodies() -> Vec<(usize, Vec<u8>)> {
    templates()
        .iter()
        .enumerate()
        .map(|(index, t)| (index, envelope(t, &t.params)))
        .collect()
}

/// Strings that a mutation puts in place of a string of the request: names a
/// protocol library reads, identifiers, and things that are neither.
const DICTIONARY: &[&str] = &[
    "id",
    "taskId",
    "task_id",
    "contextId",
    "context_id",
    "messageId",
    "message_id",
    "referenceTaskIds",
    "reference_task_ids",
    "tenant",
    "metadata",
    "kind",
    "text",
    "url",
    "uri",
    "bytes",
    "raw",
    "data",
    "file",
    "parts",
    "message",
    "role",
    "user",
    "ROLE_USER",
    "ROLE_AGENT",
    "victim",
    "t9",
    "",
    " ",
    "a b",
    "\u{0}",
    "https://hooks.example.com/b",
    "http://hooks.example.com/b",
    "https://127.0.0.1/a",
    "2026-12-06T10:20:30Z",
    "TASK_STATE_WORKING",
    "message",
    "\\u0069d",
];

#[derive(Debug, Clone)]
enum Edit {
    Replace(usize, u8),
    Insert(usize, u8),
    Delete(usize),
    Duplicate(usize, usize),
    /// Swaps the `n`th string literal of the body for a dictionary string.
    Swap(usize, usize),
}

fn edit() -> impl Strategy<Value = Edit> {
    // Byte edits mostly break the JSON, and a name or value swapped for
    // another string mostly does not, so the swaps are the bulk: they are
    // what reaches requests that are accepted and mean something else.
    prop_oneof![
        1 => (any::<usize>(), any::<u8>()).prop_map(|(i, b)| Edit::Replace(i, b)),
        1 => (any::<usize>(), any::<u8>()).prop_map(|(i, b)| Edit::Insert(i, b)),
        1 => any::<usize>().prop_map(Edit::Delete),
        1 => (any::<usize>(), 1_usize..24).prop_map(|(i, n)| Edit::Duplicate(i, n)),
        8 => (any::<usize>(), 0..DICTIONARY.len()).prop_map(|(i, d)| Edit::Swap(i, d)),
    ]
}

/// `i` taken modulo `len`, without a panic or an overflow.
fn at(i: usize, len: usize) -> usize {
    i.checked_rem(len).unwrap_or(0)
}

fn apply(mut body: Vec<u8>, edit: &Edit) -> Vec<u8> {
    let len = body.len();
    if len == 0 {
        return body;
    }
    match *edit {
        Edit::Replace(i, b) => {
            if let Some(slot) = body.get_mut(at(i, len)) {
                *slot = b;
            }
        }
        Edit::Insert(i, b) => body.insert(at(i, len), b),
        Edit::Delete(i) => {
            body.remove(at(i, len));
        }
        Edit::Duplicate(i, n) => {
            let start = at(i, len);
            let end = start.saturating_add(n).min(len);
            let chunk = body.get(start..end).map(<[u8]>::to_vec).unwrap_or_default();
            body.splice(end..end, chunk);
        }
        Edit::Swap(i, d) => {
            // The string literals of the body: spans between unescaped quotes.
            let mut spans = Vec::new();
            let mut open = None;
            let mut escaped = false;
            for (position, &b) in body.iter().enumerate() {
                match (open, b) {
                    (Some(_), b'\\') if !escaped => escaped = true,
                    (Some(start), b'"') if !escaped => {
                        spans.push((start, position));
                        open = None;
                        escaped = false;
                    }
                    (None, b'"') => open = Some(position.saturating_add(1)),
                    _ => escaped = false,
                }
            }
            if let Some(&(start, end)) = spans.get(at(i, spans.len())) {
                let word = DICTIONARY
                    .get(at(d, DICTIONARY.len()))
                    .copied()
                    .unwrap_or("");
                let mut json = serde_json::to_string(word).unwrap().into_bytes();
                // `to_string` adds the quotes, and the span has none.
                json.remove(0);
                json.pop();
                body.splice(start..end, json);
            }
        }
    }
    body
}

fn header_variants(form: Form, wrong: u8) -> HeaderMap {
    let mut headers = headers_for(form);
    match wrong % 8 {
        0 => {
            headers.clear();
        }
        1 => {
            headers.insert(VERSION_HEADER, HeaderValue::from_static("0.3"));
        }
        2 => {
            headers.insert(VERSION_HEADER, HeaderValue::from_static("1.0"));
        }
        3 => {
            headers.append(VERSION_HEADER, HeaderValue::from_static("1.0"));
        }
        _ => {}
    }
    headers
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 1024, ..ProptestConfig::default() })]

    #[test]
    fn it_never_panics_on_any_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
        form in prop_oneof![Just(Form::Current), Just(Form::Legacy)],
        wrong in any::<u8>(),
    ) {
        drop(classify(&header_variants(form, wrong), &bytes));
    }

    #[test]
    fn it_never_panics_on_edited_requests(
        which in 0..source_bodies().len(),
        edits in proptest::collection::vec(edit(), 0..6),
        wrong in any::<u8>(),
    ) {
        let (index, body) = source_bodies().swap_remove(which);
        let form = templates()[index].form;
        let body = edits.iter().fold(body, apply);
        drop(classify(&header_variants(form, wrong), &body));
    }

    /// The property that matters: when the gateway accepts a body, an
    /// independent parser reads the same identifiers from it, at the places
    /// the protocol puts them.
    #[test]
    fn an_accepted_request_is_read_as_an_independent_parser_reads_it(
        which in 0..source_bodies().len(),
        edits in proptest::collection::vec(edit(), 1..5),
    ) {
        let (index, body) = source_bodies().swap_remove(which);
        let source = &templates()[index];
        let body = edits.iter().fold(body, apply);
        let Ok(request) = classify(&headers_for(source.form), &body) else {
            return Ok(());
        };
        // The gateway accepts it, so a lenient parser must read it too.
        let value: Value = serde_json::from_slice(&body)
            .expect("the gateway accepted a body that another parser cannot read");
        let reader = templates()
            .into_iter()
            .find(|t: &Template| t.operation == request.operation() && t.form == request.form())
            .expect("a template for every operation");
        let params = &value["params"];
        let text = |path: Option<&str>| -> Option<String> {
            path.and_then(|p| pointer(params_root(params), p))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        prop_assert_eq!(request.task_id().map(str::to_owned), text(reader.task));
        prop_assert_eq!(request.context_id().map(str::to_owned), text(reader.context));
        prop_assert_eq!(request.config_id().map(str::to_owned), text(reader.config));
        prop_assert_eq!(request.tenant().map(str::to_owned), text(reader.tenant));
        let references: Vec<String> = reader
            .references
            .and_then(|p| pointer(params_root(params), p))
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default();
        prop_assert_eq!(request.reference_task_ids(), references.as_slice());
        // And the method is the one it was sent under.
        prop_assert_eq!(value["method"].as_str(), Some(request.operation().method(request.form()).unwrap()));
    }

    #[test]
    fn what_is_forwarded_reads_back_as_the_same_request(
        which in 0..source_bodies().len(),
        edits in proptest::collection::vec(edit(), 0..4),
    ) {
        let (index, body) = source_bodies().swap_remove(which);
        let source = &templates()[index];
        let body = edits.iter().fold(body, apply);
        let headers = headers_for(source.form);
        let Ok(first) = classify(&headers, &body) else {
            return Ok(());
        };
        let forwarded = first.canonical_bytes();
        let second = classify(&headers, &forwarded).expect("what is forwarded is accepted");
        prop_assert_eq!(&first, &second);
        prop_assert_eq!(forwarded, second.canonical_bytes());
    }
}

#[test]
fn the_editing_reaches_accepted_requests_that_differ_from_their_source() {
    // Without this, the properties above could pass because every edit
    // breaks the request. A fixed seed makes the count repeatable; about
    // 180, 175 and 53 are reached, and the floors are half of that.
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7; 32]),
    );
    let strategy = (
        0..source_bodies().len(),
        proptest::collection::vec(edit(), 1..5),
    );
    let (mut accepted, mut different, mut renamed) = (0_u32, 0_u32, 0_u32);
    for _ in 0..4000 {
        let (which, edits) = strategy.new_tree(&mut runner).unwrap().current();
        let (index, body) = source_bodies().swap_remove(which);
        let source = &templates()[index];
        let edited = edits.iter().fold(body.clone(), apply);
        let Ok(request) = classify(&headers_for(source.form), &edited) else {
            continue;
        };
        accepted += 1;
        if edited != body {
            different += 1;
            // The edit moved a task identifier to a different value.
            let original = classify(&headers_for(source.form), &body).unwrap();
            if request.task_id() != original.task_id()
                || request.context_id() != original.context_id()
            {
                renamed += 1;
            }
        }
    }
    assert!(
        accepted >= 90,
        "only {accepted} edited requests were accepted"
    );
    assert!(
        different >= 85,
        "only {different} accepted requests differ from their source"
    );
    assert!(
        renamed >= 25,
        "only {renamed} accepted requests read differently from their source"
    );
}

/// `pointer` in `common` takes paths written from the envelope (`/params/..`)
/// and a `params` value; this is the value itself.
const fn params_root(params: &Value) -> &Value {
    params
}
