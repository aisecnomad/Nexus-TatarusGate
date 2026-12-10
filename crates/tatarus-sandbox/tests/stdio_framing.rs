//! Framing between Streamable HTTP and a stdio server: one decided message
//! is one line, whatever bytes it holds, and an untrusted server cannot make
//! the shim buffer without bound or relay bytes that are not a message
//! (`SBX-010`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use proptest::prelude::*;
use tatarus_canon::{Limits, parse, to_canonical_bytes};
use tatarus_sandbox::stdio::{FrameError, StdioLimits, StdoutFramer, to_stdin_line};

const LIMITS: StdioLimits = StdioLimits::DEFAULT;

fn canonical(bytes: &[u8]) -> Vec<u8> {
    to_canonical_bytes(&parse(bytes, &Limits::DEFAULT).unwrap())
}

/// The line breaks a line reader may split on: LF, CR, and the three
/// characters JSON allows raw inside a string.
fn has_line_break(bytes: &[u8]) -> bool {
    let text = std::str::from_utf8(bytes).unwrap();
    text.chars()
        .any(|c| matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}'))
}

#[test]
fn a_pretty_printed_request_becomes_one_line_that_means_the_same() {
    let body = b"{\r\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1,\n  \"method\": \"tools/call\",\n  \"params\": {\"name\": \"echo\", \"arguments\": {\"text\": \"a\\nb\"}}\n}\n";
    let line = to_stdin_line(body, &LIMITS).unwrap();
    assert_eq!(line.last(), Some(&b'\n'));
    let (message, _) = line.split_at(line.len() - 1);
    assert!(!has_line_break(message));
    assert_eq!(canonical(message), canonical(body));
    // The escaped line feed inside the string is untouched.
    assert!(message.windows(4).any(|window| window == b"a\\nb"));
}

#[test]
fn two_messages_in_one_body_are_refused_not_relayed() {
    // The gateway decided on the first. The second must never reach the
    // server.
    let first = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read"}}"#;
    let second = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_all"}}"#;
    for separator in ["\n", "\r\n", " ", "", "\u{2028}"] {
        let body = format!("{first}{separator}{second}");
        assert_eq!(
            to_stdin_line(body.as_bytes(), &LIMITS),
            Err(FrameError::NotJson),
            "{separator:?}"
        );
    }
}

#[test]
fn line_separators_inside_a_string_are_escaped_and_the_string_is_unchanged() {
    let body = "{\"method\":\"tools/call\",\"params\":{\"text\":\"one\u{2028}two\u{2029}three\u{85}four\"}}";
    let line = to_stdin_line(body.as_bytes(), &LIMITS).unwrap();
    let (message, _) = line.split_at(line.len() - 1);
    assert!(!has_line_break(message));
    let text = std::str::from_utf8(message).unwrap();
    assert!(text.contains(concat!(
        "one",
        "\\",
        "u2028two",
        "\\",
        "u2029three",
        "\\",
        "u0085four"
    )));
    assert_eq!(canonical(message), canonical(body.as_bytes()));
}

#[test]
fn neighbours_of_the_escaped_characters_pass_through_untouched() {
    // U+2027 and U+202A share two leading bytes with U+2028; U+0084 and
    // U+0086 share one with U+0085; U+00A8 has the byte 0xA8 in second place.
    let body = "{\"k\":\"\u{2027}\u{202A}\u{84}\u{86}\u{A8}\u{E000}é\"}";
    let line = to_stdin_line(body.as_bytes(), &LIMITS).unwrap();
    assert_eq!(&line[..line.len() - 1], body.as_bytes());
}

#[test]
fn only_a_json_object_is_a_message() {
    for body in [
        "[1,2]",
        "\"text\"",
        "42",
        "null",
        "true",
        "[{\"jsonrpc\":\"2.0\"}]",
    ] {
        assert_eq!(
            to_stdin_line(body.as_bytes(), &LIMITS),
            Err(FrameError::NotAnObject),
            "{body}"
        );
    }
    for body in [
        "",
        "{",
        "{\"a\":1,\"a\":2}",
        "{\"a\":1}x",
        "\u{feff}{}",
        "{\"a\":\"\x01\"}",
    ] {
        assert_eq!(
            to_stdin_line(body.as_bytes(), &LIMITS),
            Err(FrameError::NotJson),
            "{body:?}"
        );
    }
    assert_eq!(
        to_stdin_line(b"{\"a\":\xff}", &LIMITS),
        Err(FrameError::NotJson)
    );
}

#[test]
fn a_request_over_the_limit_is_refused() {
    let limits = StdioLimits {
        max_request_bytes: 32,
        ..LIMITS
    };
    let fits = format!("{{\"k\":\"{}\"}}", "a".repeat(24));
    assert_eq!(fits.len(), 32);
    assert!(to_stdin_line(fits.as_bytes(), &limits).is_ok());
    let over = format!("{{\"k\":\"{}\"}}", "a".repeat(25));
    assert_eq!(
        to_stdin_line(over.as_bytes(), &limits),
        Err(FrameError::TooLarge)
    );
}

#[test]
fn the_limit_is_on_the_line_written_not_only_on_the_body_read() {
    // Escaping a line separator turns two or three bytes into six. A body
    // that fits can therefore make a line that does not, and the limit is
    // the server's protection, so it is the line that is measured.
    let body = "{\"k\":\"\u{2028}\u{2028}\u{2028}\u{2028}\"}";
    let limits = StdioLimits {
        max_request_bytes: body.len(),
        ..LIMITS
    };
    assert_eq!(
        to_stdin_line(body.as_bytes(), &limits),
        Err(FrameError::TooLarge)
    );
    // With room for the escapes it is written, and the line is that long.
    let escaped_len = body.len() + 4 * 3;
    let roomy = StdioLimits {
        max_request_bytes: escaped_len,
        ..LIMITS
    };
    let line = to_stdin_line(body.as_bytes(), &roomy).unwrap();
    assert_eq!(line.len(), escaped_len + 1);
    let one_short = StdioLimits {
        max_request_bytes: escaped_len - 1,
        ..LIMITS
    };
    assert_eq!(
        to_stdin_line(body.as_bytes(), &one_short),
        Err(FrameError::TooLarge)
    );
    // A line exactly at the limit is written: four line feeds dropped pay
    // for the four bytes one escape adds.
    let level = "{\"k\":\"\u{85}\"}\n\n\n\n";
    let exact = StdioLimits {
        max_request_bytes: level.len(),
        ..LIMITS
    };
    let line = to_stdin_line(level.as_bytes(), &exact).unwrap();
    assert_eq!(line.len(), level.len() + 1);
}

#[test]
fn a_carriage_return_inside_a_servers_message_is_not_relayed() {
    // A raw carriage return between tokens is valid JSON. Relayed as it is,
    // a transport that frames by lines, as server-sent events do, would cut
    // the message in two at a place the server chose.
    let mut framer = StdoutFramer::new(LIMITS);
    let messages = framer
        .push(b"{\"id\":1,\r\"result\":\r\r{\"ok\":true}}\r\n{\r\"id\":2}\n")
        .unwrap();
    assert_eq!(
        messages,
        vec![
            b"{\"id\":1,\"result\":{\"ok\":true}}".to_vec(),
            b"{\"id\":2}".to_vec()
        ]
    );
    // Inside a string a raw carriage return is not JSON at all.
    let mut framer = StdoutFramer::new(LIMITS);
    assert_eq!(
        framer.push(b"{\"id\":\"a\rb\"}\n"),
        Err(FrameError::NotJson)
    );
}

#[test]
fn server_output_is_cut_into_messages_at_line_feeds() {
    let mut framer = StdoutFramer::new(LIMITS);
    let messages = framer
        .push(b"{\"id\":1,\"result\":{}}\n\n{\"id\":2,\"result\":{}}\r\n{\"id\":3")
        .unwrap();
    assert_eq!(
        messages,
        vec![
            b"{\"id\":1,\"result\":{}}".to_vec(),
            b"{\"id\":2,\"result\":{}}".to_vec()
        ]
    );
    assert_eq!(
        framer.push(b",\"result\":{}}").unwrap(),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(
        framer.push(b"\n").unwrap(),
        vec![b"{\"id\":3,\"result\":{}}".to_vec()]
    );
    assert_eq!(framer.finish(), Ok(()));
}

#[test]
fn a_line_that_is_not_a_message_stops_the_framer_for_good() {
    for (bad, error) in [
        (&b"not json\n"[..], FrameError::NotJson),
        (b"[1]\n", FrameError::NotAnObject),
        (b"{\"a\":1}{\"b\":2}\n", FrameError::NotJson),
        (b"{\"a\":1,\"a\":2}\n", FrameError::NotJson),
        (b"\xff\xfe\n", FrameError::NotJson),
    ] {
        let mut framer = StdoutFramer::new(LIMITS);
        // A good message in the same chunk is not returned either: the
        // caller ends the server, it does not go on relaying.
        let mut chunk = b"{\"id\":1}\n".to_vec();
        chunk.extend_from_slice(bad);
        assert_eq!(framer.push(&chunk), Err(error));
        assert!(framer.is_stopped());
        assert_eq!(framer.push(b"{\"id\":2}\n"), Err(FrameError::Stopped));
        assert_eq!(framer.finish(), Err(FrameError::Stopped));
    }
}

#[test]
fn a_line_is_never_buffered_past_the_limit() {
    let limits = StdioLimits {
        max_response_bytes: 16,
        ..LIMITS
    };
    // Exactly at the limit, with and without a carriage return.
    let fits = format!("{{\"k\":\"{}\"}}", "a".repeat(8));
    assert_eq!(fits.len(), 16);
    for ending in ["\n", "\r\n"] {
        let mut framer = StdoutFramer::new(limits);
        assert_eq!(
            framer.push(format!("{fits}{ending}").as_bytes()).unwrap(),
            vec![fits.clone().into_bytes()]
        );
    }
    // One byte over, complete.
    let over = format!("{{\"k\":\"{}\"}}\n", "a".repeat(9));
    assert_eq!(
        StdoutFramer::new(limits).push(over.as_bytes()),
        Err(FrameError::TooLarge)
    );
    // A server that never sends a line feed is stopped as soon as it passes
    // the limit, one byte at a time, without waiting for the end.
    let mut framer = StdoutFramer::new(limits);
    let mut fed = 0;
    let result = loop {
        match framer.push(b"a") {
            Ok(messages) => {
                assert!(messages.is_empty());
                fed += 1;
                assert!(fed <= 17, "the framer buffered past its limit");
            }
            Err(error) => break error,
        }
    };
    assert_eq!((result, fed), (FrameError::TooLarge, 17));
    assert!(framer.is_stopped());
}

#[test]
fn output_that_ends_in_the_middle_of_a_message_is_not_relayed() {
    let mut framer = StdoutFramer::new(LIMITS);
    assert!(framer.push(b"{\"id\":1}\n{\"id\":2").unwrap().len() == 1);
    assert_eq!(framer.finish(), Err(FrameError::NotJson));
}

fn json_text() -> impl Strategy<Value = String> {
    // Strings that mix ordinary text with every character the framing cares
    // about.
    prop::collection::vec(
        prop_oneof![
            Just("\n".to_owned()),
            Just("\r".to_owned()),
            Just("\u{85}".to_owned()),
            Just("\u{2028}".to_owned()),
            Just("\u{2029}".to_owned()),
            Just("\u{2027}".to_owned()),
            Just("\"".to_owned()),
            Just("\\".to_owned()),
            "[a-z0-9 {}\\[\\]:,é\u{4e16}]{0,6}",
        ],
        0..8,
    )
    .prop_map(|parts| parts.concat())
}

fn json_value() -> impl Strategy<Value = serde_json::Value> {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::from),
        (-1_000_000i64..1_000_000).prop_map(serde_json::Value::from),
        json_text().prop_map(serde_json::Value::from),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(serde_json::Value::from),
            prop::collection::btree_map(json_text(), inner, 0..4)
                .prop_map(|map| serde_json::Value::Object(map.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// For any JSON object, printed compactly or across lines: the line
    /// written to the server holds exactly one line break, its last byte, and
    /// parses to the same value as the body.
    #[test]
    fn any_object_becomes_exactly_one_line_with_the_same_meaning(
        members in prop::collection::btree_map(json_text(), json_value(), 0..5),
        pretty in any::<bool>(),
    ) {
        let value = serde_json::Value::Object(members.into_iter().collect());
        let body = if pretty {
            serde_json::to_vec_pretty(&value).unwrap()
        } else {
            serde_json::to_vec(&value).unwrap()
        };
        let line = to_stdin_line(&body, &LIMITS).unwrap();
        prop_assert_eq!(line.last(), Some(&b'\n'));
        let (message, _) = line.split_at(line.len() - 1);
        prop_assert!(!has_line_break(message));
        prop_assert_eq!(canonical(message), canonical(&body));
    }

    /// However the server's output is cut into reads, the same messages come
    /// out.
    #[test]
    fn the_messages_do_not_depend_on_how_the_output_is_chunked(
        values in prop::collection::vec(
            prop::collection::btree_map("[a-z]{1,4}", json_value(), 0..4), 1..6),
        cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..12),
    ) {
        let lines: Vec<Vec<u8>> = values
            .into_iter()
            .map(|members| {
                let value = serde_json::Value::Object(members.into_iter().collect());
                to_stdin_line(&serde_json::to_vec(&value).unwrap(), &LIMITS).unwrap()
            })
            .collect();
        let stream = lines.concat();
        let expected: Vec<Vec<u8>> = lines
            .iter()
            .map(|line| line[..line.len() - 1].to_vec())
            .collect();

        let mut whole = StdoutFramer::new(LIMITS);
        prop_assert_eq!(whole.push(&stream).unwrap(), expected.clone());

        let mut points: Vec<usize> = cuts.iter().map(|cut| cut.index(stream.len() + 1)).collect();
        points.sort_unstable();
        let mut framer = StdoutFramer::new(LIMITS);
        let mut got = Vec::new();
        let mut start = 0;
        for point in points.into_iter().chain([stream.len()]) {
            got.extend(framer.push(&stream[start..point]).unwrap());
            start = point;
        }
        prop_assert_eq!(got, expected);
        prop_assert_eq!(framer.finish(), Ok(()));
    }
}
