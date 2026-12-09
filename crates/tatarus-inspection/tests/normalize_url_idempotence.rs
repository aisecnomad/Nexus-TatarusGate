//! `normalize_url` returns a fixed point: normalizing its output again gives
//! the same string (F-1, found by the `fuzz_inspection_stream` target).
//!
//! The trust index (`zones.rs`) keys values on the normalized URL. No call
//! site normalizes twice today, but a normalized URL that came back as raw
//! input (for example, copied out of a tool result) would have been keyed
//! differently from its source. The cause was whitespace: the input is trimmed
//! before the fragment is dropped and before `normalize_path` drops a trailing
//! slash, so whitespace could end the output, and the next pass trimmed it.
//! Whitespace inside the path and query is now percent-encoded, as the WHATWG
//! URL parser encodes it there, so the output never ends in whitespace.

// Integration tests are compiled as their own crate, where the workspace's
// lints allow only inside test functions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use tatarus_inspection::normalize_url;

/// Inputs that once normalized to a string ending in whitespace, with the
/// fixed point each must now reach in one step.
const FIXED_POINTS: &[(&str, &str)] = &[
    // The fuzzer's reproducer: whitespace that ends the query, before `#`.
    ("a://b? #", "a://b/?%20"),
    ("https://docs.example/?q= #", "https://docs.example/?q=%20"),
    // Whitespace that ends the path once `normalize_path` drops the slash.
    ("a://b/x /", "a://b/x%20"),
    ("a://b/x /?q", "a://b/x%20?q"),
    ("a://b/x /.", "a://b/x%20"),
    // Whitespace that `str::trim` removes and ASCII trimming does not.
    ("a://b/x\u{3000}/", "a://b/x%E3%80%80"),
    ("a://b/?\u{a0}#", "a://b/?%C2%A0"),
    ("a://b/x\u{2028}/", "a://b/x%E2%80%A8"),
    // Whitespace that ends the path right before `?` or `#`. These pin that
    // whitespace is encoded before `normalize_path` runs, which trims the end
    // of the path: encoded after it, `x/.. ` would resolve as the dot segment
    // `..` and `x ` would equal `x`. `..%20` is not a dot segment for WHATWG
    // either, so these outputs match the request a client sends.
    ("http://b/x/.. ?q", "http://b/x/..%20?q"),
    ("http://b/x/. #f", "http://b/x/.%20"),
    ("http://b/x ?q", "http://b/x%20?q"),
    ("http://b/x/..\u{3000}?q", "http://b/x/..%E3%80%80?q"),
];

#[test]
fn a_url_that_ended_in_whitespace_now_normalizes_to_a_fixed_point_in_one_step() {
    for (input, expected) in FIXED_POINTS {
        let once = normalize_url(input).unwrap();
        assert_eq!(&once, expected, "normalize_url({input:?})");
        assert_eq!(
            normalize_url(&once).unwrap(),
            once,
            "normalize_url is not idempotent on {input:?}"
        );
    }
}

#[test]
fn a_space_and_its_percent_encoding_name_the_same_url() {
    let raw = normalize_url("https://a.example/x y/?q=1 2").unwrap();
    let encoded = normalize_url("https://a.example/x%20y/?q=1%202").unwrap();
    assert_eq!(raw, "https://a.example/x%20y?q=1%202");
    assert_eq!(raw, encoded);
}

/// Pins a deliberate divergence from WHATWG, which strips only C0 controls and
/// space at the ends (and refuses U+3000 before the scheme). Trimming less is a
/// policy change for `INS-091`, not part of F-1.
#[test]
fn whitespace_around_the_whole_input_is_still_trimmed_and_not_encoded() {
    assert_eq!(
        normalize_url(" \u{3000}https://a.example/x?q \u{a0}").unwrap(),
        "https://a.example/x?q"
    );
}

#[test]
fn whitespace_in_the_host_is_still_refused() {
    for input in ["https://a .example/", "https://a.example /x", "a://b #"] {
        assert!(normalize_url(input).is_err(), "{input:?} was accepted");
    }
}

/// Pieces of a path, query and fragment, chosen for what normalization
/// treats specially: separators, dot segments, percent escapes (decoded,
/// kept or refused), backslashes and every kind of whitespace that
/// `str::trim` removes.
const TAIL_PIECES: &[&str] = &[
    "/", "?", "#", ".", "..", "\\", " ", "\u{a0}", "\u{2028}", "\u{3000}", "a", "Z", "~", "%",
    "%2E", "%2e", "%20", "%41", "%2F", "%3F", "%23", "%25", "%C3%A9", "\u{e9}", "=", "&",
];

fn url_like() -> impl Strategy<Value = String> {
    (
        prop::sample::select(&["http", "HTTPS", "a", "file", "x+y"][..]),
        prop::sample::select(&["b", "Docs.Example", "x.y.", "%41b", "[::1]", ""][..]),
        prop::sample::select(&["", ":80", ":443", ":0080", ":8080"][..]),
        prop::collection::vec(prop::sample::select(TAIL_PIECES), 0..16),
        prop::sample::select(&["", " ", "\u{3000}", "\t"][..]),
    )
        .prop_map(|(scheme, host, port, tail, pad)| {
            format!("{pad}{scheme}://{host}{port}{}{pad}", tail.concat())
        })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 4096,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn normalize_url_is_idempotent(input in url_like()) {
        if let Ok(once) = normalize_url(&input) {
            prop_assert!(
                !once.ends_with(char::is_whitespace) && !once.starts_with(char::is_whitespace),
                "{:?} normalized to {:?}", input, once
            );
            prop_assert_eq!(normalize_url(&once), Ok(once.clone()), "input {:?}", input);
        }
    }
}
