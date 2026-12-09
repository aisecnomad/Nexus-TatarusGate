//! The canonicalisation vectors every other implementation replays (CR-18).
//!
//! `tests/fixtures/conformance/canonical/` at the repository root holds one
//! file, `vectors.json`, and its `SHA256SUMS`. The TypeScript conformance
//! runner (`conformance/test/canonical-vectors.test.ts`) and the Python
//! reference (`reference/tests/test_canonical_vectors.py`) read both without
//! a Rust toolchain. Rust is the only writer: the other two are consumers,
//! never evaluators of their own.
//!
//! Each case below states by hand whether the strict reader accepts it, and
//! the test fails if the code disagrees, so the file records what the cases
//! say and not merely what the code happens to do. For an accepted case the
//! file carries the RFC 8785 bytes and their SHA-256; for a refused case it
//! carries the kind of refusal. Reading the canonical bytes back must be
//! accepted and written unchanged.
//!
//! To rewrite the file after adding a case, run
//! `TATARUS_WRITE_FIXTURES=1 cargo test -p tatarus-canon --test canonical_vectors`
//! and commit the result with the new `SHA256SUMS`. Without the variable the
//! test asserts that the committed files are what the cases say.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use tatarus_canon::{Limits, ParseError, parse, to_canonical_bytes};

/// The reader's limits for one case. The defaults are 1 MiB, 64 levels and
/// 200,000 values; the size and node cases use smaller ones so that the
/// boundary is inside a file a reviewer can read.
#[derive(Clone, Copy)]
struct Lim {
    max_bytes: usize,
    max_depth: usize,
    max_nodes: usize,
}

const DEFAULT: Lim = Lim {
    max_bytes: Limits::DEFAULT.max_bytes,
    max_depth: Limits::DEFAULT.max_depth,
    max_nodes: Limits::DEFAULT.max_nodes,
};

impl Lim {
    fn limits(self) -> Limits {
        Limits::new(self.max_bytes, self.max_depth, self.max_nodes)
    }
}

struct Case {
    /// A stable name other implementations report failures by.
    id: &'static str,
    /// The group of hazards the case belongs to.
    category: &'static str,
    /// The document, as bytes: some cases are not valid UTF-8.
    input: Vec<u8>,
    limits: Lim,
    /// What the strict reader does with it, decided here and not by the code.
    accepted: bool,
    /// One line on what the case pins.
    note: &'static str,
}

fn yes(id: &'static str, category: &'static str, input: &[u8], note: &'static str) -> Case {
    Case {
        id,
        category,
        input: input.to_vec(),
        limits: DEFAULT,
        accepted: true,
        note,
    }
}

fn no(id: &'static str, category: &'static str, input: &[u8], note: &'static str) -> Case {
    Case {
        id,
        category,
        input: input.to_vec(),
        limits: DEFAULT,
        accepted: false,
        note,
    }
}

fn with(mut case: Case, limits: Lim) -> Case {
    case.limits = limits;
    case
}

fn nested(depth: usize, open: &str, close: &str, inner: &str) -> Vec<u8> {
    format!("{}{inner}{}", open.repeat(depth), close.repeat(depth)).into_bytes()
}

/// A document `["aaa…"]` of exactly `len` bytes.
fn string_document(len: usize) -> Vec<u8> {
    format!("[\"{}\"]", "a".repeat(len - 4)).into_bytes()
}

fn cases() -> Vec<Case> {
    const SMALL: Lim = Lim {
        max_bytes: 4096,
        max_depth: 64,
        max_nodes: 200_000,
    };
    const FEW_NODES: Lim = Lim {
        max_bytes: 4096,
        max_depth: 64,
        max_nodes: 4,
    };
    let depth = Limits::DEFAULT.max_depth;
    vec![
        // Integers at and beyond 2^53.
        yes(
            "int-max-safe",
            "integer",
            b"[9007199254740991]",
            "2^53 - 1 is the largest integer every reader holds exactly",
        ),
        yes(
            "int-min-safe",
            "integer",
            b"[-9007199254740991]",
            "-(2^53 - 1) is the smallest",
        ),
        no(
            "int-two-pow-53",
            "integer",
            b"[9007199254740992]",
            "2^53: a reader that keeps integers and one that reads doubles disagree with its neighbour",
        ),
        no(
            "int-two-pow-53-plus-one",
            "integer",
            b"[9007199254740993]",
            "2^53 + 1 reads as 2^53 in a double",
        ),
        no(
            "int-negative-two-pow-53",
            "integer",
            b"[-9007199254740992]",
            "the rule is symmetric",
        ),
        no(
            "int-two-pow-53-with-fraction",
            "integer",
            b"[9007199254740992.0]",
            "the spelling does not matter below 10^21: the value is refused",
        ),
        no(
            "int-two-pow-53-as-exponent",
            "integer",
            b"[9.007199254740992e15]",
            "nor does an exponent",
        ),
        no(
            "int-two-pow-63",
            "integer",
            b"[9223372036854775808]",
            "2^63 is below 10^21 and refused",
        ),
        no(
            "int-two-pow-64",
            "integer",
            b"[18446744073709551616]",
            "2^64 is below 10^21 and refused",
        ),
        yes(
            "int-ten-pow-15",
            "integer",
            b"[1000000000000000]",
            "10^15 is below 2^53",
        ),
        no(
            "int-ten-pow-16",
            "integer",
            b"[10000000000000000]",
            "10^16 is above 2^53",
        ),
        no(
            "int-ten-pow-21-plain",
            "integer",
            b"[1000000000000000000000]",
            "10^21 as digits: the canonical form is 1e+21, so no plain-digit spelling is canonical",
        ),
        no(
            "int-two-pow-70-plain",
            "integer",
            b"[1180591620717411303424]",
            "2^70 as digits is refused for the same reason",
        ),
        yes(
            "int-leading-zero-fraction",
            "integer",
            b"[100.000]",
            "an integer with a zero fraction is the integer",
        ),
        // Negative zero.
        yes("neg-zero", "zero", b"[-0]", "-0 is 0"),
        yes("neg-zero-fraction", "zero", b"[-0.0]", "-0.0 is 0"),
        yes("neg-zero-exponent", "zero", b"[-0e5]", "-0e5 is 0"),
        yes(
            "neg-zero-member",
            "zero",
            b"{\"z\":-0.0}",
            "-0 inside an object is 0",
        ),
        yes(
            "underflow-is-zero",
            "zero",
            b"[1e-400]",
            "a number too small for a double is 0",
        ),
        yes(
            "neg-underflow-is-zero",
            "zero",
            b"[-1e-400]",
            "and so is its negative",
        ),
        // Floats with and without a fractional part.
        yes(
            "float-one-point-zero",
            "float",
            b"[1.0]",
            "1.0 is rewritten as 1",
        ),
        yes("float-trailing-zero", "float", b"[4.50]", "4.50 is 4.5"),
        yes(
            "float-tenth",
            "float",
            b"[0.1]",
            "0.1 is the nearest double, written shortest",
        ),
        yes(
            "float-long-tenth",
            "float",
            b"[0.10000000000000001]",
            "a longer spelling of the same double is the same number",
        ),
        yes(
            "float-half-negative",
            "float",
            b"[-1.5]",
            "a negative fraction",
        ),
        yes(
            "float-smallest",
            "float",
            b"[5e-324]",
            "the smallest positive double",
        ),
        yes(
            "float-largest",
            "float",
            b"[1.7976931348623157e308]",
            "the largest double, written with an exponent",
        ),
        yes(
            "float-millionth",
            "float",
            b"[0.000001]",
            "10^-6 is written as digits",
        ),
        yes(
            "float-ten-millionth",
            "float",
            b"[0.0000001]",
            "10^-7 is written with an exponent",
        ),
        yes(
            "float-mixed",
            "float",
            b"{\"a\":[1.0,4.50,-0,0.5,1e2]}",
            "the examples of the crate documentation",
        ),
        // Exponents.
        yes("exp-hundred", "exponent", b"[1E2]", "1E2 is 100"),
        yes("exp-half", "exponent", b"[5e-1]", "5e-1 is 0.5"),
        yes(
            "exp-ten-pow-21",
            "exponent",
            b"[1e21]",
            "10^21 is the first number written with an exponent",
        ),
        yes(
            "exp-ten-pow-21-plus",
            "exponent",
            b"[1e+21]",
            "with an explicit plus",
        ),
        yes(
            "exp-ten-pow-21-upper",
            "exponent",
            b"[1E21]",
            "with an upper-case E",
        ),
        yes(
            "exp-ten-pow-21-negative",
            "exponent",
            b"[-1e21]",
            "and negative",
        ),
        yes("exp-ten-pow-30", "exponent", b"[1e30]", "10^30 is accepted"),
        yes(
            "exp-padded-ten-pow-21",
            "exponent",
            b"[10.00E20]",
            "a spelling with the same value as the canonical form is accepted",
        ),
        yes(
            "exp-two-pow-70",
            "exponent",
            b"[1.1805916207174113e+21]",
            "the shortest spelling of the double nearest 2^70",
        ),
        no(
            "exp-ten-pow-17",
            "exponent",
            b"[1e17]",
            "10^17 is between 2^53 and 10^21 and refused however written",
        ),
        no("exp-ten-pow-20", "exponent", b"[1e20]", "so is 10^20"),
        no(
            "exp-lossy-mantissa",
            "exponent",
            b"[1.23456789012345678e30]",
            "the double it reads as is not the number written",
        ),
        no(
            "exp-leading-zeros-ten-pow-17",
            "exponent",
            b"[1e0000000000000000000017]",
            "leading zeros in the exponent do not change the value: still 10^17",
        ),
        // Large exponents.
        yes(
            "exp-ten-pow-308",
            "exponent-large",
            b"[1e308]",
            "10^308 is a double",
        ),
        no(
            "exp-ten-pow-309",
            "exponent-large",
            b"[1e309]",
            "10^309 is not",
        ),
        no(
            "exp-ten-pow-400",
            "exponent-large",
            b"[1e400]",
            "nor is 10^400",
        ),
        no(
            "exp-huge-exponent",
            "exponent-large",
            b"[1e99999999999999999999]",
            "an exponent beyond 64 bits is refused, not wrapped",
        ),
        yes(
            "exp-padded-64-chars",
            "exponent-large",
            format!("[1.{}e30]", "0".repeat(59)).as_bytes(),
            "a spelling of 64 characters at or above 10^21 is accepted",
        ),
        no(
            "exp-padded-65-chars",
            "exponent-large",
            format!("[1.{}e30]", "0".repeat(60)).as_bytes(),
            "one of 65 characters is refused whatever it means",
        ),
        yes(
            "num-spelling-4096",
            "exponent-large",
            format!("[1.{}]", "0".repeat(4094)).as_bytes(),
            "a number literal of 4,096 characters is accepted",
        ),
        no(
            "num-spelling-4097",
            "exponent-large",
            format!("[1.{}]", "0".repeat(4095)).as_bytes(),
            "a number literal of 4,097 characters is refused",
        ),
        // Duplicate keys.
        no(
            "dup-key",
            "duplicate-key",
            b"{\"a\":1,\"a\":2}",
            "a duplicate name",
        ),
        no(
            "dup-key-same-value",
            "duplicate-key",
            b"{\"a\":1,\"a\":1}",
            "a duplicate name, even with the same value",
        ),
        no(
            "dup-key-escaped",
            "duplicate-key",
            b"{\"a\":1,\"\\u0061\":2}",
            "a duplicate name hidden behind an escape",
        ),
        no(
            "dup-key-nested",
            "duplicate-key",
            b"[{\"x\":{\"a\":1,\"b\":2,\"a\":3}}]",
            "a duplicate name in a nested object",
        ),
        yes(
            "same-name-different-objects",
            "duplicate-key",
            b"{\"a\":{\"a\":1},\"b\":{\"a\":2}}",
            "one name in different objects is not a duplicate",
        ),
        // Non-UTF-8 bytes and escapes JSON does not have.
        no(
            "utf8-invalid-byte",
            "encoding",
            b"[\"\xff\"]",
            "a byte that is not UTF-8",
        ),
        no(
            "utf8-overlong",
            "encoding",
            b"[\"\xc0\xaf\"]",
            "an overlong encoding of a slash",
        ),
        no(
            "utf8-truncated",
            "encoding",
            b"[\"\xe2\x82\"]",
            "a multi-byte sequence cut short",
        ),
        no(
            "utf8-encoded-surrogate",
            "encoding",
            b"[\"\xed\xa0\x80\"]",
            "a surrogate code point encoded as UTF-8 is not UTF-8",
        ),
        no(
            "bom",
            "encoding",
            b"\xef\xbb\xbf[]",
            "a byte order mark before the document",
        ),
        no(
            "escape-hex",
            "encoding",
            b"[\"\\x41\"]",
            "an escape JSON does not have",
        ),
        no(
            "escape-short",
            "encoding",
            b"[\"\\u12\"]",
            "a \\u escape with too few digits",
        ),
        no(
            "raw-control",
            "encoding",
            b"[\"\x01\"]",
            "a raw control character inside a string",
        ),
        yes(
            "escape-canonical-forms",
            "encoding",
            b"[\"\\u0001\\b\\t\\n\\f\\r\\u001f\\\"\\\\\\/\\u00e9\\u2028\\u007f\"]",
            "control characters use the short escapes or lower-case \\u00xx; nothing else is escaped",
        ),
        yes(
            "escape-upper-hex-input",
            "encoding",
            b"[\"\\u00E9\\u001F\"]",
            "upper-case hex in the input is read; the output is the character or lower-case",
        ),
        // Lone surrogates.
        no(
            "surrogate-high-alone",
            "surrogate",
            b"[\"\\ud800\"]",
            "a high surrogate with no low surrogate after it",
        ),
        no(
            "surrogate-low-alone",
            "surrogate",
            b"[\"\\udc00\"]",
            "a low surrogate with no high surrogate before it",
        ),
        no(
            "surrogate-high-then-char",
            "surrogate",
            b"[\"\\ud800\\u0041\"]",
            "a high surrogate followed by an ordinary character",
        ),
        no(
            "surrogate-reversed",
            "surrogate",
            b"[\"\\udc00\\ud800\"]",
            "a pair in the wrong order",
        ),
        no(
            "surrogate-in-key",
            "surrogate",
            b"{\"\\ud800\":1}",
            "a lone surrogate in a member name",
        ),
        yes(
            "surrogate-pair",
            "surrogate",
            b"[\"\\ud83d\\ude00\"]",
            "a surrogate pair is one character, written as that character",
        ),
        // Member order: UTF-16 code units, not code points.
        yes(
            "order-utf16",
            "order",
            "{\"b\":1,\"a\":2,\"\u{e9}\":3,\"\u{1f600}\":4,\"\u{ffff}\":5,\"\":6,\"aa\":7}"
                .as_bytes(),
            "names sort by UTF-16 code units: a character above U+FFFF sorts below U+E000 to U+FFFF",
        ),
        yes(
            "order-escaped-names",
            "order",
            b"{\"\\u0062\":1,\"a\":2}",
            "names are sorted after unescaping",
        ),
        // Deep nesting at and beyond the limit.
        yes(
            "depth-arrays-at-limit",
            "depth",
            &nested(depth, "[", "]", ""),
            "64 nested arrays are the deepest document read",
        ),
        no(
            "depth-arrays-beyond-limit",
            "depth",
            &nested(depth + 1, "[", "]", ""),
            "65 nested arrays are refused",
        ),
        yes(
            "depth-objects-at-limit",
            "depth",
            &nested(depth, "{\"a\":", "}", "1"),
            "64 nested objects are read",
        ),
        no(
            "depth-objects-beyond-limit",
            "depth",
            &nested(depth + 1, "{\"a\":", "}", "1"),
            "65 nested objects are refused",
        ),
        no(
            "depth-mixed-beyond-limit",
            "depth",
            &nested(depth / 2 + 1, "[{\"a\":", "}]", "1"),
            "arrays and objects count alike",
        ),
        yes(
            "depth-brackets-in-string",
            "depth",
            format!("[\"{}\"]", "[".repeat(depth * 4)).as_bytes(),
            "brackets inside a string are text",
        ),
        // Long strings at the size limit.
        with(
            yes(
                "size-at-limit",
                "size",
                &string_document(SMALL.max_bytes),
                "a document of exactly max_bytes is read",
            ),
            SMALL,
        ),
        with(
            no(
                "size-beyond-limit",
                "size",
                &string_document(SMALL.max_bytes + 1),
                "one byte more is refused before anything is read",
            ),
            SMALL,
        ),
        with(
            yes(
                "size-multibyte-at-limit",
                "size",
                format!("[\"{}\"]", "\u{e9}".repeat((SMALL.max_bytes - 4) / 2)).as_bytes(),
                "the limit counts bytes, not characters",
            ),
            SMALL,
        ),
        // Value count.
        with(
            yes(
                "nodes-at-limit",
                "nodes",
                b"[1,2,3]",
                "an array and three numbers are four values",
            ),
            FEW_NODES,
        ),
        with(
            no(
                "nodes-beyond-limit",
                "nodes",
                b"[1,2,3,4]",
                "five values are refused",
            ),
            FEW_NODES,
        ),
        with(
            yes(
                "nodes-member-counts",
                "nodes",
                b"{\"a\":[]}",
                "an object, its member and the member's value are three values",
            ),
            FEW_NODES,
        ),
        with(
            no(
                "nodes-members-beyond-limit",
                "nodes",
                b"{\"a\":1,\"b\":2}",
                "an object with two members is five values",
            ),
            FEW_NODES,
        ),
        // Whole documents.
        yes(
            "whitespace-around-tokens",
            "document",
            b" \t\r\n{ \"b\" : [ 1 , 2 ] , \"a\" : { } }\n",
            "JSON whitespace outside tokens is dropped",
        ),
        yes(
            "scalar-string",
            "document",
            b"\"x\"",
            "a document may be one scalar",
        ),
        yes("scalar-null", "document", b"null", "null"),
        yes(
            "scalar-true",
            "document",
            b" true ",
            "true, with whitespace",
        ),
        yes("empty-object", "document", b"{}", "an empty object"),
        no("empty-document", "document", b"", "an empty document"),
        no("two-documents", "document", b"{}{}", "two documents"),
        no(
            "trailing-text",
            "document",
            b"[] x",
            "text after the document",
        ),
        no("trailing-comma", "document", b"[1,]", "a trailing comma"),
        no("nan", "document", b"[NaN]", "NaN is not a JSON number"),
        no(
            "infinity",
            "document",
            b"[Infinity]",
            "Infinity is not a JSON number",
        ),
        no("leading-plus", "document", b"[+1]", "a leading plus"),
        no("leading-zero", "document", b"[01]", "a leading zero"),
        no(
            "dot-no-fraction",
            "document",
            b"[1.]",
            "a dot with no digits after it",
        ),
        no(
            "dot-no-integer",
            "document",
            b"[.5]",
            "a dot with no digits before it",
        ),
        no(
            "exponent-no-digits",
            "document",
            b"[1e]",
            "an exponent with no digits",
        ),
        no("single-quotes", "document", b"['a']", "single quotes"),
        no("comment", "document", b"/* c */ []", "a comment"),
    ]
}

/// The kind of a refusal, as the file names it. The reason is part of the
/// contract only as a kind: the line and column are not.
fn refusal_kind(error: &ParseError) -> &'static str {
    match error {
        ParseError::TooLarge { .. } => "too_large",
        ParseError::ByteOrderMark => "byte_order_mark",
        ParseError::InvalidUtf8 { .. } => "invalid_utf8",
        ParseError::TooDeep { .. } => "too_deep",
        ParseError::TooManyNodes { .. } => "too_many_nodes",
        ParseError::DuplicateKey { .. } => "duplicate_key",
        ParseError::NumberOutOfRange { .. } => "number_out_of_range",
        ParseError::Syntax { .. } => "syntax",
        ParseError::TrailingData { .. } => "trailing_data",
    }
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/conformance/canonical")
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

/// A JSON string, escaped by serde_json. Only strings are written through it,
/// so the text of the file does not depend on which serde_json features the
/// build has.
fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap()
}

// SHA-256 (FIPS 180-4), written out here because this crate has no hash
// dependency and may not gain one for a test. The known answers below check
// it against the published vectors.
mod sha256 {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    pub(super) fn digest(message: &[u8]) -> [u8; 32] {
        let mut h: [u32; 8] = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        let mut padded = message.to_vec();
        padded.push(0x80);
        while padded.len() % 64 != 56 {
            padded.push(0);
        }
        let bits = u64::try_from(message.len()).unwrap() * 8;
        padded.extend_from_slice(&bits.to_be_bytes());
        for block in padded.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
                w[i] = u32::from_be_bytes(*word);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ (!e & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (slot, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *slot = slot.wrapping_add(add);
            }
        }
        let mut out = [0u8; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
            *chunk = word.to_be_bytes();
        }
        out
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&sha256::digest(bytes))
}

const ABOUT: &str = "Canonicalisation vectors for every implementation that reads or canonicalises JSON for Nexus TatarusGate (CR-18). `input_hex` is the whole document as bytes and `limits` the reader's limits for it (bytes, nesting depth, value count). `accepted` says whether the strict reader accepts it. When it does, `canonical_hex` is the RFC 8785 form it writes, `canonical` the same bytes as text, `sha256` their digest, and reading `canonical` must be accepted and written unchanged. When it does not, `refusal` is the kind of refusal; a consumer must refuse the document and should report the same kind. Where a consumer cannot hold a number exactly it must refuse, never approximate. Written by crates/tatarus-canon/tests/canonical_vectors.rs from hand-stated expectations; do not edit by hand.";

/// The file as it should be, from the cases and what the code does with them.
/// The key order and the layout are fixed here, member by member.
fn expected_file(cases: &[Case]) -> String {
    let mut entries = Vec::new();
    for case in cases {
        let limits = case.limits.limits();
        let result = parse(&case.input, &limits);
        assert_eq!(
            result.is_ok(),
            case.accepted,
            "{}: {:?}: {result:?}",
            case.id,
            String::from_utf8_lossy(&case.input)
        );
        let mut members = vec![
            format!("      \"id\": {}", quoted(case.id)),
            format!("      \"category\": {}", quoted(case.category)),
            format!("      \"input_hex\": {}", quoted(&hex(&case.input))),
            format!(
                "      \"limits\": {{\"max_bytes\": {}, \"max_depth\": {}, \"max_nodes\": {}}}",
                case.limits.max_bytes, case.limits.max_depth, case.limits.max_nodes
            ),
            format!("      \"accepted\": {}", case.accepted),
        ];
        match result {
            Ok(value) => {
                let canonical = to_canonical_bytes(&value);
                // The canonical form is itself a document the strict reader
                // accepts and writes back unchanged, under the same limits.
                let again = parse(&canonical, &limits).unwrap();
                assert_eq!(to_canonical_bytes(&again), canonical, "{}", case.id);
                let text = String::from_utf8(canonical.clone()).unwrap();
                members.push(format!(
                    "      \"canonical_hex\": {}",
                    quoted(&hex(&canonical))
                ));
                members.push(format!("      \"canonical\": {}", quoted(&text)));
                members.push(format!(
                    "      \"sha256\": {}",
                    quoted(&sha256_hex(&canonical))
                ));
            }
            Err(error) => {
                members.push(format!(
                    "      \"refusal\": {}",
                    quoted(refusal_kind(&error))
                ));
            }
        }
        members.push(format!("      \"note\": {}", quoted(case.note)));
        entries.push(format!("    {{\n{}\n    }}", members.join(",\n")));
    }
    format!(
        "{{\n  \"about\": {},\n  \"vectors\": [\n{}\n  ]\n}}\n",
        quoted(ABOUT),
        entries.join(",\n")
    )
}

#[test]
fn the_vectors_on_disk_are_what_the_cases_say() {
    let cases = cases();
    let path = root().join("vectors.json");
    let sums = root().join("SHA256SUMS");
    let expected = expected_file(&cases);
    let expected_sums = format!("{}  vectors.json\n", sha256_hex(expected.as_bytes()));
    if std::env::var_os("TATARUS_WRITE_FIXTURES").is_some() {
        fs::create_dir_all(root()).unwrap();
        fs::write(&path, &expected).unwrap();
        fs::write(&sums, &expected_sums).unwrap();
    }
    let on_disk = fs::read_to_string(&path)
        .expect("the vectors file is missing: run with TATARUS_WRITE_FIXTURES=1 to write it");
    assert_eq!(
        on_disk, expected,
        "the checked-in vectors are stale: run with TATARUS_WRITE_FIXTURES=1 and commit the result"
    );
    let sums_on_disk = fs::read_to_string(&sums).expect("SHA256SUMS is missing");
    assert_eq!(
        sums_on_disk, expected_sums,
        "SHA256SUMS does not match vectors.json"
    );
}

#[test]
fn the_cases_cover_every_category_in_both_directions_and_never_repeat() {
    let cases = cases();
    assert_eq!(
        cases.len(),
        105,
        "a case was added or removed: update this count"
    );
    for category in [
        "integer",
        "zero",
        "float",
        "exponent",
        "exponent-large",
        "duplicate-key",
        "encoding",
        "surrogate",
        "order",
        "depth",
        "size",
        "nodes",
        "document",
    ] {
        let of = cases.iter().filter(|case| case.category == category);
        assert!(
            of.clone().count() >= 2,
            "{category} has fewer than two cases"
        );
    }
    // Every category that refuses something also accepts something, apart
    // from duplicates and surrogates, which are hazards and not values.
    for category in [
        "integer",
        "exponent",
        "exponent-large",
        "encoding",
        "depth",
        "size",
        "nodes",
        "document",
    ] {
        let of = cases.iter().filter(|case| case.category == category);
        assert!(
            of.clone().any(|case| case.accepted),
            "{category} accepts nothing"
        );
        assert!(
            of.clone().any(|case| !case.accepted),
            "{category} refuses nothing"
        );
    }
    for (index, case) in cases.iter().enumerate() {
        assert!(
            cases[..index].iter().all(|other| other.id != case.id),
            "{} appears twice",
            case.id
        );
        assert!(
            cases[..index].iter().all(|other| other.input != case.input),
            "{}: input appears twice",
            case.id
        );
        assert!(
            case.id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "{}: ids are lower-case words joined by hyphens",
            case.id
        );
    }
}

#[test]
fn the_refusals_are_the_kinds_the_categories_name() {
    let expected: &[(&str, &str)] = &[
        ("int-two-pow-53", "number_out_of_range"),
        ("exp-ten-pow-309", "number_out_of_range"),
        ("num-spelling-4097", "number_out_of_range"),
        ("dup-key-escaped", "duplicate_key"),
        ("utf8-invalid-byte", "invalid_utf8"),
        ("bom", "byte_order_mark"),
        ("surrogate-high-alone", "syntax"),
        ("depth-arrays-beyond-limit", "too_deep"),
        ("size-beyond-limit", "too_large"),
        ("nodes-beyond-limit", "too_many_nodes"),
        ("trailing-text", "trailing_data"),
        ("nan", "syntax"),
    ];
    let cases = cases();
    for (id, kind) in expected {
        let case = cases.iter().find(|case| case.id == *id).unwrap();
        let error = parse(&case.input, &case.limits.limits()).unwrap_err();
        assert_eq!(refusal_kind(&error), *kind, "{id}: {error:?}");
    }
}

#[test]
fn the_canonical_bytes_pin_the_rewrites_other_profiles_made_differently() {
    // The TypeScript profile once refused every fraction and -0, and
    // JSON.parse keeps -0 and reads 2^53 as a double. These are the bytes
    // every consumer must now write or refuse.
    let cases = cases();
    let canonical = |id: &str| {
        let case = cases.iter().find(|case| case.id == id).unwrap();
        String::from_utf8(to_canonical_bytes(
            &parse(&case.input, &case.limits.limits()).unwrap(),
        ))
        .unwrap()
    };
    assert_eq!(canonical("float-one-point-zero"), "[1]");
    assert_eq!(canonical("neg-zero-fraction"), "[0]");
    assert_eq!(canonical("float-half-negative"), "[-1.5]");
    assert_eq!(canonical("exp-ten-pow-21"), "[1e+21]");
    assert_eq!(canonical("float-ten-millionth"), "[1e-7]");
    assert_eq!(canonical("exp-two-pow-70"), "[1.1805916207174113e+21]");
    assert_eq!(
        canonical("order-utf16"),
        "{\"\":6,\"a\":2,\"aa\":7,\"b\":1,\"\u{e9}\":3,\"\u{1f600}\":4,\"\u{ffff}\":5}"
    );
    assert_eq!(
        canonical("escape-canonical-forms"),
        "[\"\\u0001\\b\\t\\n\\f\\r\\u001f\\\"\\\\/\u{e9}\u{2028}\u{7f}\"]"
    );
}

#[test]
fn the_test_hash_matches_the_published_known_answers() {
    // FIPS 180-4 examples and the empty message.
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 1_000_000]),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}
