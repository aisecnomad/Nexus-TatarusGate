//! The strict JSON parser.

use std::cell::Cell;

use serde::de::DeserializeSeed as _;

use crate::limits::Limits;
use crate::track::TrackedReader;
use crate::value::Value;
use crate::visit::{Failure, MAX_NUMBER_SPELLING, Session, Source, ValueSeed};

/// The UTF-8 encoding of U+FEFF, the byte order mark.
const BYTE_ORDER_MARK: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Why a JSON text was refused.
///
/// The message of every variant is fixed text and numbers. It never contains
/// anything from the input, so it can be logged and returned to a caller as
/// it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The input is longer than [`Limits::max_bytes`]. Nothing was read.
    #[error("the input is {len} bytes, more than the limit of {max}")]
    TooLarge {
        /// The length of the input in bytes.
        len: usize,
        /// The limit it broke.
        max: usize,
    },
    /// The input starts with a byte order mark. RFC 8259 section 8.1 forbids
    /// one, and parsers differ on whether they skip it.
    #[error("the input starts with a byte order mark")]
    ByteOrderMark,
    /// The input is not UTF-8.
    #[error("the input is not valid UTF-8 at byte {offset}")]
    InvalidUtf8 {
        /// The offset of the first byte that is not part of valid UTF-8.
        offset: usize,
    },
    /// Arrays and objects are nested deeper than [`Limits::max_depth`].
    #[error("arrays and objects are nested more than {max} deep")]
    TooDeep {
        /// The limit it broke.
        max: usize,
    },
    /// The document has more values than [`Limits::max_nodes`].
    #[error("the document has more than {max} values")]
    TooManyNodes {
        /// The limit it broke.
        max: usize,
    },
    /// An object has two members with the same name.
    #[error("an object has two members with the same name, near line {line} column {column}")]
    DuplicateKey {
        /// The line the parser had reached, counted from 1.
        line: usize,
        /// The column the parser had reached, counted from 1.
        column: usize,
    },
    /// A number is too large for a double, exceeds the 4,096-character literal
    /// cap, is from 2^53 up to 10^21 in
    /// magnitude (refused however it is written), or is 10^21 or more and
    /// written so that its meaning is not the meaning of its canonical form.
    /// `9007199254740992` is refused because a reader that keeps integers
    /// exact and one that reads doubles take such a number differently.
    /// `1.23456789012345678e30` is refused because the double it reads as is
    /// not the number that was written.
    #[error("a number cannot be read without loss as a double, near line {line} column {column}")]
    NumberOutOfRange {
        /// The line the parser had reached, counted from 1.
        line: usize,
        /// The column the parser had reached, counted from 1.
        column: usize,
    },
    /// The input is not one well-formed JSON value. This covers every
    /// violation of the JSON grammar, including an escape that names half of
    /// a surrogate pair and an input that ends too early. It also covers a
    /// member named `$serde_json::private::Number`, which is refused so that
    /// a build in which `serde_json` has `arbitrary_precision` switched on
    /// fails closed instead of reading numbers as objects.
    #[error("the input is not well-formed JSON, near line {line} column {column}")]
    Syntax {
        /// The line the parser had reached, counted from 1.
        line: usize,
        /// The column the parser had reached, counted from 1.
        column: usize,
    },
    /// Something other than whitespace follows the value.
    #[error("the input continues after the JSON value, at line {line} column {column}")]
    TrailingData {
        /// The line of the first extra character, counted from 1.
        line: usize,
        /// The column of the first extra character, counted from 1.
        column: usize,
    },
}

/// Parses one JSON text, strictly.
///
/// This is the only reading of a request that the rest of the product acts
/// on. A second parser downstream, more lenient or merely different, must
/// never see a document that this one read another way, so everything on
/// which JSON parsers are known to differ is refused here. A reader that goes
/// on to match member names ignoring case, as Go's `encoding/json` does when
/// it fills a struct, is not a parser difference and is not caught here:
/// names are compared exactly, and `tatarus-schema` refuses the members that
/// such a reader would take for a declared name.
///
/// - The input is at most [`Limits::max_bytes`] long, is valid UTF-8, and
///   does not start with a byte order mark.
/// - It is exactly one JSON value as RFC 8259 defines it, with nothing but
///   whitespace after it. No comments, no trailing commas, no `NaN` or
///   `Infinity`, no single quotes.
/// - No object has two members with the same name, at any depth. Names are
///   compared after unescaping, so writing one of them with a `\u` escape
///   does not hide a duplicate.
/// - Nesting is at most [`Limits::max_depth`], and the document has at most
///   [`Limits::max_nodes`] values.
/// - Every number literal is at most 4,096 characters long (`TG-AUD-050`),
///   matching the JCS contract oracles, and denotes a finite double. A number
///   whose value is an
///   integer between `-(2^53 - 1)` and `2^53 - 1` is held as that integer
///   whatever its spelling, so `1`, `1.0` and `1e0` are equal and `-0` is
///   `0`. Below 2^53 in magnitude a number is read as the double nearest to
///   what was written, as ECMAScript reads it: `0.10000000000000001` is
///   `0.1`. A number too small for a double, such as `1e-400`, is read as
///   zero, as every double-based parser reads it; one too large, such as
///   `1e400`, is refused.
/// - From 2^53 in magnitude a double no longer tells neighbouring integers
///   apart. Every number from 2^53 up to, but not including, 10^21 is
///   refused however it is written (decision V9, `Range`): `9007199254740992`,
///   `9007199254740992.0`, `1e17`, `100000000000000000`,
///   `1152921504606847000` and `1e20` are all refused. Their canonical form is
///   plain digits, and a reader that keeps such an integer exact and prints its
///   digits would sign `…846976` where this crate signs `…847000`, for one and
///   the same document. From 10^21 up the canonical form has an exponent and
///   the spelling decides: a number is accepted only if what was written means
///   exactly what its canonical form says (RFC 8785 writes the shortest
///   digits that read back as the same double):
///   - Written with a fraction or an exponent, it is accepted when the
///     canonical form has the very value that was written. `1e30`, `1E30`,
///     `1e+21`, `1e23`, `1e300` and `1.1805916207174113e+21` are accepted.
///     `1.23456789012345678e30` is refused, because the double it reads as is a
///     different number.
///   - Written as plain digits, it is refused: the canonical form has an
///     exponent, so no plain-digit number is that form.
///     `1000000000000000000000` (canonically `1e+21`) and
///     `1180591620717411303424` (2^70) are refused.
///
///   A spelling of 10^21 or more in magnitude is also at most 64 characters
///   long. A longer one is padded (`1.` and sixty zeros before `e30`), and
///   is refused whatever it means.
///
///   So every number this function accepts is written in canonical form
///   by [`to_canonical_bytes`](crate::to_canonical_bytes) in a way this
///   function accepts again, and the bytes of that second reading are the
///   bytes of the first. A reader that keeps integers exact, one that reads
///   doubles and one that reads decimals all produce the same canonical
///   bytes for a document accepted here.
/// - A `\u` escape that names half of a surrogate pair without the other
///   half is refused. A string cannot hold it, and parsers replace it in
///   different ways.
///
/// The work is bounded by the limits: the size is checked before anything is
/// read, the depth before each array or object is entered, and the number of
/// values before each one is stored.
///
/// # Errors
/// Returns the [`ParseError`] for the first rule the input breaks.
pub fn parse(bytes: &[u8], limits: &Limits) -> Result<Value, ParseError> {
    if bytes.len() > limits.max_bytes {
        return Err(ParseError::TooLarge {
            len: bytes.len(),
            max: limits.max_bytes,
        });
    }
    if bytes.starts_with(&BYTE_ORDER_MARK) {
        return Err(ParseError::ByteOrderMark);
    }
    // Validated once, over the whole input, before any of it is interpreted.
    // The tokenizer then works on a `str`, and the offset reported here is
    // exact.
    let text = std::str::from_utf8(bytes).map_err(|error| ParseError::InvalidUtf8 {
        offset: error.valid_up_to(),
    })?;

    if !has_oversized_unquoted_number_run(text) {
        // First reading: the tokenizer's string reader, which is the fast one
        // but cannot show how a number was spelled.
        let session = Session::new(limits.effective_depth(), limits.max_nodes, Source::Text);
        if let Reading::Done(result) =
            read_document(serde_json::Deserializer::from_str(text), &session, limits)
        {
            return malformed_number_first(text, result);
        }
    }

    // The document either has a number at or above 2^53 in magnitude or an
    // unquoted number token exceeding MAX_NUMBER_SPELLING (4,096 bytes), so it
    // is read from the start through a reader that tracks the exact token span.
    let consumed = Cell::new(0);
    let session = Session::new(
        limits.effective_depth(),
        limits.max_nodes,
        Source::TrackedText {
            input: text,
            consumed: &consumed,
        },
    );
    let reader = TrackedReader::new(text.as_bytes(), &consumed);
    match read_document(
        serde_json::Deserializer::from_reader(reader),
        &session,
        limits,
    ) {
        Reading::Done(result) => malformed_number_first(text, result),
        Reading::NeedsTokenText => Err(ParseError::Syntax { line: 0, column: 0 }),
    }
}

/// A number-continuation character (`+`, `-`, `.`, `e`, `E`, a digit) hard
/// against a complete number token makes the token malformed JSON:
/// `3736820238493+`, `[2861e21669614E0984786]`, `[1e17.]`. Grammar is
/// judged before the profile's number rules, so that is `Syntax`, never
/// `NumberOutOfRange` or `TrailingData` (differential fuzzing,
/// 2026-12-17). The tokenizer stops at the end of the well-formed prefix,
/// so without this the same input reports the profile refusal or the
/// trailing data instead. Only a malformed token at or before the
/// reported refusal overrides it, so an earlier violation still wins.
fn malformed_number_first(
    text: &str,
    result: Result<Value, ParseError>,
) -> Result<Value, ParseError> {
    let Err(error) = result else {
        return result;
    };
    let (line, column, trailing) = match error {
        ParseError::NumberOutOfRange { line, column } => (line, column, false),
        ParseError::TrailingData { line, column } => (line, column, true),
        ParseError::TooLarge { .. }
        | ParseError::ByteOrderMark
        | ParseError::InvalidUtf8 { .. }
        | ParseError::TooDeep { .. }
        | ParseError::TooManyNodes { .. }
        | ParseError::DuplicateKey { .. }
        | ParseError::Syntax { .. } => return Err(error),
    };
    // Trailing data is malformed-number syntax only when the continuation
    // is hard against the value (`3736820238493+`); a malformed token
    // inside the trailing data itself (`[1e21]0e]`) stays trailing data.
    // A profile number refusal is syntax when the first number token
    // that breaks a rule is the malformed one, not an earlier token the
    // profile refuses (`[9007199254740996,1.]` stays unsafe-number).
    match first_number_violation(text) {
        Some(continuation) if !trailing || continuation == first_value_end(text) => {
            Err(ParseError::Syntax { line, column })
        }
        _ => Err(error),
    }
}

/// Continuation offset of the first malformed number token, if it is
/// also the first number token that breaks any rule. Scanning outside
/// strings, tokens are judged in document order: a well-formed token
/// the profile refuses ends the scan with no malformed verdict, because
/// that refusal is the first violation.
fn first_number_violation(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0usize;
    while let Some(&byte) = bytes.get(i) {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        if byte == b'"' {
            in_string = true;
            i = i.saturating_add(1);
            continue;
        }
        let starts_number = byte.is_ascii_digit()
            || (byte == b'-'
                && bytes
                    .get(i.saturating_add(1))
                    .is_some_and(u8::is_ascii_digit));
        if !starts_number {
            i = i.saturating_add(1);
            continue;
        }
        let mut end = i;
        while bytes
            .get(end)
            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
        {
            end = end.saturating_add(1);
        }
        let run = bytes.get(i..end)?;
        match json_number_prefix(run) {
            Some(prefix) if prefix < end.saturating_sub(i) => {
                return Some(i.saturating_add(prefix));
            }
            Some(_) if text.get(i..end).is_some_and(token_profile_refused) => {
                return None;
            }
            Some(_) | None => {}
        }
        i = end;
    }
    None
}

/// Whether the profile refuses a well-formed number token, mirroring
/// the checks in `visit::Session` so the scan above judges tokens by
/// the same rules the parser applied.
fn token_profile_refused(token: &str) -> bool {
    if token.len() > MAX_NUMBER_SPELLING {
        return true;
    }
    let Ok(x) = token.parse::<f64>() else {
        return true;
    };
    if !x.is_finite() {
        return true;
    }
    if x.abs() < 9_007_199_254_740_992.0 {
        return false;
    }
    if x.abs() < 1e21 || token.len() > 64 {
        return true;
    }
    let Ok(number) = crate::number::Number::from_f64(x) else {
        return true;
    };
    let mut buffer = ryu_js::Buffer::new();
    let canonical = number.canonical_text(&mut buffer);
    if crate::spelling::is_plain_integer(token) {
        canonical != token
    } else {
        !crate::spelling::same_value(token, canonical)
    }
}

fn json_number_prefix(run: &[u8]) -> Option<usize> {
    let mut i = usize::from(run.first() == Some(&b'-'));
    let digits = |mut at: usize| {
        while run.get(at).is_some_and(u8::is_ascii_digit) {
            at = at.saturating_add(1);
        }
        at
    };
    match run.get(i) {
        Some(b'0') => i = i.saturating_add(1),
        Some(b'1'..=b'9') => i = digits(i),
        Some(_) | None => return None,
    }
    if run.get(i) == Some(&b'.') && run.get(i.saturating_add(1)).is_some_and(u8::is_ascii_digit) {
        i = digits(i.saturating_add(1));
    }
    if matches!(run.get(i), Some(b'e' | b'E')) {
        let mut j = i.saturating_add(1);
        if matches!(run.get(j), Some(b'+' | b'-')) {
            j = j.saturating_add(1);
        }
        if run.get(j).is_some_and(u8::is_ascii_digit) {
            i = digits(j);
        }
    }
    Some(i)
}

/// Byte offset just past the first complete JSON value, skipping
/// leading whitespace. Only called when the parser already accepted a
/// value and refused what follows, so the scan may assume the value is
/// well-formed; a number value ends at its well-formed prefix, which is
/// where a malformed continuation would sit.
fn first_value_end(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
        i = i.saturating_add(1);
    }
    match bytes.get(i) {
        Some(b'"') => string_end(bytes, i),
        Some(b'[' | b'{') => {
            let mut depth = 0usize;
            while let Some(&byte) = bytes.get(i) {
                match byte {
                    b'"' => {
                        i = string_end(bytes, i);
                        continue;
                    }
                    b'[' | b'{' => depth = depth.saturating_add(1),
                    b']' | b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return i.saturating_add(1);
                        }
                    }
                    _ => {}
                }
                i = i.saturating_add(1);
            }
            i
        }
        Some(b'-') | Some(b'0'..=b'9') => {
            let mut end = i;
            while bytes.get(end).is_some_and(|b| {
                b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E')
            }) {
                end = end.saturating_add(1);
            }
            match bytes.get(i..end).and_then(json_number_prefix) {
                Some(prefix) => i.saturating_add(prefix),
                None => end,
            }
        }
        Some(_) => {
            // true, false or null: letters only.
            while bytes.get(i).is_some_and(u8::is_ascii_alphabetic) {
                i = i.saturating_add(1);
            }
            i
        }
        None => i,
    }
}

/// Byte offset just past the string starting at `start` (its opening
/// quote), or the end of input if it never closes.
fn string_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start.saturating_add(1);
    let mut escaped = false;
    while let Some(&byte) = bytes.get(i) {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return i.saturating_add(1);
        }
        i = i.saturating_add(1);
    }
    i
}

fn has_oversized_unquoted_number_run(text: &str) -> bool {
    if text.len() <= MAX_NUMBER_SPELLING {
        return false;
    }
    let mut in_string = false;
    let mut escaped = false;
    let mut run = 0usize;
    for byte in text.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        if byte == b'"' {
            in_string = true;
            run = 0;
        } else if byte.is_ascii_digit() || matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E') {
            run = run.saturating_add(1);
            if run > MAX_NUMBER_SPELLING {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// How one reading of a document ended.
enum Reading {
    /// With a value or a refusal.
    Done(Result<Value, ParseError>),
    /// It has to be done again with a reader that tracks its position.
    NeedsTokenText,
}

fn read_document<'de, R>(
    mut deserializer: serde_json::Deserializer<R>,
    session: &Session<'_>,
    limits: &Limits,
) -> Reading
where
    R: serde_json::de::Read<'de>,
{
    let value = match ValueSeed::root(session).deserialize(&mut deserializer) {
        Ok(value) => value,
        Err(error) => return refusal(session, limits, &error),
    };
    // The value is complete. Anything after it except whitespace is a second
    // document, which a streaming parser downstream might also act on.
    Reading::Done(match deserializer.end() {
        Ok(()) => Ok(value),
        Err(error) => Err(ParseError::TrailingData {
            line: error.line(),
            column: error.column(),
        }),
    })
}

/// Turns the tokenizer's error into the refusal to report.
fn refusal(session: &Session<'_>, limits: &Limits, error: &serde_json::Error) -> Reading {
    let line = error.line();
    let column = error.column();
    Reading::Done(Err(match session.failure() {
        Some(Failure::NeedsTokenText) => return Reading::NeedsTokenText,
        Some(Failure::TooDeep) => ParseError::TooDeep {
            max: limits.effective_depth(),
        },
        Some(Failure::TooManyNodes) => ParseError::TooManyNodes {
            max: limits.max_nodes,
        },
        Some(Failure::DuplicateKey) => ParseError::DuplicateKey { line, column },
        Some(Failure::NumberOutOfRange) => ParseError::NumberOutOfRange { line, column },
        // The spelling of a number could not be confirmed. That happens
        // when the bytes after a number are themselves malformed.
        Some(Failure::TokenMismatch | Failure::ReservedName) => ParseError::Syntax { line, column },
        // The tokenizer refused the input by itself. It has one refusal that
        // is not about grammar: a number beyond the range of a double. It
        // offers no code for it, only this text. If a later version words it
        // differently the input is still refused, as `Syntax`, and a test
        // pins the wording.
        None if error.is_syntax() && error.to_string().starts_with("number out of range") => {
            ParseError::NumberOutOfRange { line, column }
        }
        None => ParseError::Syntax { line, column },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::to_canonical_string;

    type Check = fn(&ParseError) -> bool;

    fn strict(text: &str) -> Result<Value, ParseError> {
        parse(text.as_bytes(), &Limits::DEFAULT)
    }

    fn canonical(text: &str) -> String {
        to_canonical_string(&strict(text).unwrap())
    }

    #[test]
    fn the_tokenizer_still_words_its_range_error_as_this_crate_expects() {
        // `refusal` tells "number out of range" from a grammar error by this
        // text. If the pinned `serde_json` is replaced by one that words it
        // differently, this test says so.
        let error = serde_json::from_str::<f64>("1E400").unwrap_err();
        assert!(error.is_syntax());
        assert!(
            error.to_string().starts_with("number out of range"),
            "{error}"
        );
    }

    #[test]
    fn both_readings_report_the_same_refusals() {
        // The second reading happens only when a large double is present.
        // The prefix forces it, and the refusal must not depend on it.
        let cases: [(&str, Check); 6] = [
            ("{\"a\":1,\"a\":2}", |e| {
                matches!(e, ParseError::DuplicateKey { .. })
            }),
            ("9007199254740993", |e| {
                matches!(e, ParseError::NumberOutOfRange { .. })
            }),
            ("1E400", |e| {
                matches!(e, ParseError::NumberOutOfRange { .. })
            }),
            ("[[[[1]]]]", |e| matches!(e, ParseError::TooDeep { max: 3 })),
            ("[1,2,3,4,5,6,7,8]", |e| {
                matches!(e, ParseError::TooManyNodes { max: 8 })
            }),
            ("[1,]", |e| matches!(e, ParseError::Syntax { .. })),
        ];
        let limits = Limits::new(1024, 3, 8);
        for (case, expected) in cases {
            let first = parse(case.as_bytes(), &limits).unwrap_err();
            assert!(expected(&first), "{case}: {first:?}");
            // In an array after a large double: the second reading.
            let wrapped = format!("[1e30,{case}]");
            let wrapped_limits = Limits::new(1024, 4, 10);
            let second = parse(wrapped.as_bytes(), &wrapped_limits).unwrap_err();
            let same_kind = std::mem::discriminant(&first) == std::mem::discriminant(&second);
            assert!(same_kind, "{case}: {first:?} and {second:?}");
        }
    }

    #[test]
    fn both_readings_build_the_same_value() {
        let plain = strict("{\"b\":[1,2.5,\"x\",null,true],\"a\":{\"c\":-0}}").unwrap();
        let forced = strict("[1e30,{\"b\":[1,2.5,\"x\",null,true],\"a\":{\"c\":-0}}]").unwrap();
        assert_eq!(forced.pointer("/1"), Some(&plain));
        assert_eq!(forced.pointer("/0").and_then(Value::as_f64), Some(1e30));
    }

    #[test]
    fn a_large_number_that_means_what_its_canonical_form_says_is_accepted() {
        // Written with a fraction or an exponent: the canonical form has the
        // value that was written.
        for (written, canonical_form) in [
            ("1e30", "1e+30"),
            ("1E30", "1e+30"),
            ("1e+21", "1e+21"),
            ("1e23", "1e+23"),
            ("1e300", "1e+300"),
            ("-1.5e300", "-1.5e+300"),
            ("1000000000000000000000.0", "1e+21"),
            ("1.1805916207174113e+21", "1.1805916207174113e+21"),
            ("-1e21", "-1e+21"),
        ] {
            assert_eq!(canonical(written), canonical_form, "{written}");
        }
    }

    #[test]
    fn a_number_from_2_pow_53_up_to_1e21_is_refused_however_it_is_written() {
        // V9, `Range`. The canonical form of such a number is plain digits,
        // which the pinned Nexus-Symbiote reader refuses, so a document that
        // held one could not be read back by both. Each spelling below was
        // accepted under rule R alone. The three ways the tokenizer reports a
        // plain-digit number are all here: u64, i64 and double.
        for text in [
            "9007199254740992",       // u64: 2^53
            "-9007199254740992",      // i64
            "100000000000000000",     // u64: 10^17
            "1152921504606847000",    // u64, canonical form of 2^60
            "295147905179352830000",  // double: canonical form of 2^68
            "100000000000000000000",  // double: 10^20
            "999999999999999900000",  // double: the largest below 10^21
            "-295147905179352830000", // double, negative
            "1e17",
            "1e20",
            "9007199254740992.0",
            "9.007199254740992e15",
            "1152921504606847000.0",
            "1.152921504606847e18",
            "9.999999999999999e20",
        ] {
            for document in [
                text.to_owned(),
                format!("[{text}]"),
                format!("{{\"a\":{text}}}"),
            ] {
                assert!(
                    matches!(strict(&document), Err(ParseError::NumberOutOfRange { .. })),
                    "{document}: {:?}",
                    strict(&document)
                );
            }
        }
        // The edges: 2^53 - 1 is below the band, 10^21 is above it.
        assert_eq!(canonical("9007199254740991"), "9007199254740991");
        assert_eq!(canonical("[1e21]"), "[1e+21]");
        assert_eq!(canonical("[1e+21]"), "[1e+21]");
    }

    #[test]
    fn a_large_number_that_means_more_than_its_canonical_form_says_is_refused() {
        for text in [
            // One double, two integers: the reason for the rule.
            "9007199254740993",
            "-9007199254740993",
            "9007199254740993.0",
            "9.007199254740993e15",
            "9007199254740992.5",
            // Plain digits that are not the canonical form of their double.
            "9223372036854775807",            // u64, i64::MAX
            "9223372036854775808",            // u64: 2^63 written exactly
            "18446744073709551615",           // u64::MAX
            "-9223372036854775808",           // i64::MIN
            "18446744073709551616",           // double, one past u64::MAX
            "-9223372036854775809",           // double, one before i64::MIN
            "295147905179352825856",          // double: 2^68 written exactly
            "1152921504606846976",            // u64: 2^60 written exactly
            "12345678901234567890",           // u64
            "123456789012345678901234567890", // double
            "1000000000000000000000",         // double: 10^21, canonically 1e+21
            "100000000000000000000000000000", // double: 10^29
            // A fraction or an exponent does not make a different number the
            // same one.
            "1.152921504606846976e18",
            "1.23456789012345678e30",
            "1152921504606846976.0",
        ] {
            assert!(
                matches!(strict(text), Err(ParseError::NumberOutOfRange { .. })),
                "{text}: {:?}",
                strict(text)
            );
        }
    }

    #[test]
    fn a_large_spelling_is_at_most_64_characters() {
        // `1.` then zeros then `e30` means 1e30 however many zeros there are.
        // At 64 characters it is read; at 65 it is refused.
        let spelled = |zeros: usize| format!("[1.{}e30]", "0".repeat(zeros));
        let at_the_limit = spelled(59);
        assert_eq!(at_the_limit.len(), 64 + 2);
        assert_eq!(canonical(&at_the_limit), "[1e+30]");
        let over = spelled(60);
        assert!(
            matches!(strict(&over), Err(ParseError::NumberOutOfRange { .. })),
            "{over}: {:?}",
            strict(&over)
        );
        // The same bound applies to a negative number, with its sign counted,
        // and to an integer spelled with a long exponent.
        assert!(strict(&format!("[-1.{}e30]", "0".repeat(58))).is_ok());
        assert!(strict(&format!("[-1.{}e30]", "0".repeat(59))).is_err());
        // Below 2^53 there is no bound: such a number is read as the nearest
        // double, and its length is limited by the size of the document.
        assert_eq!(canonical(&format!("[0.{}1]", "0".repeat(200))), "[1e-201]");
    }

    #[test]
    fn a_large_number_is_judged_wherever_it_stands() {
        // The spelling is found by position, so the bytes around the number
        // must not disturb it: start and end of input, after and before each
        // structural character, and with whitespace on either side.
        for accepted in [
            "1e30",
            " 1e30 ",
            "[1e30]",
            "[ 1e30 ]",
            "[1,1e30,2]",
            "{\"a\":1e30}",
            "{\"a\":1e30,\"b\":2}",
            "{\"a\" : 1e30\n}",
            "[1e30,1000000000000000000000.0,-1e30]",
            "[\"1e999\",1e30]",
            "\t1000000000000000000000e0\r\n",
            "[1e30,1e21]",
            "\t1e21\r\n",
            "{\"a\":1e21}",
        ] {
            assert!(
                strict(accepted).is_ok(),
                "{accepted}: {:?}",
                strict(accepted)
            );
        }
        for refused in [
            "[1,100000000000000000001,2]",
            "{\"a\":100000000000000000001}",
            "{\"a\" : 100000000000000000001\n}",
            " 100000000000000000001 ",
            "[1e30,100000000000000000001]",
            "[100000000000000000001,1e30]",
            "[1e30,1000000000000000000000]",
            "\t1000000000000000000000\r\n",
            "{\"a\":9007199254740993}",
            "[1e30,100000000000000000000.0,-1e30]",
            "\t100000000000000000000e0\r\n",
            "{\"a\":9007199254740992}",
        ] {
            assert!(
                matches!(strict(refused), Err(ParseError::NumberOutOfRange { .. })),
                "{refused}: {:?}",
                strict(refused)
            );
        }
    }

    #[test]
    fn what_parse_accepts_it_writes_in_a_form_it_accepts_again() {
        // The property the rule exists for. Each accepted input is read,
        // written, read again and written again, and the two writings are
        // the same bytes.
        for text in [
            "[1e+21]",
            "[1.1805916207174113e+21]",
            "[1e23]",
            "[1e300]",
            "[-1e21]",
            "[1.7976931348623157e308]",
            "[1E30]",
        ] {
            let first = to_canonical_string(&strict(text).unwrap());
            let second = to_canonical_string(&strict(&first).unwrap());
            assert_eq!(first, second, "{text}");
        }
    }

    #[test]
    fn malformed_bytes_after_a_large_number_are_a_refusal() {
        for text in [
            "[1e30.5]",
            "1e30-",
            "[1e30e]",
            "1e30 1e30",
            "[1e30 1]",
            "1e30,",
        ] {
            assert!(strict(text).is_err(), "{text}");
        }
        assert!(matches!(
            strict("1e30 x"),
            Err(ParseError::TrailingData { .. })
        ));
    }

    #[test]
    fn a_malformed_number_token_is_syntax_not_a_profile_refusal() {
        // Differential fuzzing, 2026-12-17: a continuation character hard
        // against a complete token is grammar, judged before the number
        // rules and before trailing data.
        for text in [
            "3736820238493+",
            "[2861e21669614E0984786]",
            "[1e17.]",
            "[9007199254740992-1]",
            "221962-",
        ] {
            assert!(
                matches!(strict(text), Err(ParseError::Syntax { .. })),
                "{text}: {:?}",
                strict(text)
            );
        }
        // An earlier profile refusal still wins over a later malformed
        // token, and a separated second value is still trailing data.
        assert!(matches!(
            strict("[1e17,1+]"),
            Err(ParseError::NumberOutOfRange { .. })
        ));
        assert!(matches!(
            strict("[9007199254740996,1.]"),
            Err(ParseError::NumberOutOfRange { .. })
        ));
        // A malformed token inside the trailing data stays trailing data.
        assert!(matches!(
            strict("[1e21]0e]"),
            Err(ParseError::TrailingData { .. })
        ));
        assert!(matches!(
            strict("[\"x\"]\\u021]"),
            Err(ParseError::TrailingData { .. })
        ));
        assert!(matches!(
            strict("1e30 1e30"),
            Err(ParseError::TrailingData { .. })
        ));
    }

    #[test]
    fn error_messages_are_fixed_text_and_numbers() {
        let errors = [
            ParseError::TooLarge { len: 9, max: 8 },
            ParseError::ByteOrderMark,
            ParseError::InvalidUtf8 { offset: 3 },
            ParseError::TooDeep { max: 64 },
            ParseError::TooManyNodes { max: 10 },
            ParseError::DuplicateKey { line: 1, column: 2 },
            ParseError::NumberOutOfRange { line: 1, column: 2 },
            ParseError::Syntax { line: 1, column: 2 },
            ParseError::TrailingData { line: 1, column: 2 },
        ];
        for error in errors {
            let message = error.to_string();
            assert!(message.is_ascii() && !message.is_empty(), "{message}");
        }
        // A hostile document is not quoted back, in `Display` or in `Debug`.
        let error = strict("{\"secret-name\":1,\"secret-name\":\"secret-value\"}").unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert!(!format!("{error:?}").contains("secret"));
        let error = strict("[\"secret-value\", nope]").unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert!(!error.to_string().contains("nope"));
    }
}
