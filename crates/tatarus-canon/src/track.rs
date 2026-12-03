//! Finding how a number was spelled.
//!
//! `serde_json` reports a number as a value: a `u64`, an `i64` or a double.
//! For a double it does not say whether the text was `1e30` or
//! `1000000000000000000000000000000`, and the rule for large numbers (see
//! [`parse`](crate::parse)) depends on that. Its string reader does not say
//! where in the input it is either. Its `io::Read` reader does, in effect:
//! it pulls bytes one at a time and looks at most one byte ahead, so a
//! reader that counts the bytes it has handed out knows where the number
//! that was just reported ends.
//!
//! This is not a second tokenizer. `serde_json` still decides what is a
//! number and what it denotes. The text found here is only compared against
//! that decision, and when the two disagree the document is refused.

use std::cell::Cell;
use std::io;

/// An `io::Read` over a byte slice that hands out one byte per call and
/// counts them in a cell the parser's visitor can read.
pub(crate) struct TrackedReader<'a> {
    input: &'a [u8],
    consumed: &'a Cell<usize>,
}

impl<'a> TrackedReader<'a> {
    pub(crate) const fn new(input: &'a [u8], consumed: &'a Cell<usize>) -> Self {
        Self { input, consumed }
    }
}

impl io::Read for TrackedReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let position = self.consumed.get();
        match (self.input.get(position), buffer.first_mut()) {
            (Some(byte), Some(slot)) => {
                *slot = *byte;
                // One byte, whatever the size of the buffer: the count must
                // say exactly how far the tokenizer has looked.
                self.consumed.set(position.saturating_add(1));
                Ok(1)
            }
            (None, _) | (_, None) => Ok(0),
        }
    }
}

/// The number that ends where the tokenizer stands, given that it has taken
/// `consumed` bytes of `input` and has just reported a number.
///
/// The tokenizer has either taken exactly the number (the input ends there)
/// or one byte more (the byte that showed it the number was over). That
/// byte, if there is one, cannot be part of a number in a well-formed
/// document. The number then extends back over every byte that can appear in
/// one.
///
/// In a document that is not well formed this can return text that is not
/// the number, for instance `1.5.` for the input `[1.5.3]`. The caller checks
/// the text against the value the tokenizer reported, and such a document is
/// refused either way.
pub(crate) fn last_number_token(input: &str, consumed: usize) -> Option<&str> {
    let bytes = input.as_bytes();
    let taken = bytes.get(..consumed)?;
    let end = match taken.split_last() {
        Some((last, before)) if !is_number_byte(*last) => before.len(),
        Some(_) | None => taken.len(),
    };
    let before_token = bytes
        .get(..end)?
        .iter()
        .rposition(|byte| !is_number_byte(*byte));
    let start = match before_token {
        Some(index) => index.checked_add(1)?,
        None => 0,
    };
    // Number bytes are ASCII, so both ends are character boundaries. If they
    // were not, `get` would return `None` and the caller would refuse.
    input.get(start..end).filter(|token| !token.is_empty())
}

/// Whether a byte can appear in a JSON number.
const fn is_number_byte(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;

    #[test]
    fn the_reader_hands_out_one_byte_per_call_and_counts() {
        let consumed = Cell::new(0);
        let mut reader = TrackedReader::new(b"abc", &consumed);
        let mut buffer = [0u8; 8];
        assert_eq!(reader.read(&mut buffer).unwrap(), 1);
        assert_eq!(buffer[0], b'a');
        assert_eq!(consumed.get(), 1);
        assert_eq!(reader.read(&mut buffer).unwrap(), 1);
        assert_eq!(reader.read(&mut buffer).unwrap(), 1);
        assert_eq!(buffer[0], b'c');
        assert_eq!(consumed.get(), 3);
        // At the end, and for an empty buffer, nothing is read or counted.
        assert_eq!(reader.read(&mut buffer).unwrap(), 0);
        assert_eq!(consumed.get(), 3);
        let consumed = Cell::new(0);
        let mut reader = TrackedReader::new(b"abc", &consumed);
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        assert_eq!(consumed.get(), 0);
    }

    #[test]
    fn the_token_is_found_with_and_without_a_lookahead_byte() {
        // The input ends with the number: nothing was looked at beyond it.
        assert_eq!(last_number_token("1e30", 4), Some("1e30"));
        assert_eq!(last_number_token("[1,-2.5E+3", 10), Some("-2.5E+3"));
        // One byte of lookahead: ']' , ',' , '}' or whitespace.
        assert_eq!(last_number_token("[1e30]", 6), Some("1e30"));
        assert_eq!(
            last_number_token("[1,123456789012345678901234567890,3]", 34),
            Some("123456789012345678901234567890")
        );
        assert_eq!(last_number_token("{\"a\":-0 }", 8), Some("-0"));
        assert_eq!(last_number_token("7\n", 2), Some("7"));
    }

    #[test]
    fn nothing_is_found_where_no_number_ends() {
        assert_eq!(last_number_token("", 0), None);
        assert_eq!(last_number_token("[]", 2), None);
        assert_eq!(last_number_token("[1]", 1), None);
        assert_eq!(last_number_token("\"a\" ", 4), None);
        // A count beyond the input is refused, not clamped.
        assert_eq!(last_number_token("12", 3), None);
    }

    #[test]
    fn a_malformed_tail_gives_text_that_the_cross_check_will_refuse() {
        // After "1.5" the tokenizer looks at the second '.', which is a
        // number byte, so it is taken for part of the token.
        let token = last_number_token("[1.5.3]", 5).unwrap();
        assert_eq!(token, "1.5.");
        assert!(serde_json::from_str::<f64>(token).is_err());
    }
}
