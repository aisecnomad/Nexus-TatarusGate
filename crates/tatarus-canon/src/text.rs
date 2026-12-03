//! Text that is safe to put in an error message.

use std::fmt::{self, Write as _};

/// The most characters of foreign text one error message carries.
const MAX_CHARS: usize = 160;

/// Renders `message` for an error: at most [`MAX_CHARS`] characters, with
/// everything except printable ASCII escaped.
///
/// The text comes from `serde` and from the types being converted, and it can
/// quote names and values out of the document being read. An error message
/// ends up in logs and receipts, where a control character can forge a line, a
/// bidirectional override can reorder one, and an unbounded string can fill a
/// disk.
pub(crate) fn excerpt(message: &dyn fmt::Display) -> String {
    let mut sink = Excerpt {
        text: String::new(),
        room: MAX_CHARS,
    };
    // The sink ends the formatting early by reporting an error once it is
    // full. A `Display` that fails by itself is cut short the same way.
    if write!(sink, "{message}").is_err() {
        sink.text.push_str("...");
    }
    sink.text
}

struct Excerpt {
    text: String,
    room: usize,
}

impl fmt::Write for Excerpt {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            self.room = self.room.checked_sub(1).ok_or(fmt::Error)?;
            if c == '\\' {
                // Escaped as well, so that an escape written here cannot be
                // confused with one that was in the text.
                self.text.push_str("\\\\");
            } else if c == ' ' || c.is_ascii_graphic() {
                self.text.push(c);
            } else {
                self.text.extend(c.escape_unicode());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_ascii_passes_unchanged() {
        assert_eq!(
            excerpt(&"missing field `name` at 3"),
            "missing field `name` at 3"
        );
    }

    #[test]
    fn control_and_non_ascii_characters_are_escaped() {
        // A newline could start a forged log line, and U+202E reverses the
        // text that follows it on screen.
        assert_eq!(
            excerpt(&"a\nb\u{202e}c\u{e9}\u{0}"),
            "a\\u{a}b\\u{202e}c\\u{e9}\\u{0}"
        );
        assert_eq!(excerpt(&"back\\slash"), "back\\\\slash");
        assert!(excerpt(&"\r\n\t\u{1b}[31m").is_ascii());
    }

    #[test]
    fn long_text_is_cut_and_marked() {
        let long = "x".repeat(10_000);
        let cut = excerpt(&long);
        assert_eq!(cut.len(), MAX_CHARS + 3);
        assert!(cut.ends_with("..."));
        // A text of exactly the limit is not marked as cut.
        let exact = "y".repeat(MAX_CHARS);
        assert_eq!(excerpt(&exact), exact);
    }

    #[test]
    fn the_bound_counts_characters_of_the_input_not_of_the_output() {
        // Each of these becomes eight output characters. The bound is on what
        // is read, so the output stays within a small multiple of it.
        let hostile = "\u{202e}".repeat(1_000);
        let cut = excerpt(&hostile);
        assert_eq!(cut.len(), MAX_CHARS * "\\u{202e}".len() + 3);
    }
}
