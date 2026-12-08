//! Making third-party diagnostic text safe to keep.

/// The longest diagnostic kept from a parser or validator message, in
/// characters. Longer text is cut: a diagnostic is a hint for an operator, and
/// a bundle with thousands of errors must not produce an unbounded report.
const MAX_DIAGNOSTIC_CHARS: usize = 240;

/// Bounds a diagnostic message and escapes everything outside printable ASCII.
///
/// Cedar's parser and validator quote the text they complain about. That text
/// comes from a policy or a schema, which may hold control characters,
/// terminal escape sequences or bidirectional overrides. A finding is shown on
/// terminals and written to logs, so only printable ASCII passes unchanged.
pub(crate) fn sanitize(text: &str) -> String {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count >= MAX_DIAGNOSTIC_CHARS {
            out.push_str("...");
            break;
        }
        if c == ' ' || c.is_ascii_graphic() {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out
}

/// A character that policy text may not contain, and where it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Offence {
    /// The character.
    pub(crate) character: char,
    /// The line, counted from 1.
    pub(crate) line: usize,
    /// The column in characters, counted from 1.
    pub(crate) column: usize,
}

/// The first character of `text` that is not printable ASCII, a tab or a line
/// break, where a line break is a line feed or a carriage return directly
/// before one.
///
/// A reviewer reads the text of a rule and the Engine reads the characters.
/// A character the reviewer cannot see (a zero-width space, a word joiner, a
/// bidirectional override, a byte order mark), one that looks like another
/// (a Cyrillic `\u{456}` for a Latin `i`), a control character (ESC, or a
/// carriage return that moves the cursor back on a terminal) or a character
/// outside ASCII at all lets a rule read as one thing and match another: a
/// forbid with such a character inside the name of a tool loads and never
/// matches, so any permit wins. This is the Trojan Source attack
/// (CVE-2021-42574). Text that must hold another character writes it as a
/// `\u{...}` escape, which a reviewer can read.
pub(crate) fn first_outside_printable_ascii(text: &str) -> Option<Offence> {
    let mut line = 1_usize;
    let mut column = 1_usize;
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\n' => {
                line = line.saturating_add(1);
                column = 1;
                continue;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\t' | ' '..='~' => {}
            _ => {
                return Some(Offence {
                    character,
                    line,
                    column,
                });
            }
        }
        column = column.saturating_add(1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Option<(char, usize, usize)> {
        first_outside_printable_ascii(text).map(|o| (o.character, o.line, o.column))
    }

    #[test]
    fn printable_ascii_tab_and_line_breaks_are_text() {
        let all_printable: String = (0x20_u8..=0x7e).map(char::from).collect();
        assert_eq!(found(&all_printable), None);
        assert_eq!(found("a\tb\nc\r\nd\n"), None);
        assert_eq!(found(""), None);
    }

    #[test]
    fn every_other_character_is_found_with_its_line_and_column() {
        assert_eq!(found("a\u{200b}b"), Some(('\u{200b}', 1, 2)));
        assert_eq!(found("ab\ncd\n  \u{202e}"), Some(('\u{202e}', 3, 3)));
        assert_eq!(found("\r\n\r\n\u{456}"), Some(('\u{456}', 3, 1)));
        // The first of several.
        assert_eq!(found("x\u{2060}\u{200b}"), Some(('\u{2060}', 1, 2)));
        for c in [
            '\0', '\u{1b}', '\u{7f}', '\u{85}', '\u{a0}', '\u{feff}', 'é',
        ] {
            assert_eq!(found(&format!("a{c}")), Some((c, 1, 2)), "{c:?}");
        }
    }

    #[test]
    fn a_carriage_return_is_text_only_before_a_line_feed() {
        assert_eq!(found("a\rb"), Some(('\r', 1, 2)));
        assert_eq!(found("a\r"), Some(('\r', 1, 2)));
        assert_eq!(found("a\r\r\n"), Some(('\r', 1, 2)));
        assert_eq!(found("a\r\nb"), None);
    }

    #[test]
    fn printable_ascii_passes_unchanged() {
        assert_eq!(
            sanitize("unexpected token `=` at 3:1"),
            "unexpected token `=` at 3:1"
        );
    }

    #[test]
    fn control_and_non_ascii_characters_are_escaped() {
        assert_eq!(sanitize("a\nb"), "a\\u{a}b");
        assert_eq!(sanitize("\u{1b}[31m"), "\\u{1b}[31m");
        assert_eq!(sanitize("\u{202e}evil"), "\\u{202e}evil");
    }

    #[test]
    fn long_text_is_cut() {
        let out = sanitize(&"x".repeat(10_000));
        assert_eq!(out.len(), MAX_DIAGNOSTIC_CHARS + 3);
        assert!(out.ends_with("..."));
    }
}
