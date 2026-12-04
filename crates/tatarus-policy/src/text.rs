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

#[cfg(test)]
mod tests {
    use super::*;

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
