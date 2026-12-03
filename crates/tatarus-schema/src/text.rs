//! Text that is safe to put in an error message or a log line, and JSON
//! Pointers (RFC 6901).
//!
//! A schema comes from a tool server and an instance comes from a caller, so
//! every name this crate quotes is foreign text. A control character in it can
//! forge a log line, a bidirectional override can reorder one, and an
//! unbounded string can fill a disk. Foreign text is therefore escaped and cut
//! to a fixed length before it enters a message.

/// The most characters of foreign text one message shows.
const MAX_SHOWN_CHARS: usize = 128;

/// The most bytes a stored instance pointer keeps. A violation is logged and
/// kept in receipts, and a member name in an instance can be a megabyte long.
pub(crate) const MAX_POINTER_BYTES: usize = 256;

/// Renders foreign text for a message: printable ASCII is kept, every other
/// character is written as a `\u{..}` escape, a backslash is doubled so that
/// an escape written here cannot be confused with one in the text, and the
/// result is cut after [`MAX_SHOWN_CHARS`] characters.
pub(crate) fn excerpt(text: &str) -> String {
    let mut out = String::new();
    for (shown, c) in text.chars().enumerate() {
        if shown >= MAX_SHOWN_CHARS {
            out.push_str("...");
            break;
        }
        if c == '\\' {
            out.push_str("\\\\");
        } else if c == ' ' || c.is_ascii_graphic() {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out
}

/// One step of a path through a JSON document.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Seg<'a> {
    /// A member of an object.
    Key(&'a str),
    /// An element of an array.
    Index(usize),
}

/// The JSON Pointer for `path`, cut to at most `max_bytes` bytes at a
/// character boundary. The work is proportional to `max_bytes`, not to the
/// length of the names on the path.
pub(crate) fn pointer(path: &[Seg<'_>], max_bytes: usize) -> String {
    let mut out = String::new();
    for seg in path {
        if !push_char(&mut out, '/', max_bytes) {
            return out;
        }
        match seg {
            Seg::Index(index) => {
                for digit in index.to_string().chars() {
                    if !push_char(&mut out, digit, max_bytes) {
                        return out;
                    }
                }
            }
            Seg::Key(name) => {
                for c in name.chars() {
                    let kept = match c {
                        '~' => {
                            push_char(&mut out, '~', max_bytes)
                                && push_char(&mut out, '0', max_bytes)
                        }
                        '/' => {
                            push_char(&mut out, '~', max_bytes)
                                && push_char(&mut out, '1', max_bytes)
                        }
                        other => push_char(&mut out, other, max_bytes),
                    };
                    if !kept {
                        return out;
                    }
                }
            }
        }
    }
    out
}

/// Appends `c` if the result stays within `max_bytes`.
fn push_char(out: &mut String, c: char, max_bytes: usize) -> bool {
    match out.len().checked_add(c.len_utf8()) {
        Some(total) if total <= max_bytes => {
            out.push(c);
            true
        }
        Some(_) | None => false,
    }
}

/// The JSON Pointer for `path`, escaped and bounded for a message.
pub(crate) fn pointer_for_message(path: &[Seg<'_>]) -> String {
    excerpt(&pointer(path, MAX_POINTER_BYTES))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excerpt_escapes_control_and_non_ascii_characters() {
        assert_eq!(excerpt("a\nb\u{202e}c"), "a\\u{a}b\\u{202e}c");
        assert_eq!(excerpt("back\\slash"), "back\\\\slash");
        assert_eq!(excerpt("plain text 1"), "plain text 1");
    }

    #[test]
    fn excerpt_is_bounded() {
        let long = "x".repeat(10_000);
        let shown = excerpt(&long);
        assert_eq!(shown.len(), MAX_SHOWN_CHARS + 3);
        assert!(shown.ends_with("..."));
    }

    #[test]
    fn pointer_escapes_tilde_and_slash_in_that_order() {
        let path = [
            Seg::Key("a/b"),
            Seg::Index(3),
            Seg::Key("m~n"),
            Seg::Key(""),
        ];
        assert_eq!(pointer(&path, 100), "/a~1b/3/m~0n/");
        assert_eq!(pointer(&[], 100), "");
    }

    #[test]
    fn pointer_is_cut_at_a_character_boundary() {
        let path = [Seg::Key("ééé")];
        // "/" is one byte and each "é" is two.
        assert_eq!(pointer(&path, 4), "/é");
        assert_eq!(pointer(&path, 5), "/éé");
        assert_eq!(pointer(&path, 0), "");
    }

    #[test]
    fn pointer_does_not_walk_a_huge_name() {
        let name = "a".repeat(5_000_000);
        let path = [Seg::Key(name.as_str())];
        assert_eq!(pointer(&path, 16).len(), 16);
    }
}
