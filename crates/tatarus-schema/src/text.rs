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

/// How many times [`fold_key`] applies its mapping. The mapping reaches a
/// fixed point after two applications for every `char`, which a test checks
/// for every scalar value.
const FOLD_ROUNDS: usize = 2;

/// The key under which two member names are one name to a reader that ignores
/// case, and no other two names are.
///
/// Go's `encoding/json` binds a member to a struct field with the Unicode
/// simple case folding of `bytes.EqualFold`, so `PATH`, `Path` and `path` all
/// reach a field tagged `path`, and so do `\u{212a}ey` (the Kelvin sign) for
/// `key` and `\u{17f}ort` (the long s) for `sort`. Json.NET and Jackson, with
/// the case-insensitive option, fold in their own ways. Policy reads a
/// member by its exact name, so a member that only a case-insensitive reader
/// would take for a declared name is an argument that policy cannot see and
/// the backend acts on.
///
/// The key is as coarse as every folding named above: each `char` is mapped
/// to its uppercase form and that to its lowercase form, with the full
/// Unicode mappings and without the rules that depend on a language or on the
/// position in the word, except for one: `\u{130}` (the dotted capital I) is
/// taken for `i`, as Java's `equalsIgnoreCase` and lowercasing in a Turkish
/// locale take it. A test checks, against every simple-fold orbit that Go
/// knows, that no two characters that Go folds together get different keys.
/// Being coarser than a reader is safe: the names that the key joins and the
/// reader keeps apart are refused as ambiguous, and no reader reads two
/// members that this key keeps apart as one.
pub(crate) fn fold_key(name: &str) -> String {
    let mut key = name.to_owned();
    for _ in 0..FOLD_ROUNDS {
        key = fold_round(&key);
    }
    key
}

/// One application of the mapping that [`fold_key`] repeats.
fn fold_round(text: &str) -> String {
    text.chars()
        // `\u{130}` (the dotted capital I) lowercases to `i` and a combining
        // dot, which would keep it apart from `i`. Java's `equalsIgnoreCase`
        // and lowercasing in a Turkish locale take `\u{130}d` for `id`.
        .map(|c| if c == '\u{130}' { 'i' } else { c })
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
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

    /// Every simple-fold orbit with more than one member that Go's standard
    /// library knows, from `tests/fixtures/go-fold`. Go's `encoding/json`
    /// binds a member name to a struct field with `bytes.EqualFold`.
    const GO_ORBITS: &str = include_str!("../tests/fixtures/go-fold/orbits.txt");

    #[test]
    fn fold_key_joins_every_orbit_that_go_folds_together() {
        let mut orbits = 0_usize;
        for line in GO_ORBITS.lines().filter(|line| !line.starts_with('#')) {
            let members: Vec<String> = line
                .split(' ')
                .map(|hex| {
                    let code = u32::from_str_radix(hex, 16).unwrap();
                    char::from_u32(code).unwrap().to_string()
                })
                .collect();
            let key = fold_key(&members[0]);
            for other in &members[1..] {
                assert_eq!(key, fold_key(other), "the key splits the orbit `{line}`");
            }
            orbits += 1;
        }
        // The fixture would pass vacuously if it were empty or cut short.
        assert_eq!(orbits, 1_424);
    }

    #[test]
    fn fold_key_joins_the_names_that_a_case_insensitive_reader_joins() {
        let joined: [&[&str]; 11] = [
            &["path", "PATH", "Path", "pAtH"],
            // The Kelvin sign and the long s are the two non-ASCII letters
            // that Go folds to ASCII letters.
            &["key", "KEY", "\u{212a}ey"],
            &["sort", "SORT", "\u{17f}ort", "\u{17f}ORT"],
            // Not in Go's orbits, joined on purpose: the ligature, the sharp
            // s and the dotless i, which other readers fold.
            &["filter", "\u{fb01}lter", "FILTER"],
            &["stra\u{df}e", "STRASSE", "strasse", "STRA\u{1e9e}E"],
            &["title", "T\u{131}tle", "TITLE"],
            &["\u{3c3}", "\u{3c2}", "\u{3a3}"],
            &["\u{b5}", "\u{3bc}", "\u{39c}"],
            &["\u{e5}", "\u{c5}", "\u{212b}"],
            &["\u{3c9}", "\u{3a9}", "\u{2126}"],
            &["\u{1c6}", "\u{1c5}", "\u{1c4}"],
        ];
        for group in joined {
            let key = fold_key(group[0]);
            for name in group {
                assert_eq!(
                    key,
                    fold_key(name),
                    "`{}` and `{name}` have two keys",
                    group[0]
                );
            }
        }
    }

    #[test]
    fn fold_key_keeps_other_names_apart() {
        let names = [
            "path",
            "paths",
            "pat",
            "pat_h",
            "pat-h",
            "",
            "a",
            "b",
            "toAccount",
            "toAccounts",
            "\u{e9}",
            "e",
            "e\u{301}",
            "\u{43f}ath",
            "p\u{430}th",
            "1",
            "\u{661}",
        ];
        for (index, left) in names.iter().enumerate() {
            for right in &names[index + 1..] {
                assert_ne!(
                    fold_key(left),
                    fold_key(right),
                    "`{left}` and `{right}` have one key"
                );
            }
        }
    }

    #[test]
    fn fold_key_of_ascii_letters_is_ascii_lowercase() {
        for c in ('\u{0}'..='\u{7f}').filter(char::is_ascii_alphabetic) {
            assert_eq!(fold_key(&c.to_string()), c.to_ascii_lowercase().to_string());
        }
    }

    #[test]
    fn fold_round_reaches_its_fixed_point_in_two_rounds_for_every_scalar_value() {
        for code in 0..=0x0010_FFFF_u32 {
            let Some(c) = char::from_u32(code) else {
                continue;
            };
            let two = fold_round(&fold_round(&c.to_string()));
            assert_eq!(
                two,
                fold_round(&two),
                "U+{code:04X} is not stable after two rounds, so FOLD_ROUNDS is too small"
            );
            assert_eq!(two, fold_key(&c.to_string()));
        }
    }
}
