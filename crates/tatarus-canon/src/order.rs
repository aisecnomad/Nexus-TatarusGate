//! The order of member names in canonical JSON.

use std::cmp::Ordering;

/// Compares two member names as RFC 8785 section 3.2.3 requires: by their
/// UTF-16 code units.
///
/// The names are held as UTF-8, whose byte order is code point order. UTF-16
/// order differs from code point order in one place only. A character above
/// U+FFFF is written as two surrogates, 0xD800 to 0xDFFF, and those sort below
/// the characters U+E000 to U+FFFF although the character itself lies above
/// them. So it is enough to find the first byte at which the names differ and
/// to reverse the order in that one case.
pub(crate) fn cmp_utf16(a: &str, b: &str) -> Ordering {
    match a.bytes().zip(b.bytes()).find(|(x, y)| x != y) {
        Some((x, y)) => cmp_first_difference(x, y),
        // One name is a prefix of the other, in bytes and so in code units.
        None => a.len().cmp(&b.len()),
    }
}

/// Orders two names by the first byte at which their UTF-8 forms differ.
///
/// Everything before that byte is equal, so both bytes sit at the same
/// position of a character. If they are continuation bytes, the two characters
/// share a lead byte, have the same length, and compare as their bytes do. If
/// they are lead bytes, the lead byte says which range the character is in:
/// 0xF0 and above start a character above U+FFFF, and 0xEE and 0xEF start the
/// characters U+E000 to U+FFFF.
fn cmp_first_difference(x: u8, y: u8) -> Ordering {
    const fn starts_above_bmp(lead: u8) -> bool {
        lead >= 0xF0
    }
    const fn starts_above_surrogates(lead: u8) -> bool {
        lead == 0xEE || lead == 0xEF
    }

    if starts_above_bmp(x) && starts_above_surrogates(y) {
        Ordering::Less
    } else if starts_above_surrogates(x) && starts_above_bmp(y) {
        Ordering::Greater
    } else {
        x.cmp(&y)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The definition, word for word: compare the UTF-16 code units.
    fn reference(a: &str, b: &str) -> Ordering {
        a.encode_utf16().cmp(b.encode_utf16())
    }

    #[test]
    fn a_surrogate_pair_sorts_below_the_top_of_the_bmp() {
        // U+1F600 is above U+FB33 as a code point and as UTF-8 bytes, and
        // below it as UTF-16 code units (0xD83D < 0xFB33).
        let emoji = "\u{1f600}";
        let dalet = "\u{fb33}";
        assert!(emoji.as_bytes() > dalet.as_bytes());
        assert_eq!(cmp_utf16(emoji, dalet), Ordering::Less);
        assert_eq!(cmp_utf16(dalet, emoji), Ordering::Greater);
        // Below the surrogate range the two orders agree.
        assert_eq!(cmp_utf16(emoji, "\u{d7ff}"), Ordering::Greater);
        assert_eq!(cmp_utf16("\u{e000}", emoji), Ordering::Greater);
        assert_eq!(cmp_utf16("\u{10000}", "\u{10ffff}"), Ordering::Less);
    }

    #[test]
    fn a_prefix_sorts_first_and_equal_names_are_equal() {
        assert_eq!(cmp_utf16("", ""), Ordering::Equal);
        assert_eq!(cmp_utf16("", "a"), Ordering::Less);
        assert_eq!(cmp_utf16("ab", "a"), Ordering::Greater);
        assert_eq!(cmp_utf16("a\u{1f600}", "a\u{1f600}"), Ordering::Equal);
        assert_eq!(cmp_utf16("a\u{1f600}", "a\u{1f600}b"), Ordering::Less);
    }

    /// Names drawn so that the ranges where the two orders disagree are hit
    /// often, and so that names share prefixes.
    fn name() -> impl Strategy<Value = String> {
        let character = prop_oneof![
            Just('a'),
            Just('b'),
            Just('\u{7f}'),
            Just('\u{80}'),
            Just('\u{7ff}'),
            Just('\u{800}'),
            Just('\u{d7ff}'),
            Just('\u{e000}'),
            Just('\u{fb33}'),
            Just('\u{ffff}'),
            Just('\u{10000}'),
            Just('\u{1f600}'),
            Just('\u{10ffff}'),
            any::<char>(),
        ];
        proptest::collection::vec(character, 0..6).prop_map(|chars| chars.into_iter().collect())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 4096,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x7461_7461_7275_7301),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn agrees_with_comparing_utf16_code_units(a in name(), b in name()) {
            prop_assert_eq!(cmp_utf16(&a, &b), reference(&a, &b));
        }

        #[test]
        fn is_a_total_order(a in name(), b in name(), c in name()) {
            prop_assert_eq!(cmp_utf16(&a, &b), cmp_utf16(&b, &a).reverse());
            prop_assert_eq!(cmp_utf16(&a, &b) == Ordering::Equal, a == b);
            if cmp_utf16(&a, &b) != Ordering::Greater && cmp_utf16(&b, &c) != Ordering::Greater {
                prop_assert_ne!(cmp_utf16(&a, &c), Ordering::Greater);
            }
        }
    }
}
