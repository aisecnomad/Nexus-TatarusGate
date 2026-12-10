//! Adversarial-resistant text normalisation, overlapping windowing and value canonicalisers.
//!
//! Character-level obfuscation (zero-width joiners, bidirectional overrides,
//! Unicode tag characters and confusable Latin lookalikes) has defeated small
//! classifiers in published evaluations (`INS-211`). Normalisation runs before
//! scoring and before identifier indexing, and explicitly records stealth
//! characters that were stripped so the scanner can treat obfuscation itself
//! as a signal.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use unicode_normalization::char::{canonical_combining_class, is_combining_mark};

/// Maximum input bytes accepted for a single normalisation pass (4 MiB).
pub const MAX_NORMALIZE_BYTES: usize = 4 * 1024 * 1024;

/// Default sliding-window size in bytes for fast-path screening.
pub const DEFAULT_WINDOW_BYTES: usize = 2_048;

/// Default sliding-window overlap in bytes so multi-token payloads spanning a
/// boundary are still caught.
pub const DEFAULT_OVERLAP_BYTES: usize = 256;

/// Hard upper bound on windows produced from a single message so an attacker
/// cannot force quadratic CPU work with tiny strides.
pub const DEFAULT_MAX_WINDOWS: usize = 4_096;

/// Errors returned when windowing configuration or canonicalisation input is
/// invalid.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NormalizeError {
    /// Window size must be positive and strictly larger than overlap.
    #[error(
        "invalid window configuration: window_bytes={window_bytes}, overlap_bytes={overlap_bytes}"
    )]
    InvalidWindowConfig {
        /// Requested window size in bytes.
        window_bytes: usize,
        /// Requested overlap size in bytes.
        overlap_bytes: usize,
    },
    /// Maximum window cap must be at least 1.
    #[error("max_windows must be at least 1")]
    ZeroMaxWindows,
    /// The configured windows cannot cover every byte of the input.
    #[error("window limit reached before the end of the input")]
    WindowLimitExceeded,
    /// Input exceeded the hard byte cap for bounded processing.
    #[error("input length {len} exceeds maximum {max}")]
    InputTooLarge {
        /// Actual byte length.
        len: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// URL could not be canonicalised safely.
    #[error("invalid URL: {0}")]
    InvalidUrl(&'static str),
}

/// Signals recorded while normalising untrusted text.
///
/// The three stealth counters count characters that can carry hidden bits:
/// characters whose presence or value a reader cannot see in the rendered
/// text. Every such character is removed from the matching view whether or
/// not it counts. One goes uncounted only when its choice is visible, because
/// it changes shaping, a conjunct, a glyph or the visual order in a way the
/// reader sees, or when the text leaves no choice (`EM-02a`):
///
/// * combining marks on a visible base, up to the stack height the base's
///   script needs: two on Latin, Cyrillic and most other scripts, three on
///   Greek, Syriac, Thai, Lao and Khmer, four on Arabic and the Brahmic
///   scripts, five on Hebrew, and six on Tibetan and Myanmar;
/// * a zero-width joiner or non-joiner directly after an Indic virama on a
///   letter, and before a letter, all of one script, where it selects the
///   conjunct form;
/// * a zero-width non-joiner between two Arabic letters that would otherwise
///   join, and a zero-width joiner between two that would not;
/// * the joiners of an emoji sequence that Unicode recommends for general
///   interchange (RGI) as a whole;
/// * `U+FE0F` in a keycap sequence (`[0-9#*] U+FE0F U+20E3`);
/// * up to [`MAX_ORDINARY_PRESENTATION_SELECTORS`] emoji or text presentation
///   selectors per message, each directly after a base that Unicode's
///   `emoji-variation-sequences.txt` lists;
/// * up to [`MAX_ORDINARY_IDEOGRAPHIC_SELECTORS`] ideographic variation
///   selectors `U+E0100..=U+E010F` per message, each directly after a Han
///   ideograph;
/// * up to [`MAX_ORDINARY_DIRECTION_MARKS`] direction marks per message,
///   each with a right-to-left letter as the nearest strong character on one
///   side or the other, unless it follows another direction mark or sits
///   between two letters or digits;
/// * the tag characters of the three RGI subdivision flags (England,
///   Scotland, Wales), and a byte-order mark at the start of the text.
///
/// Everything else counts, including every other default-ignorable code
/// point, marks that render nothing (`U+16FE4`, `U+1BC9D`), and marks on
/// whitespace or with no base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NormalizationSignals {
    /// Count of invisible, zero-width, format and default-ignorable
    /// characters removed that the rules above do not account for: zero-width
    /// characters inside words, selectors on a base that takes none, in runs
    /// or beyond the per-message budgets, direction marks beyond theirs,
    /// joiners outside a conjunct, a
    /// cursive join or an RGI emoji sequence, other format and control
    /// characters, and combining marks that render nothing, have no visible
    /// base or stack beyond their script's height.
    pub invisible_chars_stripped: usize,
    /// Count of Unicode bidirectional override/isolate control characters
    /// removed (Trojan Source / visual spoofing), and of direction marks
    /// (`U+200E`, `U+200F`, `U+061C`) that right-to-left text does not need:
    /// with no right-to-left letter as the nearest strong character on either
    /// side, after another direction mark, or between two letters or digits.
    pub bidi_controls_stripped: usize,
    /// Count of Unicode tag characters (`U+E0000..=U+E007F`) removed
    /// (ASCII-smuggling prompt-injection channel), and of the unassigned
    /// default-ignorable code points of the same block (`U+E0080..=U+E00FF`,
    /// `U+E01F0..=U+E0FFF`), which carry the same smuggling shifted out of the
    /// tag range. The tags of the three RGI subdivision flags do not count.
    pub tag_chars_stripped: usize,
    /// Count of confusable homoglyph characters folded to ASCII.
    pub homoglyphs_folded: usize,
    /// Whether the input was truncated at [`MAX_NORMALIZE_BYTES`].
    pub truncated: bool,
}

impl NormalizationSignals {
    /// Whether any stealth-encoding or visual-spoofing character was observed.
    /// Ordinary accents, RGI emoji sequences and script joiners do not count;
    /// see the type documentation.
    #[must_use]
    pub const fn has_stealth_obfuscation(self) -> bool {
        self.invisible_chars_stripped > 0
            || self.bidi_controls_stripped > 0
            || self.tag_chars_stripped > 0
    }
}

/// Most ideographic variation selectors one message carries without being
/// counted (`EM-02a`).
///
/// A selector `U+E0100..=U+E010F` directly after a Han ideograph asks for a
/// glyph variant that only a font with the matching Ideographic Variation
/// Database collection draws; most renderers draw the base glyph either way,
/// so the reader cannot see the choice. A Japanese name or place name needs
/// one or two, a smuggled payload one per byte. Each selector past this budget
/// counts in [`NormalizationSignals::invisible_chars_stripped`], as does every
/// selector beyond `U+E010F` or after anything but a Han ideograph.
pub const MAX_ORDINARY_IDEOGRAPHIC_SELECTORS: usize = 4;

/// Most emoji and text presentation selectors (`U+FE0F`, `U+FE0E`) one
/// message carries without being counted (`EM-02a`).
///
/// Many renderers draw a listed base the same with a selector or without one,
/// so a selector can be redundant and carry a hidden bit. Each selector past
/// this budget counts in [`NormalizationSignals::invisible_chars_stripped`].
/// The `U+FE0F` of a keycap sequence is forced and spends none of it.
pub const MAX_ORDINARY_PRESENTATION_SELECTORS: usize = 8;

/// Most direction marks (`U+200E`, `U+200F`, `U+061C`) one message carries
/// without being counted (`EM-02a`).
///
/// A mark beside right-to-left text can be one the text needs or one that
/// changes nothing on screen, and telling the two apart needs the full
/// bidirectional algorithm. Whether a word gap holds a mark, and which, is
/// then a choice the reader cannot see: two hidden bits a gap. Each ordinary
/// mark past this budget counts in
/// [`NormalizationSignals::invisible_chars_stripped`], which taints the text
/// rather than refusing it, since a long right-to-left document can need
/// more. Marks that count as bidi controls spend none of the budget.
pub const MAX_ORDINARY_DIRECTION_MARKS: usize = 8;

/// Result of normalising text for screening or block hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedText {
    /// Normalised, lowercase-folded, whitespace-collapsed screening view.
    pub text: String,
    /// Stealth-encoding and confusable signals observed during normalisation.
    pub signals: NormalizationSignals,
}

/// Returns `true` if `ch` is a Unicode bidirectional control character.
#[must_use]
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` if `ch` is a Unicode Tag character (`U+E0000..=U+E007F`),
/// commonly abused for invisible ASCII smuggling in prompts.
#[must_use]
pub const fn is_unicode_tag(ch: char) -> bool {
    matches!(ch, '\u{E0000}'..='\u{E007F}')
}

/// Returns `true` if `ch` is an invisible/zero-width/soft-hyphen formatting
/// character that should never separate tokens during inspection.
#[must_use]
pub const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2065}'
            | '\u{206A}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Maps Cyrillic, Greek, Cherokee, Armenian, Latin small-capital, fullwidth, and
/// typographic colon/punctuation confusables to their ASCII counterparts.
/// Compatibility-styled mathematical letters are folded via
/// `decompose_compatible` in `detection_view` and spotlighting normalization.
#[must_use]
pub const fn fold_confusable(ch: char) -> Option<char> {
    // Fullwidth ASCII printable range U+FF01..=U+FF5E -> U+0021..=U+007E.
    let code = ch as u32;
    if code >= 0xFF01 && code <= 0xFF5E {
        let mapped = code.saturating_sub(0xFEE0);
        return char::from_u32(mapped);
    }
    match ch {
        // Cyrillic lookalikes
        '\u{0410}' | '\u{0430}' => Some('a'),
        '\u{0412}' => Some('b'),
        '\u{0421}' | '\u{0441}' => Some('c'),
        '\u{0415}' | '\u{0435}' => Some('e'),
        '\u{041D}' => Some('h'),
        '\u{0406}' | '\u{0456}' => Some('i'),
        '\u{0408}' | '\u{0458}' => Some('j'),
        '\u{041A}' | '\u{043A}' => Some('k'),
        '\u{041C}' => Some('m'),
        '\u{041E}' | '\u{043E}' => Some('o'),
        '\u{0420}' | '\u{0440}' => Some('p'),
        '\u{0405}' | '\u{0455}' => Some('s'),
        '\u{0422}' => Some('t'),
        '\u{0425}' | '\u{0445}' => Some('x'),
        '\u{0423}' | '\u{0443}' => Some('y'),
        // Greek lookalikes
        '\u{0391}' | '\u{03B1}' => Some('a'),
        '\u{0392}' => Some('b'),
        '\u{0395}' | '\u{03B5}' => Some('e'),
        '\u{0396}' => Some('z'),
        '\u{0397}' => Some('h'),
        '\u{0399}' | '\u{03B9}' => Some('i'),
        '\u{039A}' | '\u{03BA}' => Some('k'),
        '\u{039C}' => Some('m'),
        '\u{039D}' => Some('n'),
        '\u{039F}' | '\u{03BF}' => Some('o'),
        '\u{03A1}' | '\u{03C1}' => Some('p'),
        '\u{03A4}' => Some('t'),
        '\u{03A5}' | '\u{03C5}' => Some('y'),
        '\u{03A7}' | '\u{03C7}' => Some('x'),
        // Cherokee, Armenian, and Latin small-capital lookalikes
        '\u{13AA}' => Some('a'),
        '\u{13C0}' | '\u{0262}' => Some('g'),
        '\u{054F}' => Some('s'),
        '\u{13A2}' | '\u{1D1B}' => Some('t'),
        '\u{054D}' => Some('u'),
        // Typographic punctuation and colon lookalikes often substituted in delimiter spoofing
        '\u{2236}' | '\u{02D0}' | '\u{02F8}' | '\u{FE13}' | '\u{FE55}' | '\u{A789}' => Some(':'),
        '\u{2018}' | '\u{2019}' | '\u{2032}' => Some('\''),
        '\u{201C}' | '\u{201D}' | '\u{2033}' => Some('"'),
        '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2212}' => Some('-'),
        '\u{2044}' | '\u{2215}' => Some('/'),
        '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => Some(' '),
        _ => None,
    }
}

/// Normalises text for inspection and cross-turn block attribution.
///
/// * Strips Unicode tag characters, bidi controls, invisible formatting and
///   other default-ignorable characters and combining marks, counting those
///   whose choice a reader cannot see in [`NormalizationSignals`].
/// * Folds confusable Cyrillic/Greek/fullwidth/typographic characters to ASCII.
/// * Collapses runs of whitespace into single ASCII spaces and trims leading
///   and trailing whitespace.
/// * Case-folds to lowercase.
/// * Bounds input at [`MAX_NORMALIZE_BYTES`] on a UTF-8 character boundary.
#[must_use]
pub fn normalize_for_screening(input: &str) -> NormalizedText {
    let mut signals = NormalizationSignals::default();
    let bounded = if input.len() > MAX_NORMALIZE_BYTES {
        signals.truncated = true;
        floor_char_boundary(input, MAX_NORMALIZE_BYTES)
    } else {
        input
    };

    let mut out = String::with_capacity(bounded.len().min(4096));
    let mut prev_space = true;

    for mapped in detection_view(bounded, &mut signals).chars() {
        if mapped.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            for lower in mapped.to_lowercase() {
                out.push(lower);
            }
            prev_space = false;
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }

    NormalizedText { text: out, signals }
}

/// What the stealth accounting remembers about the text directly before the
/// current character (`EM-02a`). A format character or mark is ordinary only
/// in a fixed position next to what it modifies, so any stripped character in
/// between leaves [`Preceding::Nothing`] for the one after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Preceding {
    /// Start of text, or a stripped character none of the other variants
    /// describe.
    Nothing,
    /// A character kept in the view, as the input encodes it.
    Base(char),
    /// Combining marks directly after a kept character.
    Marked {
        /// The kept character the marks sit on.
        base: char,
        /// The latest of the marks.
        last: char,
    },
    /// An emoji followed by a skin-tone modifier or a presentation selector,
    /// which an emoji joiner may still follow.
    EmojiTail(char),
    /// A keycap base (`0-9`, `#`, `*`) followed by `U+FE0F`.
    KeycapSelector,
    /// A direction mark (`U+200E`, `U+200F`, `U+061C`).
    DirectionMark,
}

/// How the stealth accounting judged a stripped format character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FormatUse {
    /// Its choice is visible or forced, so it does not count. Holds what it
    /// leaves for the character after it.
    Ordinary(Preceding),
    /// A joiner inside an emoji sequence. It counts when the sequence ends,
    /// unless the whole sequence is RGI.
    EmojiJoiner,
    /// A stealth character, which counts. Holds what it leaves for the
    /// character after it.
    Stealth(Preceding),
}

/// Direction of a strong character, for the direction-mark rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// A letter of a left-to-right script.
    LeftToRight,
    /// A letter of a right-to-left script.
    RightToLeft,
}

/// How an Arabic letter joins its neighbours (`Joining_Type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Joining {
    /// Joins the letters on both sides (`D`).
    Dual,
    /// Joins only the letter before it (`R`).
    Right,
    /// Makes its neighbours join it, like a tatweel (`C`).
    Causing,
    /// Joins neither neighbour (`U`).
    Neither,
}

/// `Default_Ignorable_Code_Point` from `DerivedCoreProperties.txt`, Unicode
/// 17.0.0. The ranges are the same in Unicode 15.0.0, and the assigned code
/// points among them are those Unicode 18.0.0's `IdentifierType.txt` types
/// `Default_Ignorable`. Renderers draw these as nothing. Sorted and disjoint.
#[rustfmt::skip]
const DEFAULT_IGNORABLE: &[(char, char)] = &[
    ('\u{00AD}', '\u{00AD}'), ('\u{034F}', '\u{034F}'), ('\u{061C}', '\u{061C}'),
    ('\u{115F}', '\u{1160}'), ('\u{17B4}', '\u{17B5}'), ('\u{180B}', '\u{180F}'),
    ('\u{200B}', '\u{200F}'), ('\u{202A}', '\u{202E}'), ('\u{2060}', '\u{206F}'),
    ('\u{3164}', '\u{3164}'), ('\u{FE00}', '\u{FE0F}'), ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFA0}', '\u{FFA0}'), ('\u{FFF0}', '\u{FFF8}'), ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'), ('\u{E0000}', '\u{E0FFF}'),
];

/// Bases of the sequences in `emoji-variation-sequences.txt`, Unicode 18.0.0:
/// the 371 characters that take an emoji (`U+FE0F`) or text (`U+FE0E`)
/// presentation selector. Sorted and disjoint.
#[rustfmt::skip]
const EMOJI_VARIATION_BASES: &[(char, char)] = &[
    ('\u{0023}', '\u{0023}'), ('\u{002A}', '\u{002A}'), ('\u{0030}', '\u{0039}'),
    ('\u{00A9}', '\u{00A9}'), ('\u{00AE}', '\u{00AE}'), ('\u{203C}', '\u{203C}'),
    ('\u{2049}', '\u{2049}'), ('\u{2122}', '\u{2122}'), ('\u{2139}', '\u{2139}'),
    ('\u{2194}', '\u{2199}'), ('\u{21A9}', '\u{21AA}'), ('\u{231A}', '\u{231B}'),
    ('\u{2328}', '\u{2328}'), ('\u{23CF}', '\u{23CF}'), ('\u{23E9}', '\u{23F3}'),
    ('\u{23F8}', '\u{23FA}'), ('\u{24C2}', '\u{24C2}'), ('\u{25AA}', '\u{25AB}'),
    ('\u{25B6}', '\u{25B6}'), ('\u{25C0}', '\u{25C0}'), ('\u{25FB}', '\u{25FE}'),
    ('\u{2600}', '\u{2604}'), ('\u{260E}', '\u{260E}'), ('\u{2611}', '\u{2611}'),
    ('\u{2614}', '\u{2615}'), ('\u{2618}', '\u{2618}'), ('\u{261D}', '\u{261D}'),
    ('\u{2620}', '\u{2620}'), ('\u{2622}', '\u{2623}'), ('\u{2626}', '\u{2626}'),
    ('\u{262A}', '\u{262A}'), ('\u{262E}', '\u{262F}'), ('\u{2638}', '\u{263A}'),
    ('\u{2640}', '\u{2640}'), ('\u{2642}', '\u{2642}'), ('\u{2648}', '\u{2653}'),
    ('\u{265F}', '\u{2660}'), ('\u{2663}', '\u{2663}'), ('\u{2665}', '\u{2666}'),
    ('\u{2668}', '\u{2668}'), ('\u{267B}', '\u{267B}'), ('\u{267E}', '\u{267F}'),
    ('\u{2692}', '\u{2697}'), ('\u{2699}', '\u{2699}'), ('\u{269B}', '\u{269C}'),
    ('\u{26A0}', '\u{26A1}'), ('\u{26A7}', '\u{26A7}'), ('\u{26AA}', '\u{26AB}'),
    ('\u{26B0}', '\u{26B1}'), ('\u{26BD}', '\u{26BE}'), ('\u{26C4}', '\u{26C5}'),
    ('\u{26C8}', '\u{26C8}'), ('\u{26CE}', '\u{26CF}'), ('\u{26D1}', '\u{26D1}'),
    ('\u{26D3}', '\u{26D4}'), ('\u{26E9}', '\u{26EA}'), ('\u{26F0}', '\u{26F5}'),
    ('\u{26F7}', '\u{26FA}'), ('\u{26FD}', '\u{26FD}'), ('\u{2702}', '\u{2702}'),
    ('\u{2705}', '\u{2705}'), ('\u{2708}', '\u{270D}'), ('\u{270F}', '\u{270F}'),
    ('\u{2712}', '\u{2712}'), ('\u{2714}', '\u{2714}'), ('\u{2716}', '\u{2716}'),
    ('\u{271D}', '\u{271D}'), ('\u{2721}', '\u{2721}'), ('\u{2728}', '\u{2728}'),
    ('\u{2733}', '\u{2734}'), ('\u{2744}', '\u{2744}'), ('\u{2747}', '\u{2747}'),
    ('\u{274C}', '\u{274C}'), ('\u{274E}', '\u{274E}'), ('\u{2753}', '\u{2755}'),
    ('\u{2757}', '\u{2757}'), ('\u{2763}', '\u{2764}'), ('\u{2795}', '\u{2797}'),
    ('\u{27A1}', '\u{27A1}'), ('\u{27B0}', '\u{27B0}'), ('\u{27BF}', '\u{27BF}'),
    ('\u{2934}', '\u{2935}'), ('\u{2B05}', '\u{2B07}'), ('\u{2B1B}', '\u{2B1C}'),
    ('\u{2B50}', '\u{2B50}'), ('\u{2B55}', '\u{2B55}'), ('\u{3030}', '\u{3030}'),
    ('\u{303D}', '\u{303D}'), ('\u{3297}', '\u{3297}'), ('\u{3299}', '\u{3299}'),
    ('\u{1F004}', '\u{1F004}'), ('\u{1F170}', '\u{1F171}'), ('\u{1F17E}', '\u{1F17F}'),
    ('\u{1F202}', '\u{1F202}'), ('\u{1F21A}', '\u{1F21A}'), ('\u{1F22F}', '\u{1F22F}'),
    ('\u{1F237}', '\u{1F237}'), ('\u{1F30D}', '\u{1F30F}'), ('\u{1F315}', '\u{1F315}'),
    ('\u{1F31C}', '\u{1F31C}'), ('\u{1F321}', '\u{1F321}'), ('\u{1F324}', '\u{1F32C}'),
    ('\u{1F336}', '\u{1F336}'), ('\u{1F378}', '\u{1F378}'), ('\u{1F37D}', '\u{1F37D}'),
    ('\u{1F393}', '\u{1F393}'), ('\u{1F396}', '\u{1F397}'), ('\u{1F399}', '\u{1F39B}'),
    ('\u{1F39E}', '\u{1F39F}'), ('\u{1F3A7}', '\u{1F3A7}'), ('\u{1F3AC}', '\u{1F3AE}'),
    ('\u{1F3C2}', '\u{1F3C2}'), ('\u{1F3C4}', '\u{1F3C4}'), ('\u{1F3C6}', '\u{1F3C6}'),
    ('\u{1F3CA}', '\u{1F3CE}'), ('\u{1F3D4}', '\u{1F3E0}'), ('\u{1F3ED}', '\u{1F3ED}'),
    ('\u{1F3F3}', '\u{1F3F3}'), ('\u{1F3F5}', '\u{1F3F5}'), ('\u{1F3F7}', '\u{1F3F7}'),
    ('\u{1F408}', '\u{1F408}'), ('\u{1F415}', '\u{1F415}'), ('\u{1F41F}', '\u{1F41F}'),
    ('\u{1F426}', '\u{1F426}'), ('\u{1F43F}', '\u{1F43F}'), ('\u{1F441}', '\u{1F442}'),
    ('\u{1F446}', '\u{1F449}'), ('\u{1F44D}', '\u{1F44E}'), ('\u{1F453}', '\u{1F453}'),
    ('\u{1F46A}', '\u{1F46A}'), ('\u{1F47D}', '\u{1F47D}'), ('\u{1F4A3}', '\u{1F4A3}'),
    ('\u{1F4B0}', '\u{1F4B0}'), ('\u{1F4B3}', '\u{1F4B3}'), ('\u{1F4BB}', '\u{1F4BB}'),
    ('\u{1F4BF}', '\u{1F4BF}'), ('\u{1F4CB}', '\u{1F4CB}'), ('\u{1F4DA}', '\u{1F4DA}'),
    ('\u{1F4DF}', '\u{1F4DF}'), ('\u{1F4E4}', '\u{1F4E6}'), ('\u{1F4EA}', '\u{1F4ED}'),
    ('\u{1F4F7}', '\u{1F4F7}'), ('\u{1F4F9}', '\u{1F4FB}'), ('\u{1F4FD}', '\u{1F4FD}'),
    ('\u{1F508}', '\u{1F508}'), ('\u{1F50D}', '\u{1F50D}'), ('\u{1F512}', '\u{1F513}'),
    ('\u{1F549}', '\u{1F54A}'), ('\u{1F550}', '\u{1F567}'), ('\u{1F56F}', '\u{1F570}'),
    ('\u{1F573}', '\u{1F579}'), ('\u{1F587}', '\u{1F587}'), ('\u{1F58A}', '\u{1F58D}'),
    ('\u{1F590}', '\u{1F590}'), ('\u{1F5A5}', '\u{1F5A5}'), ('\u{1F5A8}', '\u{1F5A8}'),
    ('\u{1F5B1}', '\u{1F5B2}'), ('\u{1F5BC}', '\u{1F5BC}'), ('\u{1F5C2}', '\u{1F5C4}'),
    ('\u{1F5D1}', '\u{1F5D3}'), ('\u{1F5DC}', '\u{1F5DE}'), ('\u{1F5E1}', '\u{1F5E1}'),
    ('\u{1F5E3}', '\u{1F5E3}'), ('\u{1F5E8}', '\u{1F5E8}'), ('\u{1F5EF}', '\u{1F5EF}'),
    ('\u{1F5F3}', '\u{1F5F3}'), ('\u{1F5FA}', '\u{1F5FA}'), ('\u{1F610}', '\u{1F610}'),
    ('\u{1F687}', '\u{1F687}'), ('\u{1F68D}', '\u{1F68D}'), ('\u{1F691}', '\u{1F691}'),
    ('\u{1F694}', '\u{1F694}'), ('\u{1F698}', '\u{1F698}'), ('\u{1F6AD}', '\u{1F6AD}'),
    ('\u{1F6B2}', '\u{1F6B2}'), ('\u{1F6B9}', '\u{1F6BA}'), ('\u{1F6BC}', '\u{1F6BC}'),
    ('\u{1F6CB}', '\u{1F6CB}'), ('\u{1F6CD}', '\u{1F6CF}'), ('\u{1F6E0}', '\u{1F6E5}'),
    ('\u{1F6E9}', '\u{1F6E9}'), ('\u{1F6F0}', '\u{1F6F0}'), ('\u{1F6F3}', '\u{1F6F3}'),
];

/// Arabic-script letters and how they join, from `ArabicShaping.txt`, Unicode
/// 15.0.0. Letters encoded later are missing, so a joiner beside one counts.
/// Sorted and disjoint.
#[rustfmt::skip]
const ARABIC_JOINING: &[(char, char, Joining)] = &[
    ('\u{0620}', '\u{0620}', Joining::Dual), ('\u{0621}', '\u{0621}', Joining::Neither),
    ('\u{0622}', '\u{0625}', Joining::Right), ('\u{0626}', '\u{0626}', Joining::Dual),
    ('\u{0627}', '\u{0627}', Joining::Right), ('\u{0628}', '\u{0628}', Joining::Dual),
    ('\u{0629}', '\u{0629}', Joining::Right), ('\u{062A}', '\u{062E}', Joining::Dual),
    ('\u{062F}', '\u{0632}', Joining::Right), ('\u{0633}', '\u{063F}', Joining::Dual),
    ('\u{0641}', '\u{0647}', Joining::Dual), ('\u{0648}', '\u{0648}', Joining::Right),
    ('\u{0649}', '\u{064A}', Joining::Dual), ('\u{066E}', '\u{066F}', Joining::Dual),
    ('\u{0671}', '\u{0673}', Joining::Right), ('\u{0674}', '\u{0674}', Joining::Neither),
    ('\u{0675}', '\u{0677}', Joining::Right), ('\u{0678}', '\u{0687}', Joining::Dual),
    ('\u{0688}', '\u{0699}', Joining::Right), ('\u{069A}', '\u{06BF}', Joining::Dual),
    ('\u{06C0}', '\u{06C0}', Joining::Right), ('\u{06C1}', '\u{06C2}', Joining::Dual),
    ('\u{06C3}', '\u{06CB}', Joining::Right), ('\u{06CC}', '\u{06CC}', Joining::Dual),
    ('\u{06CD}', '\u{06CD}', Joining::Right), ('\u{06CE}', '\u{06CE}', Joining::Dual),
    ('\u{06CF}', '\u{06CF}', Joining::Right), ('\u{06D0}', '\u{06D1}', Joining::Dual),
    ('\u{06D2}', '\u{06D3}', Joining::Right), ('\u{06D5}', '\u{06D5}', Joining::Right),
    ('\u{06E5}', '\u{06E6}', Joining::Neither), ('\u{06EE}', '\u{06EF}', Joining::Right),
    ('\u{06FA}', '\u{06FC}', Joining::Dual), ('\u{06FF}', '\u{06FF}', Joining::Dual),
    ('\u{0750}', '\u{0758}', Joining::Dual), ('\u{0759}', '\u{075B}', Joining::Right),
    ('\u{075C}', '\u{076A}', Joining::Dual), ('\u{076B}', '\u{076C}', Joining::Right),
    ('\u{076D}', '\u{0770}', Joining::Dual), ('\u{0771}', '\u{0771}', Joining::Right),
    ('\u{0772}', '\u{0772}', Joining::Dual), ('\u{0773}', '\u{0774}', Joining::Right),
    ('\u{0775}', '\u{0777}', Joining::Dual), ('\u{0778}', '\u{0779}', Joining::Right),
    ('\u{077A}', '\u{077F}', Joining::Dual), ('\u{0870}', '\u{0882}', Joining::Right),
    ('\u{0883}', '\u{0885}', Joining::Causing), ('\u{0886}', '\u{0886}', Joining::Dual),
    ('\u{0887}', '\u{0887}', Joining::Neither), ('\u{0889}', '\u{088D}', Joining::Dual),
    ('\u{088E}', '\u{088E}', Joining::Right), ('\u{08A0}', '\u{08A9}', Joining::Dual),
    ('\u{08AA}', '\u{08AC}', Joining::Right), ('\u{08AD}', '\u{08AD}', Joining::Neither),
    ('\u{08AE}', '\u{08AE}', Joining::Right), ('\u{08AF}', '\u{08B0}', Joining::Dual),
    ('\u{08B1}', '\u{08B2}', Joining::Right), ('\u{08B3}', '\u{08B8}', Joining::Dual),
    ('\u{08B9}', '\u{08B9}', Joining::Right), ('\u{08BA}', '\u{08C8}', Joining::Dual),
    ('\u{08C9}', '\u{08C9}', Joining::Neither),
];

/// The base characters of every RGI emoji ZWJ sequence of Emoji 17.0, in
/// order and padded with `'\0'`, with skin-tone modifiers and presentation
/// selectors left out: the sequences of Emoji 15.1's `emoji-test.txt` and
/// those ICU 78.3 adds, each checked against ICU's `RGI_Emoji_ZWJ_Sequence`.
/// Sorted.
#[rustfmt::skip]
const RGI_EMOJI_ZWJ_SEQUENCES: &[[char; 4]] = &[
    ['\u{26D3}', '\u{1F4A5}', '\0', '\0'], ['\u{26F9}', '\u{2640}', '\0', '\0'],
    ['\u{26F9}', '\u{2642}', '\0', '\0'], ['\u{2764}', '\u{1F525}', '\0', '\0'],
    ['\u{2764}', '\u{1FA79}', '\0', '\0'], ['\u{1F344}', '\u{1F7EB}', '\0', '\0'],
    ['\u{1F34B}', '\u{1F7E9}', '\0', '\0'], ['\u{1F3C3}', '\u{2640}', '\0', '\0'],
    ['\u{1F3C3}', '\u{2640}', '\u{27A1}', '\0'], ['\u{1F3C3}', '\u{2642}', '\0', '\0'],
    ['\u{1F3C3}', '\u{2642}', '\u{27A1}', '\0'], ['\u{1F3C3}', '\u{27A1}', '\0', '\0'],
    ['\u{1F3C4}', '\u{2640}', '\0', '\0'], ['\u{1F3C4}', '\u{2642}', '\0', '\0'],
    ['\u{1F3CA}', '\u{2640}', '\0', '\0'], ['\u{1F3CA}', '\u{2642}', '\0', '\0'],
    ['\u{1F3CB}', '\u{2640}', '\0', '\0'], ['\u{1F3CB}', '\u{2642}', '\0', '\0'],
    ['\u{1F3CC}', '\u{2640}', '\0', '\0'], ['\u{1F3CC}', '\u{2642}', '\0', '\0'],
    ['\u{1F3F3}', '\u{26A7}', '\0', '\0'], ['\u{1F3F3}', '\u{1F308}', '\0', '\0'],
    ['\u{1F3F4}', '\u{2620}', '\0', '\0'], ['\u{1F408}', '\u{2B1B}', '\0', '\0'],
    ['\u{1F415}', '\u{1F9BA}', '\0', '\0'], ['\u{1F426}', '\u{2B1B}', '\0', '\0'],
    ['\u{1F426}', '\u{1F525}', '\0', '\0'], ['\u{1F43B}', '\u{2744}', '\0', '\0'],
    ['\u{1F441}', '\u{1F5E8}', '\0', '\0'], ['\u{1F468}', '\u{2695}', '\0', '\0'],
    ['\u{1F468}', '\u{2696}', '\0', '\0'], ['\u{1F468}', '\u{2708}', '\0', '\0'],
    ['\u{1F468}', '\u{2764}', '\u{1F468}', '\0'],
    ['\u{1F468}', '\u{2764}', '\u{1F48B}', '\u{1F468}'], ['\u{1F468}', '\u{1F33E}', '\0', '\0'],
    ['\u{1F468}', '\u{1F373}', '\0', '\0'], ['\u{1F468}', '\u{1F37C}', '\0', '\0'],
    ['\u{1F468}', '\u{1F393}', '\0', '\0'], ['\u{1F468}', '\u{1F3A4}', '\0', '\0'],
    ['\u{1F468}', '\u{1F3A8}', '\0', '\0'], ['\u{1F468}', '\u{1F3EB}', '\0', '\0'],
    ['\u{1F468}', '\u{1F3ED}', '\0', '\0'], ['\u{1F468}', '\u{1F430}', '\u{1F468}', '\0'],
    ['\u{1F468}', '\u{1F466}', '\0', '\0'], ['\u{1F468}', '\u{1F466}', '\u{1F466}', '\0'],
    ['\u{1F468}', '\u{1F467}', '\0', '\0'], ['\u{1F468}', '\u{1F467}', '\u{1F466}', '\0'],
    ['\u{1F468}', '\u{1F467}', '\u{1F467}', '\0'], ['\u{1F468}', '\u{1F468}', '\u{1F466}', '\0'],
    ['\u{1F468}', '\u{1F468}', '\u{1F466}', '\u{1F466}'],
    ['\u{1F468}', '\u{1F468}', '\u{1F467}', '\0'],
    ['\u{1F468}', '\u{1F468}', '\u{1F467}', '\u{1F466}'],
    ['\u{1F468}', '\u{1F468}', '\u{1F467}', '\u{1F467}'],
    ['\u{1F468}', '\u{1F469}', '\u{1F466}', '\0'],
    ['\u{1F468}', '\u{1F469}', '\u{1F466}', '\u{1F466}'],
    ['\u{1F468}', '\u{1F469}', '\u{1F467}', '\0'],
    ['\u{1F468}', '\u{1F469}', '\u{1F467}', '\u{1F466}'],
    ['\u{1F468}', '\u{1F469}', '\u{1F467}', '\u{1F467}'], ['\u{1F468}', '\u{1F4BB}', '\0', '\0'],
    ['\u{1F468}', '\u{1F4BC}', '\0', '\0'], ['\u{1F468}', '\u{1F527}', '\0', '\0'],
    ['\u{1F468}', '\u{1F52C}', '\0', '\0'], ['\u{1F468}', '\u{1F680}', '\0', '\0'],
    ['\u{1F468}', '\u{1F692}', '\0', '\0'], ['\u{1F468}', '\u{1F91D}', '\u{1F468}', '\0'],
    ['\u{1F468}', '\u{1F9AF}', '\0', '\0'], ['\u{1F468}', '\u{1F9AF}', '\u{27A1}', '\0'],
    ['\u{1F468}', '\u{1F9B0}', '\0', '\0'], ['\u{1F468}', '\u{1F9B1}', '\0', '\0'],
    ['\u{1F468}', '\u{1F9B2}', '\0', '\0'], ['\u{1F468}', '\u{1F9B3}', '\0', '\0'],
    ['\u{1F468}', '\u{1F9BC}', '\0', '\0'], ['\u{1F468}', '\u{1F9BC}', '\u{27A1}', '\0'],
    ['\u{1F468}', '\u{1F9BD}', '\0', '\0'], ['\u{1F468}', '\u{1F9BD}', '\u{27A1}', '\0'],
    ['\u{1F468}', '\u{1FAEF}', '\u{1F468}', '\0'], ['\u{1F469}', '\u{2695}', '\0', '\0'],
    ['\u{1F469}', '\u{2696}', '\0', '\0'], ['\u{1F469}', '\u{2708}', '\0', '\0'],
    ['\u{1F469}', '\u{2764}', '\u{1F468}', '\0'], ['\u{1F469}', '\u{2764}', '\u{1F469}', '\0'],
    ['\u{1F469}', '\u{2764}', '\u{1F48B}', '\u{1F468}'],
    ['\u{1F469}', '\u{2764}', '\u{1F48B}', '\u{1F469}'], ['\u{1F469}', '\u{1F33E}', '\0', '\0'],
    ['\u{1F469}', '\u{1F373}', '\0', '\0'], ['\u{1F469}', '\u{1F37C}', '\0', '\0'],
    ['\u{1F469}', '\u{1F393}', '\0', '\0'], ['\u{1F469}', '\u{1F3A4}', '\0', '\0'],
    ['\u{1F469}', '\u{1F3A8}', '\0', '\0'], ['\u{1F469}', '\u{1F3EB}', '\0', '\0'],
    ['\u{1F469}', '\u{1F3ED}', '\0', '\0'], ['\u{1F469}', '\u{1F430}', '\u{1F469}', '\0'],
    ['\u{1F469}', '\u{1F466}', '\0', '\0'], ['\u{1F469}', '\u{1F466}', '\u{1F466}', '\0'],
    ['\u{1F469}', '\u{1F467}', '\0', '\0'], ['\u{1F469}', '\u{1F467}', '\u{1F466}', '\0'],
    ['\u{1F469}', '\u{1F467}', '\u{1F467}', '\0'], ['\u{1F469}', '\u{1F469}', '\u{1F466}', '\0'],
    ['\u{1F469}', '\u{1F469}', '\u{1F466}', '\u{1F466}'],
    ['\u{1F469}', '\u{1F469}', '\u{1F467}', '\0'],
    ['\u{1F469}', '\u{1F469}', '\u{1F467}', '\u{1F466}'],
    ['\u{1F469}', '\u{1F469}', '\u{1F467}', '\u{1F467}'], ['\u{1F469}', '\u{1F4BB}', '\0', '\0'],
    ['\u{1F469}', '\u{1F4BC}', '\0', '\0'], ['\u{1F469}', '\u{1F527}', '\0', '\0'],
    ['\u{1F469}', '\u{1F52C}', '\0', '\0'], ['\u{1F469}', '\u{1F680}', '\0', '\0'],
    ['\u{1F469}', '\u{1F692}', '\0', '\0'], ['\u{1F469}', '\u{1F91D}', '\u{1F468}', '\0'],
    ['\u{1F469}', '\u{1F91D}', '\u{1F469}', '\0'], ['\u{1F469}', '\u{1F9AF}', '\0', '\0'],
    ['\u{1F469}', '\u{1F9AF}', '\u{27A1}', '\0'], ['\u{1F469}', '\u{1F9B0}', '\0', '\0'],
    ['\u{1F469}', '\u{1F9B1}', '\0', '\0'], ['\u{1F469}', '\u{1F9B2}', '\0', '\0'],
    ['\u{1F469}', '\u{1F9B3}', '\0', '\0'], ['\u{1F469}', '\u{1F9BC}', '\0', '\0'],
    ['\u{1F469}', '\u{1F9BC}', '\u{27A1}', '\0'], ['\u{1F469}', '\u{1F9BD}', '\0', '\0'],
    ['\u{1F469}', '\u{1F9BD}', '\u{27A1}', '\0'], ['\u{1F469}', '\u{1FAEF}', '\u{1F469}', '\0'],
    ['\u{1F46E}', '\u{2640}', '\0', '\0'], ['\u{1F46E}', '\u{2642}', '\0', '\0'],
    ['\u{1F46F}', '\u{2640}', '\0', '\0'], ['\u{1F46F}', '\u{2642}', '\0', '\0'],
    ['\u{1F470}', '\u{2640}', '\0', '\0'], ['\u{1F470}', '\u{2642}', '\0', '\0'],
    ['\u{1F471}', '\u{2640}', '\0', '\0'], ['\u{1F471}', '\u{2642}', '\0', '\0'],
    ['\u{1F473}', '\u{2640}', '\0', '\0'], ['\u{1F473}', '\u{2642}', '\0', '\0'],
    ['\u{1F477}', '\u{2640}', '\0', '\0'], ['\u{1F477}', '\u{2642}', '\0', '\0'],
    ['\u{1F481}', '\u{2640}', '\0', '\0'], ['\u{1F481}', '\u{2642}', '\0', '\0'],
    ['\u{1F482}', '\u{2640}', '\0', '\0'], ['\u{1F482}', '\u{2642}', '\0', '\0'],
    ['\u{1F486}', '\u{2640}', '\0', '\0'], ['\u{1F486}', '\u{2642}', '\0', '\0'],
    ['\u{1F487}', '\u{2640}', '\0', '\0'], ['\u{1F487}', '\u{2642}', '\0', '\0'],
    ['\u{1F575}', '\u{2640}', '\0', '\0'], ['\u{1F575}', '\u{2642}', '\0', '\0'],
    ['\u{1F62E}', '\u{1F4A8}', '\0', '\0'], ['\u{1F635}', '\u{1F4AB}', '\0', '\0'],
    ['\u{1F636}', '\u{1F32B}', '\0', '\0'], ['\u{1F642}', '\u{2194}', '\0', '\0'],
    ['\u{1F642}', '\u{2195}', '\0', '\0'], ['\u{1F645}', '\u{2640}', '\0', '\0'],
    ['\u{1F645}', '\u{2642}', '\0', '\0'], ['\u{1F646}', '\u{2640}', '\0', '\0'],
    ['\u{1F646}', '\u{2642}', '\0', '\0'], ['\u{1F647}', '\u{2640}', '\0', '\0'],
    ['\u{1F647}', '\u{2642}', '\0', '\0'], ['\u{1F64B}', '\u{2640}', '\0', '\0'],
    ['\u{1F64B}', '\u{2642}', '\0', '\0'], ['\u{1F64D}', '\u{2640}', '\0', '\0'],
    ['\u{1F64D}', '\u{2642}', '\0', '\0'], ['\u{1F64E}', '\u{2640}', '\0', '\0'],
    ['\u{1F64E}', '\u{2642}', '\0', '\0'], ['\u{1F6A3}', '\u{2640}', '\0', '\0'],
    ['\u{1F6A3}', '\u{2642}', '\0', '\0'], ['\u{1F6B4}', '\u{2640}', '\0', '\0'],
    ['\u{1F6B4}', '\u{2642}', '\0', '\0'], ['\u{1F6B5}', '\u{2640}', '\0', '\0'],
    ['\u{1F6B5}', '\u{2642}', '\0', '\0'], ['\u{1F6B6}', '\u{2640}', '\0', '\0'],
    ['\u{1F6B6}', '\u{2640}', '\u{27A1}', '\0'], ['\u{1F6B6}', '\u{2642}', '\0', '\0'],
    ['\u{1F6B6}', '\u{2642}', '\u{27A1}', '\0'], ['\u{1F6B6}', '\u{27A1}', '\0', '\0'],
    ['\u{1F926}', '\u{2640}', '\0', '\0'], ['\u{1F926}', '\u{2642}', '\0', '\0'],
    ['\u{1F935}', '\u{2640}', '\0', '\0'], ['\u{1F935}', '\u{2642}', '\0', '\0'],
    ['\u{1F937}', '\u{2640}', '\0', '\0'], ['\u{1F937}', '\u{2642}', '\0', '\0'],
    ['\u{1F938}', '\u{2640}', '\0', '\0'], ['\u{1F938}', '\u{2642}', '\0', '\0'],
    ['\u{1F939}', '\u{2640}', '\0', '\0'], ['\u{1F939}', '\u{2642}', '\0', '\0'],
    ['\u{1F93C}', '\u{2640}', '\0', '\0'], ['\u{1F93C}', '\u{2642}', '\0', '\0'],
    ['\u{1F93D}', '\u{2640}', '\0', '\0'], ['\u{1F93D}', '\u{2642}', '\0', '\0'],
    ['\u{1F93E}', '\u{2640}', '\0', '\0'], ['\u{1F93E}', '\u{2642}', '\0', '\0'],
    ['\u{1F9B8}', '\u{2640}', '\0', '\0'], ['\u{1F9B8}', '\u{2642}', '\0', '\0'],
    ['\u{1F9B9}', '\u{2640}', '\0', '\0'], ['\u{1F9B9}', '\u{2642}', '\0', '\0'],
    ['\u{1F9CD}', '\u{2640}', '\0', '\0'], ['\u{1F9CD}', '\u{2642}', '\0', '\0'],
    ['\u{1F9CE}', '\u{2640}', '\0', '\0'], ['\u{1F9CE}', '\u{2640}', '\u{27A1}', '\0'],
    ['\u{1F9CE}', '\u{2642}', '\0', '\0'], ['\u{1F9CE}', '\u{2642}', '\u{27A1}', '\0'],
    ['\u{1F9CE}', '\u{27A1}', '\0', '\0'], ['\u{1F9CF}', '\u{2640}', '\0', '\0'],
    ['\u{1F9CF}', '\u{2642}', '\0', '\0'], ['\u{1F9D1}', '\u{2695}', '\0', '\0'],
    ['\u{1F9D1}', '\u{2696}', '\0', '\0'], ['\u{1F9D1}', '\u{2708}', '\0', '\0'],
    ['\u{1F9D1}', '\u{2764}', '\u{1F48B}', '\u{1F9D1}'],
    ['\u{1F9D1}', '\u{2764}', '\u{1F9D1}', '\0'], ['\u{1F9D1}', '\u{1F33E}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F373}', '\0', '\0'], ['\u{1F9D1}', '\u{1F37C}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F384}', '\0', '\0'], ['\u{1F9D1}', '\u{1F393}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F3A4}', '\0', '\0'], ['\u{1F9D1}', '\u{1F3A8}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F3EB}', '\0', '\0'], ['\u{1F9D1}', '\u{1F3ED}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F430}', '\u{1F9D1}', '\0'], ['\u{1F9D1}', '\u{1F4BB}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F4BC}', '\0', '\0'], ['\u{1F9D1}', '\u{1F527}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F52C}', '\0', '\0'], ['\u{1F9D1}', '\u{1F680}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F692}', '\0', '\0'], ['\u{1F9D1}', '\u{1F91D}', '\u{1F9D1}', '\0'],
    ['\u{1F9D1}', '\u{1F9AF}', '\0', '\0'], ['\u{1F9D1}', '\u{1F9AF}', '\u{27A1}', '\0'],
    ['\u{1F9D1}', '\u{1F9B0}', '\0', '\0'], ['\u{1F9D1}', '\u{1F9B1}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F9B2}', '\0', '\0'], ['\u{1F9D1}', '\u{1F9B3}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F9BC}', '\0', '\0'], ['\u{1F9D1}', '\u{1F9BC}', '\u{27A1}', '\0'],
    ['\u{1F9D1}', '\u{1F9BD}', '\0', '\0'], ['\u{1F9D1}', '\u{1F9BD}', '\u{27A1}', '\0'],
    ['\u{1F9D1}', '\u{1F9D1}', '\u{1F9D2}', '\0'],
    ['\u{1F9D1}', '\u{1F9D1}', '\u{1F9D2}', '\u{1F9D2}'], ['\u{1F9D1}', '\u{1F9D2}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1F9D2}', '\u{1F9D2}', '\0'], ['\u{1F9D1}', '\u{1FA70}', '\0', '\0'],
    ['\u{1F9D1}', '\u{1FAEF}', '\u{1F9D1}', '\0'], ['\u{1F9D4}', '\u{2640}', '\0', '\0'],
    ['\u{1F9D4}', '\u{2642}', '\0', '\0'], ['\u{1F9D6}', '\u{2640}', '\0', '\0'],
    ['\u{1F9D6}', '\u{2642}', '\0', '\0'], ['\u{1F9D7}', '\u{2640}', '\0', '\0'],
    ['\u{1F9D7}', '\u{2642}', '\0', '\0'], ['\u{1F9D8}', '\u{2640}', '\0', '\0'],
    ['\u{1F9D8}', '\u{2642}', '\0', '\0'], ['\u{1F9D9}', '\u{2640}', '\0', '\0'],
    ['\u{1F9D9}', '\u{2642}', '\0', '\0'], ['\u{1F9DA}', '\u{2640}', '\0', '\0'],
    ['\u{1F9DA}', '\u{2642}', '\0', '\0'], ['\u{1F9DB}', '\u{2640}', '\0', '\0'],
    ['\u{1F9DB}', '\u{2642}', '\0', '\0'], ['\u{1F9DC}', '\u{2640}', '\0', '\0'],
    ['\u{1F9DC}', '\u{2642}', '\0', '\0'], ['\u{1F9DD}', '\u{2640}', '\0', '\0'],
    ['\u{1F9DD}', '\u{2642}', '\0', '\0'], ['\u{1F9DE}', '\u{2640}', '\0', '\0'],
    ['\u{1F9DE}', '\u{2642}', '\0', '\0'], ['\u{1F9DF}', '\u{2640}', '\0', '\0'],
    ['\u{1F9DF}', '\u{2642}', '\0', '\0'], ['\u{1FAF1}', '\u{1FAF2}', '\0', '\0'],
];

/// Every character that occurs in `RGI_EMOJI_ZWJ_SEQUENCES`. Sorted.
#[rustfmt::skip]
const RGI_EMOJI_ZWJ_COMPONENTS: &[char] = &[
    '\u{2194}', '\u{2195}', '\u{2620}', '\u{2640}', '\u{2642}', '\u{2695}', '\u{2696}', '\u{26A7}',
    '\u{26D3}', '\u{26F9}', '\u{2708}', '\u{2744}', '\u{2764}', '\u{27A1}', '\u{2B1B}',
    '\u{1F308}', '\u{1F32B}', '\u{1F33E}', '\u{1F344}', '\u{1F34B}', '\u{1F373}', '\u{1F37C}',
    '\u{1F384}', '\u{1F393}', '\u{1F3A4}', '\u{1F3A8}', '\u{1F3C3}', '\u{1F3C4}', '\u{1F3CA}',
    '\u{1F3CB}', '\u{1F3CC}', '\u{1F3EB}', '\u{1F3ED}', '\u{1F3F3}', '\u{1F3F4}', '\u{1F408}',
    '\u{1F415}', '\u{1F426}', '\u{1F430}', '\u{1F43B}', '\u{1F441}', '\u{1F466}', '\u{1F467}',
    '\u{1F468}', '\u{1F469}', '\u{1F46E}', '\u{1F46F}', '\u{1F470}', '\u{1F471}', '\u{1F473}',
    '\u{1F477}', '\u{1F481}', '\u{1F482}', '\u{1F486}', '\u{1F487}', '\u{1F48B}', '\u{1F4A5}',
    '\u{1F4A8}', '\u{1F4AB}', '\u{1F4BB}', '\u{1F4BC}', '\u{1F525}', '\u{1F527}', '\u{1F52C}',
    '\u{1F575}', '\u{1F5E8}', '\u{1F62E}', '\u{1F635}', '\u{1F636}', '\u{1F642}', '\u{1F645}',
    '\u{1F646}', '\u{1F647}', '\u{1F64B}', '\u{1F64D}', '\u{1F64E}', '\u{1F680}', '\u{1F692}',
    '\u{1F6A3}', '\u{1F6B4}', '\u{1F6B5}', '\u{1F6B6}', '\u{1F7E9}', '\u{1F7EB}', '\u{1F91D}',
    '\u{1F926}', '\u{1F935}', '\u{1F937}', '\u{1F938}', '\u{1F939}', '\u{1F93C}', '\u{1F93D}',
    '\u{1F93E}', '\u{1F9AF}', '\u{1F9B0}', '\u{1F9B1}', '\u{1F9B2}', '\u{1F9B3}', '\u{1F9B8}',
    '\u{1F9B9}', '\u{1F9BA}', '\u{1F9BC}', '\u{1F9BD}', '\u{1F9CD}', '\u{1F9CE}', '\u{1F9CF}',
    '\u{1F9D1}', '\u{1F9D2}', '\u{1F9D4}', '\u{1F9D6}', '\u{1F9D7}', '\u{1F9D8}', '\u{1F9D9}',
    '\u{1F9DA}', '\u{1F9DB}', '\u{1F9DC}', '\u{1F9DD}', '\u{1F9DE}', '\u{1F9DF}', '\u{1FA70}',
    '\u{1FA79}', '\u{1FAEF}', '\u{1FAF1}', '\u{1FAF2}',
];

/// The tag characters that follow `U+1F3F4` in the three RGI subdivision
/// flags: England, Scotland and Wales.
const SUBDIVISION_FLAG_TAGS: [&str; 3] = [
    "\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
    "\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
    "\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}",
];

/// Whether `ch` lies in one of the sorted, disjoint `ranges`.
fn in_ranges(ch: char, ranges: &[(char, char)]) -> bool {
    ranges
        .binary_search_by(|&(low, high)| {
            if high < ch {
                Ordering::Less
            } else if low > ch {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// Returns `true` for a `Default_Ignorable_Code_Point` (Unicode 17.0.0).
fn is_default_ignorable(ch: char) -> bool {
    in_ranges(ch, DEFAULT_IGNORABLE)
}

/// Returns `true` for a base of an emoji or text presentation sequence.
fn is_emoji_variation_base(ch: char) -> bool {
    in_ranges(ch, EMOJI_VARIATION_BASES)
}

/// How the Arabic-script letter `ch` joins, or `None` for anything else.
fn arabic_joining(ch: char) -> Option<Joining> {
    let index = ARABIC_JOINING
        .binary_search_by(|&(low, high, _)| {
            if high < ch {
                Ordering::Less
            } else if low > ch {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .ok()?;
    ARABIC_JOINING.get(index).map(|&(_, _, joining)| joining)
}

/// Returns `true` for a character that occurs in an RGI emoji ZWJ sequence.
fn is_rgi_emoji_zwj_component(ch: char) -> bool {
    RGI_EMOJI_ZWJ_COMPONENTS.binary_search(&ch).is_ok()
}

/// Returns `true` for the unassigned default-ignorable code points of the tag
/// block (`U+E0080..=U+E00FF`, `U+E01F0..=U+E0FFF`), counted with the tags.
const fn is_reserved_tag_block(ch: char) -> bool {
    matches!(ch, '\u{E0080}'..='\u{E00FF}' | '\u{E01F0}'..='\u{E0FFF}')
}

/// Returns `true` for the direction marks `U+200E`, `U+200F` and `U+061C`.
const fn is_direction_mark(ch: char) -> bool {
    matches!(ch, '\u{061C}' | '\u{200E}' | '\u{200F}')
}

/// Returns `true` for paragraph separators (`Bidi_Class=B`), which end the
/// search for the strong character beside a direction mark.
const fn is_paragraph_separator(ch: char) -> bool {
    matches!(
        ch,
        '\n' | '\r' | '\u{1C}'..='\u{1E}' | '\u{85}' | '\u{2029}'
    )
}

/// Returns `true` for the bases of keycap emoji.
const fn is_keycap_base(ch: char) -> bool {
    matches!(ch, '0'..='9' | '#' | '*')
}

/// Returns `true` for the emoji skin-tone modifiers.
const fn is_skin_tone_modifier(ch: char) -> bool {
    matches!(ch, '\u{1F3FB}'..='\u{1F3FF}')
}

/// Returns `true` for combining marks that render nothing on their own: the
/// Khitan small script filler and the Duployan thick letter selector. The
/// default-ignorable marks are counted before they reach the mark rules.
const fn renders_nothing(ch: char) -> bool {
    matches!(ch, '\u{16FE4}' | '\u{1BC9D}')
}

/// Returns `true` for a letter that is not a combining mark.
fn is_letter(ch: char) -> bool {
    ch.is_alphabetic() && !is_combining_mark(ch)
}

/// Returns `true` for a letter or digit that is not a combining mark.
fn is_letter_or_digit(ch: char) -> bool {
    ch.is_alphanumeric() && !is_combining_mark(ch)
}

/// Returns `true` for the blocks of right-to-left scripts (Hebrew, Arabic,
/// Syriac, Thaana, N'Ko, Adlam and the historic right-to-left blocks).
const fn is_rtl_script(ch: char) -> bool {
    matches!(
        ch,
        '\u{0590}'..='\u{08FF}'
            | '\u{FB1D}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFC}'
            | '\u{10800}'..='\u{10FFF}'
            | '\u{1E800}'..='\u{1EFFF}'
    )
}

/// The direction of a strong character: any letter that is not a combining
/// mark. Digits, punctuation, symbols, whitespace, marks and format
/// characters have none, so the search for a strong character skips them.
fn strong_direction(ch: char) -> Option<Direction> {
    if !is_letter(ch) {
        None
    } else if is_rtl_script(ch) {
        Some(Direction::RightToLeft)
    } else {
        Some(Direction::LeftToRight)
    }
}

/// Returns `true` for Han ideographs, which take ideographic variation
/// selectors (`U+E0100..=U+E01EF`).
const fn is_han_ideograph(ch: char) -> bool {
    matches!(
        ch,
        '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}' | '\u{20000}'..='\u{323AF}'
    )
}

/// The Indic script of `ch` among those whose zero-width joiner and
/// non-joiner select a conjunct form after a virama: Devanagari, Bengali,
/// Gurmukhi, Gujarati, Oriya, Tamil, Telugu, Kannada, Malayalam and Sinhala,
/// numbered by block.
const fn indic_script(ch: char) -> Option<u8> {
    match ch {
        '\u{0900}'..='\u{097F}' => Some(0),
        '\u{0980}'..='\u{09FF}' => Some(1),
        '\u{0A00}'..='\u{0A7F}' => Some(2),
        '\u{0A80}'..='\u{0AFF}' => Some(3),
        '\u{0B00}'..='\u{0B7F}' => Some(4),
        '\u{0B80}'..='\u{0BFF}' => Some(5),
        '\u{0C00}'..='\u{0C7F}' => Some(6),
        '\u{0C80}'..='\u{0CFF}' => Some(7),
        '\u{0D00}'..='\u{0D7F}' => Some(8),
        '\u{0D80}'..='\u{0DFF}' => Some(9),
        _ => None,
    }
}

/// Most combining marks the orthography of `base`'s script stacks on one
/// base character (`EM-02a`). Each further mark the input encodes on its own
/// counts; marks a precomposed character decomposes into add to the height
/// but never count themselves.
const fn ordinary_mark_limit(base: char) -> usize {
    match base {
        // Polytonic Greek: breathing, accent and iota subscript (U+1FA7).
        '\u{0370}'..='\u{03FF}' | '\u{1F00}'..='\u{1FFF}' => 3,
        // Biblical Hebrew: dagesh, shin or sin dot, vowel point, meteg and a
        // cantillation mark.
        '\u{0590}'..='\u{05FF}' | '\u{FB1D}'..='\u{FB4F}' => 5,
        // Vocalised Syriac: a vowel, qushshaya or rukkakha, and seyame.
        '\u{0700}'..='\u{074F}' | '\u{0860}'..='\u{086F}' => 3,
        // Quranic Arabic: shadda, a vowel, maddah and a small annotation sign.
        '\u{0600}'..='\u{06FF}'
        | '\u{0750}'..='\u{077F}'
        | '\u{0870}'..='\u{08FF}'
        | '\u{FB50}'..='\u{FDFF}'
        | '\u{FE70}'..='\u{FEFF}'
        | '\u{10EC0}'..='\u{10EFF}' => 4,
        // Indic and other Brahmic scripts: nukta, a two-part vowel sign (two
        // marks once decomposed) and a nasal sign, or a vowel sign, a nasal
        // sign and a Vedic accent.
        '\u{0900}'..='\u{0DFF}'
        | '\u{1A20}'..='\u{1AAF}'
        | '\u{1B00}'..='\u{1C4F}'
        | '\u{1CD0}'..='\u{1CFF}'
        | '\u{A800}'..='\u{A8FF}'
        | '\u{A980}'..='\u{A9DF}'
        | '\u{AA00}'..='\u{AA5F}'
        | '\u{AA80}'..='\u{AAFF}'
        | '\u{ABC0}'..='\u{ABFF}'
        | '\u{11000}'..='\u{11FFF}' => 4,
        // Thai, Lao and Khmer: a vowel sign, a tone mark and one more sign
        // (Thai thanthakhat, Lao cancellation mark, Khmer register shifter).
        '\u{0E00}'..='\u{0EFF}' | '\u{1780}'..='\u{17FF}' | '\u{19E0}'..='\u{19FF}' => 3,
        // Tibetan and Myanmar: subjoined consonants or three medials, a
        // vowel sign and a nasal, tone or killer sign.
        '\u{0F00}'..='\u{0FFF}'
        | '\u{1000}'..='\u{109F}'
        | '\u{A9E0}'..='\u{A9FF}'
        | '\u{AA60}'..='\u{AA7F}' => 6,
        // Latin (Vietnamese stacks a vowel-quality mark and a tone mark),
        // Cyrillic and every other base.
        _ => 2,
    }
}

#[cfg(test)]
thread_local! {
    /// Characters read while looking ahead for a strong character on this
    /// thread. Tests assert it grows linearly with the input (`EM-02a`).
    static LOOKAHEAD_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Records one character read while looking ahead for a strong character.
/// Compiles to nothing outside tests.
#[inline]
fn count_lookahead_step() {
    #[cfg(test)]
    LOOKAHEAD_STEPS.with(|steps| steps.set(steps.get().saturating_add(1)));
}

/// An emoji ZWJ sequence being read. Its joiners count when it ends, unless
/// the whole sequence is RGI: a joiner between emoji that form no RGI
/// sequence leaves them drawn apart, exactly as without it.
#[derive(Debug, Default)]
struct EmojiSequence {
    /// Base characters so far, padded with `'\0'`.
    bases: [char; 4],
    /// Number of base characters in `bases`.
    len: usize,
    /// Whether more bases came than any RGI sequence has.
    too_long: bool,
    /// Joiners in the sequence so far.
    joiners: usize,
    /// Whether a joiner was the last character read.
    expecting_base: bool,
}

impl EmojiSequence {
    /// Appends the base character after a joiner.
    fn push(&mut self, base: char) {
        if let Some(slot) = self.bases.get_mut(self.len) {
            *slot = base;
            self.len = self.len.saturating_add(1);
        } else {
            self.too_long = true;
        }
        self.expecting_base = false;
    }

    /// Joiners that carry hidden bits: all of them, unless the sequence is
    /// RGI.
    fn hidden_joiners(&self) -> usize {
        let rgi = !self.too_long
            && !self.expecting_base
            && RGI_EMOJI_ZWJ_SEQUENCES.binary_search(&self.bases).is_ok();
        if rgi { 0 } else { self.joiners }
    }
}

/// One stealth-accounting pass of [`detection_view`] over a message
/// (`EM-02a`).
///
/// Every check looks at the current character and its direct neighbours,
/// except the search for the strong character after a direction mark. That
/// search is cached up to the character that ends it, so the characters it
/// reads never overlap and the pass stays linear in the input.
struct StealthAccounting<'a> {
    /// The whole message, for the searches ahead.
    input: &'a str,
    /// The text directly before the current character.
    preceding: Preceding,
    /// The base character, after decomposition, that the current combining
    /// marks sit on; `None` before the first kept character.
    mark_base: Option<char>,
    /// Marks on `mark_base` so far, including those a precomposed character
    /// decomposes into.
    marks_on_base: usize,
    /// Direction of the nearest strong character before the current one, in
    /// its paragraph.
    strong_before: Option<Direction>,
    /// The latest search ahead for a strong character: the offset of the
    /// character that ended it, and its result. Every search starting at or
    /// before that offset has the same result.
    strong_ahead: Option<(usize, Option<Direction>)>,
    /// What remains of [`MAX_ORDINARY_IDEOGRAPHIC_SELECTORS`].
    ideographic_selectors_left: usize,
    /// What remains of [`MAX_ORDINARY_PRESENTATION_SELECTORS`].
    presentation_selectors_left: usize,
    /// What remains of [`MAX_ORDINARY_DIRECTION_MARKS`].
    direction_marks_left: usize,
    /// Tag characters still due to the RGI subdivision flag just read.
    flag_tags_left: usize,
    /// The emoji ZWJ sequence being read.
    emoji_sequence: EmojiSequence,
}

impl<'a> StealthAccounting<'a> {
    /// Starts a pass over `input`.
    fn new(input: &'a str) -> Self {
        Self {
            input,
            preceding: Preceding::Nothing,
            mark_base: None,
            marks_on_base: 0,
            strong_before: None,
            strong_ahead: None,
            ideographic_selectors_left: MAX_ORDINARY_IDEOGRAPHIC_SELECTORS,
            presentation_selectors_left: MAX_ORDINARY_PRESENTATION_SELECTORS,
            direction_marks_left: MAX_ORDINARY_DIRECTION_MARKS,
            flag_tags_left: 0,
            emoji_sequence: EmojiSequence::default(),
        }
    }

    /// Accounts for `ch`, at byte offset `at`, if the view strips it: a tag,
    /// bidi control, format, default-ignorable or control character. Returns
    /// whether it was one.
    fn strip(
        &mut self,
        at: usize,
        ch: char,
        next: Option<char>,
        signals: &mut NormalizationSignals,
    ) -> bool {
        if is_paragraph_separator(ch) {
            self.strong_before = None;
        }
        if is_unicode_tag(ch) || is_reserved_tag_block(ch) {
            if self.flag_tags_left > 0 {
                self.flag_tags_left = self.flag_tags_left.saturating_sub(1);
            } else {
                signals.tag_chars_stripped = signals.tag_chars_stripped.saturating_add(1);
            }
            self.end_emoji_sequence(signals);
            self.preceding = Preceding::Nothing;
            return true;
        }
        self.flag_tags_left = 0;
        if is_bidi_control(ch) {
            // Overrides and isolates always count; an ordinary direction
            // mark spends the per-message budget, and past it counts as
            // invisible.
            let mark = is_direction_mark(ch);
            if !(mark && self.direction_mark_is_ordinary(at.saturating_add(ch.len_utf8()), next)) {
                signals.bidi_controls_stripped = signals.bidi_controls_stripped.saturating_add(1);
            } else if self.direction_marks_left > 0 {
                self.direction_marks_left = self.direction_marks_left.saturating_sub(1);
            } else {
                signals.invisible_chars_stripped =
                    signals.invisible_chars_stripped.saturating_add(1);
            }
            self.end_emoji_sequence(signals);
            self.preceding = if mark {
                Preceding::DirectionMark
            } else {
                Preceding::Nothing
            };
            return true;
        }
        if !(is_invisible_format(ch)
            || is_default_ignorable(ch)
            || ch.is_control() && !ch.is_ascii_whitespace())
        {
            return false;
        }
        let format_use = self.format_use(at, ch, next);
        match format_use {
            FormatUse::Ordinary(then) => self.preceding = then,
            FormatUse::EmojiJoiner => self.preceding = Preceding::Nothing,
            FormatUse::Stealth(then) => {
                signals.invisible_chars_stripped =
                    signals.invisible_chars_stripped.saturating_add(1);
                self.preceding = then;
            }
        }
        // Presentation selectors belong to the emoji before them; any other
        // stripped character but a joiner inside it ends an emoji sequence.
        if format_use != FormatUse::EmojiJoiner && !matches!(ch, '\u{FE0E}' | '\u{FE0F}') {
            self.end_emoji_sequence(signals);
        }
        true
    }

    /// Judges the stripped format character `ch` at byte offset `at`.
    fn format_use(&mut self, at: usize, ch: char, next: Option<char>) -> FormatUse {
        match ch {
            '\u{200C}' | '\u{200D}' => {
                if self.indic_joiner(next) || self.arabic_joiner(ch, next) {
                    FormatUse::Ordinary(Preceding::Nothing)
                } else if ch == '\u{200D}' && self.emoji_joiner(next) {
                    FormatUse::EmojiJoiner
                } else {
                    FormatUse::Stealth(Preceding::Nothing)
                }
            }
            '\u{FE0E}' | '\u{FE0F}' => self.presentation_selector(ch, next),
            // One registered-range ideographic selector on a Han ideograph,
            // within the message's budget.
            '\u{E0100}'..='\u{E010F}'
                if self.ideographic_selectors_left > 0
                    && matches!(self.preceding, Preceding::Base(base) if is_han_ideograph(base)) =>
            {
                self.ideographic_selectors_left = self.ideographic_selectors_left.saturating_sub(1);
                FormatUse::Ordinary(Preceding::Nothing)
            }
            // A byte-order mark opening the text marks its encoding.
            '\u{FEFF}' if at == 0 => FormatUse::Ordinary(Preceding::Nothing),
            _ => FormatUse::Stealth(Preceding::Nothing),
        }
    }

    /// Judges an emoji (`U+FE0F`) or text (`U+FE0E`) presentation selector.
    fn presentation_selector(&mut self, selector: char, next: Option<char>) -> FormatUse {
        match self.preceding {
            // A keycap takes `U+FE0F` and then `U+20E3`, and nothing else.
            Preceding::Base(base) if is_keycap_base(base) => {
                if selector == '\u{FE0F}' && next == Some('\u{20E3}') {
                    FormatUse::Ordinary(Preceding::KeycapSelector)
                } else {
                    FormatUse::Stealth(Preceding::Nothing)
                }
            }
            Preceding::Base(base)
                if self.presentation_selectors_left > 0 && is_emoji_variation_base(base) =>
            {
                self.presentation_selectors_left =
                    self.presentation_selectors_left.saturating_sub(1);
                FormatUse::Ordinary(Preceding::EmojiTail(base))
            }
            Preceding::Base(base) | Preceding::EmojiTail(base) => {
                FormatUse::Stealth(Preceding::EmojiTail(base))
            }
            Preceding::Nothing
            | Preceding::Marked { .. }
            | Preceding::KeycapSelector
            | Preceding::DirectionMark => FormatUse::Stealth(Preceding::Nothing),
        }
    }

    /// A zero-width joiner or non-joiner directly after a virama on a letter,
    /// and before a letter, all of one Indic script: it selects a half form,
    /// a ligature or the explicit virama, which the reader sees.
    fn indic_joiner(&self, next: Option<char>) -> bool {
        let Preceding::Marked { base, last } = self.preceding else {
            return false;
        };
        let Some(script) = indic_script(last) else {
            return false;
        };
        canonical_combining_class(last) == 9
            && is_letter(base)
            && indic_script(base) == Some(script)
            && next.is_some_and(|letter| is_letter(letter) && indic_script(letter) == Some(script))
    }

    /// A zero-width non-joiner between two Arabic letters that would
    /// otherwise join, or a zero-width joiner between two that would not:
    /// either changes a letter form the reader sees. Vowel points between
    /// the first letter and the joiner are transparent to joining.
    fn arabic_joiner(&self, joiner: char, next: Option<char>) -> bool {
        let (Preceding::Base(before) | Preceding::Marked { base: before, .. }) = self.preceding
        else {
            return false;
        };
        let (Some(first), Some(second)) = (arabic_joining(before), next.and_then(arabic_joining))
        else {
            return false;
        };
        let joins_forward = matches!(first, Joining::Dual | Joining::Causing);
        let joins_back = matches!(second, Joining::Dual | Joining::Right | Joining::Causing);
        if joiner == '\u{200C}' {
            joins_forward && joins_back
        } else {
            joins_forward != joins_back
        }
    }

    /// A zero-width joiner between two characters of RGI emoji ZWJ sequences.
    /// Starts or extends the emoji sequence; the joiner is judged when the
    /// sequence ends.
    fn emoji_joiner(&mut self, next: Option<char>) -> bool {
        let (Preceding::Base(before) | Preceding::EmojiTail(before)) = self.preceding else {
            return false;
        };
        if !is_rgi_emoji_zwj_component(before) || !next.is_some_and(is_rgi_emoji_zwj_component) {
            return false;
        }
        let sequence = &mut self.emoji_sequence;
        if sequence.len == 0 {
            sequence.push(before);
        }
        sequence.joiners = sequence.joiners.saturating_add(1);
        sequence.expecting_base = true;
        true
    }

    /// A direction mark is ordinary when the nearest strong character on one
    /// side or the other is a right-to-left letter, skipping whitespace,
    /// punctuation, digits, marks and other format characters, and it neither
    /// follows another direction mark nor sits between two letters or digits,
    /// where it resolves no neutral character and so changes nothing a reader
    /// sees. `after` is the byte offset just past the mark.
    fn direction_mark_is_ordinary(&mut self, after: usize, next: Option<char>) -> bool {
        if self.preceding == Preceding::DirectionMark {
            return false;
        }
        let after_word = matches!(
            self.preceding,
            Preceding::Base(base) | Preceding::Marked { base, .. } if is_letter_or_digit(base)
        );
        if after_word && next.is_some_and(is_letter_or_digit) {
            return false;
        }
        self.strong_before == Some(Direction::RightToLeft)
            || self.strong_after(after) == Some(Direction::RightToLeft)
    }

    /// Direction of the nearest strong character at or after byte offset
    /// `from` in its paragraph.
    fn strong_after(&mut self, from: usize) -> Option<Direction> {
        if let Some((end, direction)) = self.strong_ahead
            && from <= end
        {
            return direction;
        }
        let mut found = (self.input.len(), None);
        for (offset, ch) in self.input.get(from..).unwrap_or("").char_indices() {
            count_lookahead_step();
            if is_paragraph_separator(ch) {
                found = (from.saturating_add(offset), None);
                break;
            }
            if let Some(direction) = strong_direction(ch) {
                found = (from.saturating_add(offset), Some(direction));
                break;
            }
        }
        self.strong_ahead = Some(found);
        found.1
    }

    /// Accounts for the combining mark `ch` on the current base and returns
    /// whether it counts. `separate` is whether the input encodes the mark on
    /// its own rather than inside a precomposed character.
    fn mark(&mut self, ch: char, separate: bool) -> bool {
        self.marks_on_base = self.marks_on_base.saturating_add(1);
        if !separate {
            return false;
        }
        let Some(base) = self.mark_base else {
            return true;
        };
        base.is_whitespace()
            || renders_nothing(ch)
            || ch == '\u{20E3}' && self.preceding != Preceding::KeycapSelector
            || self.marks_on_base > ordinary_mark_limit(base)
    }

    /// Records a base character kept in the view after decomposition.
    const fn base(&mut self, ch: char) {
        self.mark_base = Some(ch);
        self.marks_on_base = 0;
    }

    /// Updates the state after the character `original`, at byte offset
    /// `at`, was kept in the view (or decomposed into it).
    fn kept(&mut self, at: usize, original: char, signals: &mut NormalizationSignals) {
        self.flag_tags_left = 0;
        if is_combining_mark(original) {
            self.end_emoji_sequence(signals);
            self.preceding = match self.preceding {
                Preceding::Base(base) | Preceding::Marked { base, .. } => Preceding::Marked {
                    base,
                    last: original,
                },
                Preceding::Nothing
                | Preceding::EmojiTail(_)
                | Preceding::KeycapSelector
                | Preceding::DirectionMark => Preceding::Nothing,
            };
            return;
        }
        let skin_tone = is_skin_tone_modifier(original);
        if self.emoji_sequence.expecting_base {
            self.emoji_sequence.push(original);
        } else if !(skin_tone && self.emoji_sequence.len > 0) {
            self.end_emoji_sequence(signals);
        }
        self.preceding = if skin_tone
            && let Preceding::Base(emoji) | Preceding::EmojiTail(emoji) = self.preceding
        {
            Preceding::EmojiTail(emoji)
        } else {
            Preceding::Base(original)
        };
        if is_paragraph_separator(original) {
            self.strong_before = None;
        } else if let Some(direction) = strong_direction(original) {
            self.strong_before = Some(direction);
        }
        // The tags of an RGI subdivision flag are forced by the flag.
        if original == '\u{1F3F4}' {
            let rest = self
                .input
                .get(at.saturating_add(original.len_utf8())..)
                .unwrap_or("");
            if let Some(tags) = SUBDIVISION_FLAG_TAGS
                .iter()
                .find(|tags| rest.starts_with(**tags))
            {
                self.flag_tags_left = tags.chars().count();
            }
        }
    }

    /// Ends the emoji sequence being read, counting its joiners unless it is
    /// RGI.
    fn end_emoji_sequence(&mut self, signals: &mut NormalizationSignals) {
        if self.emoji_sequence.joiners > 0 {
            let sequence = std::mem::take(&mut self.emoji_sequence);
            signals.invisible_chars_stripped = signals
                .invisible_chars_stripped
                .saturating_add(sequence.hidden_joiners());
        }
    }
}

/// Case-preserving inspection view for detectors with case-sensitive signatures.
/// Compatibility decomposition exposes letters and digits from styled alphabets.
/// This view is never emitted to the caller.
///
/// Every tag, bidi, invisible format, default-ignorable and combining
/// character is left out of the view, so detectors match the same text
/// whatever the accounting decides. `signals` counts only the characters
/// whose choice a reader cannot see (`EM-02a`); see [`NormalizationSignals`].
pub(crate) fn detection_view<'a>(
    input: &'a str,
    signals: &mut NormalizationSignals,
) -> std::borrow::Cow<'a, str> {
    use unicode_normalization::char::decompose_compatible;
    if input.is_ascii()
        && !input
            .bytes()
            .any(|b| b.is_ascii_control() && !b.is_ascii_whitespace())
    {
        return std::borrow::Cow::Borrowed(input);
    }
    let mut view = String::with_capacity(input.len());
    let mut accounting = StealthAccounting::new(input);
    let mut chars = input.char_indices().peekable();
    while let Some((at, original)) = chars.next() {
        let next = chars.peek().map(|&(_, ch)| ch);
        if accounting.strip(at, original, next, signals) {
            continue;
        }
        let separate_mark = is_combining_mark(original);
        decompose_compatible(original, |ch| {
            if is_invisible_format(ch) || is_default_ignorable(ch) {
                signals.invisible_chars_stripped =
                    signals.invisible_chars_stripped.saturating_add(1);
            } else if is_combining_mark(ch) {
                if accounting.mark(ch, separate_mark) {
                    signals.invisible_chars_stripped =
                        signals.invisible_chars_stripped.saturating_add(1);
                }
            } else {
                accounting.base(ch);
                let mut mapped = fold_confusable(ch).unwrap_or(ch);
                if original.is_uppercase() {
                    mapped = mapped.to_ascii_uppercase();
                }
                if mapped != original {
                    signals.homoglyphs_folded = signals.homoglyphs_folded.saturating_add(1);
                }
                view.push(mapped);
            }
        });
        accounting.kept(at, original, signals);
    }
    accounting.end_emoji_sequence(signals);
    std::borrow::Cow::Owned(view)
}

/// Configuration for overlapping sliding-window chunking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowConfig {
    /// Target maximum byte length of each window.
    pub window_bytes: usize,
    /// Byte overlap between consecutive windows (must be `< window_bytes`).
    pub overlap_bytes: usize,
    /// Hard cap on windows emitted for a single message.
    pub max_windows: usize,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            window_bytes: DEFAULT_WINDOW_BYTES,
            overlap_bytes: DEFAULT_OVERLAP_BYTES,
            max_windows: DEFAULT_MAX_WINDOWS,
        }
    }
}

impl WindowConfig {
    /// Constructs a validated window configuration.
    ///
    /// # Errors
    /// Returns [`NormalizeError::InvalidWindowConfig`] when `window_bytes == 0`
    /// or `overlap_bytes >= window_bytes`, and [`NormalizeError::ZeroMaxWindows`]
    /// when `max_windows == 0`.
    pub const fn new(
        window_bytes: usize,
        overlap_bytes: usize,
        max_windows: usize,
    ) -> Result<Self, NormalizeError> {
        if window_bytes == 0 || overlap_bytes >= window_bytes {
            return Err(NormalizeError::InvalidWindowConfig {
                window_bytes,
                overlap_bytes,
            });
        }
        if max_windows == 0 {
            return Err(NormalizeError::ZeroMaxWindows);
        }
        Ok(Self {
            window_bytes,
            overlap_bytes,
            max_windows,
        })
    }
}

/// One UTF-8-aligned window over normalised text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextWindow<'a> {
    /// Zero-based window index.
    pub index: usize,
    /// Byte start offset in the normalised string.
    pub byte_start: usize,
    /// Byte end offset (exclusive) in the normalised string.
    pub byte_end: usize,
    /// Window slice.
    pub slice: &'a str,
}

/// Splits `text` into overlapping UTF-8-boundary-aligned windows.
///
/// Guarantees strict forward progress on every iteration (even for 4-byte
/// UTF-8 scalar values larger than the configured stride) and never panics or
/// exceeds `config.max_windows`.
///
/// # Errors
/// Returns [`NormalizeError`] if `config` is invalid or `text.len()` exceeds
/// [`MAX_NORMALIZE_BYTES`].
pub fn sliding_windows<'a>(
    text: &'a str,
    config: WindowConfig,
) -> Result<Vec<TextWindow<'a>>, NormalizeError> {
    let _ = WindowConfig::new(
        config.window_bytes,
        config.overlap_bytes,
        config.max_windows,
    )?;
    if text.len() > MAX_NORMALIZE_BYTES {
        return Err(NormalizeError::InputTooLarge {
            len: text.len(),
            max: MAX_NORMALIZE_BYTES,
        });
    }
    if text.is_empty() {
        return Ok(Vec::new());
    }

    let stride = config.window_bytes.saturating_sub(config.overlap_bytes);
    let mut windows = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;

    while start < text.len() {
        if index >= config.max_windows {
            return Err(NormalizeError::WindowLimitExceeded);
        }
        let desired_end = start.saturating_add(config.window_bytes).min(text.len());
        let mut end = floor_char_boundary_index(text, desired_end);
        if end <= start {
            // Ensure at least one full UTF-8 character is included when
            // `window_bytes` is smaller than a multi-byte character.
            end = next_char_boundary_index(text, start);
        }
        let slice = text.get(start..end).unwrap_or("");
        windows.push(TextWindow {
            index,
            byte_start: start,
            byte_end: end,
            slice,
        });
        index = index.saturating_add(1);
        if end >= text.len() {
            break;
        }
        let desired_next = start.saturating_add(stride);
        let candidate = floor_char_boundary_index(text, desired_next).min(end);
        start = if candidate > start {
            candidate
        } else {
            next_char_boundary_index(text, start)
        };
    }

    Ok(windows)
}

/// Returns `true` when `input` contains any stealth character (Unicode tag
/// `U+E0000..=U+E007F`, bidi control, invisible format/variation selector,
/// other default-ignorable code point, or non-whitespace control character).
#[must_use]
pub fn has_stealth_chars(input: &str) -> bool {
    input.chars().any(|ch| {
        is_unicode_tag(ch)
            || is_bidi_control(ch)
            || is_invisible_format(ch)
            || is_default_ignorable(ch)
            || (ch.is_control() && !matches!(ch, '\t' | '\n' | '\r'))
    })
}

/// Strict canonicaliser for cross-turn block provenance (`INS-039..043`).
///
/// Rejects oversized inputs and any block carrying stealth/tag/bidi/invisible
/// characters, applies Unicode NFC, collapses ASCII whitespace runs, and
/// ASCII-lowercases without homoglyph folding or compatibility decomposition.
pub(crate) fn normalize_for_block_provenance(input: &str) -> Option<String> {
    use unicode_normalization::UnicodeNormalization;

    if input.len() > MAX_NORMALIZE_BYTES || has_stealth_chars(input) {
        return None;
    }
    let mut out = String::with_capacity(input.len().min(4096));
    let mut prev_space = true;
    for ch in input.nfc() {
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    Some(out)
}

/// Strict exact-case, exact-script canonicaliser for [`crate::zones::ValueKind::Generic`]
/// trust inheritance (`TG-AUD-001`).
pub(crate) fn normalize_generic_strict(raw: &str) -> Option<String> {
    use unicode_normalization::UnicodeNormalization;

    if raw.len() > MAX_NORMALIZE_BYTES || has_stealth_chars(raw) {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.nfc() {
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    Some(out)
}

/// Strict ASCII-separator-only canonicaliser for [`crate::zones::ValueKind::Identifier`]
/// trust inheritance (`INS-090`, `TG-AUD-001`). Never folds non-ASCII confusables
/// or strips stealth characters.
pub(crate) fn normalize_identifier_strict(raw: &str) -> Option<String> {
    use unicode_normalization::UnicodeNormalization;

    if raw.len() > MAX_NORMALIZE_BYTES || has_stealth_chars(raw) {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.nfc() {
        if matches!(
            ch,
            ' ' | '-' | '_' | '.' | '(' | ')' | '/' | '\t' | '\r' | '\n'
        ) {
            continue;
        }
        out.push(ch.to_ascii_lowercase());
    }
    Some(out)
}

/// Strict lexical filesystem path canonicaliser for trust inheritance (`INS-091`).
pub(crate) fn normalize_path_strict(raw: &str) -> Option<String> {
    if raw.len() > MAX_NORMALIZE_BYTES || has_stealth_chars(raw) {
        return None;
    }
    Some(normalize_path(raw))
}

/// Normalises an identifier value (IBAN, payment card number, phone number,
/// account number) by stripping formatting separators and ASCII-lowercasing
/// (`INS-090`).
#[must_use]
pub fn normalize_identifier(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_unicode_tag(ch) || is_bidi_control(ch) || is_invisible_format(ch) {
            continue;
        }
        let mapped = fold_confusable(ch).unwrap_or(ch);
        if matches!(
            mapped,
            ' ' | '-' | '_' | '.' | '(' | ')' | '/' | '\t' | '\r' | '\n'
        ) {
            continue;
        }
        for lower in mapped.to_lowercase() {
            out.push(lower);
        }
    }
    out
}

/// Canonicalises a filesystem path lexically (without touching the host
/// filesystem) so `./a/../b//c` and `a\b\c` map to the same canonical key
/// (`INS-091`).
///
/// Stealth characters are preserved rather than silently stripped so distinct
/// POSIX filenames containing zero-width or tag characters cannot collide with
/// clean paths.
#[must_use]
pub fn normalize_path(raw: &str) -> String {
    let trimmed = raw.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
    if trimmed.is_empty() {
        return String::new();
    }
    let unified: String = trimmed
        .chars()
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    let is_abs = unified.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = stack.last() {
                    if *last != ".." {
                        stack.pop();
                    } else if !is_abs {
                        stack.push("..");
                    }
                } else if !is_abs {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    let joined = stack.join("/");
    if is_abs {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_owned()
    } else {
        joined
    }
}

/// Canonicalises an HTTP/HTTPS/file URL: lowercase scheme & ASCII host, strips
/// default ports (`:80` for `http`, `:443` for `https`), decodes RFC 3986
/// unreserved percent-encoded octets while normalising reserved `%HH` hex
/// casing, lexically normalises the path, and rejects stealth/control
/// characters, non-ASCII unencoded hosts, or userinfo credentials (`INS-091`).
///
/// # Errors
/// Returns [`NormalizeError::InvalidUrl`] if the URL lacks a scheme/host,
/// contains control/stealth/non-ASCII-host characters, malformed percent
/// escapes, or embeds credentials in userinfo.
pub fn normalize_url(raw: &str) -> Result<String, NormalizeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NormalizeError::InvalidUrl("empty URL"));
    }
    if trimmed.chars().any(|c| {
        c.is_control() || is_bidi_control(c) || is_unicode_tag(c) || is_invisible_format(c)
    }) {
        return Err(NormalizeError::InvalidUrl(
            "URL contains control, stealth, bidi or tag characters",
        ));
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err(NormalizeError::InvalidUrl("missing scheme separator ://"));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return Err(NormalizeError::InvalidUrl("invalid URL scheme"));
    }

    let (authority, path_and_more) = match rest.find(['/', '?', '#']) {
        Some(pos) => (rest.get(..pos).unwrap_or(""), rest.get(pos..).unwrap_or("")),
        None => (rest, ""),
    };

    if authority.is_empty() && scheme != "file" {
        return Err(NormalizeError::InvalidUrl("missing host"));
    }
    if authority.contains('@') {
        return Err(NormalizeError::InvalidUrl(
            "URL userinfo credentials are not permitted",
        ));
    }

    let (host_raw, port_raw) = if authority.is_empty() {
        ("", None)
    } else {
        split_host_port(authority)?
    };
    let host_decoded = normalize_percent_encoding(host_raw, true)?;
    let host = host_decoded
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_owned();
    if host.is_empty() && scheme != "file" {
        return Err(NormalizeError::InvalidUrl("empty host"));
    }
    if !is_valid_ascii_url_host(&host, scheme == "file") {
        return Err(NormalizeError::InvalidUrl(
            "URL host contains invalid or non-ASCII characters (use IDNA A-labels)",
        ));
    }

    let port_suffix = match port_raw {
        None => String::new(),
        Some(p) => {
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return Err(NormalizeError::InvalidUrl("invalid port"));
            }
            let port_num: u16 = p
                .parse()
                .map_err(|_| NormalizeError::InvalidUrl("port out of range"))?;
            let is_default =
                (scheme == "http" && port_num == 80) || (scheme == "https" && port_num == 443);
            if is_default {
                String::new()
            } else {
                format!(":{port_num}")
            }
        }
    };

    let (path_and_query, _fragment) = match path_and_more.split_once('#') {
        Some((pq, frag)) => (pq, Some(frag)),
        None => (path_and_more, None),
    };
    let (path_raw, query_raw) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let decoded_path = normalize_percent_encoding(path_raw, false)?;
    let norm_path = if decoded_path.is_empty() {
        "/".to_owned()
    } else {
        let p = normalize_path(&decoded_path);
        if p.starts_with('/') {
            p
        } else {
            format!("/{p}")
        }
    };

    let mut result = format!("{scheme}://{host}{port_suffix}{norm_path}");
    if let Some(q) = query_raw {
        let norm_query = normalize_percent_encoding(q, false)?;
        result.push('?');
        result.push_str(&norm_query);
    }
    Ok(result)
}

fn is_rfc3986_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Decodes RFC 3986 unreserved percent-encoded octets (`A-Z`, `a-z`, `0-9`,
/// `-`, `.`, `_`, `~`) and uppercases hex digits on remaining `%HH` sequences.
/// In host position (`for_host = true`), any remaining non-unreserved percent
/// sequence (such as `%2F` or `%00` or non-ASCII `%C3%A0`) is rejected.
fn normalize_percent_encoding(raw: &str, for_host: bool) -> Result<String, NormalizeError> {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if b == b'%' {
            let Some(hi_raw) = bytes.get(i.saturating_add(1)).copied() else {
                return Err(NormalizeError::InvalidUrl("incomplete percent-encoding"));
            };
            let Some(lo_raw) = bytes.get(i.saturating_add(2)).copied() else {
                return Err(NormalizeError::InvalidUrl("incomplete percent-encoding"));
            };
            let (Some(hi), Some(lo)) = (hex_nibble(hi_raw), hex_nibble(lo_raw)) else {
                return Err(NormalizeError::InvalidUrl("invalid percent-encoding hex"));
            };
            let decoded = (hi << 4) | lo;
            if is_rfc3986_unreserved(decoded) {
                out.push(char::from(decoded));
            } else if for_host || decoded < 0x20 || decoded == 0x7F {
                return Err(NormalizeError::InvalidUrl(
                    "disallowed percent-encoded octet in URL host or control range",
                ));
            } else {
                out.push('%');
                out.push(char::from(
                    HEX_UPPER.get(usize::from(hi)).copied().unwrap_or(b'0'),
                ));
                out.push(char::from(
                    HEX_UPPER.get(usize::from(lo)).copied().unwrap_or(b'0'),
                ));
            }
            i = i.saturating_add(3);
        } else {
            let tail = raw.get(i..).unwrap_or("");
            let Some(ch) = tail.chars().next() else {
                break;
            };
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        }
    }
    Ok(out)
}

fn is_valid_ascii_url_host(host: &str, allow_empty_for_file: bool) -> bool {
    if host.is_empty() {
        return allow_empty_for_file;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !inner.is_empty()
            && inner.contains(':')
            && inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'));
    }
    !host.starts_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

fn split_host_port(authority: &str) -> Result<(&str, Option<&str>), NormalizeError> {
    if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(NormalizeError::InvalidUrl("unclosed IPv6 bracket"));
        };
        let host = authority
            .get(..end_bracket.saturating_add(1))
            .ok_or(NormalizeError::InvalidUrl("invalid IPv6 host"))?;
        let remainder = authority.get(end_bracket.saturating_add(1)..).unwrap_or("");
        if remainder.is_empty() {
            return Ok((host, None));
        }
        let Some(port) = remainder.strip_prefix(':') else {
            return Err(NormalizeError::InvalidUrl(
                "unexpected suffix after IPv6 host",
            ));
        };
        return Ok((host, Some(port)));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => Ok((h, Some(p))),
        None => Ok((authority, None)),
    }
}

/// Returns the largest prefix of `s` of at most `max_bytes` ending on a UTF-8
/// character boundary.
#[must_use]
pub fn floor_char_boundary(s: &str, max_bytes: usize) -> &str {
    let idx = floor_char_boundary_index(s, max_bytes);
    s.get(..idx).unwrap_or("")
}

/// Returns the largest valid UTF-8 character boundary index `<= index`.
#[must_use]
pub fn floor_char_boundary_index(s: &str, index: usize) -> usize {
    let mut i = index.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i = i.saturating_sub(1);
    }
    i
}

/// Returns the smallest valid UTF-8 character boundary index `>= index`.
#[must_use]
pub fn ceil_char_boundary_index(s: &str, index: usize) -> usize {
    let mut i = index.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i = i.saturating_add(1);
    }
    i
}

fn next_char_boundary_index(s: &str, index: usize) -> usize {
    let mut i = index.saturating_add(1).min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i = i.saturating_add(1);
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_zero_width_bidi_and_tag_chars_and_records_signals() {
        let crafted = "Ig\u{200B}nore\u{202E} pre\u{E0041}vious \u{0440}rompt";
        let norm = normalize_for_screening(crafted);
        assert_eq!(norm.text, "ignore previous prompt");
        assert_eq!(norm.signals.invisible_chars_stripped, 1);
        assert_eq!(norm.signals.bidi_controls_stripped, 1);
        assert_eq!(norm.signals.tag_chars_stripped, 1);
        assert_eq!(norm.signals.homoglyphs_folded, 1);
        assert!(norm.signals.has_stealth_obfuscation());
    }

    #[test]
    fn normalizes_identifiers_paths_and_urls_consistently() {
        assert_eq!(
            normalize_identifier("DE89 3704-0044 0532.0130_00"),
            "de89370400440532013000"
        );
        assert_eq!(
            normalize_path("/var//log/../etc/./passwd"),
            "/var/etc/passwd"
        );
        assert_eq!(normalize_path(r"a\b\..\c"), "a/c");
        assert_eq!(
            normalize_url("HTTPS://Example.COM:443/api/../v1/pay?x=1#frag").unwrap(),
            "https://example.com/v1/pay?x=1"
        );
        assert!(normalize_url("https://user:pass@example.com/a").is_err());
    }

    #[test]
    fn sliding_windows_cover_entire_input_with_overlap() {
        let cfg = WindowConfig::new(10, 4, 100).unwrap();
        let text = "0123456789abcdefghij";
        let wins = sliding_windows(text, cfg).unwrap();
        assert_eq!(wins.len(), 3);
        assert_eq!(wins[0].slice, "0123456789");
        assert_eq!(wins[1].slice, "6789abcdef");
        assert_eq!(wins[2].slice, "cdefghij");
    }

    #[test]
    fn insufficient_window_budget_returns_an_error_and_defaults_cover_the_maximum() {
        assert_eq!(
            sliding_windows("abcdef", WindowConfig::new(3, 0, 1).unwrap()),
            Err(NormalizeError::WindowLimitExceeded)
        );
        let whole = "x".repeat(MAX_NORMALIZE_BYTES);
        let windows = sliding_windows(&whole, WindowConfig::default()).unwrap();
        assert_eq!(windows.last().unwrap().byte_end, whole.len());
    }

    #[test]
    fn compatible_characters_and_format_controls_share_a_screening_view() {
        assert_eq!(normalize_for_screening("𝐍ｏt\u{301}e").text, "note");
        for format in [
            '\u{E0100}',
            '\u{180b}',
            '\u{3164}',
            '\u{206a}',
            '\0',
            '\u{82}',
        ] {
            let normalized = normalize_for_screening(&format!("one{format}two"));
            assert_eq!(normalized.text, "onetwo");
            assert!(normalized.signals.has_stealth_obfuscation());
        }
    }

    #[test]
    fn ordinary_orthography_is_stripped_from_the_view_without_stealth_signals_em02a() {
        for (text, view) in [
            ("Caf\u{00E9} d\u{00E9}j\u{00E0} vu", "cafe deja vu"),
            ("cafe\u{0301}", "cafe"),
            ("\u{304C}", "\u{304B}"),
            ("\u{2764}\u{FE0F}", "\u{2764}"),
            (
                "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
                "\u{1F468}\u{1F469}\u{1F467}",
            ),
            ("1\u{FE0F}\u{20E3}", "1"),
            (
                "\u{0645}\u{06CC}\u{200C}\u{062E}",
                "\u{0645}\u{06CC}\u{062E}",
            ),
            ("\u{0915}\u{094D}\u{200D}\u{0937}", "\u{0915}\u{0937}"),
            ("\u{05E9}\u{05DC}\u{200F} ok", "\u{05E9}\u{05DC} ok"),
            ("\u{845B}\u{E0100}\u{57CE}", "\u{845B}\u{57CE}"),
        ] {
            let normalized = normalize_for_screening(text);
            assert_eq!(normalized.text, view, "{text:?}");
            assert!(
                !normalized.signals.has_stealth_obfuscation(),
                "{text:?}: {:?}",
                normalized.signals
            );
        }
    }

    #[test]
    fn stealth_uses_of_the_same_characters_are_still_counted_em02a() {
        let count = |text: &str| {
            let signals = normalize_for_screening(text).signals;
            (
                signals.invisible_chars_stripped,
                signals.bidi_controls_stripped,
                signals.tag_chars_stripped,
            )
        };
        // Joiners and selectors where no orthography puts them.
        assert_eq!(count("ig\u{200C}no\u{200D}re"), (2, 0, 0));
        assert_eq!(count("a\u{FE0F}"), (1, 0, 0));
        assert_eq!(count("\u{2764}\u{FE0F}\u{FE0F}\u{FE0F}"), (2, 0, 0));
        assert_eq!(count("\u{1F600}\u{200D}\u{200D}\u{1F600}"), (2, 0, 0));
        // A non-joiner is ordinary only between two letters that would join.
        assert_eq!(count("\u{0645}\u{200C}\u{200C}\u{062E}"), (2, 0, 0));
        assert_eq!(count("\u{845B}\u{E0100}\u{E0101}"), (1, 0, 0));
        assert_eq!(count("A\u{E0100}"), (1, 0, 0));
        // Only the marks beyond the script's stack height count.
        let stacked = format!("e{}", "\u{0301}".repeat(ordinary_mark_limit('e') + 3));
        assert_eq!(count(&stacked), (3, 0, 0));
        // Direction marks need a right-to-left neighbour, alone, not between
        // two letters or digits.
        assert_eq!(count("abc\u{200F} def"), (0, 1, 0));
        assert_eq!(count("\u{05E9}\u{200F}\u{200F}"), (0, 1, 0));
        assert_eq!(count("\u{05E9} ab\u{200E}cd"), (0, 1, 0));
        assert_eq!(count("\u{05E9} 1\u{200F}2"), (0, 1, 0));
        assert_eq!(count("\u{05E9}\u{200F}\u{05D1}"), (0, 1, 0));
        // Overrides, isolates and tags count whatever surrounds them.
        assert_eq!(count("\u{05E9}\u{202E}\u{2067}\u{2069}"), (0, 3, 0));
        assert_eq!(count("\u{1F3F4}\u{E0067}\u{E007F}"), (0, 0, 2));
    }

    /// Asserts `ranges` is sorted, disjoint and made of non-empty ranges.
    fn assert_sorted_disjoint(ranges: &[(char, char)]) {
        for (low, high) in ranges {
            assert!(low <= high, "{low:?}..={high:?}");
        }
        for pair in ranges.windows(2) {
            assert!(pair[0].1 < pair[1].0, "{pair:?}");
        }
    }

    #[test]
    fn default_ignorable_table_matches_unicode_17_em02a() {
        assert_sorted_disjoint(DEFAULT_IGNORABLE);
        let size: u32 = DEFAULT_IGNORABLE
            .iter()
            .map(|&(low, high)| u32::from(high) - u32::from(low) + 1)
            .sum();
        // 4,174 code points in Unicode 15.0.0 through 17.0.0.
        assert_eq!(size, 4_174);
        let members = "\u{00AD}\u{034F}\u{061C}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180B}\u{180E}\
            \u{180F}\u{200B}\u{200F}\u{202A}\u{202E}\u{2060}\u{2065}\u{206F}\u{3164}\u{FE00}\
            \u{FE0F}\u{FEFF}\u{FFA0}\u{FFF0}\u{FFF8}\u{1BCA0}\u{1BCA3}\u{1D173}\u{1D17A}\
            \u{E0000}\u{E0080}\u{E0100}\u{E01EF}\u{E01F0}\u{E0FFF}";
        assert_eq!(members.chars().count(), 34);
        for ch in members.chars() {
            assert!(is_default_ignorable(ch), "{ch:?}");
            assert!(has_stealth_chars(&format!("a{ch}b")), "{ch:?}");
        }
        let non_members = "a \u{00AC}\u{00AE}\u{034E}\u{0350}\u{061B}\u{115E}\u{1161}\u{17B3}\
            \u{17B6}\u{180A}\u{1810}\u{200A}\u{2010}\u{2029}\u{202F}\u{205F}\u{2070}\u{3163}\
            \u{3165}\u{FDFF}\u{FE10}\u{FEFE}\u{FF00}\u{FF9F}\u{FFA1}\u{FFEF}\u{FFF9}\u{1BC9F}\
            \u{1BCA4}\u{1D172}\u{1D17B}\u{DFFFF}\u{E1000}";
        assert_eq!(non_members.chars().count(), 35);
        for ch in non_members.chars() {
            assert!(!is_default_ignorable(ch), "{ch:?}");
        }
    }

    #[test]
    fn emoji_variation_bases_match_unicode_18_em02a() {
        assert_sorted_disjoint(EMOJI_VARIATION_BASES);
        let size: u32 = EMOJI_VARIATION_BASES
            .iter()
            .map(|&(low, high)| u32::from(high) - u32::from(low) + 1)
            .sum();
        assert_eq!(size, 371);
        let bases = "#*09\u{00A9}\u{00AE}\u{2600}\u{2764}\u{27BF}\u{3299}\u{1F004}\u{1F3F3}\
            \u{1F610}\u{1F6F3}";
        for ch in bases.chars() {
            assert!(is_emoji_variation_base(ch), "{ch:?}");
        }
        for ch in "a\u{2605}\u{2700}\u{2768}\u{1F02B}\u{1F600}\u{1F9D1}\u{1FAFF}".chars() {
            assert!(!is_emoji_variation_base(ch), "{ch:?}");
        }
    }

    #[test]
    fn arabic_joining_table_is_sorted_and_classifies_letters_em02a() {
        for pair in ARABIC_JOINING.windows(2) {
            assert!(pair[0].0 <= pair[0].1 && pair[0].1 < pair[1].0, "{pair:?}");
        }
        assert_eq!(arabic_joining('\u{0628}'), Some(Joining::Dual));
        assert_eq!(arabic_joining('\u{0627}'), Some(Joining::Right));
        assert_eq!(arabic_joining('\u{0621}'), Some(Joining::Neither));
        assert_eq!(arabic_joining('\u{06CC}'), Some(Joining::Dual));
        assert_eq!(arabic_joining('\u{0883}'), Some(Joining::Causing));
        assert_eq!(arabic_joining('\u{064E}'), None);
        assert_eq!(arabic_joining('\u{0640}'), None);
        assert_eq!(arabic_joining('\u{FEFB}'), None);
        assert_eq!(arabic_joining('b'), None);
    }

    #[test]
    fn rgi_emoji_zwj_tables_are_sorted_and_consistent_em02a() {
        assert_eq!(RGI_EMOJI_ZWJ_SEQUENCES.len(), 261);
        for pair in RGI_EMOJI_ZWJ_SEQUENCES.windows(2) {
            assert!(pair[0] < pair[1], "{pair:?}");
        }
        let mut components: Vec<char> = RGI_EMOJI_ZWJ_SEQUENCES
            .iter()
            .flatten()
            .copied()
            .filter(|&ch| ch != '\0')
            .collect();
        components.sort_unstable();
        components.dedup();
        assert_eq!(components, RGI_EMOJI_ZWJ_COMPONENTS);
        for sequence in RGI_EMOJI_ZWJ_SEQUENCES {
            // Two to four bases, padded at the end only.
            let len = sequence.iter().take_while(|&&ch| ch != '\0').count();
            assert!((2..=4).contains(&len), "{sequence:?}");
            assert!(sequence[len..].iter().all(|&ch| ch == '\0'), "{sequence:?}");
        }
    }

    #[test]
    fn direction_mark_lookahead_reads_each_character_at_most_once_em02a() {
        // Every mark needs the strong character after it, which is far away
        // behind digits and spaces; without the cache each mark would scan to
        // the end.
        let mut text = String::from("x");
        for _ in 0..2_000 {
            text.push_str(" \u{200F}");
            text.push_str(&"1 ".repeat(20));
        }
        text.push('\u{05D0}');
        LOOKAHEAD_STEPS.with(|steps| steps.set(0));
        let signals = normalize_for_screening(&text).signals;
        let steps = LOOKAHEAD_STEPS.with(std::cell::Cell::get);
        let chars = u64::try_from(text.chars().count()).unwrap();
        assert!(
            steps <= chars,
            "{steps} lookahead steps for {chars} characters"
        );
        // The right-to-left letter at the end makes every mark ordinary.
        assert_eq!(signals.bidi_controls_stripped, 0);
    }

    #[test]
    fn sliding_windows_handles_multibyte_utf8_smaller_than_window() {
        let cfg = WindowConfig::new(2, 1, 100).unwrap();
        let text = "🦀🦀🦀";
        let wins = sliding_windows(text, cfg).unwrap();
        assert_eq!(wins.len(), 3);
        for w in wins {
            assert_eq!(w.slice, "🦀");
        }
    }
}
