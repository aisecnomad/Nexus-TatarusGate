//! Deterministic signing-page and independent-notice rendering (`ADR 0012`, `APR-025..030`, `APR-065`, `APR-067`, `APR-083..084`).
//!
//! Both the Approval Verifier's signing page and the Token Service's out-of-band
//! notice are built by [`render_views`] from the stored [`Ticket`]:
//! - What the approver signs is what the page shows (`EM-03a`). The digest `H` covers
//!   every byte of the backend, the tool, the target and the arguments, so each of them
//!   is shown in full, in a spelling that reads back to exactly the signed text and that
//!   no other signed text shares glyph for glyph, or no view is built and the request
//!   cannot become a ticket ([`ensure_displayable`], [`DisplayRefusal`]). Nothing is cut
//!   short, summarised or put behind a placeholder, and the text that is not signed
//!   (record names, source labels, the preview summary) is held to the same rule.
//! - The annotations that are not signed ([`DisplayInput`]) are fixed when the ticket is
//!   registered ([`crate::TicketSpec::display`]) and stored on it, the zones of each as a
//!   set, so every rendering of one ticket is the same page and a ticket that registers
//!   always renders.
//! - The text of a page, and on its own of the notice, is bounded
//!   ([`MAX_DISPLAY_TOTAL_CHARS`]). The bound counts the request and its annotations as
//!   written, not the fixed text of the page around them (its labels, warnings and
//!   disclosures, the ticket id, `H` and the code), which the template adds and the
//!   approver reads as well.
//! - [`SigningPageView`] structurally cannot hold an [`EntryCode`] (`APR-067`).
//! - Deep-path auditor verdicts appear only when neither `Aligned` nor `Unsure`,
//!   and only as static `&'static str` labels — auditor prose is impossible to
//!   pass (`APR-030`).
//!
//! # How a field is written
//!
//! One notation is used for every field, the JSON string escape, and one alphabet,
//! printable ASCII (`U+0020..=U+007E`):
//! - An argument value is its canonical JSON text (`RFC 8785`), and an argument name is
//!   the canonical JSON string of the name, quotation marks included. The escapes that
//!   text already has (`\"`, `\\`, `\n`, `\u001b`) are kept as they are.
//! - Every other field (the backend, the tool, the target, a record name, a source
//!   label, the preview summary) is plain text and is written as the inside of a JSON
//!   string: a backslash is doubled and a control character takes its JSON escape. A
//!   quotation mark stays as it is, because nothing in such a field closes on one.
//! - In both, a character is written as itself only if it is printable ASCII. Every other
//!   code point (a letter or digit of another script, a mark, a symbol, a format or
//!   control character, a separator, a private-use, unassigned or noncharacter code
//!   point) is written as `\uXXXX`, lower-case hexadecimal, as a surrogate pair above
//!   `U+FFFF`. So is a space that follows another space, that begins or ends a plain-text
//!   field, or that is next to the quotation mark opening or closing a JSON string (`" x"`
//!   is written `"\u0020x"`): a page collapses a run of spaces and shows none at the edge
//!   of a field, and a view drawn without the template contract below, as the notice may
//!   be, can draw a space so thin that `"x"` and `"x "` look alike.
//!
//! The rule is an allowlist: nothing outside the 95 printable ASCII characters reaches a
//! page as itself, whether or not anyone thought of it.
//!
//! # Why two different signed texts are never shown alike
//!
//! *Characters.* Every field is JSON: a name or a value is JSON text, any other field is
//! the inside of a JSON string with its quotation marks left as they are. A backslash on
//! the page always begins a JSON escape, and each escape stands for exactly one code
//! point. Reading a field as JSON therefore gives back the signed text and nothing else,
//! so the writing has a left inverse and is injective: two different signed texts are
//! written as two different strings.
//!
//! *Glyphs.* A written field holds only `U+0020..=U+007E`, never two spaces in a row, no
//! space at either end of a plain-text field, and no space next to a quotation mark that
//! opens or closes a JSON string. The template must render it under this contract:
//! 1. each field whole, as its own run of text, in a fixed slot of a fixed template, in
//!    the order of the view; nothing shortened, folded, hidden or scrolled out of sight;
//! 2. in a monospace font with ligatures and every text transformation off, in which
//!    each of the 95 printable ASCII characters has a glyph a careful reader tells apart
//!    from the other 94 (`0` and `O`, `1`, `l` and `I`, `'` and `` ` ``);
//! 3. with the base direction left to right (`dir="ltr"`) and no `direction` or
//!    `unicode-bidi` styling;
//! 4. either unwrapped, or with `white-space: break-spaces` and `line-break: anywhere`, so
//!    that each character, a space included, fills one cell and every wrapped line but
//!    the last is full.
//!
//! Under (3) the Unicode Bidirectional Algorithm reorders nothing. No printable ASCII
//! character has the bidirectional class R, AL or AN or is an embedding, override or
//! isolate; a digit (EN) after the start of the paragraph or after a Latin letter
//! resolves to L (rule W7), and the neutrals between strong L resolve to the embedding
//! direction L (N1, N2). Every character is at level 0, so the display order is the
//! logical order. Under (2) and (4) each character is one glyph in one cell, read row by
//! row in that order, and a blank cell inside the text is a space: a run of spaces is
//! written as escapes, a field never ends in a space, and every row but the last is full.
//! A careful reader therefore recovers the written field cell by cell, so two different
//! written fields are two different glyph sequences, and by the first argument so are two
//! different signed texts. A page is the fields in their slots, with one row for each
//! argument, so two requests that differ in a shown field, or in their number of
//! arguments, are two different pages. The members of `H` that are not shown as text
//! (the tool pin, `sub`, the actor chain, `txn`, the policy version, the idempotency key,
//! the holding rules, the nonce, the expiry and the preview digest) are bound by the page
//! through `H` itself and the confirmation code.
//!
//! *Why only ASCII.* The standard library has no normalisation, confusable or
//! bidirectional tables, and no font is known here. Outside ASCII a code point can be
//! canonically equivalent to another (`é` and `e` + `U+0301`; `;` and `U+037E`), drawn
//! like one (Cyrillic `а` and Latin `a`; `U+212A` and `K`; `U+2215` and `/`), combine with
//! its neighbour, be unassigned today and drawn by a later font, or reorder the
//! characters around it. Even inside one script some glyphs differ by a stroke (`己`,
//! `已`, `巳`). Printable ASCII is the one set for which condition (2) is a property that
//! can be checked of a font.
//!
//! # What the rule costs
//!
//! Text in any other script is shown as escapes (`Jos\u00e9`), and right-to-left text
//! suffers most: Hebrew and Arabic are shown wholly as escapes. That is accepted because a
//! right-to-left letter shown as itself reorders the digits, spaces and punctuation
//! around it with no control character present: `"אב 12 34"` and `"34 12 אב"` draw
//! alike, and in a nested object a key and a value trade places. Proving which signed
//! texts a reordering would merge needs a full implementation of the bidirectional
//! algorithm and its tables, which this crate does not have. Each field records whether
//! it holds right-to-left text ([`SanitizedText::contains_right_to_left`]), so a later
//! template can offer a decoded view in logical order beside the escaped one, never
//! instead of it. A short text in any script still fits the escape bounds
//! ([`MAX_DISPLAY_FIELD_ESCAPES`], [`MAX_DISPLAY_PAGE_ESCAPES`]); a longer one is a
//! document, approved by reference to a stored record.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_canon::{Value, to_canonical_string};
use tatarus_core::{DataZone, Sha256Digest, TaintFlags};
use tatarus_crypto::{constant_time_eq, sha256};
use tatarus_policy::CodeMode;

use crate::ApprovalError;
use crate::code::{CompareCode, EntryCode, EntryCodeKey};
use crate::digest::{ApprovalSubject, PreviewBinding};
use crate::ticket::Ticket;

/// Maximum length of one displayed field, in characters as written on the page (`EM-03a`).
///
/// A longer field is refused with [`DisplayRefusal::FieldTooLong`]. It is never cut: a
/// signature over `H` covers the whole value, so the page shows the whole value or
/// there is no page.
///
/// The bound is half a page ([`MAX_DISPLAY_TOTAL_CHARS`]), so whatever one field takes,
/// the rest of the request and its annotations have as much room again. It holds a target
/// URI of the greatest length the platform admits (`ResourceUri`, 2,048 characters of
/// ASCII), any ordinary structured argument, and a short e-mail body of about three
/// hundred words. A longer single value is a document, and a document is approved by
/// reference to a stored record, not by reading it on a signing page.
///
/// The length is counted after escaping, in Unicode scalar values, because that is what
/// the reader has in front of them: a character written as an escape costs the six or
/// twelve characters of its escape.
pub const MAX_DISPLAY_FIELD_CHARS: usize = 2_048;

/// Maximum length of the text of one signing page, and on its own of one notice, counted
/// as [`MAX_DISPLAY_FIELD_CHARS`] is (`EM-03a`).
///
/// On the signing page it counts every text field: the backend, the tool, the target,
/// every argument name and value, and the annotations (record names, source labels, the
/// preview summary). A request whose signed text alone is over it is refused with
/// [`DisplayRefusal::PageTooLong`]; one whose annotations take it over is refused with
/// [`DisplayRefusal::AnnotationsTooLong`]. The notice (the backend, the tool, the target
/// and one line for each argument) is held to it with [`DisplayRefusal::NoticeTooLong`].
/// All of it is decided when the ticket is registered, and nothing is ever shortened to
/// fit.
///
/// It counts the text of the request and its annotations as written, not the fixed text of
/// the page around them: the template's labels, warnings and disclosures, the ticket id,
/// `H` and the code. The approver reads those too, so the reading time below is for the
/// request alone, and a template keeps its own text short.
///
/// A notice is never longer than its page: it shows what the page signs, with one `:` a
/// line where each row of the page shows a source label of at least one character
/// ([`DisplayRefusal::EmptySourceLabel`]). The page is checked first, so
/// [`DisplayRefusal::NoticeTooLong`] is a backstop that keeps the notice bounded should the
/// two views ever grow apart.
///
/// The bound comes from the clocks of `ADR 0012`. The page is read and signed inside one
/// challenge, which expires five minutes after the page loads ([`crate::CHALLENGE_TTL`]);
/// a single-approver ticket lives fifteen minutes ([`crate::SINGLE_APPROVER_TTL`]), and
/// noticing the request, reading the notice and opening the page come out of that too.
/// A person reads prose with care at roughly 1,000 to 1,400 characters a minute, and
/// identifiers, numbers and escapes more slowly, so 4,096 characters take three to four
/// minutes and leave a minute of the challenge for the confirmation code and the
/// authenticator. A second approver has a challenge of their own, and the same page.
pub const MAX_DISPLAY_TOTAL_CHARS: usize = 4_096;

/// Maximum arguments rendered individually on the signing page.
pub const MAX_DISPLAY_ARGUMENTS: usize = 64;

/// Most code points one field may write as escapes that do not read as what they stand
/// for (`\uXXXX`, `\b`, `\f`, `\r`) when those escapes take more than a quarter of the
/// field as written (`EM-03a`, [`DisplayRefusal::FieldMostlyEscapes`]).
///
/// A field is refused only when both hold: more than this many escapes, and escapes
/// making up more than a quarter of its characters. Sixty-four escapes are a sentence of
/// about ten words in Hebrew, Greek or Japanese, or a name, an address or a memo in any
/// script, so such a field is approvable even when it is nothing but escapes. A long field
/// in ASCII with accented names, typographic quotes and dashes spread through it stays
/// under a quarter and is approvable at any count. What is refused is a field that is
/// mostly escapes and long: 300 invisible characters around one token, for instance.
///
/// Counted are the code points written in the `\uXXXX` form, whoever wrote them: the
/// display, canonical JSON for a control character, or a space after a space or at the
/// edge of a field or a string. Counted too, at two characters each, are `\b`, `\f` and
/// `\r`: a backspace, a form feed and a carriage return show nothing on a page, so a field
/// of them around one token is as unreadable as one of zero-width spaces. Text with Windows
/// line ends stays approvable: a line of four characters or more and its `\r\n` are never
/// more than a quarter escapes. The two-character escapes that read as what they are
/// (`\"`, `\\`, `\n`, `\t`) are not counted, so a JSON document or a multi-line text
/// carried as a string stays approvable.
pub const MAX_DISPLAY_FIELD_ESCAPES: usize = 64;

/// Most code points one signing page, or one notice, may write as escapes when those
/// escapes take more than a quarter of its text (`EM-03a`,
/// [`DisplayRefusal::PageMostlyEscapes`], [`DisplayRefusal::NoticeMostlyEscapes`]).
///
/// Counted as [`MAX_DISPLAY_FIELD_ESCAPES`] is, over the whole view. Twice the field
/// bound: two short texts of another script on one page are approvable, and a page of
/// many fields each just under the field bound is not.
pub const MAX_DISPLAY_PAGE_ESCAPES: usize = 128;

/// A field or a view is mostly escapes when they take more than one part in this many of
/// its written characters.
const ESCAPE_SHARE_DIVISOR: usize = 4;

/// Why a request cannot be shown to an approver in full, and so cannot be approved
/// (`EM-03a`).
///
/// Every variant is a refusal: no view is built and nothing shorter is shown in its
/// place. [`Ticket::register`] and [`render_views`] report it as
/// [`ApprovalError::Invalid`] carrying [`DisplayRefusal::message`]. The messages are
/// fixed text and never carry any part of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DisplayRefusal {
    /// The arguments are not a JSON object, so there are no named values to show.
    ArgumentsNotAnObject,
    /// There are more than [`MAX_DISPLAY_ARGUMENTS`] arguments.
    TooManyArguments,
    /// One field is longer than its bound ([`MAX_DISPLAY_FIELD_CHARS`] on a page).
    FieldTooLong,
    /// The signed fields of one page are together longer than
    /// [`MAX_DISPLAY_TOTAL_CHARS`].
    PageTooLong,
    /// The annotations of one page (record names, source labels, the preview summary)
    /// take the page over [`MAX_DISPLAY_TOTAL_CHARS`].
    AnnotationsTooLong,
    /// Two provenance entries name one argument. Showing either would drop the other.
    DuplicateArgumentMetadata,
    /// An argument name is empty: there is nothing to show for it.
    EmptyArgumentName,
    /// A provenance entry gives a record name that is empty: there is nothing to show for
    /// it. An entry that names no record gives `None`.
    EmptyRecordName,
    /// A provenance entry gives a source label that is empty: there is nothing to show for
    /// it. An argument with no entry is shown as `unattributed`.
    EmptySourceLabel,
    /// A provenance entry names no argument of the request. Dropping it would hide what it
    /// says; showing it would describe nothing that is signed.
    MetadataForUnknownArgument,
    /// The preview summary does not hash to the preview digest bound into `H`.
    PreviewSummaryMismatch,
    /// A preview summary was supplied for a request that binds no preview digest.
    PreviewSummaryWithoutDigest,
    /// One field is mostly escapes ([`MAX_DISPLAY_FIELD_ESCAPES`]).
    FieldMostlyEscapes,
    /// The signing page is mostly escapes ([`MAX_DISPLAY_PAGE_ESCAPES`]).
    PageMostlyEscapes,
    /// The notice is longer than [`MAX_DISPLAY_TOTAL_CHARS`]. A backstop: a notice is never
    /// longer than its page, which is checked first.
    NoticeTooLong,
    /// The notice is mostly escapes ([`MAX_DISPLAY_PAGE_ESCAPES`]).
    NoticeMostlyEscapes,
    /// The subject fails the checks of [`ApprovalSubject::request_key`], so there is no
    /// request to show or to sign. Only [`ensure_displayable`] gives this:
    /// [`Ticket::register`] refuses such a subject with its own error first.
    InvalidSubject,
}

impl DisplayRefusal {
    /// The fixed message of this refusal, as [`ApprovalError::Invalid`] carries it.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::ArgumentsNotAnObject => "ticket arguments must be an object",
            Self::TooManyArguments => "ticket arguments exceed maximum displayable argument count",
            Self::FieldTooLong => "a field exceeds the display bound and is never shown truncated",
            Self::PageTooLong => {
                "the request exceeds the display bound of one signing page and is never shown truncated"
            }
            Self::AnnotationsTooLong => {
                "the display annotations exceed the display bound of one signing page and are never shown truncated"
            }
            Self::DuplicateArgumentMetadata => {
                "an argument has more than one provenance metadata entry"
            }
            Self::EmptyArgumentName => "an argument name is empty and cannot be shown",
            Self::EmptyRecordName => "a record name is empty and cannot be shown",
            Self::EmptySourceLabel => "a source label is empty and cannot be shown",
            Self::MetadataForUnknownArgument => {
                "a provenance metadata entry names no argument of the request"
            }
            Self::PreviewSummaryMismatch => "preview_summary does not match PreviewBinding::Digest",
            Self::PreviewSummaryWithoutDigest => {
                "preview_summary provided for a preview binding without a digest"
            }
            Self::FieldMostlyEscapes => "a field is mostly escapes and cannot be read",
            Self::PageMostlyEscapes => "the signing page is mostly escapes and cannot be read",
            Self::NoticeTooLong => {
                "the notice exceeds the display bound and is never shown truncated"
            }
            Self::NoticeMostlyEscapes => "the notice is mostly escapes and cannot be read",
            Self::InvalidSubject => "the approval subject is invalid and has nothing to show",
        }
    }
}

impl std::fmt::Display for DisplayRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for DisplayRefusal {}

impl From<DisplayRefusal> for ApprovalError {
    fn from(refusal: DisplayRefusal) -> Self {
        Self::Invalid(refusal.message())
    }
}

/// Text ready to render on an approval surface: complete, in printable ASCII, and with
/// every character visible (`EM-03a`).
///
/// It is written as the module documentation describes under "How a field is written".
/// There is no shortened form of this type: a text that does not fit its bound has no
/// `SanitizedText` at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedText {
    text: String,
    /// Characters of `text`.
    chars: usize,
    replaced_dangerous_chars: usize,
    /// Code points written as an escape the share counts (`\uXXXX`, `\b`, `\f`, `\r`),
    /// and the characters those escapes take.
    escapes: usize,
    escape_chars: usize,
    right_to_left: bool,
}

impl SanitizedText {
    /// The text to render. It holds only printable ASCII (`U+0020..=U+007E`) and no two
    /// spaces in a row.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Count of characters that this text shows as escapes instead of as themselves:
    /// every character outside printable ASCII.
    ///
    /// The count does not include the escapes canonical JSON itself writes for `U+0000`
    /// to `U+001F` inside an argument name or value, nor spaces written as `\u0020`.
    #[must_use]
    pub const fn replaced_dangerous_chars(&self) -> usize {
        self.replaced_dangerous_chars
    }

    /// Whether the signed text of this field holds a character of a right-to-left block
    /// (bidirectional class R, AL or AN: Hebrew, Arabic, Syriac, Thaana, `NKo`, Samaritan,
    /// Mandaic and their presentation forms, Arabic-Indic digits, and the right-to-left
    /// scripts of planes 1, `U+10800..=U+10FFF` and `U+1E800..=U+1EFFF`), or the
    /// right-to-left mark.
    ///
    /// Such a character is always written as an escape, which keeps the page in logical
    /// order but makes the text hard to read. The flag lets a template offer a decoded view
    /// in logical order beside the escaped one; the escaped text stays what is shown as
    /// signed.
    #[must_use]
    pub const fn contains_right_to_left(&self) -> bool {
        self.right_to_left
    }

    /// Always `false`: a displayed text is never truncated (`EM-03a`).
    ///
    /// Before `EM-03a` a text over the bound was cut and flagged here. It is now refused
    /// instead ([`DisplayRefusal`]). The method remains so that a caller that checks it
    /// keeps compiling and keeps reading "not truncated".
    #[must_use]
    pub const fn truncated(&self) -> bool {
        false
    }
}

impl std::fmt::Display for SanitizedText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// Writes the plain text `raw` for human display, whole, or refuses it (`ADR 0012`,
/// `EM-03a`).
///
/// The result is `raw` as the inside of a JSON string, in printable ASCII, with a
/// quotation mark left as it is: a backslash is doubled, a control character with a short
/// JSON escape takes it (`\b`, `\t`, `\n`, `\f`, `\r`), and every other character outside
/// `U+0020..=U+007E` is written as `\uXXXX` (a surrogate pair above `U+FFFF`). A space
/// that begins or ends the text, or follows another space, is written as `\u0020`.
///
/// Nothing is replaced by a placeholder and nothing is dropped, so two different texts
/// are never written alike, and undoing the escapes gives back `raw` exactly. Why that
/// also keeps two texts from looking alike is set out in the module documentation.
///
/// # Errors
/// Returns [`DisplayRefusal::FieldTooLong`] when the written text is longer than
/// `max_chars` characters (the text is never truncated to fit), or
/// [`DisplayRefusal::FieldMostlyEscapes`] when it is mostly escapes
/// ([`MAX_DISPLAY_FIELD_ESCAPES`]).
pub fn sanitize_display_text(raw: &str, max_chars: usize) -> Result<SanitizedText, DisplayRefusal> {
    let mut field = FieldWriter::new(max_chars);
    field.write_plain_text(raw)?;
    field.finish()
}

/// Proof that one request can be shown in full: what [`ensure_displayable`] gives for a
/// request it accepts, and what nothing else can build (`EM-03a`).
///
/// It holds the request key of the subject it was built for
/// ([`ApprovalSubject::request_key`]). The throughput governor's admission
/// ([`crate::ThroughputGovernor::admit`]) takes one and refuses a request whose key is not
/// that one ([`crate::ThroughputRefusal::NotDisplayable`]), so a request with no page never
/// holds a pending slot.
///
/// The field is private and there is no constructor:
///
/// ```compile_fail,E0451
/// let forged = tatarus_approval::display::Displayable {
///     request_key: tatarus_core::Sha256Digest::from_bytes([0; 32]),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Displayable {
    request_key: Sha256Digest,
}

impl Displayable {
    /// The request key of the subject this witness was built for: the key admission
    /// compares with [`crate::ApprovalRequest::request_key`].
    #[must_use]
    pub const fn request_key(&self) -> &Sha256Digest {
        &self.request_key
    }
}

/// Checks that a request can be shown in full, exactly as [`Ticket::register`] decides
/// it: everything an approver signs in `subject` (the backend, the tool, the target and
/// every argument name and value), the annotations of `input`, and the notice (`EM-03a`).
///
/// [`Ticket::register`] calls this, so a request that cannot be shown never becomes a
/// ticket and no challenge is ever issued for it, and [`render_views`] builds its views
/// through the same code from what the ticket stored, so a registered ticket always
/// renders, and always to the same views. A caller that holds approval capacity for a
/// request before registering it (the throughput governor's admission) needs the
/// [`Displayable`] this returns, so a request with no page never takes a pending slot.
///
/// # Errors
/// Returns the [`DisplayRefusal`] that stops the request from being shown, or
/// [`DisplayRefusal::InvalidSubject`] when `subject` has no request key.
pub fn ensure_displayable(
    subject: &ApprovalSubject,
    input: &DisplayInput,
) -> Result<Displayable, DisplayRefusal> {
    DisplayModel::build(subject, input)?;
    let request_key = subject
        .request_key()
        .map_err(|_| DisplayRefusal::InvalidSubject)?;
    Ok(Displayable { request_key })
}

/// Whether `ch` is written as itself: printable ASCII. The space and the backslash are
/// handled before this is asked.
const fn is_printable_ascii(ch: char) -> bool {
    matches!(ch, '\u{0020}'..='\u{007E}')
}

/// Whether `ch` belongs to a right-to-left block (see
/// [`SanitizedText::contains_right_to_left`]). Over-inclusive at the edges: the marks,
/// noncharacters and unassigned code points inside these blocks count too, among them
/// `U+FEFD` and `U+FEFE`, unassigned with the default bidirectional class AL. The byte
/// order mark `U+FEFF` at the end of that block is a boundary neutral and does not.
const fn is_right_to_left(ch: char) -> bool {
    matches!(
        ch,
        '\u{0590}'..='\u{08FF}'
            | '\u{200F}'
            | '\u{FB1D}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFE}'
            | '\u{10800}'..='\u{10FFF}'
            | '\u{1E800}'..='\u{1EFFF}'
    )
}

/// Whether a text of `chars` written characters with `escapes` counted escapes taking
/// `escape_chars` of them is mostly escapes, under the bound `max_escapes`.
const fn is_mostly_escapes(
    chars: usize,
    escapes: usize,
    escape_chars: usize,
    max_escapes: usize,
) -> bool {
    escapes > max_escapes && escape_chars.saturating_mul(ESCAPE_SHARE_DIVISOR) > chars
}

/// One field being written, counted against its bound as it grows.
struct FieldWriter {
    text: String,
    chars: usize,
    hidden: usize,
    escapes: usize,
    escape_chars: usize,
    right_to_left: bool,
    max_chars: usize,
}

impl FieldWriter {
    const fn new(max_chars: usize) -> Self {
        Self {
            text: String::new(),
            chars: 0,
            hidden: 0,
            escapes: 0,
            escape_chars: 0,
            right_to_left: false,
            max_chars,
        }
    }

    /// Writes `ch` as itself. Over the bound the whole field is refused: there is no
    /// path from here that returns the part already written.
    fn push(&mut self, ch: char) -> Result<(), DisplayRefusal> {
        if self.chars >= self.max_chars {
            return Err(DisplayRefusal::FieldTooLong);
        }
        self.text.push(ch);
        self.chars = self.chars.saturating_add(1);
        Ok(())
    }

    fn push_str(&mut self, text: &str) -> Result<(), DisplayRefusal> {
        text.chars().try_for_each(|ch| self.push(ch))
    }

    /// Counts one `\uXXXX` escape of `units` UTF-16 code units already written.
    const fn count_escape(&mut self, units: usize) {
        self.escapes = self.escapes.saturating_add(1);
        self.escape_chars = self.escape_chars.saturating_add(units.saturating_mul(6));
    }

    /// Counts one two-character escape already written for a control character that no
    /// page shows: a backspace, a form feed or a carriage return (`\b`, `\f`, `\r`).
    const fn count_control_escape(&mut self) {
        self.escapes = self.escapes.saturating_add(1);
        self.escape_chars = self.escape_chars.saturating_add(2);
    }

    /// Writes `\` and `letter`, the escape of a control character that no page shows
    /// (`\b`, `\f`, `\r`), and counts it.
    fn push_control_escape(&mut self, letter: char) -> Result<(), DisplayRefusal> {
        self.push('\\')?;
        self.push(letter)?;
        self.count_control_escape();
        Ok(())
    }

    /// Writes `ch` as `\uXXXX`, one escape for each UTF-16 code unit, as JSON spells it.
    fn push_escape(&mut self, ch: char) -> Result<(), DisplayRefusal> {
        let mut units = [0_u16; 2];
        let units = ch.encode_utf16(&mut units);
        for unit in units.iter() {
            self.push_str(&format!("\\u{unit:04x}"))?;
        }
        self.count_escape(units.len());
        Ok(())
    }

    /// Writes a character outside printable ASCII as its escape, and counts it.
    fn push_hidden(&mut self, ch: char) -> Result<(), DisplayRefusal> {
        self.hidden = self.hidden.saturating_add(1);
        if is_right_to_left(ch) {
            self.right_to_left = true;
        }
        match ch {
            '\t' => self.push_str("\\t"),
            '\n' => self.push_str("\\n"),
            '\u{0008}' => self.push_control_escape('b'),
            '\u{000C}' => self.push_control_escape('f'),
            '\r' => self.push_control_escape('r'),
            _ => self.push_escape(ch),
        }
    }

    /// Writes plain text as the inside of a JSON string, quotation marks left as they are.
    fn write_plain_text(&mut self, raw: &str) -> Result<(), DisplayRefusal> {
        // A space is written as itself only between two characters that are not spaces.
        let mut after_space = true;
        let mut rest = raw.chars().peekable();
        while let Some(ch) = rest.next() {
            match ch {
                ' ' if after_space || rest.peek().is_none() => self.push_escape(ch)?,
                '\\' => self.push_str("\\\\")?,
                _ if is_printable_ascii(ch) => self.push(ch)?,
                _ => self.push_hidden(ch)?,
            }
            after_space = ch == ' ';
        }
        Ok(())
    }

    /// Writes canonical JSON text. Its own escapes are copied as they stand. Every other
    /// character outside printable ASCII becomes an escape, and so does a space that follows
    /// a space or that is next to the quotation mark opening or closing a string: canonical
    /// JSON writes a space raw, and only inside a string. The result is JSON for the same
    /// value.
    fn write_canonical_json(&mut self, canonical: &str) -> Result<(), DisplayRefusal> {
        let mut in_string = false;
        let mut after_opening_quote = false;
        let mut after_space = false;
        let mut after_backslash = false;
        let mut rest = canonical.chars().peekable();
        while let Some(ch) = rest.next() {
            let opens_string = !after_backslash && !in_string && ch == '"';
            if after_backslash {
                // The character a canonical escape names (`\n`, `\"`, `\\`, `\u001b`).
                self.push(ch)?;
                match ch {
                    // Canonical JSON writes `\u00XX` for a control character: one code
                    // point, six characters, as unreadable as any other escape.
                    'u' => self.count_escape(1),
                    // A backspace, a form feed or a carriage return: nothing a page shows.
                    'b' | 'f' | 'r' => self.count_control_escape(),
                    _ => {}
                }
                after_backslash = false;
            } else if ch == '\\' {
                self.push(ch)?;
                after_backslash = true;
            } else if ch == '"' {
                self.push(ch)?;
                in_string = !in_string;
            } else if ch == ' ' && (after_space || after_opening_quote || rest.peek() == Some(&'"'))
            {
                // A space is always inside a string, so a quotation mark after it is not
                // escaped and closes the string.
                self.push_escape(ch)?;
            } else if is_printable_ascii(ch) {
                self.push(ch)?;
            } else {
                self.push_hidden(ch)?;
            }
            after_opening_quote = opens_string;
            after_space = ch == ' ';
        }
        Ok(())
    }

    /// The finished field, or its refusal when it is mostly escapes.
    fn finish(self) -> Result<SanitizedText, DisplayRefusal> {
        if is_mostly_escapes(
            self.chars,
            self.escapes,
            self.escape_chars,
            MAX_DISPLAY_FIELD_ESCAPES,
        ) {
            return Err(DisplayRefusal::FieldMostlyEscapes);
        }
        Ok(SanitizedText {
            text: self.text,
            chars: self.chars,
            replaced_dangerous_chars: self.hidden,
            escapes: self.escapes,
            escape_chars: self.escape_chars,
            right_to_left: self.right_to_left,
        })
    }
}

/// What is left of [`MAX_DISPLAY_TOTAL_CHARS`] for one view, the signing page or the
/// notice, and how much of the view is escapes.
struct ViewBudget {
    remaining: usize,
    chars: usize,
    hidden: usize,
    escapes: usize,
    escape_chars: usize,
    /// The refusal when the view is used up. On the page it changes from
    /// [`DisplayRefusal::PageTooLong`] to [`DisplayRefusal::AnnotationsTooLong`] once the
    /// signed fields are written.
    when_spent: DisplayRefusal,
    when_mostly_escapes: DisplayRefusal,
}

impl ViewBudget {
    const fn new(when_spent: DisplayRefusal, when_mostly_escapes: DisplayRefusal) -> Self {
        Self {
            remaining: MAX_DISPLAY_TOTAL_CHARS,
            chars: 0,
            hidden: 0,
            escapes: 0,
            escape_chars: 0,
            when_spent,
            when_mostly_escapes,
        }
    }

    /// Takes a finished text onto the view, or refuses the view.
    fn take(&mut self, text: &SanitizedText) -> Result<(), DisplayRefusal> {
        self.remaining = self
            .remaining
            .checked_sub(text.chars)
            .ok_or(self.when_spent)?;
        self.chars = self.chars.saturating_add(text.chars);
        self.hidden = self.hidden.saturating_add(text.replaced_dangerous_chars);
        self.escapes = self.escapes.saturating_add(text.escapes);
        self.escape_chars = self.escape_chars.saturating_add(text.escape_chars);
        Ok(())
    }

    /// A plain-text field of the view.
    fn plain_text(&mut self, raw: &str) -> Result<SanitizedText, DisplayRefusal> {
        let mut field = FieldWriter::new(MAX_DISPLAY_FIELD_CHARS);
        field.write_plain_text(raw)?;
        let text = field.finish()?;
        self.take(&text)?;
        Ok(text)
    }

    /// A JSON field of the view: an argument value, nested values included, or an
    /// argument name as a JSON string.
    fn json(&mut self, value: &Value) -> Result<SanitizedText, DisplayRefusal> {
        let mut field = FieldWriter::new(MAX_DISPLAY_FIELD_CHARS);
        field.write_canonical_json(&to_canonical_string(value))?;
        let text = field.finish()?;
        self.take(&text)?;
        Ok(text)
    }

    /// Refuses the view when it is mostly escapes.
    const fn check_escapes(&self) -> Result<(), DisplayRefusal> {
        if is_mostly_escapes(
            self.chars,
            self.escapes,
            self.escape_chars,
            MAX_DISPLAY_PAGE_ESCAPES,
        ) {
            return Err(self.when_mostly_escapes);
        }
        Ok(())
    }
}

/// One `"name":value` line of the notice: the argument as a member of the canonical JSON
/// object of the arguments, each side as whole as on the signing page.
///
/// The name is a JSON string, so its closing quotation mark is the first one not escaped,
/// and the `:` after it is the separator. The line is the name and the value and one
/// character; the notice as a whole is held to [`MAX_DISPLAY_TOTAL_CHARS`].
fn notice_line(name: &SanitizedText, value: &SanitizedText) -> SanitizedText {
    let mut text = String::with_capacity(name.text.len().saturating_add(value.text.len()));
    text.push_str(&name.text);
    text.push(':');
    text.push_str(&value.text);
    SanitizedText {
        text,
        chars: name.chars.saturating_add(1).saturating_add(value.chars),
        replaced_dangerous_chars: name
            .replaced_dangerous_chars
            .saturating_add(value.replaced_dangerous_chars),
        escapes: name.escapes.saturating_add(value.escapes),
        escape_chars: name.escape_chars.saturating_add(value.escape_chars),
        right_to_left: name.right_to_left || value.right_to_left,
    }
}

/// The zones of an argument that no annotation places in any zone: the least trusted.
const UNATTRIBUTED_ZONES: &[DataZone] = &[DataZone::LEAST_TRUSTED];

/// One argument row of the signing page as the model holds it.
struct ArgumentRow<'a> {
    name: SanitizedText,
    canonical_value: SanitizedText,
    referenced_record_name: Option<SanitizedText>,
    source_label: SanitizedText,
    /// The zones as the annotation gives them, never empty. For a registered ticket that is
    /// the set registration stored ([`DisplayInput::with_zone_sets`]).
    zones: &'a [DataZone],
    pasted_or_unattested: bool,
}

impl ArgumentRow<'_> {
    fn into_display(self) -> ArgumentDisplay {
        ArgumentDisplay {
            name: self.name,
            canonical_value: self.canonical_value,
            referenced_record_name: self.referenced_record_name,
            source_label: self.source_label,
            zones: self.zones.to_vec(),
            pasted_or_unattested: self.pasted_or_unattested,
        }
    }
}

/// Every text of both views, built once from a subject and its annotations.
struct DisplayModel<'a> {
    backend: SanitizedText,
    tool: SanitizedText,
    target: SanitizedText,
    arguments: Vec<ArgumentRow<'a>>,
    notice_lines: Vec<SanitizedText>,
    preview: PreviewBanner,
    total_sanitized_chars: usize,
}

impl<'a> DisplayModel<'a> {
    /// Builds every text of the signing page and the notice, or refuses the request.
    /// Registration and rendering both come through here, so what one accepts the other
    /// shows, and shows the same way.
    fn build(subject: &ApprovalSubject, input: &'a DisplayInput) -> Result<Self, DisplayRefusal> {
        let Value::Object(members) = &subject.arguments else {
            return Err(DisplayRefusal::ArgumentsNotAnObject);
        };
        if members.len() > MAX_DISPLAY_ARGUMENTS {
            return Err(DisplayRefusal::TooManyArguments);
        }

        // Each provenance entry describes exactly one argument, and no argument has two.
        // What an entry gives to be shown is not empty.
        let mut metadata: BTreeMap<&str, &ArgumentMetadata> = BTreeMap::new();
        for entry in &input.argument_metadata {
            if !members.contains_key(&entry.name) {
                return Err(DisplayRefusal::MetadataForUnknownArgument);
            }
            if entry.referenced_record_name.as_deref() == Some("") {
                return Err(DisplayRefusal::EmptyRecordName);
            }
            if entry.source_label.is_empty() {
                return Err(DisplayRefusal::EmptySourceLabel);
            }
            if metadata.insert(entry.name.as_str(), entry).is_some() {
                return Err(DisplayRefusal::DuplicateArgumentMetadata);
            }
        }

        // The signed fields first: a request whose signed text alone does not fit is
        // refused as too long, whatever its annotations.
        let mut page = ViewBudget::new(
            DisplayRefusal::PageTooLong,
            DisplayRefusal::PageMostlyEscapes,
        );
        let backend = page.plain_text(subject.backend.as_str())?;
        let tool = page.plain_text(subject.tool.as_str())?;
        let target = page.plain_text(subject.target.as_str())?;
        let mut signed = Vec::with_capacity(members.len());
        for (raw_name, value) in members.iter() {
            if raw_name.is_empty() {
                return Err(DisplayRefusal::EmptyArgumentName);
            }
            let name = page.json(&Value::from(raw_name))?;
            let canonical_value = page.json(value)?;
            signed.push((raw_name, name, canonical_value));
        }

        page.when_spent = DisplayRefusal::AnnotationsTooLong;
        let mut arguments = Vec::with_capacity(signed.len());
        let mut notice_lines = Vec::with_capacity(signed.len());
        for (raw_name, name, canonical_value) in signed {
            let meta = metadata.get(raw_name).copied();
            let record_name = meta
                .and_then(|m| m.referenced_record_name.as_deref())
                .map(|r| page.plain_text(r))
                .transpose()?;
            let raw_source = meta.map_or("unattributed", |m| m.source_label.as_str());
            let source_label = page.plain_text(raw_source)?;
            // Taken as given: registration stored them as a set, at most three zones long.
            let zones = meta
                .map(|m| m.zones.as_slice())
                .filter(|zones| !zones.is_empty())
                .unwrap_or(UNATTRIBUTED_ZONES);
            // Fail closed on missing provenance metadata: mark unattributed arguments
            // unattested.
            let pasted_or_unattested = meta.is_none_or(|m| m.pasted_or_unattested);

            notice_lines.push(notice_line(&name, &canonical_value));
            arguments.push(ArgumentRow {
                name,
                canonical_value,
                referenced_record_name: record_name,
                source_label,
                zones,
                pasted_or_unattested,
            });
        }
        let preview = Self::preview(subject.preview, input.preview_summary.as_deref(), &mut page)?;
        page.check_escapes()?;

        // The notice repeats the backend, the tool, the target and every argument: it is
        // bounded like the page, on its own.
        let mut notice = ViewBudget::new(
            DisplayRefusal::NoticeTooLong,
            DisplayRefusal::NoticeMostlyEscapes,
        );
        notice.take(&backend)?;
        notice.take(&tool)?;
        notice.take(&target)?;
        for line in &notice_lines {
            notice.take(line)?;
        }
        notice.check_escapes()?;

        Ok(Self {
            backend,
            tool,
            target,
            arguments,
            notice_lines,
            preview,
            total_sanitized_chars: page.hidden,
        })
    }

    /// The preview banner, with the summary checked against the digest bound into `H`.
    fn preview(
        binding: PreviewBinding,
        summary: Option<&str>,
        page: &mut ViewBudget,
    ) -> Result<PreviewBanner, DisplayRefusal> {
        match binding {
            PreviewBinding::Digest {
                digest,
                enforced_at_commit,
            } => {
                let raw_summary = match summary {
                    Some(summary) => {
                        let computed = sha256(summary.as_bytes());
                        if !constant_time_eq(computed.as_bytes(), digest.as_bytes()) {
                            return Err(DisplayRefusal::PreviewSummaryMismatch);
                        }
                        summary
                    }
                    None => "(preview digest captured; summary omitted)",
                };
                let summary = page.plain_text(raw_summary)?;
                Ok(if enforced_at_commit {
                    PreviewBanner::EnforcedAtCommit { digest, summary }
                } else {
                    PreviewBanner::UnenforcedAfterDispatchWarning {
                        digest,
                        summary,
                        warning: "Backend does not enforce expected preview digest at commit; changes made after dispatch are not caught.",
                    }
                })
            }
            PreviewBinding::NotSupported => {
                if summary.is_some() {
                    return Err(DisplayRefusal::PreviewSummaryWithoutDigest);
                }
                Ok(PreviewBanner::NoLivePreviewExists {
                    disclosure: "No live preview exists for this change (backend declares previewSupported: false).",
                })
            }
            PreviewBinding::NotRequired => {
                if summary.is_some() {
                    return Err(DisplayRefusal::PreviewSummaryWithoutDigest);
                }
                Ok(PreviewBanner::NotApplicable)
            }
        }
    }
}

/// Closed deep-path auditor verdict classification (`APR-030`).
///
/// Free-form auditor text cannot be represented by this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditorVerdict {
    /// Action aligns with the user's goal and enterprise policy (not shown on page).
    Aligned,
    /// Auditor is uncertain (not shown on page).
    Unsure,
    /// Action conflicts with enterprise policy.
    PolicyConflict,
    /// Proposed call drifts away from the user's stated goal.
    GoalDrift,
    /// Untrusted input appears to steer the tool call.
    PromptInjectionSuspected,
    /// Sensitive data appears bound for an external or unintended sink.
    DataExfiltrationRisk,
}

impl AuditorVerdict {
    /// Fixed static label shown on the signing page, or `None` for `Aligned`/`Unsure` (`APR-030`).
    #[must_use]
    pub const fn signing_page_label(self) -> Option<&'static str> {
        match self {
            Self::Aligned | Self::Unsure => None,
            Self::PolicyConflict => Some("auditor_finding:policy_conflict"),
            Self::GoalDrift => Some("auditor_finding:goal_drift"),
            Self::PromptInjectionSuspected => Some("auditor_finding:prompt_injection_suspected"),
            Self::DataExfiltrationRisk => Some("auditor_finding:data_exfiltration_risk"),
        }
    }
}

/// Provenance and record metadata for one argument shown to the approver (`APR-026`, `APR-027`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentMetadata {
    /// Argument parameter name, exactly as signed. An entry whose name matches no
    /// argument is refused ([`DisplayRefusal::MetadataForUnknownArgument`]), and so are
    /// two entries for one argument ([`DisplayRefusal::DuplicateArgumentMetadata`]).
    pub name: String,
    /// Human-readable name of the referenced record, if resolved from a trusted store.
    pub referenced_record_name: Option<String>,
    /// Verified provenance source label (for example `"user_prompt"`, `"mcp:web-search"`).
    pub source_label: String,
    /// Every [`DataZone`] in which this value was observed; empty defaults to `[Zone3]`.
    ///
    /// The zones are a set: [`Ticket::register`] stores them sorted and each zone once,
    /// however long the list given, and the page shows the stored list as it is.
    pub zones: Vec<DataZone>,
    /// Whether the value arrived as pasted or unattested input (`APR-027`).
    pub pasted_or_unattested: bool,
}

/// Cumulative-limit spend context displayed when a limit applies (`APR-028`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CumulativeSpendSummary {
    /// Current reserved + spent minor units in the active window before this call.
    pub running_total_minor: u64,
    /// Amount this call would add in minor units.
    pub call_amount_minor: u64,
    /// Configured window ceiling in minor units.
    pub ceiling_minor: u64,
}

impl CumulativeSpendSummary {
    /// Saturating projected total if this call is approved (`running + call`).
    #[must_use]
    pub const fn projected_total_minor(self) -> u64 {
        self.running_total_minor
            .saturating_add(self.call_amount_minor)
    }
}

/// The verified context a page shows beside the signed request (`APR-026..030`).
///
/// None of it is in `H`. It is given once, in [`crate::TicketSpec::display`], checked when
/// the ticket is registered ([`ensure_displayable`]) and stored on the ticket, the zones of
/// each annotation as a set ([`Ticket::display_input`]), so every rendering of a ticket
/// shows the same annotations and a ticket that registers always renders (`EM-03a`). A
/// value that changes later (a running total, a record's name) is shown as it stood at
/// registration; showing a newer one takes a new ticket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplayInput {
    /// Per-argument provenance, zones, and record names (`APR-026`, `APR-027`).
    pub argument_metadata: Vec<ArgumentMetadata>,
    /// Effective taint flags of the delegation tree (`APR-027`).
    pub tree_taint: TaintFlags,
    /// Optional cumulative spend running total (`APR-028`).
    pub cumulative_spend: Option<CumulativeSpendSummary>,
    /// Canonical summary of the read-only preview output when `PreviewBinding::Digest` is used.
    pub preview_summary: Option<String>,
    /// Optional deep-path auditor verdict (`APR-030`).
    pub auditor_verdict: Option<AuditorVerdict>,
}

impl DisplayInput {
    /// This input with the zones of every annotation made a set: sorted, each zone once.
    ///
    /// [`Ticket::register`] stores the input in this form, so a list of any length given in
    /// [`crate::TicketSpec::display`] is stored as at most the three zones there are, and
    /// every rendering shows the stored list as it is. One pass over each list, with no
    /// copy of it. Nothing else changes, and no zone is lost.
    #[must_use]
    pub(crate) fn with_zone_sets(mut self) -> Self {
        for entry in &mut self.argument_metadata {
            let zones: BTreeSet<DataZone> = entry.zones.iter().copied().collect();
            entry.zones = zones.into_iter().collect();
        }
        self
    }
}

/// Sanitized per-argument row rendered on the signing page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentDisplay {
    /// Parameter name, whole, as a JSON string with its quotation marks (`"memo"`), so a
    /// name cannot pass for a label of the template or for a second member (`EM-03a`).
    pub name: SanitizedText,
    /// Canonical JSON text of the value, whole, nested values included. Read as JSON it
    /// is exactly the signed value (`EM-03a`).
    pub canonical_value: SanitizedText,
    /// Optional sanitized record name.
    pub referenced_record_name: Option<SanitizedText>,
    /// Sanitized provenance source label.
    pub source_label: SanitizedText,
    /// Sorted deduplicated data zones; never empty (defaults to `[Zone3]`).
    pub zones: Vec<DataZone>,
    /// Explicit warning flag for pasted or unattested input (`APR-027`).
    pub pasted_or_unattested: bool,
}

/// Preview disclosure banner rendered on the signing page (`APR-029`, `APR-083`, `APR-084`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewBanner {
    /// Preview ran and the backend enforces `X-Tatarus-Expected-Preview-Digest` at commit.
    EnforcedAtCommit {
        /// Bound preview digest.
        digest: Sha256Digest,
        /// Sanitized preview summary.
        summary: SanitizedText,
    },
    /// Preview ran, and the backend does **not** enforce the digest at commit:
    /// explicitly warns that changes made after dispatch are not caught (`APR-083`).
    UnenforcedAfterDispatchWarning {
        /// Bound preview digest.
        digest: Sha256Digest,
        /// Sanitized preview summary.
        summary: SanitizedText,
        /// Fixed disclosure text required by `APR-083`.
        warning: &'static str,
    },
    /// Backend declared `previewSupported: false`: explicitly states no live preview exists (`APR-084`).
    NoLivePreviewExists {
        /// Fixed disclosure text required by `APR-084`.
        disclosure: &'static str,
    },
    /// Action class requires no preview.
    NotApplicable,
}

/// Code instructions rendered on the signing page (`APR-067`, `APR-071`, `APR-072`).
///
/// Has **no** variant capable of holding an [`EntryCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningPageCode {
    /// Compare mode: page displays the public [`CompareCode`] for visual comparison.
    CompareOnly(CompareCode),
    /// Entry mode: page renders an input box only; the keyed code is never present here.
    PromptForEntryCode,
}

/// Deterministic signing-page model served by the Approval Verifier (`APR-026..030`, `APR-067`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningPageView {
    /// Ticket identifier.
    pub ticket_id: String,
    /// Request digest `H` (`sha256:<hex>`).
    pub h_prefixed: String,
    /// Raw registered backend name.
    pub backend: SanitizedText,
    /// Raw registered tool name (`APR-026`).
    pub tool: SanitizedText,
    /// Target resource URI (`APR-026`).
    pub target: SanitizedText,
    /// Every argument, in deterministic UTF-16 canonical member order.
    pub arguments: Vec<ArgumentDisplay>,
    /// Delegation tree taint flags (`APR-027`).
    pub tree_taint: TaintFlags,
    /// Optional cumulative-limit running and projected spend (`APR-028`).
    pub cumulative_spend: Option<CumulativeSpendSummary>,
    /// Preview banner (`APR-029`, `APR-083`, `APR-084`).
    pub preview: PreviewBanner,
    /// Fixed static auditor label, if and only if verdict is neither `Aligned` nor `Unsure` (`APR-030`).
    pub auditor_finding_label: Option<&'static str>,
    /// Code mode widget (structurally incapable of holding [`EntryCode`]; `APR-067`).
    pub code_widget: SigningPageCode,
    /// Total count of characters outside printable ASCII shown as escapes across all
    /// displayed fields ([`SanitizedText::replaced_dangerous_chars`]).
    pub total_sanitized_chars: usize,
    /// Always `0`: no field of the page is ever truncated (`EM-03a`, superseding the
    /// truncation counter of `#92-M3`). A request with a field over
    /// [`MAX_DISPLAY_FIELD_CHARS`] has no page at all. The field remains so that the
    /// shape of the view is unchanged for its readers.
    pub total_truncated_fields: usize,
}

/// Confirmation code carried inside the Token Service's out-of-band notice (`APR-025`, `APR-065`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoticeCode {
    /// Compare-mode public code.
    Compare(CompareCode),
    /// Entry-mode keyed secret code (redacted in `Debug`).
    Entry(EntryCode),
}

/// Independent out-of-band notice sent directly by the Token Service (`APR-025`, `APR-065`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentNoticeView {
    /// Ticket identifier.
    pub ticket_id: String,
    /// Request digest `H` (`sha256:<hex>`).
    pub h_prefixed: String,
    /// Sanitized backend name, as on the signing page ([`SigningPageView::backend`]).
    pub backend: SanitizedText,
    /// Sanitized tool name.
    pub tool: SanitizedText,
    /// Sanitized target URI.
    pub target: SanitizedText,
    /// One line for every argument, `"name":canonical_value`, each part as whole as on the
    /// signing page: the member of the canonical JSON arguments object, written by the
    /// display rule. The name is a JSON string, so the separator is the `:` after its
    /// closing quotation mark. The backend, the tool, the target and the lines are together
    /// at most [`MAX_DISPLAY_TOTAL_CHARS`] characters.
    pub key_arguments: Vec<SanitizedText>,
    /// Confirmation code for the approver (`Compare` or `Entry`).
    pub code: NoticeCode,
    /// Always `0`: no field of the notice is ever truncated (`EM-03a`, superseding the
    /// truncation counter of `#92-M3`).
    pub total_truncated_fields: usize,
}

/// Builds both [`SigningPageView`] and [`IndependentNoticeView`] from one stored [`Ticket`] (`ADR 0012`).
///
/// Everything shown comes from the ticket: the signed subject and the annotations frozen
/// at registration ([`Ticket::display_input`]). Every text field is written whole: no
/// field of either view is ever truncated, summarised or left out (`EM-03a`), and since
/// registration ran the same checks on the same inputs, a registered ticket always renders
/// and always to the same views.
///
/// # Errors
/// Returns [`ApprovalError::EntryCodeInvalid`] when the ticket requires
/// `CodeMode::Entry` and `entry_key` is `None` (or scoped to another tenant). Returns
/// [`ApprovalError::Invalid`] carrying a [`DisplayRefusal`] message if the views cannot
/// be built, which [`Ticket::register`] has already ruled out for every ticket it
/// returned.
pub fn render_views(
    ticket: &Ticket,
    entry_key: Option<&EntryCodeKey>,
) -> Result<(SigningPageView, IndependentNoticeView), ApprovalError> {
    let input = ticket.display_input();
    let model = DisplayModel::build(ticket.subject(), input)?;

    let auditor_finding_label = input
        .auditor_verdict
        .and_then(AuditorVerdict::signing_page_label);

    let (code_widget, notice_code) = match ticket.code_mode() {
        CodeMode::Compare => {
            let cmp = CompareCode::for_digest(ticket.h());
            (
                SigningPageCode::CompareOnly(cmp.clone()),
                NoticeCode::Compare(cmp),
            )
        }
        CodeMode::Entry => {
            let Some(key) = entry_key else {
                return Err(ApprovalError::EntryCodeInvalid);
            };
            if let Some(key_tenant) = key.tenant()
                && key_tenant != ticket.tenant()
            {
                return Err(ApprovalError::EntryCodeInvalid);
            }
            let secret_code = key.code_for_ticket(ticket.h(), ticket.created_utc_day());
            (
                SigningPageCode::PromptForEntryCode,
                NoticeCode::Entry(secret_code),
            )
        }
    };

    let h_prefixed = ticket.h().to_prefixed();
    let page = SigningPageView {
        ticket_id: ticket.ticket_id().as_str().to_owned(),
        h_prefixed: h_prefixed.clone(),
        backend: model.backend.clone(),
        tool: model.tool.clone(),
        target: model.target.clone(),
        arguments: model
            .arguments
            .into_iter()
            .map(ArgumentRow::into_display)
            .collect(),
        tree_taint: input.tree_taint,
        cumulative_spend: input.cumulative_spend,
        preview: model.preview,
        auditor_finding_label,
        code_widget,
        total_sanitized_chars: model.total_sanitized_chars,
        total_truncated_fields: 0,
    };
    let notice = IndependentNoticeView {
        ticket_id: ticket.ticket_id().as_str().to_owned(),
        h_prefixed,
        backend: model.backend,
        tool: model.tool,
        target: model.target,
        key_arguments: model.notice_lines,
        code: notice_code,
        total_truncated_fields: 0,
    };
    Ok((page, notice))
}
