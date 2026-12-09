//! Deterministic signing-page and independent-notice rendering (`ADR 0012`, `APR-025..030`, `APR-065`, `APR-067`, `APR-083..084`).
//!
//! Both the Approval Verifier's signing page and the Token Service's out-of-band
//! notice are built by [`render_views`] from the stored [`Ticket`]:
//! - What the approver signs is what the page shows (`EM-03a`). The digest `H` covers
//!   every byte of the backend, the tool, the target and the arguments, so each of them
//!   is shown in full, in a spelling that reads back to exactly the signed text, or no
//!   view is built and the request cannot become a ticket ([`ensure_displayable`],
//!   [`DisplayRefusal`]). Nothing is cut short, summarised or put behind a placeholder,
//!   and the text that is not signed (record names, source labels, the preview summary)
//!   is held to the same rule.
//! - A character that a reader cannot see or cannot place is written as an escape
//!   ([`sanitize_display_text`]), so it is visible and two different signed values never
//!   look alike (`Trojan Source` / UI redressing).
//! - [`SigningPageView`] structurally cannot hold an [`EntryCode`] (`APR-067`).
//! - Deep-path auditor verdicts appear only when neither `Aligned` nor `Unsure`,
//!   and only as static `&'static str` labels — auditor prose is impossible to
//!   pass (`APR-030`).
//!
//! # How a field is written
//!
//! One notation is used for every field, the JSON string escape:
//! - An argument value is its canonical JSON text (`RFC 8785`). The escapes that text
//!   already has (`\"`, `\\`, `\n`, `\u001b`) are kept as they are.
//! - Every other field (an argument name, the backend, the tool, the target, a record
//!   name, a source label, the preview summary) is plain text and is written as the
//!   inside of a JSON string: a backslash is doubled and a control character takes its
//!   JSON escape. A quotation mark stays as it is, because nothing in such a field
//!   closes on one.
//! - In both, a character of the set below is written as `\uXXXX` (lower-case
//!   hexadecimal, a surrogate pair above `U+FFFF`), and so is a space that follows
//!   another space, or that begins or ends a plain-text field, because a page collapses
//!   a run of spaces and shows none at the edge of a field.
//!
//! A backslash on the page therefore always begins an escape, and undoing the escapes
//! gives back the signed text and nothing else. The set written as escapes: C0 and C1
//! controls and `U+007F`; every space other than `U+0020`, and the line and paragraph
//! separators; bidirectional marks, embeddings, overrides and isolates; zero-width and
//! other invisible format characters, the soft hyphen, variation selectors and Unicode
//! tags; fillers that draw as a blank; private-use code points and noncharacters, which
//! have no fixed appearance.
//!
//! The template must render each field as text, in the order of the view, and must not
//! shorten, fold or scroll one out of sight.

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
/// The bound is set by the page. The signing page shows every field whole, as one run
/// of text in one document, with no "show more", no scrolling box and no second page,
/// and the notice repeats it. A person reads prose at roughly 1,000 to 1,400 characters
/// a minute, so 8,192 characters is about what can be read with care inside one
/// challenge and a little more ([`crate::CHALLENGE_TTL`], five minutes). That holds the
/// body of a long e-mail (a few kilobytes), a full-length target URI (2,048 characters)
/// and any ordinary structured argument. Beyond it a single value is a document, and a
/// document is approved by reference to a stored record, not by reading it on a
/// signing page.
///
/// The length is counted after escaping, in Unicode scalar values, because that is what
/// the reader has in front of them: an invisible character costs the six or twelve
/// characters of its escape.
pub const MAX_DISPLAY_FIELD_CHARS: usize = 8_192;

/// Maximum length of the signed text of one signing page: the backend, the tool, the
/// target and every argument name and value together, counted as
/// [`MAX_DISPLAY_FIELD_CHARS`] is (`EM-03a`).
///
/// A request over the bound is refused with [`DisplayRefusal::PageTooLong`] when it is
/// registered. It is never shortened to fit.
///
/// 32,768 characters is about half an hour of careful reading, which is the longest a
/// synchronous ticket lives ([`crate::TWO_APPROVER_TTL`]). It is four fields of full
/// length, or sixty-four fields of 512 characters each. Without a bound on the whole
/// page, sixty-four arguments of full length would make a page of half a million
/// characters, which nobody reads before signing.
///
/// The annotations of a page are not signed and reach it later, through
/// [`DisplayInput`]: record names, source labels and the preview summary. They are held
/// to this same bound again, on their own ([`DisplayRefusal::AnnotationsTooLong`]). They
/// are counted apart from the signed text so that a request which registers always has
/// a page: annotations cannot use up the room of what is signed.
pub const MAX_DISPLAY_TOTAL_CHARS: usize = 32_768;

/// Maximum arguments rendered individually on the signing page.
pub const MAX_DISPLAY_ARGUMENTS: usize = 64;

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
    /// are together longer than [`MAX_DISPLAY_TOTAL_CHARS`].
    AnnotationsTooLong,
    /// Two provenance entries name one argument. Showing either would drop the other.
    DuplicateArgumentMetadata,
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

/// Text ready to render on an approval surface: complete, and with every character
/// visible (`EM-03a`).
///
/// It is written as the module documentation describes under "How a field is written".
/// There is no shortened form of this type: a text that does not fit its bound has no
/// `SanitizedText` at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedText {
    text: String,
    replaced_dangerous_chars: usize,
}

impl SanitizedText {
    /// The text to render. It holds no control, invisible or bidirectional character, no
    /// space other than `U+0020`, and no two spaces in a row.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Count of control, invisible and bidirectional characters that this text shows as
    /// escapes instead of as themselves.
    ///
    /// The count does not include the escapes canonical JSON itself writes for `U+0000`
    /// to `U+001F` inside an argument value, nor spaces written as `\u0020`.
    #[must_use]
    pub const fn replaced_dangerous_chars(&self) -> usize {
        self.replaced_dangerous_chars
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
/// The result is `raw` as the inside of a JSON string, with a quotation mark left as it
/// is: a backslash is doubled, a control character takes its JSON escape (`\n`, `\t`,
/// `\u001b`), and every other character a reader cannot see or cannot place is written
/// as `\uXXXX`. Those are `U+007F` and the C1 controls; spaces other than `U+0020` and
/// the line and paragraph separators (`U+2028`, `U+2029`); bidirectional
/// marks, embeddings, overrides and isolates (`U+061C`, `U+200E`, `U+200F`,
/// `U+202A..=U+202E`, `U+2066..=U+2069`); zero-width and invisible fillers and
/// formatters (`U+00AD`, `U+034F`, `U+115F..=U+1160`, `U+17B4..=U+17B5`,
/// `U+180B..=U+180F`, `U+200B..=U+200D`, `U+2060..=U+2065`, `U+206A..=U+206F`,
/// `U+2800`, `U+3164`, `U+FEFF`, `U+FFA0`, `U+FFF0..=U+FFFC`, `U+1BCA0..=U+1BCA3` and
/// the format controls of other scripts); variation selectors and Unicode tags
/// (`U+FE00..=U+FE0F`, `U+E0000..=U+E0FFF`); private-use code points and noncharacters.
/// A space that begins or ends the text, or follows another space, is written as
/// `\u0020`.
///
/// Nothing is replaced by a placeholder and nothing is dropped, so two different texts
/// are never written alike, and undoing the escapes gives back `raw` exactly.
///
/// # Errors
/// Returns [`DisplayRefusal::FieldTooLong`] when the written text is longer than
/// `max_chars` characters. The text is never truncated to fit.
pub fn sanitize_display_text(raw: &str, max_chars: usize) -> Result<SanitizedText, DisplayRefusal> {
    let mut field = FieldWriter::new(max_chars);
    field.write_plain_text(raw)?;
    Ok(field.finish())
}

/// Checks that everything an approver signs in `subject` can be shown in full: the
/// backend, the tool, the target and every argument name and value (`EM-03a`).
///
/// [`Ticket::register`] calls this, so a request that cannot be shown never becomes a
/// ticket and no challenge is ever issued for it. [`render_views`] writes the same
/// fields through the same code, so a registered ticket's signed fields always fit.
///
/// # Errors
/// Returns the [`DisplayRefusal`] that stops the request from being shown.
pub fn ensure_displayable(subject: &ApprovalSubject) -> Result<(), DisplayRefusal> {
    SignedFields::write(subject, &mut PageBudget::signed_text()).map(|_| ())
}

/// One field being written, counted against its bound as it grows.
struct FieldWriter {
    text: String,
    chars: usize,
    hidden: usize,
    max_chars: usize,
}

impl FieldWriter {
    const fn new(max_chars: usize) -> Self {
        Self {
            text: String::new(),
            chars: 0,
            hidden: 0,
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

    /// Writes `ch` as `\uXXXX`, one escape for each UTF-16 code unit, as JSON spells it.
    fn push_escape(&mut self, ch: char) -> Result<(), DisplayRefusal> {
        let mut units = [0_u16; 2];
        for unit in ch.encode_utf16(&mut units) {
            self.push_str(&format!("\\u{unit:04x}"))?;
        }
        Ok(())
    }

    /// Writes a character of the [`is_hidden`] set as its escape, and counts it.
    fn push_hidden(&mut self, ch: char) -> Result<(), DisplayRefusal> {
        self.hidden = self.hidden.saturating_add(1);
        match ch {
            '\u{0008}' => self.push_str("\\b"),
            '\t' => self.push_str("\\t"),
            '\n' => self.push_str("\\n"),
            '\u{000C}' => self.push_str("\\f"),
            '\r' => self.push_str("\\r"),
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
                _ if is_hidden(ch) => self.push_hidden(ch)?,
                _ => self.push(ch)?,
            }
            after_space = ch == ' ';
        }
        Ok(())
    }

    /// Writes canonical JSON text. Its own escapes are copied as they stand; hidden
    /// characters and repeated spaces, which canonical JSON writes raw and only inside
    /// strings, become escapes. The result is JSON for the same value.
    fn write_canonical_json(&mut self, canonical: &str) -> Result<(), DisplayRefusal> {
        let mut after_space = false;
        let mut after_backslash = false;
        for ch in canonical.chars() {
            if after_backslash {
                // The character a canonical escape names (`\n`, `\"`, `\\`, `\u001b`).
                self.push(ch)?;
                after_backslash = false;
            } else if ch == '\\' {
                self.push(ch)?;
                after_backslash = true;
            } else if ch == ' ' && after_space {
                self.push_escape(ch)?;
            } else if is_hidden(ch) {
                self.push_hidden(ch)?;
            } else {
                self.push(ch)?;
            }
            after_space = ch == ' ';
        }
        Ok(())
    }

    fn finish(self) -> SanitizedText {
        SanitizedText {
            text: self.text,
            replaced_dangerous_chars: self.hidden,
        }
    }
}

/// Whether `ch` is written as an escape instead of as itself.
///
/// These are the characters a reader cannot see or cannot place: they draw nothing or a
/// blank, they move, join or reorder their neighbours, they break the line, or they have
/// no fixed appearance. The set only ever grows: every character the page neutralised
/// before `EM-03a` is in it.
fn is_hidden(ch: char) -> bool {
    // The last two code points of every plane are noncharacters.
    if u32::from(ch) & 0xFFFE == 0xFFFE {
        return true;
    }
    // Controls (C0, `U+007F`, C1) and every white-space character other than `U+0020`:
    // tabs and line breaks, the no-break and typographic spaces, `U+2028` and `U+2029`.
    if ch.is_control() || (ch.is_whitespace() && ch != ' ') {
        return true;
    }
    matches!(
        ch,
        // Soft hyphen and combining grapheme joiner.
        '\u{00AD}' | '\u{034F}'
            // Bidirectional marks, embeddings, overrides and isolates; zero-width
            // spaces and joiners; invisible operators and deprecated format characters.
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            // Fillers that draw as a blank: Hangul, Khmer, Mongolian, Braille.
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FFA0}'
            // Variation selectors, Unicode tags, and the unassigned code points around
            // them that are ignorable by default.
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{E0000}'..='\u{E0FFF}'
            // Interlinear annotation marks, the object replacement character and the
            // unassigned specials before them.
            | '\u{FFF0}'..='\u{FFFC}'
            // Noncharacters of the Arabic presentation block.
            | '\u{FDD0}'..='\u{FDEF}'
            // Private use: no fixed appearance.
            | '\u{E000}'..='\u{F8FF}'
            | '\u{F0000}'..='\u{10FFFF}'
            // Format controls of other scripts: Egyptian hieroglyphs, Khitan, shorthand
            // and musical notation.
            | '\u{13430}'..='\u{1343F}'
            | '\u{16FE4}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D159}'
            | '\u{1D173}'..='\u{1D17A}'
    )
}

/// What is left of [`MAX_DISPLAY_TOTAL_CHARS`] for one share of a page, the signed text
/// or the annotations, and how many characters that share shows as escapes.
struct PageBudget {
    remaining: usize,
    hidden: usize,
    /// The refusal when the share is used up.
    when_spent: DisplayRefusal,
}

impl PageBudget {
    /// The budget of what `H` covers.
    const fn signed_text() -> Self {
        Self {
            remaining: MAX_DISPLAY_TOTAL_CHARS,
            hidden: 0,
            when_spent: DisplayRefusal::PageTooLong,
        }
    }

    /// The budget of what [`DisplayInput`] adds.
    const fn annotations() -> Self {
        Self {
            remaining: MAX_DISPLAY_TOTAL_CHARS,
            hidden: 0,
            when_spent: DisplayRefusal::AnnotationsTooLong,
        }
    }

    /// Takes a finished field onto the page, or refuses the page.
    fn admit(&mut self, field: FieldWriter) -> Result<SanitizedText, DisplayRefusal> {
        self.remaining = self
            .remaining
            .checked_sub(field.chars)
            .ok_or(self.when_spent)?;
        self.hidden = self.hidden.saturating_add(field.hidden);
        Ok(field.finish())
    }

    /// A plain-text field of the page.
    fn plain_text(&mut self, raw: &str) -> Result<SanitizedText, DisplayRefusal> {
        let mut field = FieldWriter::new(MAX_DISPLAY_FIELD_CHARS);
        field.write_plain_text(raw)?;
        self.admit(field)
    }

    /// An argument value of the page: its canonical JSON, nested values included.
    fn json_value(&mut self, value: &Value) -> Result<SanitizedText, DisplayRefusal> {
        let mut field = FieldWriter::new(MAX_DISPLAY_FIELD_CHARS);
        field.write_canonical_json(&to_canonical_string(value))?;
        self.admit(field)
    }
}

/// One signed argument as it is shown.
struct SignedArgument<'a> {
    /// The name as signed, to look up its provenance.
    raw_name: &'a str,
    name: SanitizedText,
    canonical_value: SanitizedText,
}

/// The fields of a page that `H` covers.
struct SignedFields<'a> {
    backend: SanitizedText,
    tool: SanitizedText,
    target: SanitizedText,
    /// In canonical member order.
    arguments: Vec<SignedArgument<'a>>,
}

impl<'a> SignedFields<'a> {
    /// Writes every signed field of `subject` onto `page`. Registration and rendering
    /// both come through here, so what one accepts the other can show.
    fn write(subject: &'a ApprovalSubject, page: &mut PageBudget) -> Result<Self, DisplayRefusal> {
        let Value::Object(members) = &subject.arguments else {
            return Err(DisplayRefusal::ArgumentsNotAnObject);
        };
        if members.len() > MAX_DISPLAY_ARGUMENTS {
            return Err(DisplayRefusal::TooManyArguments);
        }
        let backend = page.plain_text(subject.backend.as_str())?;
        let tool = page.plain_text(subject.tool.as_str())?;
        let target = page.plain_text(subject.target.as_str())?;
        let mut arguments = Vec::with_capacity(members.len());
        for (raw_name, value) in members.iter() {
            arguments.push(SignedArgument {
                raw_name,
                name: page.plain_text(raw_name)?,
                canonical_value: page.json_value(value)?,
            });
        }
        Ok(Self {
            backend,
            tool,
            target,
            arguments,
        })
    }
}

/// One `name=value` line of the notice.
///
/// An `=` inside the name is written as its escape, so the first `=` of a line is always
/// the separator. The line is as long as the name and the value together, plus the
/// separator and five characters for each `=` in the name. It is not cut to fit a
/// channel: a notifier that cannot carry it must fail.
fn notice_line(name: &SanitizedText, canonical_value: &SanitizedText) -> SanitizedText {
    let mut text = name.as_str().replace('=', "\\u003d");
    text.push('=');
    text.push_str(canonical_value.as_str());
    SanitizedText {
        text,
        replaced_dangerous_chars: name
            .replaced_dangerous_chars()
            .saturating_add(canonical_value.replaced_dangerous_chars()),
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
    /// argument describes nothing on the page; two entries for one argument are refused
    /// ([`DisplayRefusal::DuplicateArgumentMetadata`]).
    pub name: String,
    /// Human-readable name of the referenced record, if resolved from a trusted store.
    pub referenced_record_name: Option<String>,
    /// Verified provenance source label (for example `"user_prompt"`, `"mcp:web-search"`).
    pub source_label: String,
    /// Every [`DataZone`] in which this value was observed; empty defaults to `[Zone3]`.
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

/// Additional verified context supplied alongside the stored [`Ticket`] to render views.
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

/// Sanitized per-argument row rendered on the signing page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentDisplay {
    /// Parameter name, whole.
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
    /// Total count of control, invisible and bidirectional characters shown as escapes
    /// across all displayed fields.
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
    /// Sanitized tool name.
    pub tool: SanitizedText,
    /// Sanitized target URI.
    pub target: SanitizedText,
    /// One line for every argument, `name=canonical_value`, each part as whole as on
    /// the signing page. An `=` inside a name is written `\u003d`, so the first `=` of
    /// a line is the separator.
    pub key_arguments: Vec<SanitizedText>,
    /// Confirmation code for the approver (`Compare` or `Entry`).
    pub code: NoticeCode,
    /// Always `0`: no field of the notice is ever truncated (`EM-03a`, superseding the
    /// truncation counter of `#92-M3`).
    pub total_truncated_fields: usize,
}

/// Builds both [`SigningPageView`] and [`IndependentNoticeView`] from one stored [`Ticket`] (`ADR 0012`).
///
/// Every text field is written whole or the call fails: no field of either view is ever
/// truncated, summarised or left out (`EM-03a`).
///
/// # Errors
/// Returns [`ApprovalError::EntryCodeInvalid`] when the ticket requires
/// `CodeMode::Entry` and `entry_key` is `None` (or scoped to another tenant),
/// or [`ApprovalError::Invalid`] if the stored arguments are not an object,
/// exceed [`MAX_DISPLAY_ARGUMENTS`], a field exceeds [`MAX_DISPLAY_FIELD_CHARS`], the
/// signed text or the annotations exceed [`MAX_DISPLAY_TOTAL_CHARS`] (see
/// [`DisplayRefusal`]), two entries of `input.argument_metadata` name one argument, or
/// `input.preview_summary` does not match `PreviewBinding::Digest` (or is supplied when
/// no preview digest exists).
pub fn render_views(
    ticket: &Ticket,
    input: &DisplayInput,
    entry_key: Option<&EntryCodeKey>,
) -> Result<(SigningPageView, IndependentNoticeView), ApprovalError> {
    let subject = ticket.subject();
    let mut signed_budget = PageBudget::signed_text();
    let signed = SignedFields::write(subject, &mut signed_budget)?;
    let mut annotations = PageBudget::annotations();

    let mut arg_displays = Vec::with_capacity(signed.arguments.len());
    let mut notice_args = Vec::with_capacity(signed.arguments.len());

    for argument in signed.arguments {
        // `EM-03a`: one argument has at most one provenance entry. With two, showing
        // the first would drop whatever the second says (a zone, a "pasted" warning).
        let mut entries = input
            .argument_metadata
            .iter()
            .filter(|m| m.name == argument.raw_name);
        let meta = entries.next();
        if entries.next().is_some() {
            return Err(DisplayRefusal::DuplicateArgumentMetadata.into());
        }

        let record_name = meta
            .and_then(|m| m.referenced_record_name.as_deref())
            .map(|r| annotations.plain_text(r))
            .transpose()?;
        let raw_source = meta.map_or("unattributed", |m| m.source_label.as_str());
        let source_label = annotations.plain_text(raw_source)?;
        let mut zones = meta.map_or_else(|| vec![DataZone::Zone3], |m| m.zones.clone());
        if zones.is_empty() {
            zones.push(DataZone::Zone3);
        }
        // The zones are a set: sorting and removing repeats loses no zone.
        zones.sort();
        zones.dedup();
        // Fail closed on missing provenance metadata: mark unattributed arguments unattested.
        let pasted_or_unattested = meta.is_none_or(|m| m.pasted_or_unattested);

        notice_args.push(notice_line(&argument.name, &argument.canonical_value));

        arg_displays.push(ArgumentDisplay {
            name: argument.name,
            canonical_value: argument.canonical_value,
            referenced_record_name: record_name,
            source_label,
            zones,
            pasted_or_unattested,
        });
    }

    let preview = match subject.preview {
        PreviewBinding::Digest {
            digest,
            enforced_at_commit,
        } => {
            let raw_summary = match input.preview_summary.as_deref() {
                Some(summary) => {
                    let computed = sha256(summary.as_bytes());
                    if !constant_time_eq(computed.as_bytes(), digest.as_bytes()) {
                        return Err(ApprovalError::Invalid(
                            "preview_summary does not match PreviewBinding::Digest",
                        ));
                    }
                    summary
                }
                None => "(preview digest captured; summary omitted)",
            };
            let summary = annotations.plain_text(raw_summary)?;
            if enforced_at_commit {
                PreviewBanner::EnforcedAtCommit { digest, summary }
            } else {
                PreviewBanner::UnenforcedAfterDispatchWarning {
                    digest,
                    summary,
                    warning: "Backend does not enforce expected preview digest at commit; changes made after dispatch are not caught.",
                }
            }
        }
        PreviewBinding::NotSupported => {
            if input.preview_summary.is_some() {
                return Err(ApprovalError::Invalid(
                    "preview_summary provided for PreviewBinding::NotSupported",
                ));
            }
            PreviewBanner::NoLivePreviewExists {
                disclosure: "No live preview exists for this change (backend declares previewSupported: false).",
            }
        }
        PreviewBinding::NotRequired => {
            if input.preview_summary.is_some() {
                return Err(ApprovalError::Invalid(
                    "preview_summary provided for PreviewBinding::NotRequired",
                ));
            }
            PreviewBanner::NotApplicable
        }
    };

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
        backend: signed.backend,
        tool: signed.tool.clone(),
        target: signed.target.clone(),
        arguments: arg_displays,
        tree_taint: input.tree_taint,
        cumulative_spend: input.cumulative_spend,
        preview,
        auditor_finding_label,
        code_widget,
        total_sanitized_chars: signed_budget.hidden.saturating_add(annotations.hidden),
        total_truncated_fields: 0,
    };
    let notice = IndependentNoticeView {
        ticket_id: ticket.ticket_id().as_str().to_owned(),
        h_prefixed,
        tool: signed.tool,
        target: signed.target,
        key_arguments: notice_args,
        code: notice_code,
        total_truncated_fields: 0,
    };
    Ok((page, notice))
}
