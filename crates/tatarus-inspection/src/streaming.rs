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

/// Default maximum total streamed prose bytes accepted by a single
/// [`StreamFilter`] before failing closed (`CCA-003`).
pub const DEFAULT_MAX_STREAM_BYTES: usize = 16 * 1024 * 1024;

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

/// Newly received bytes required in streaming mode before running a prose batch
/// scan once the initial small-buffer prefix has passed (`CCA-003`).
const STREAM_SCAN_BATCH_BYTES: usize = 512;

/// Newly received bytes between full `SCAN_OVERLAP_BYTES` cross-boundary scans
/// in streaming mode (`CCA-003`), guaranteeing strictly linear O(N) CPU on
/// 1-byte chunks while still sweeping the full 8 KiB overlap window.
const STREAM_FULL_OVERLAP_INTERVAL_BYTES: usize = 4_096;

/// Upper bound on dynamic hold-back extension when an unclosed high-confidence
/// secret prefix (`eyJ...` or `-----BEGIN ...`) is in flight (`TG-AUD-028`).
const MAX_DYNAMIC_SECRET_HOLDBACK_BYTES: usize = 16_384;

/// Compact HTML5 quote-aware tag tokenizer state tracked across chunk and
/// tail-trim boundaries so a `'>'` inside a quoted attribute (`alt=">"`) or an
/// attribute >2 KiB into an open tag never escapes HTML link tracking
/// (`CC-SWARM-008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum HtmlTagState {
    #[default]
    Outside,
    PendingLt,
    TagName,
    TagSpace,
    AfterEq,
    Quoted(u8),
    UnquotedVal,
}

impl HtmlTagState {
    const fn is_in_tag(self) -> bool {
        matches!(
            self,
            Self::TagName | Self::TagSpace | Self::AfterEq | Self::Quoted(_) | Self::UnquotedVal
        )
    }

    fn advance_byte(&mut self, b: u8) {
        *self = match *self {
            Self::Outside => {
                if b == b'<' {
                    Self::PendingLt
                } else {
                    Self::Outside
                }
            }
            Self::PendingLt => {
                if b.is_ascii_alphabetic() {
                    Self::TagName
                } else if b == b'<' {
                    Self::PendingLt
                } else {
                    Self::Outside
                }
            }
            Self::TagName => {
                if b == b'>' {
                    Self::Outside
                } else if b.is_ascii_whitespace() || b == b'/' {
                    Self::TagSpace
                } else if b == b'=' {
                    Self::AfterEq
                } else {
                    Self::TagName
                }
            }
            Self::TagSpace => {
                if b == b'>' {
                    Self::Outside
                } else if b == b'=' {
                    Self::AfterEq
                } else {
                    Self::TagSpace
                }
            }
            Self::AfterEq => {
                if b == b'>' {
                    Self::Outside
                } else if b.is_ascii_whitespace() {
                    Self::AfterEq
                } else if b == b'"' || b == b'\'' {
                    Self::Quoted(b)
                } else {
                    Self::UnquotedVal
                }
            }
            Self::Quoted(q) => {
                if b == q {
                    Self::TagSpace
                } else {
                    Self::Quoted(q)
                }
            }
            Self::UnquotedVal => {
                if b == b'>' {
                    Self::Outside
                } else if b.is_ascii_whitespace() {
                    Self::TagSpace
                } else {
                    Self::UnquotedVal
                }
            }
        };
    }

    fn advance_str(&mut self, s: &str) {
        for b in s.bytes() {
            self.advance_byte(b);
        }
    }
}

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
    /// Route buffer or total stream byte ceiling exceeded (`INS-248`, `CCA-003`).
    BufferLimitExceeded,
}

/// Stateful filter for streamed model prose (`INS-237..248`).
#[derive(Debug)]
pub struct StreamFilter {
    config: StreamFilterConfig,
    max_stream_bytes: usize,
    total_stream_bytes: usize,
    stream_limit_exceeded: bool,
    pending: String,
    scanned_up_to: usize,
    bytes_since_full_scan: usize,
    link_scanned_up_to: usize,
    link_dirty_bytes: usize,
    link_scan_credit: usize,
    prose_scan_credit: usize,
    had_dynamic_holdback: bool,
    emitted_tail: String,
    link_tail: String,
    link_tail_html_state: HtmlTagState,
    pending_html_state: HtmlTagState,
    terminated: Option<StreamFindingKind>,
}

/// Initial amortized byte-scan burst for streaming link scanning (`CCA-003`).
const INITIAL_LINK_SCAN_CREDIT: usize = 32_768;

/// Initial amortized byte-scan burst for streaming prose scanning (`CCA-003`).
const INITIAL_PROSE_SCAN_CREDIT: usize = 65_536;

impl StreamFilter {
    /// Creates a new stream filter with `config` and default streaming byte
    /// ceiling [`DEFAULT_MAX_STREAM_BYTES`].
    #[must_use]
    pub fn new(config: StreamFilterConfig) -> Self {
        Self {
            config,
            max_stream_bytes: DEFAULT_MAX_STREAM_BYTES,
            total_stream_bytes: 0,
            stream_limit_exceeded: false,
            pending: String::new(),
            scanned_up_to: 0,
            bytes_since_full_scan: 0,
            link_scanned_up_to: 0,
            link_dirty_bytes: 0,
            link_scan_credit: INITIAL_LINK_SCAN_CREDIT,
            prose_scan_credit: INITIAL_PROSE_SCAN_CREDIT,
            had_dynamic_holdback: false,
            emitted_tail: String::new(),
            link_tail: String::new(),
            link_tail_html_state: HtmlTagState::Outside,
            pending_html_state: HtmlTagState::Outside,
            terminated: None,
        }
    }

    /// Overrides the maximum total streamed prose bytes permitted when
    /// `streaming_enabled` is `true` (`CCA-003`).
    #[must_use]
    pub const fn with_max_stream_bytes(mut self, max_bytes: usize) -> Self {
        self.max_stream_bytes = max_bytes;
        self
    }

    /// Feeds the next streamed prose chunk into the filter.
    pub fn push_chunk(&mut self, chunk: &str) -> StreamAction {
        if let Some(ref existing) = self.terminated {
            return self.terminal_action(existing.clone());
        }
        if self.stream_limit_exceeded {
            return StreamAction::BufferLimitExceeded;
        }

        if !self.config.streaming_enabled
            && self.pending.len().saturating_add(chunk.len()) > self.config.max_buffered_bytes
        {
            return StreamAction::BufferLimitExceeded;
        }
        if self.config.streaming_enabled
            && self.total_stream_bytes.saturating_add(chunk.len()) > self.max_stream_bytes
        {
            self.pending.clear();
            self.stream_limit_exceeded = true;
            return StreamAction::BufferLimitExceeded;
        }

        self.total_stream_bytes = self.total_stream_bytes.saturating_add(chunk.len());
        self.bytes_since_full_scan = self.bytes_since_full_scan.saturating_add(chunk.len());
        self.pending.push_str(chunk);

        if !self.config.streaming_enabled {
            // In buffered mode no byte is emitted until `finish()`. Run incremental
            // link and DLP sweeps in amortized `BUFFERED_SCAN_BATCH_BYTES` batches
            // so 4 MiB of 4-byte chunks finishes in strict O(N) time (`TG-AUD-030`).
            let unscanned = self.pending.len().saturating_sub(self.scanned_up_to);
            if unscanned >= BUFFERED_SCAN_BATCH_BYTES {
                if self.config.link_tracking {
                    let link_slice = self.pending.get(self.link_scanned_up_to..).unwrap_or("");
                    if let Some(finding) = check_link_chunk(
                        &mut self.link_tail,
                        &mut self.link_tail_html_state,
                        link_slice,
                        &self.config.allowed_link_hosts,
                    ) {
                        self.pending.clear();
                        self.terminated = Some(finding.clone());
                        return self.terminal_action(finding);
                    }
                    self.link_scanned_up_to = self.pending.len();
                }
                if let Some(finding) = self.scan_incremental_pending(true) {
                    self.pending.clear();
                    self.terminated = Some(finding.clone());
                    return self.terminal_action(finding);
                }
            }
            return StreamAction::Emit(String::new());
        }

        // Streaming mode (`CCA-003`): charge amortized byte credits so arbitrary
        // chunk sizes (including 1-byte adversarial floods of `<`, ` `, or
        // `eyJ`) run in strictly O(N) total time while short streams detect
        // violations immediately and zero bytes ever emit before a clean scan.
        self.link_scan_credit = self
            .link_scan_credit
            .saturating_add(chunk.len().saturating_mul(4))
            .min(INITIAL_LINK_SCAN_CREDIT);
        self.prose_scan_credit = self
            .prose_scan_credit
            .saturating_add(chunk.len().saturating_mul(2))
            .min(INITIAL_PROSE_SCAN_CREDIT);

        if self.config.link_tracking {
            self.link_dirty_bytes = self.link_dirty_bytes.saturating_add(chunk.len());
            let projected_tail = self.link_tail.len().saturating_add(chunk.len());
            let should_scan_links = self.link_scan_credit >= projected_tail
                || self.link_dirty_bytes >= STREAM_SCAN_BATCH_BYTES
                || projected_tail > LINK_TAIL_MAX_BYTES.saturating_add(STREAM_SCAN_BATCH_BYTES);
            if should_scan_links {
                self.link_dirty_bytes = 0;
                self.link_scan_credit = self
                    .link_scan_credit
                    .saturating_sub(projected_tail.min(LINK_TAIL_MAX_BYTES));
                if let Some(finding) = check_link_chunk(
                    &mut self.link_tail,
                    &mut self.link_tail_html_state,
                    chunk,
                    &self.config.allowed_link_hosts,
                ) {
                    self.pending.clear();
                    self.terminated = Some(finding.clone());
                    return self.terminal_action(finding);
                }
            } else {
                self.link_tail.push_str(chunk);
            }
        }

        let unscanned = self.pending.len().saturating_sub(self.scanned_up_to);
        let emit_quantum = self
            .config
            .hold_back_bytes
            .clamp(1, STREAM_SCAN_BATCH_BYTES);
        let ready_to_flush_check =
            self.pending.len() > self.config.hold_back_bytes.saturating_add(emit_quantum);
        let short_window_cost = unscanned.saturating_add(256).min(self.pending.len());

        if self.prose_scan_credit >= short_window_cost
            || unscanned >= STREAM_SCAN_BATCH_BYTES
            || ready_to_flush_check
        {
            self.prose_scan_credit = self.prose_scan_credit.saturating_sub(short_window_cost);
            if self.config.link_tracking && self.link_dirty_bytes > 0 {
                self.link_dirty_bytes = 0;
                if let Some(finding) = link_finding(
                    &self.link_tail,
                    self.link_tail_html_state,
                    &self.config.allowed_link_hosts,
                    false,
                ) {
                    self.pending.clear();
                    self.terminated = Some(finding.clone());
                    return self.terminal_action(finding);
                }
                trim_front_to_max_with_html_state(
                    &mut self.link_tail,
                    &mut self.link_tail_html_state,
                    LINK_TAIL_MAX_BYTES,
                );
            }
            let force_full_overlap =
                self.bytes_since_full_scan >= STREAM_FULL_OVERLAP_INTERVAL_BYTES;
            if let Some(finding) = self.scan_incremental_pending(force_full_overlap) {
                self.pending.clear();
                self.terminated = Some(finding.clone());
                return self.terminal_action(finding);
            }
        } else {
            return StreamAction::Emit(String::new());
        }

        let effective_hold_back = self.effective_hold_back_bytes();
        let dynamic_now = effective_hold_back > self.config.hold_back_bytes;
        if self.pending.len() <= effective_hold_back {
            if dynamic_now {
                self.had_dynamic_holdback = true;
            }
            return StreamAction::Emit(String::new());
        }
        // Coalesce 1-byte deltas so we do not re-split/rescan on every single byte (`CCA-003`).
        if chunk.len() < 32 && self.pending.len().saturating_sub(effective_hold_back) < emit_quantum
        {
            return StreamAction::Emit(String::new());
        }

        // Zero-leak invariant (`INS-237`): before emitting any prefix bytes,
        // guarantee clean link state and a full-overlap prose scan whenever a
        // dynamically held-back buffer is releasing or full-overlap scanning
        // is due.
        if self.config.link_tracking && self.link_dirty_bytes > 0 {
            self.link_dirty_bytes = 0;
            if let Some(finding) = link_finding(
                &self.link_tail,
                self.link_tail_html_state,
                &self.config.allowed_link_hosts,
                false,
            ) {
                self.pending.clear();
                self.terminated = Some(finding.clone());
                return self.terminal_action(finding);
            }
            trim_front_to_max_with_html_state(
                &mut self.link_tail,
                &mut self.link_tail_html_state,
                LINK_TAIL_MAX_BYTES,
            );
        }
        let need_pre_emit_full_scan = self.bytes_since_full_scan > 0
            && (self.had_dynamic_holdback
                || emit_quantum >= 256
                || self.bytes_since_full_scan >= STREAM_FULL_OVERLAP_INTERVAL_BYTES);
        if need_pre_emit_full_scan {
            if let Some(finding) = self.scan_incremental_pending(true) {
                self.pending.clear();
                self.terminated = Some(finding.clone());
                return self.terminal_action(finding);
            }
            self.had_dynamic_holdback = dynamic_now;
        }

        let desired_emit = self.pending.len().saturating_sub(effective_hold_back);
        let split_at = floor_char_boundary_index(&self.pending, desired_emit);
        if split_at == 0 {
            return StreamAction::Emit(String::new());
        }
        let remainder = self.pending.split_off(split_at);
        let emitted = std::mem::replace(&mut self.pending, remainder);
        self.pending_html_state.advance_str(&emitted);
        self.scanned_up_to = self.scanned_up_to.saturating_sub(split_at);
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
        if self.stream_limit_exceeded {
            return StreamAction::BufferLimitExceeded;
        }
        if self.config.link_tracking {
            if !self.config.streaming_enabled && self.link_scanned_up_to < self.pending.len() {
                let link_slice = self.pending.get(self.link_scanned_up_to..).unwrap_or("");
                if let Some(finding) = check_link_chunk(
                    &mut self.link_tail,
                    &mut self.link_tail_html_state,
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
                self.link_tail_html_state,
                &self.config.allowed_link_hosts,
                true,
            ) {
                self.pending.clear();
                self.terminated = Some(finding.clone());
                return self.terminal_action(finding);
            }
        }
        if let Some(finding) = self.scan_incremental_pending(true) {
            self.pending.clear();
            self.terminated = Some(finding.clone());
            return self.terminal_action(finding);
        }
        let final_bytes = std::mem::take(&mut self.pending);
        self.scanned_up_to = 0;
        self.link_scanned_up_to = 0;
        StreamAction::Emit(final_bytes)
    }

    fn scan_incremental_pending(
        &mut self,
        include_full_overlap: bool,
    ) -> Option<StreamFindingKind> {
        let overlap = if include_full_overlap {
            SCAN_OVERLAP_BYTES
        } else {
            256
        };
        let start = if include_full_overlap && self.config.streaming_enabled {
            0
        } else {
            floor_char_boundary_index(&self.pending, self.scanned_up_to.saturating_sub(overlap))
        };
        let window = self.pending.get(start..).unwrap_or("");
        let finding = if start == 0 && !self.emitted_tail.is_empty() {
            let tail_slice = if include_full_overlap {
                self.emitted_tail.as_str()
            } else {
                let tail_start = floor_char_boundary_index(
                    &self.emitted_tail,
                    self.emitted_tail.len().saturating_sub(overlap),
                );
                self.emitted_tail.get(tail_start..).unwrap_or("")
            };
            let mut combined = String::with_capacity(tail_slice.len().saturating_add(window.len()));
            combined.push_str(tail_slice);
            combined.push_str(window);
            scan_prose_for_findings(&combined)
        } else {
            scan_prose_for_findings(window)
        };
        if include_full_overlap {
            self.bytes_since_full_scan = 0;
        }
        self.scanned_up_to = self.pending.len();
        finding
    }

    /// Computes the active hold-back requirement, dynamically extending up to
    /// `MAX_DYNAMIC_SECRET_HOLDBACK_BYTES` for in-flight compact JWT/PEM blocks
    /// (`TG-AUD-028`, `AG-AUD-012`) and up to `LINK_TAIL_MAX_BYTES` for unclosed
    /// link/URI markup whose destination host has not yet been validated
    /// (`NTG-SWARM-013`, `CC-SWARM-008`).
    fn effective_hold_back_bytes(&self) -> usize {
        let mut hold = self.config.hold_back_bytes;
        if let Some(secret_start) = unclosed_secret_prefix_offset(&self.pending) {
            let needed = self.pending.len().saturating_sub(secret_start);
            hold = hold.max(needed.min(MAX_DYNAMIC_SECRET_HOLDBACK_BYTES));
        }
        if self.config.link_tracking
            && let Some(link_start) =
                unclosed_link_prefix_offset(&self.pending, self.pending_html_state)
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
///
/// Runs in strict O(tail) linear time via a single reverse scan from EOF
/// (`CCA-001` / `CCA-003`).
fn unclosed_secret_prefix_offset(pending: &str) -> Option<usize> {
    let tail_start = floor_char_boundary_index(
        pending,
        pending
            .len()
            .saturating_sub(MAX_DYNAMIC_SECRET_HOLDBACK_BYTES),
    );
    let tail = pending.get(tail_start..).unwrap_or("");
    let mut earliest: Option<usize> = None;

    // 1. In-flight compact JWT reaching the current end of `pending` (O(tail)).
    let tail_bytes = tail.as_bytes();
    let mut dots = 0usize;
    let mut suffix_start = tail_bytes.len();
    while let Some(prev_idx) = suffix_start.checked_sub(1) {
        let Some(&b) = tail_bytes.get(prev_idx) else {
            break;
        };
        if b == b'.' {
            if dots >= 2 {
                break;
            }
            dots = dots.saturating_add(1);
            suffix_start = prev_idx;
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') {
            suffix_start = prev_idx;
        } else {
            break;
        }
    }
    if let Some(jwt_suffix) = tail.get(suffix_start..) {
        for (rel, _) in jwt_suffix.match_indices("eyJ") {
            let abs = tail_start.saturating_add(suffix_start).saturating_add(rel);
            let left_ok = abs == 0
                || !pending
                    .as_bytes()
                    .get(abs.saturating_sub(1))
                    .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'));
            if left_ok {
                earliest = Some(earliest.map_or(abs, |prev| prev.min(abs)));
                break;
            }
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
/// scheme/authority is not yet finalized begins (`NTG-SWARM-013`, `CC-SWARM-008`).
fn unclosed_link_prefix_offset(pending: &str, pending_html_state: HtmlTagState) -> Option<usize> {
    let tail_start =
        floor_char_boundary_index(pending, pending.len().saturating_sub(LINK_TAIL_MAX_BYTES));
    let mut tail_html_state = pending_html_state;
    if tail_start > 0 {
        tail_html_state.advance_str(pending.get(..tail_start).unwrap_or(""));
    }
    let tail = pending.get(tail_start..).unwrap_or("");
    let mut earliest: Option<usize> = None;

    for candidate in link_candidates_with_state(tail, tail_html_state) {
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

    // Quote-aware check for an unclosed HTML open tag `<tag ...` at the end of `tail`.
    if let Some(open_tag_rel) = unclosed_html_open_tag_offset(tail, tail_html_state) {
        let abs = tail_start.saturating_add(open_tag_rel);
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
    let mut html_state = HtmlTagState::Outside;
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

/// Computes quote-aware HTML open-tag context for `text` starting from `initial`.
/// Returns `(tag_spans, attr_start_ready)` where:
/// - `tag_spans` lists `(tag_start, tag_end_exclusive)` for every HTML open tag
///   overlapping `text` (using `tag_start = 0` if already inside a tag at offset 0),
/// - `unclosed_start` is `Some(offset)` if an open tag remains unclosed at EOF.
struct HtmlTagMap {
    spans: Vec<(usize, usize)>,
    unclosed_start: Option<usize>,
}

impl HtmlTagMap {
    fn build(text: &str, initial: HtmlTagState) -> Self {
        let mut state = initial;
        let mut spans = Vec::new();
        let mut active_start: Option<usize> = if initial.is_in_tag() { Some(0) } else { None };
        let mut pending_lt_pos: Option<usize> = if initial == HtmlTagState::PendingLt {
            Some(0)
        } else {
            None
        };

        for (idx, b) in text.bytes().enumerate() {
            let prev = state;
            state.advance_byte(b);
            if !prev.is_in_tag() && state.is_in_tag() {
                active_start = Some(pending_lt_pos.unwrap_or(idx));
                pending_lt_pos = None;
            } else if prev.is_in_tag()
                && !state.is_in_tag()
                && let Some(start) = active_start.take()
            {
                spans.push((start, idx.saturating_add(1)));
            }
            if state == HtmlTagState::PendingLt {
                pending_lt_pos = Some(idx);
            } else if !state.is_in_tag() {
                pending_lt_pos = None;
            }
        }
        let unclosed_start = active_start.or(pending_lt_pos);
        if let Some(start) = active_start {
            spans.push((start, text.len()));
        }
        Self {
            spans,
            unclosed_start,
        }
    }

    fn enclosing_tag_start(&self, pos: usize) -> Option<usize> {
        // `spans` are disjoint and sorted by start offset.
        let idx = self.spans.partition_point(|&(start, _)| start <= pos);
        let &(start, end) = idx.checked_sub(1).and_then(|i| self.spans.get(i))?;
        (pos < end).then_some(start)
    }
}

fn unclosed_html_open_tag_offset(text: &str, initial: HtmlTagState) -> Option<usize> {
    HtmlTagMap::build(text, initial).unclosed_start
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

fn link_candidates_with_state<'a>(
    text: &'a str,
    initial_html_state: HtmlTagState,
) -> Vec<LinkCandidate<'a>> {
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

    let mut candidates = Vec::new();
    let html_tags = HtmlTagMap::build(text, initial_html_state);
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

    let lower = text.to_ascii_lowercase();
    for &attribute in HTML_URL_ATTRIBUTES {
        for (start, _) in lower.match_indices(attribute) {
            let Some(tag_lt) = html_tags.enclosing_tag_start(start) else {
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
            let tail = text.get(after_attr_pos..).unwrap_or("");
            let trimmed_tail = tail.trim_start();
            let ws_before_eq = tail.len().saturating_sub(trimmed_tail.len());
            let Some(after_equals) = trimmed_tail.strip_prefix('=') else {
                // Bound whitespace before '=' just like whitespace after '='.
                if trimmed_tail.is_empty() {
                    candidates.push(LinkCandidate {
                        start,
                        hold_start: if tag_lt == 0 && initial_html_state.is_in_tag() {
                            start
                        } else {
                            tag_lt
                        },
                        value: "",
                        complete: false,
                        syntax: LinkSyntax::HtmlAttr,
                    });
                }
                continue;
            };
            let attr_value = after_equals.trim_start();
            let ws_after_eq = after_equals.len().saturating_sub(attr_value.len());
            let mut value_offset = after_attr_pos
                .saturating_add(ws_before_eq)
                .saturating_add(1)
                .saturating_add(ws_after_eq);
            let (value, end) = match attr_value.chars().next() {
                Some(quote @ ('\'' | '"')) => {
                    value_offset = value_offset.saturating_add(1);
                    let quoted = attr_value.get(1..).unwrap_or("");
                    (quoted, quoted.find(quote))
                }
                _ => (
                    attr_value,
                    attr_value.find(|c: char| c.is_whitespace() || c == '>'),
                ),
            };
            let extracted = value.get(..end.unwrap_or(value.len())).unwrap_or("");
            let complete = end.is_some();
            let hold_start = if tag_lt == 0 && initial_html_state.is_in_tag() {
                start
            } else {
                tag_lt
            };
            if attribute == "srcset" {
                push_srcset_candidates(
                    &mut candidates,
                    start,
                    hold_start,
                    value_offset,
                    extracted,
                    complete,
                );
            } else if attribute == "ping" {
                // HTML `ping` carries space-separated URLs.
                let mut cursor = 0usize;
                let mut pushed = false;
                while cursor < extracted.len() {
                    let rem = extracted.get(cursor..).unwrap_or("");
                    let trimmed = rem.trim_start();
                    let ws_len = rem.len().saturating_sub(trimmed.len());
                    cursor = cursor.saturating_add(ws_len);
                    if trimmed.is_empty() {
                        break;
                    }
                    let item_len = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
                    let item = trimmed.get(..item_len).unwrap_or("");
                    let item_offset = value_offset.saturating_add(cursor);
                    cursor = cursor.saturating_add(item_len);
                    let at_end = extracted.get(cursor..).unwrap_or("").is_empty();
                    candidates.push(LinkCandidate {
                        start: item_offset,
                        hold_start: if !pushed { hold_start } else { item_offset },
                        value: item,
                        complete: !at_end || complete,
                        syntax: LinkSyntax::HtmlAttr,
                    });
                    pushed = true;
                }
                if !pushed && !complete {
                    candidates.push(LinkCandidate {
                        start,
                        hold_start,
                        value: "",
                        complete: false,
                        syntax: LinkSyntax::HtmlAttr,
                    });
                }
            } else {
                candidates.push(LinkCandidate {
                    start,
                    hold_start,
                    value: extracted,
                    complete,
                    syntax: LinkSyntax::HtmlAttr,
                });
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
        let hold_start = html_tags.enclosing_tag_start(start).map_or(start, |t| {
            if t == 0 && initial_html_state.is_in_tag() {
                start
            } else {
                t
            }
        });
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
    initial_html_state: HtmlTagState,
    allowed_hosts: &BTreeSet<String>,
    is_eof: bool,
) -> Option<StreamFindingKind> {
    let drop_before = text.len().saturating_sub(LINK_TAIL_MAX_BYTES);
    for candidate in link_candidates_with_state(text, initial_html_state) {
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
    tail_html_state: &mut HtmlTagState,
    mut chunk: &str,
    hosts: &BTreeSet<String>,
) -> Option<StreamFindingKind> {
    while !chunk.is_empty() {
        let count = floor_char_boundary_index(chunk, chunk.len().min(LINK_TAIL_MAX_BYTES));
        let (part, rest) = chunk.split_at(count);
        tail.push_str(part);
        if let Some(finding) = link_finding(tail, *tail_html_state, hosts, false) {
            return Some(finding);
        }
        trim_front_to_max_with_html_state(tail, tail_html_state, LINK_TAIL_MAX_BYTES);
        chunk = rest;
    }
    None
}

fn trim_front_to_max_with_html_state(
    buf: &mut String,
    html_state: &mut HtmlTagState,
    max_bytes: usize,
) {
    if buf.len() <= max_bytes {
        return;
    }
    let mut drop_prefix = buf.len().saturating_sub(max_bytes);
    while drop_prefix < buf.len() && !buf.is_char_boundary(drop_prefix) {
        drop_prefix = drop_prefix.saturating_add(1);
    }
    if let Some(dropped) = buf.get(..drop_prefix) {
        html_state.advance_str(dropped);
    }
    let kept = buf.split_off(drop_prefix);
    *buf = kept;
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
