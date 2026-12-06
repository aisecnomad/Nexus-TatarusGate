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
    /// Markdown or HTML link pointing to a host outside the route's allowlist
    /// (`INS-240`).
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
    /// Whether cross-chunk Markdown/HTML link tracking is enabled (default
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

/// Stateful filter for streamed model prose (`INS-237..248`).
#[derive(Debug)]
pub struct StreamFilter {
    config: StreamFilterConfig,
    pending: String,
    link_tail: String,
    terminated: Option<StreamFindingKind>,
}

impl StreamFilter {
    /// Creates a new stream filter with `config`.
    #[must_use]
    pub fn new(config: StreamFilterConfig) -> Self {
        Self {
            config,
            pending: String::new(),
            link_tail: String::new(),
            terminated: None,
        }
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

        if self.config.link_tracking
            && let Some(finding) =
                check_link_chunk(&mut self.link_tail, chunk, &self.config.allowed_link_hosts)
        {
            self.pending.clear();
            self.terminated = Some(finding.clone());
            return self.terminal_action(finding);
        }

        if let Some(finding) = scan_prose_for_findings(&self.pending) {
            self.pending.clear();
            self.terminated = Some(finding.clone());
            return self.terminal_action(finding);
        }

        if !self.config.streaming_enabled {
            return StreamAction::Emit(String::new());
        }

        if self.pending.len() <= self.config.hold_back_bytes {
            return StreamAction::Emit(String::new());
        }

        let desired_emit = self
            .pending
            .len()
            .saturating_sub(self.config.hold_back_bytes);
        let split_at = floor_char_boundary_index(&self.pending, desired_emit);
        let remainder = self.pending.split_off(split_at);
        let emitted = std::mem::replace(&mut self.pending, remainder);
        StreamAction::Emit(emitted)
    }

    /// Completes the stream, scanning any remaining held-back bytes before
    /// releasing them.
    pub fn finish(&mut self) -> StreamAction {
        if let Some(ref existing) = self.terminated {
            return self.terminal_action(existing.clone());
        }
        if self.config.link_tracking
            && let Some(finding) =
                link_finding(&self.link_tail, &self.config.allowed_link_hosts, true)
        {
            self.pending.clear();
            self.terminated = Some(finding.clone());
            return self.terminal_action(finding);
        }
        if let Some(finding) = scan_prose_for_findings(&self.pending) {
            self.pending.clear();
            self.terminated = Some(finding.clone());
            return self.terminal_action(finding);
        }
        let final_bytes = std::mem::take(&mut self.pending);
        StreamAction::Emit(final_bytes)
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
    check_link_chunk(&mut tail, content, hosts).or_else(|| link_finding(&tail, hosts, true))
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

/// A destination and the offset of the markup that introduced it. An unfinished
/// destination still matters when it is empty (e.g. whitespace after an opener).
struct LinkCandidate<'a> {
    start: usize,
    value: &'a str,
    complete: bool,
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

fn link_candidates(text: &str) -> Vec<LinkCandidate<'_>> {
    let mut candidates = Vec::new();
    for marker in ["](", "]:"] {
        for (start, _) in text.match_indices(marker) {
            // The reference's destination may start on the following line.
            let tail = text.get(start.saturating_add(marker.len())..).unwrap_or("");
            let (value, complete) = markdown_destination(tail);
            candidates.push(LinkCandidate {
                start,
                value,
                complete,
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
                value,
                complete: end.is_some(),
            });
        }
    }

    let lower = text.to_ascii_lowercase();
    for attribute in ["href", "src"] {
        for (start, _) in lower.match_indices(attribute) {
            if text
                .get(..start)
                .and_then(|prefix| prefix.chars().next_back())
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
            {
                continue;
            }
            let tail = text
                .get(start.saturating_add(attribute.len())..)
                .unwrap_or("");
            let Some(after_equals) = tail.trim_start().strip_prefix('=') else {
                // Bound whitespace before '=' just like whitespace after '='.
                if tail.trim_start().is_empty() {
                    candidates.push(LinkCandidate {
                        start,
                        value: "",
                        complete: false,
                    });
                }
                continue;
            };
            let attr_value = after_equals.trim_start();
            let (value, end) = match attr_value.chars().next() {
                Some(quote @ ('\'' | '"')) => {
                    let quoted = attr_value.get(1..).unwrap_or("");
                    (quoted, quoted.find(quote))
                }
                _ => (
                    attr_value,
                    attr_value.find(|c: char| c.is_whitespace() || c == '>'),
                ),
            };
            candidates.push(LinkCandidate {
                start,
                value: value.get(..end.unwrap_or(value.len())).unwrap_or(""),
                complete: end.is_some(),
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

// An unfinished numeric reference can gain another digit in the next chunk.
// Only use characters whose interpretation is already stable to accept a host.
fn stable_url_prefix(raw: &str) -> &str {
    if let Some((prefix, after_amp)) = raw.rsplit_once('&')
        && (after_amp.is_empty()
            || after_amp.starts_with('#')
            || after_amp.starts_with(|c: char| c.is_ascii_alphabetic()))
        && !after_amp.contains([';', '/', '?'])
    {
        return prefix;
    }
    raw
}

fn partial_ready_for_check(url: &str) -> bool {
    if let Some(authority) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .or_else(|| url.strip_prefix("//"))
    {
        return authority.contains(['/', '?', '#']);
    }
    matches!(url_scheme(url), Some("javascript" | "vbscript" | "data"))
}

fn link_finding(
    text: &str,
    allowed_hosts: &BTreeSet<String>,
    is_eof: bool,
) -> Option<StreamFindingKind> {
    let drop_before = text.len().saturating_sub(LINK_TAIL_MAX_BYTES);
    for candidate in link_candidates(text) {
        let value = if candidate.complete || is_eof {
            candidate.value
        } else {
            stable_url_prefix(candidate.value)
        };
        let url = link_spelling(value);
        let refused = if candidate.complete || is_eof || partial_ready_for_check(&url) {
            classify_disallowed_url(&url, allowed_hosts)
        } else if candidate.start < drop_before {
            // Dropping the opener would lose the ability to inspect subsequent chunks.
            Some("oversized_unclosed_link".to_owned())
        } else {
            None
        };
        if let Some(host_or_scheme) = refused {
            return Some(StreamFindingKind::DisallowedLink { host_or_scheme });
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
    mut chunk: &str,
    hosts: &BTreeSet<String>,
) -> Option<StreamFindingKind> {
    while !chunk.is_empty() {
        let count = floor_char_boundary_index(chunk, chunk.len().min(LINK_TAIL_MAX_BYTES));
        let (part, rest) = chunk.split_at(count);
        tail.push_str(part);
        if let Some(finding) = link_finding(tail, hosts, false) {
            return Some(finding);
        }
        trim_front_to_max(tail, LINK_TAIL_MAX_BYTES);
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

/// Errors returned by [`ToolCallDeltaBuffer`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ToolDeltaError {
    /// Buffered tool-call deltas exceeded the configured byte cap.
    #[error("streamed tool-call delta buffer exceeded limit of {max_bytes} bytes")]
    TooLarge {
        /// Configured byte cap.
        max_bytes: usize,
    },
    /// Completed tool-call payload is not valid JSON.
    #[error("completed tool-call payload is not valid JSON")]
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

    /// Finalises the buffered tool call, verifying that it parses as complete
    /// JSON before returning the whole payload (`INS-241`).
    ///
    /// # Errors
    /// Returns [`ToolDeltaError::InvalidJson`] if the accumulated deltas do
    /// not form a valid JSON value.
    pub fn complete(self) -> Result<String, ToolDeltaError> {
        let _: serde_json::Value =
            serde_json::from_str(&self.buffer).map_err(|_| ToolDeltaError::InvalidJson)?;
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
