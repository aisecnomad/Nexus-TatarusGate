#![no_main]
//! Streamed-output inspection (tatarus-inspection `streaming` and
//! `normalize`), through the public API: the hold-back `StreamFilter` with
//! its cross-chunk Markdown, HTML and CSS link tracker, the whole-result
//! scan, URL normalisation and tool-call delta buffering.
//!
//! The text is split into chunks at fuzzed sizes (on character boundaries)
//! and streamed under a fuzzed route configuration. The filter must keep
//! its promises:
//!
//! * nothing is lost or invented: what it emits is always a prefix of what
//!   it was given, and all of it once the stream finishes without a finding;
//! * with streaming on, the configured hold-back is never released before
//!   the stream ends; with streaming off, nothing is released before
//!   `finish`, and a stream over the buffer limit is refused;
//! * a finding ends the stream for good: every later push and `finish`
//!   repeats the same action, a high-impact route voids the partial output
//!   and an ordinary one ends with the policy notice, and the taint raised
//!   matches the finding;
//! * chunking does not hide anything: a finding of the whole-result scan
//!   ends a stream sent as one chunk at any length; and when the text is no
//!   longer than the link tracker's look-back (2 KiB), it ends the stream
//!   however it is chunked, and one chunk finds something exactly when the
//!   whole-result scan does.
//!
//! `normalize_url` must be idempotent, never return userinfo or an
//! upper-case scheme or host, and find the same host as `http::Uri` (the
//! `http` crate, already a dependency) whenever both accept the text.
//! `ToolCallDeltaBuffer` must refuse exactly the deltas that pass its limit,
//! and release exactly the concatenation, only when the strict JSON parser
//! accepts it. That check calls the same parser with the same limits as the
//! buffer does, so it finds buffering faults, not parser faults.

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use tatarus_canon::{parse, Limits};
use tatarus_inspection::{
    normalize_url, scan_whole_tool_result, StreamAction, StreamFilter, StreamFilterConfig,
    StreamFindingKind, ToolCallDeltaBuffer, ToolDeltaError, DEFAULT_POLICY_NOTICE,
};

/// The link tracker's look-back, within which chunking must not matter.
const LOOKBACK: usize = 2048;

/// Openings that steer the text towards the link and secret detectors.
const OPENINGS: [&str; 12] = [
    "",
    "see [the guide](https://",
    "![chart](http://",
    "<a href=\"https://",
    "<img src='//",
    "[ref]: <https://",
    "<style>body{background:url(",
    "@import \"https://",
    "token: eyJhbGciOiJIUzI1NiJ9.",
    "-----BEGIN PRIVATE KEY-----\n",
    "AKIA",
    "card 4111 1111 1111 1111 ",
];

const HOLD_BACKS: [usize; 4] = [0, 1, 64, 512];
const BUFFER_LIMITS: [usize; 4] = [16, 256, 4096, 4 * 1024 * 1024];

/// Splits `text` into chunks of 1 to 64 bytes, moved forward to character
/// boundaries, from a xorshift sequence seeded by `seed`.
fn chunks(text: &str, seed: u8) -> Vec<&str> {
    let mut state = u32::from(seed) | 0x100;
    let mut out = Vec::new();
    let mut start = 0;
    while start < text.len() {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let mut end = (start + 1 + (state % 64) as usize).min(text.len());
        while !text.is_char_boundary(end) {
            end += 1;
        }
        out.push(&text[start..end]);
        start = end;
    }
    out
}

struct Run {
    emitted: String,
    terminal: Option<StreamAction>,
    over_limit: bool,
}

/// Streams `pieces` through a new filter and checks every action.
fn stream(config: &StreamFilterConfig, pieces: &[&str]) -> Run {
    let mut filter = StreamFilter::new(config.clone());
    let mut run = Run {
        emitted: String::new(),
        terminal: None,
        over_limit: false,
    };
    let mut pushed = String::new();
    for piece in pieces {
        let action = filter.push_chunk(piece);
        if !matches!(action, StreamAction::BufferLimitExceeded) {
            pushed.push_str(piece);
        }
        observe(config, &mut run, action, &pushed);
        if run.over_limit {
            break;
        }
        assert!(
            pushed.starts_with(&run.emitted),
            "emitted bytes that were not pushed"
        );
        if config.streaming_enabled && !run.emitted.is_empty() {
            assert!(
                run.emitted.len() + config.hold_back_bytes <= pushed.len(),
                "the hold-back window was released before the end"
            );
        }
    }
    let finish = filter.finish();
    let terminal_before = run.terminal.clone();
    match finish {
        StreamAction::Emit(rest) => {
            assert!(terminal_before.is_none(), "finish emitted after a finding");
            run.emitted.push_str(&rest);
            if !run.over_limit {
                assert_eq!(
                    run.emitted, pushed,
                    "a clean stream did not emit all its text"
                );
            }
        }
        StreamAction::BufferLimitExceeded => panic!("finish reported the buffer limit"),
        terminal => observe(config, &mut run, terminal, &pushed),
    }
    assert!(pushed.starts_with(&run.emitted));
    // A finished stream stays finished in the same way.
    if let Some(terminal) = &run.terminal {
        assert_eq!(filter.push_chunk("more text"), *terminal);
        assert_eq!(filter.finish(), *terminal);
    }
    run
}

fn observe(config: &StreamFilterConfig, run: &mut Run, action: StreamAction, pushed: &str) {
    match action {
        StreamAction::Emit(text) => {
            assert!(run.terminal.is_none(), "emitted after a finding");
            if !config.streaming_enabled {
                assert!(
                    text.is_empty(),
                    "a buffered route released text before finish"
                );
            }
            run.emitted.push_str(&text);
        }
        StreamAction::BufferLimitExceeded => {
            assert!(
                !config.streaming_enabled,
                "a streaming route reported the buffer limit"
            );
            assert!(pushed.len() <= config.max_buffered_bytes);
            run.over_limit = true;
        }
        terminal => {
            if let Some(previous) = &run.terminal {
                assert_eq!(*previous, terminal, "a finished stream changed its verdict");
                return;
            }
            let (finding, taint) = match &terminal {
                StreamAction::BlockAndReset {
                    void_partial_output,
                    finding,
                    taint_delta,
                } => {
                    assert!(config.high_impact_route && *void_partial_output);
                    (finding, taint_delta)
                }
                StreamAction::WithholdAndNotice {
                    notice,
                    finding,
                    taint_delta,
                } => {
                    assert!(!config.high_impact_route);
                    assert_eq!(*notice, DEFAULT_POLICY_NOTICE);
                    (finding, taint_delta)
                }
                _ => unreachable!("handled above"),
            };
            // The taint follows the finding: a link marks the content as
            // untrusted, a secret or personal data marks it as sensitive. The
            // reported link name may be a scheme rather than a host (`a.b:x`
            // has the scheme `a.b`), so it is not compared with the allowlist.
            match finding {
                StreamFindingKind::DisallowedLink { .. } => {
                    assert!(
                        config.link_tracking,
                        "a link finding with link tracking off"
                    );
                    assert!(
                        taint.untrusted_content,
                        "a link finding without untrusted taint"
                    );
                }
                StreamFindingKind::Secret { .. } | StreamFindingKind::PersonalData { .. } => {
                    assert!(
                        taint.sensitive_data,
                        "a data finding without sensitive taint"
                    );
                }
            }
            run.terminal = Some(terminal);
        }
    }
}

fn filter_mode(data: &[u8]) {
    let [flags, seed, opening, limit, text @ ..] = data else {
        return;
    };
    let mut hosts = BTreeSet::new();
    if flags & 0x08 != 0 {
        hosts.insert("docs.example".to_owned());
    }
    if flags & 0x10 != 0 {
        hosts.insert("cdn.example.com".to_owned());
    }
    let config = StreamFilterConfig {
        hold_back_bytes: HOLD_BACKS[usize::from(flags >> 5) % HOLD_BACKS.len()],
        streaming_enabled: flags & 0x01 == 0,
        high_impact_route: flags & 0x02 != 0,
        link_tracking: flags & 0x04 == 0,
        allowed_link_hosts: hosts.clone(),
        max_buffered_bytes: BUFFER_LIMITS[usize::from(*limit) % BUFFER_LIMITS.len()],
    };
    let mut content = OPENINGS[usize::from(*opening) % OPENINGS.len()].to_owned();
    content.push_str(&String::from_utf8_lossy(text));

    let chunked = stream(&config, &chunks(&content, *seed));
    let whole = stream(&config, &[content.as_str()]);
    if chunked.over_limit || whole.over_limit {
        return;
    }
    let scan = scan_whole_tool_result(&content, config.link_tracking.then_some(&hosts));
    // Sent as one chunk, the stream runs the same link pass as the whole-result
    // scan and its prose detectors over the whole text, plus a final look at
    // the tail, which may only add findings on long text.
    if scan.is_some() {
        assert!(
            whole.terminal.is_some(),
            "one chunk let through what the whole-result scan finds: {scan:?}"
        );
    }
    if content.len() <= LOOKBACK {
        assert_eq!(
            whole.terminal.is_some(),
            scan.is_some(),
            "one chunk and the whole-result scan disagree: {:?} vs {scan:?}",
            whole.terminal
        );
        if scan.is_some() {
            assert!(
                chunked.terminal.is_some(),
                "chunking let through what the whole-result scan finds: {scan:?}"
            );
        }
    }
}

/// The host of a URL `normalize_url` returned: its authority without the port.
fn normalized_host(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    Some(if authority.starts_with('[') {
        authority
            .find(']')
            .map_or(authority, |end| &authority[..=end])
    } else {
        authority.split(':').next().unwrap_or(authority)
    })
}

/// The host `http::Uri` reads in `raw` when that is an absolute http(s) URI,
/// lower-cased and without trailing dots as `normalize_url` gives it. An
/// authority with percent-escapes is left out: `normalize_url` decodes them
/// and `http` keeps them.
fn http_crate_host(raw: &str) -> Option<String> {
    let uri: http::Uri = raw.parse().ok()?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return None;
    }
    let authority = uri.authority()?;
    if authority.as_str().contains('%') {
        return None;
    }
    Some(authority.host().trim_end_matches('.').to_ascii_lowercase())
}

fn url_mode(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let Ok(url) = normalize_url(&text) else {
        return;
    };
    // Differential: `http::Uri`, the URI type of the HTTP stack, must find the
    // host the normaliser finds whenever both accept the text; otherwise an
    // allowlist checked against one could be passed through the other.
    if let (Some(ours), Some(theirs)) = (normalized_host(&url), http_crate_host(&text)) {
        assert_eq!(
            ours, theirs,
            "normalize_url and http::Uri read different hosts in {text:?}"
        );
    }
    assert_eq!(
        normalize_url(&url).as_deref(),
        Ok(url.as_str()),
        "normalize_url is not idempotent"
    );
    assert!(
        !url.chars().any(char::is_control),
        "a control character survived"
    );
    if let Some((scheme, rest)) = url.split_once("://") {
        assert!(!scheme.chars().any(|c| c.is_ascii_uppercase()));
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        assert!(!authority.contains('@'), "userinfo survived normalisation");
        assert!(!authority.chars().any(|c| c.is_ascii_uppercase()));
    }
}

fn delta_mode(data: &[u8]) {
    let [limit_hi, limit_lo, seed, text @ ..] = data else {
        return;
    };
    let max_bytes = usize::from(u16::from_be_bytes([*limit_hi, *limit_lo]));
    let text = String::from_utf8_lossy(text);
    let mut buffer = ToolCallDeltaBuffer::new(max_bytes);
    let mut accepted = String::new();
    for piece in chunks(&text, *seed) {
        match buffer.push_delta(piece) {
            Ok(()) => {
                accepted.push_str(piece);
                assert!(accepted.len() <= max_bytes);
            }
            Err(ToolDeltaError::TooLarge {
                max_bytes: reported,
            }) => {
                assert_eq!(reported, max_bytes);
                assert!(accepted.len() + piece.len() > max_bytes);
                return;
            }
            Err(other) => panic!("push_delta failed: {other:?}"),
        }
    }
    // This is the parse `ToolCallDeltaBuffer::complete` itself runs
    // (tatarus-inspection streaming.rs): `tatarus_canon::parse` with the
    // buffer's byte limit and the default limits otherwise. So the check
    // catches a buffer that loses, repeats or reorders a delta, or releases
    // the wrong text; it cannot catch a parse or limit that is wrong in both
    // places. The parser has its own target, fuzz_canon_parse.
    let strict = parse(
        accepted.as_bytes(),
        &Limits {
            max_bytes,
            ..Limits::DEFAULT
        },
    );
    match buffer.complete() {
        Ok(call) => {
            assert_eq!(call, accepted, "the released call is not what was streamed");
            assert!(strict.is_ok());
        }
        Err(ToolDeltaError::InvalidJson) => assert!(strict.is_err()),
        Err(other) => panic!("complete failed: {other:?}"),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 | 1 => filter_mode(rest),
        2 => url_mode(rest),
        _ => delta_mode(rest),
    }
});
