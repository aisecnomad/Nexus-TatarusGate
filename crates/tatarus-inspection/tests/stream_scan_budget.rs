//! The streamed-prose filter spends bounded detector work per byte it receives, whatever the
//! chunk framing, and keeps the hold-back guarantee exactly while it does (ledger finding
//! `CCA-003`, extending `TG-AUD-030` and `AG-AUD-012`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::wildcard_enum_match_arm
)]

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use tatarus_inspection::{
    DEFAULT_MAX_BUFFERED_RESPONSE_BYTES, STREAM_SCAN_BATCH_BYTES, STREAM_SCAN_CREDIT_INITIAL_BYTES,
    STREAM_SCAN_WORK_PER_INPUT_BYTE, StreamAction, StreamFilter, StreamFilterConfig,
    StreamFindingKind,
};

fn streaming(hold_back_bytes: usize) -> StreamFilter {
    StreamFilter::new(StreamFilterConfig {
        hold_back_bytes,
        streaming_enabled: true,
        high_impact_route: false,
        link_tracking: true,
        allowed_link_hosts: BTreeSet::new(),
        max_buffered_bytes: DEFAULT_MAX_BUFFERED_RESPONSE_BYTES,
    })
}

/// Prose that trips no detector: letters, spaces and full stops, no digits, no `eyJ`.
fn safe_prose(len: usize) -> String {
    let words = [
        "the ",
        "gateway ",
        "holds ",
        "back ",
        "prose ",
        "until ",
        "scanned. ",
    ];
    let mut out = String::with_capacity(len.saturating_add(16));
    let mut i = 0usize;
    while out.len() < len {
        out.push_str(words[i % words.len()]);
        i = i.saturating_add(1);
    }
    out.truncate(len);
    out
}

/// Feeds `text` one byte at a time and returns what came out, the terminal action if any, and
/// the detector work spent.
fn drive_one_byte_at_a_time(
    filter: &mut StreamFilter,
    text: &str,
) -> (String, Option<StreamAction>) {
    let mut out = String::new();
    for ch in text.chars() {
        let mut buf = [0u8; 4];
        let piece = ch.encode_utf8(&mut buf);
        match filter.push_chunk(piece) {
            StreamAction::Emit(s) => out.push_str(&s),
            terminal => return (out, Some(terminal)),
        }
    }
    (out, None)
}

/// The most work a stream of `input` bytes may have spent: the allowance, the earnings, the
/// batch backstop and one final scan of what the hold-back and overlap can hold.
fn work_bound(input: usize) -> u64 {
    let allowance = u64::try_from(STREAM_SCAN_CREDIT_INITIAL_BYTES).unwrap();
    let earned = u64::try_from(input.saturating_mul(STREAM_SCAN_WORK_PER_INPUT_BYTE)).unwrap();
    let backstop = u64::try_from(input.saturating_mul(8)).unwrap();
    allowance + earned + backstop + 64 * 1024
}

/// The finding's regression: 64 KiB framed as one-byte deltas. On `main` every push scans the
/// hold-back plus up to 8 KiB of released text, about half a gigabyte of detector input for
/// this stream; now the work is bounded per byte, every byte still comes out in order, and
/// the stream ends in bounded time.
#[test]
fn one_byte_deltas_cost_bounded_work_and_release_everything() {
    let text = safe_prose(64 * 1024);
    let mut filter = streaming(512);
    let started = Instant::now();
    let (mut out, terminal) = drive_one_byte_at_a_time(&mut filter, &text);
    assert!(
        terminal.is_none(),
        "clean prose must not terminate the stream"
    );
    match filter.finish() {
        StreamAction::Emit(rest) => out.push_str(&rest),
        other => panic!("clean prose must finish with an Emit, got {other:?}"),
    }
    let elapsed = started.elapsed();
    assert_eq!(out, text, "every byte leaves the filter, in order");
    assert!(
        filter.scan_work_bytes() <= work_bound(text.len()),
        "work {} exceeds the bound {}",
        filter.scan_work_bytes(),
        work_bound(text.len())
    );
    // The deterministic bound above is the test; the clock is a sanity check with room for a
    // slow debug build.
    assert!(
        elapsed < Duration::from_secs(10),
        "64 KiB of one-byte deltas took {elapsed:?}"
    );
}

/// Work grows linearly with input: the marginal cost of the second 64 KiB is within the
/// per-byte earnings and the backstop, and no larger than the first 32 KiB cost per byte.
#[test]
fn work_scales_linearly_between_32_64_and_128_kib() {
    let work_for = |len: usize| -> u64 {
        let text = safe_prose(len);
        let mut filter = streaming(512);
        let (_, terminal) = drive_one_byte_at_a_time(&mut filter, &text);
        assert!(terminal.is_none());
        let _ = filter.finish();
        filter.scan_work_bytes()
    };
    let w32 = work_for(32 * 1024);
    let w64 = work_for(64 * 1024);
    let w128 = work_for(128 * 1024);
    let per_byte_cap = u64::try_from(STREAM_SCAN_WORK_PER_INPUT_BYTE + 8).unwrap();
    assert!(w64 >= w32 && w128 >= w64, "work is monotone in input");
    let second_half = w128 - w64;
    let first_half = w64 - w32;
    assert!(
        second_half <= per_byte_cap * 64 * 1024,
        "marginal work {second_half} for 64 KiB exceeds {per_byte_cap} per byte"
    );
    // Steady state: doubling the input doubles the marginal work, within a factor of two
    // either way of the smaller step.
    assert!(
        second_half <= first_half * 4 && first_half <= second_half * 2,
        "marginal work is not linear: 32->64 KiB {first_half}, 64->128 KiB {second_half}"
    );
}

/// Once the credit is spent the filter scans less often, never less: a secret completed by a
/// one-byte delta is still caught before a byte of it leaves, and an in-flight JWT is still
/// held back whole.
#[test]
fn the_hold_back_guarantee_survives_an_exhausted_budget() {
    // A long run of one-byte deltas spends the allowance many times over.
    let filler = safe_prose(256 * 1024);

    let mut filter = streaming(512);
    let (_, terminal) = drive_one_byte_at_a_time(&mut filter, &filler);
    assert!(terminal.is_none());
    assert!(
        filter.scan_work_bytes() > u64::try_from(STREAM_SCAN_CREDIT_INITIAL_BYTES).unwrap(),
        "the filler must exhaust the initial credit for this test to mean anything"
    );
    let secret = "Here is the key: AKIAIOSFODNN7EXAMPLE end of message.";
    let (emitted, terminal) = drive_one_byte_at_a_time(&mut filter, secret);
    let terminal = terminal.unwrap_or_else(|| filter.finish());
    assert!(
        matches!(
            terminal,
            StreamAction::WithholdAndNotice {
                finding: StreamFindingKind::Secret { .. },
                ..
            }
        ),
        "the secret must be withheld, got {terminal:?}"
    );
    assert!(
        !emitted.contains("AKIA"),
        "no byte of the secret may leave before it is withheld, got {emitted:?}"
    );

    let mut filter = streaming(512);
    let (_, terminal) = drive_one_byte_at_a_time(&mut filter, &filler);
    assert!(terminal.is_none());
    let jwt = format!(
        "Safe intro. eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.{}.{} trailing text that goes on.",
        "a".repeat(650),
        "b".repeat(550)
    );
    let (emitted, terminal) = drive_one_byte_at_a_time(&mut filter, &jwt);
    let terminal = terminal.unwrap_or_else(|| filter.finish());
    assert!(
        matches!(
            terminal,
            StreamAction::WithholdAndNotice {
                finding: StreamFindingKind::Secret { .. },
                ..
            }
        ),
        "the JWT must be withheld, got {terminal:?}"
    );
    assert!(
        !emitted.contains("eyJ"),
        "no byte of the JWT may leave before it is withheld, got {emitted:?}"
    );
}

/// A backend that keeps a `eyJ` marker inside the released tail at all times keeps the long
/// overlap in every window; the credit bounds the work all the same.
#[test]
fn a_marker_kept_in_the_overlap_does_not_lift_the_bound() {
    let mut text = String::new();
    while text.len() < 128 * 1024 {
        text.push_str(&safe_prose(4_000));
        // `eyJ` followed by a space is never a JWT, but it is a long-secret marker.
        text.push_str(" eyJ ");
    }
    let mut filter = streaming(512);
    let (mut out, terminal) = drive_one_byte_at_a_time(&mut filter, &text);
    assert!(terminal.is_none(), "the marker alone is not a finding");
    match filter.finish() {
        StreamAction::Emit(rest) => out.push_str(&rest),
        other => panic!("expected Emit, got {other:?}"),
    }
    assert_eq!(out, text);
    assert!(filter.scan_work_bytes() <= work_bound(text.len()));
}

/// With credit in hand, every push scans, so a short response behaves as before: the secret
/// is caught by the push that completes it, inside the hold-back, not at `finish`.
#[test]
fn a_fresh_stream_still_catches_a_secret_on_the_push_that_completes_it() {
    let mut filter = streaming(512);
    let payload = "Here is the key: AKIAIOSFODNN7EXAMPLE end";
    let mut work_before = 0u64;
    let mut pushes = 0usize;
    let mut caught_in_loop = false;
    for ch in payload.chars() {
        let mut buf = [0u8; 4];
        match filter.push_chunk(ch.encode_utf8(&mut buf)) {
            StreamAction::Emit(s) => assert!(s.is_empty(), "inside the hold-back nothing leaves"),
            StreamAction::WithholdAndNotice {
                finding: StreamFindingKind::Secret { .. },
                ..
            } => {
                caught_in_loop = true;
                break;
            }
            other => panic!("unexpected action {other:?}"),
        }
        pushes = pushes.saturating_add(1);
        assert!(
            filter.scan_work_bytes() > work_before,
            "push {pushes} did not scan although credit was available"
        );
        work_before = filter.scan_work_bytes();
    }
    assert!(
        caught_in_loop,
        "the secret must be caught by a push, not deferred to finish"
    );
}

/// A chunk at least `STREAM_SCAN_BATCH_BYTES` long is scanned whatever the credit, so even a
/// hold-back misconfigured far above the allowance never leaves a chunk unscanned until
/// `finish`.
#[test]
fn a_large_chunk_is_scanned_even_when_the_credit_cannot_cover_it() {
    let huge_hold_back = 2 * STREAM_SCAN_CREDIT_INITIAL_BYTES;
    let mut filter = streaming(huge_hold_back);
    let chunk = safe_prose(STREAM_SCAN_CREDIT_INITIAL_BYTES + STREAM_SCAN_BATCH_BYTES);
    assert_eq!(filter.push_chunk(&chunk), StreamAction::Emit(String::new()));
    assert_eq!(
        filter.scan_work_bytes(),
        u64::try_from(chunk.len()).unwrap(),
        "the whole chunk was handed to the detectors on arrival"
    );
    // A further one-byte delta is not scanned: the credit is spent and the batch is far off.
    assert_eq!(filter.push_chunk("x"), StreamAction::Emit(String::new()));
    assert_eq!(
        filter.scan_work_bytes(),
        u64::try_from(chunk.len()).unwrap()
    );
    match filter.finish() {
        StreamAction::Emit(rest) => assert_eq!(rest.len(), chunk.len() + 1),
        other => panic!("expected Emit, got {other:?}"),
    }
}
