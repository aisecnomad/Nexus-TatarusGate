#![no_main]
//! Content-inspection fast path, stealth-Unicode normalisation, spotlighting
//! marker stripping, streaming link/secret filtering, and auditor response
//! parsing (`tatarus-inspection`).
//!
//! Verifies that arbitrary untrusted text (including adversarial Unicode,
//! stealth tags, bidi overrides, nested spotlighting markers, and streamed
//! chunks) never panics or hangs and that `strip_marker_shapes` reaches a
//! fixed point in a single call.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tatarus_core::{DataZone, ManualClock, Sha256Digest, UnixMillis};
use tatarus_inspection::{
    normalize_for_screening, normalize_identifier, normalize_path, normalize_url, screen_fast_path,
    sliding_windows, strip_marker_shapes, AuditorResponse, DetectorPin, FastPathInput,
    StreamFilter, StreamFilterConfig, ToolCallDeltaBuffer, WindowConfig,
};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

fn detector_pin() -> &'static DetectorPin {
    static PIN: OnceLock<DetectorPin> = OnceLock::new();
    PIN.get_or_init(|| {
        DetectorPin::new("local-fuzz-pack", "1.0.0", "utf8-nfkc-v1", 5_000, 8_500)
            .unwrap_or_else(|e| panic!("DetectorPin::new failed: {e}"))
    })
}

fuzz_target!(|data: &[u8]| {
    let owned;
    let text = match std::str::from_utf8(data) {
        Ok(s) => s,
        Err(_) => {
            owned = String::from_utf8_lossy(data).into_owned();
            owned.as_str()
        }
    };

    let _ = normalize_for_screening(text);
    let _ = normalize_identifier(text);
    let _ = normalize_url(text);
    let _ = normalize_path(text);
    let _ = sliding_windows(text, WindowConfig::default());

    let (stripped, _) = strip_marker_shapes(text);
    let (restripped, second_removals) = strip_marker_shapes(&stripped);
    assert_eq!(
        stripped, restripped,
        "strip_marker_shapes must reach a fixed point"
    );
    assert_eq!(
        second_removals, 0,
        "strip_marker_shapes second pass must remove zero markers"
    );

    let clock = ManualClock::new(NOW);
    for zone in [DataZone::Zone3, DataZone::Zone2] {
        let input = FastPathInput {
            tenant: "fuzz-tenant",
            policy_bundle_digest: Sha256Digest::from_bytes([0x11; 32]),
            zone,
            is_pinned_system_prompt: false,
            content: text,
        };
        let _ = screen_fast_path(
            &clock,
            detector_pin(),
            WindowConfig::default(),
            None,
            None,
            &input,
        );
    }

    // Exercise streaming hold-back and cross-chunk link/secret tracking across arbitrary splits.
    let mut filter = StreamFilter::new(StreamFilterConfig::default());
    let mut cursor = 0usize;
    let mut step = 13usize;
    while cursor < text.len() {
        let mut next = cursor.saturating_add(step).min(text.len());
        while next < text.len() && !text.is_char_boundary(next) {
            next = next.saturating_add(1);
        }
        if let Some(chunk) = text.get(cursor..next) {
            let _ = filter.push_chunk(chunk);
        }
        cursor = next;
        step = step.saturating_add(19).min(1024);
    }
    let _ = filter.finish();

    let mut delta_buf = ToolCallDeltaBuffer::new(65_536);
    if delta_buf.push_delta(text).is_ok() {
        let _ = delta_buf.complete();
    }

    let _ = AuditorResponse::parse_fail_closed(text);
});
