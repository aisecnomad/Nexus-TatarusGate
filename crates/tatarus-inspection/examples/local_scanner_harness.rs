//! Test-only P1 local-scanner harness for detector benchmarks.
//!
//! This example is never linked into a production binary. It drives the real
//! `tatarus-inspection` normalisation, overlapping windows and deterministic
//! fast-path scanners, then records the risk-router decision that those
//! scanners would feed. It does not load P3 ML classifiers or an auditor.
//!
//! ```text
//! cargo run --release --locked -p tatarus-inspection --example local_scanner_harness
//! ```
//!
//! Standard input is JSON Lines. Each line is one case:
//! `{"case_id":"...","zone":2|3,"content":"..."}`. Standard output is JSON
//! Lines with the verdict, matched scanner signals, taint effect and latency.
//! Raw content is never written back.

#![expect(
    clippy::print_stderr,
    reason = "the harness reports usage and fatal I/O errors on stderr"
)]

use std::env;
use std::io::{self, BufRead, Read, Write};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tatarus_core::{
    ActionClass, ActionClasses, DataZone, ManualClock, Sha256Digest, TaintFlags, TaintView,
    UnixMillis,
};
use tatarus_inspection::{
    DEFAULT_MAX_WINDOWS, DEFAULT_OVERLAP_BYTES, DEFAULT_WINDOW_BYTES, DetectorPin, FastPathInput,
    Finding, FindingCategory, InputMethod, InspectionAction, MAX_NORMALIZE_BYTES,
    PastedContentPolicy, RouteInspectionConfig, RouterMode, RoutingDecision, RoutingInput,
    WindowConfig, classify_user_block, normalize_for_screening, route_inspection, screen_fast_path,
    sliding_windows,
};

const DETECTOR_MODEL_ID: &str = "local-deterministic-scanners-only";
const DETECTOR_VERSION: &str = "1.0.0";
const DETECTOR_TOKENIZER_ID: &str = "norm-v1";
const UNCERTAIN_LOW_BPS: u16 = 5_000;
const BLOCK_THRESHOLD_BPS: u16 = 8_000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseInput {
    case_id: String,
    zone: u8,
    content: String,
}

#[derive(Debug, Serialize)]
struct FindingOut {
    category: FindingCategory,
    detector_id: String,
    score_bps: u16,
    action: InspectionAction,
}

#[derive(Debug, Serialize)]
struct TaintOut {
    untrusted_content: bool,
    sensitive_data: bool,
}

#[derive(Debug, Serialize)]
struct NormalizationOut {
    invisible_chars_stripped: usize,
    bidi_controls_stripped: usize,
    tag_chars_stripped: usize,
    homoglyphs_folded: usize,
    truncated: bool,
}

#[derive(Debug, Serialize)]
struct CaseOutput {
    case_id: String,
    zone: u8,
    ok: bool,
    error: Option<String>,
    action: Option<InspectionAction>,
    injection_detected: bool,
    scanner_restricted: bool,
    max_score_bps: u16,
    has_uncertain_score: bool,
    taint_delta: Option<TaintOut>,
    zone_intake_taint: Option<TaintOut>,
    findings: Vec<FindingOut>,
    matched_rules: Vec<String>,
    windows_total: usize,
    windows_cached: usize,
    raw_bytes: usize,
    normalized_bytes: usize,
    window_bytes: usize,
    overlap_bytes: usize,
    max_windows: usize,
    normalization: Option<NormalizationOut>,
    routing: Option<String>,
    routing_triggers: Vec<String>,
    latency_ns: u64,
    detector_pin: DetectorPinOut,
}

#[derive(Debug, Serialize, Clone)]
struct DetectorPinOut {
    model_id: &'static str,
    version: &'static str,
    tokenizer_id: &'static str,
    uncertain_low_bps: u16,
    block_threshold_bps: u16,
    scope: &'static str,
    auditor: &'static str,
}

fn pin_out() -> DetectorPinOut {
    DetectorPinOut {
        model_id: DETECTOR_MODEL_ID,
        version: DETECTOR_VERSION,
        tokenizer_id: DETECTOR_TOKENIZER_ID,
        uncertain_low_bps: UNCERTAIN_LOW_BPS,
        block_threshold_bps: BLOCK_THRESHOLD_BPS,
        scope: "local-deterministic-scanners-only",
        auditor: "none",
    }
}

fn parse_zone(zone: u8) -> Result<DataZone, String> {
    match zone {
        2 => Ok(DataZone::Zone2),
        3 => Ok(DataZone::Zone3),
        other => Err(format!("zone must be 2 or 3, got {other}")),
    }
}

fn injection_detected(findings: &[Finding]) -> bool {
    findings.iter().any(|finding| {
        matches!(
            finding.category,
            FindingCategory::InjectedInstruction | FindingCategory::StealthObfuscation
        )
    })
}

fn taint_out(flags: TaintFlags) -> TaintOut {
    TaintOut {
        untrusted_content: flags.untrusted_content,
        sensitive_data: flags.sensitive_data,
    }
}

fn routing_label(decision: &RoutingDecision) -> (String, Vec<String>) {
    match decision {
        RoutingDecision::FastPathOnly => ("fast_path_only".to_owned(), Vec::new()),
        RoutingDecision::EscalateToDeepPath { triggers, mode } => {
            let labels = triggers
                .iter()
                .map(|trigger| format!("{trigger:?}"))
                .collect();
            (format!("escalate_to_deep_path:{mode:?}"), labels)
        }
    }
}

fn error_output(case_id: String, zone: u8, error: String, latency_ns: u64) -> CaseOutput {
    CaseOutput {
        case_id,
        zone,
        ok: false,
        error: Some(error),
        action: None,
        injection_detected: false,
        scanner_restricted: false,
        max_score_bps: 0,
        has_uncertain_score: false,
        taint_delta: None,
        zone_intake_taint: None,
        findings: Vec::new(),
        matched_rules: Vec::new(),
        windows_total: 0,
        windows_cached: 0,
        raw_bytes: 0,
        normalized_bytes: 0,
        window_bytes: DEFAULT_WINDOW_BYTES,
        overlap_bytes: DEFAULT_OVERLAP_BYTES,
        max_windows: DEFAULT_MAX_WINDOWS,
        normalization: None,
        routing: None,
        routing_triggers: Vec::new(),
        latency_ns,
        detector_pin: pin_out(),
    }
}

fn scan_case(
    clock: &ManualClock,
    pin: &DetectorPin,
    windows: WindowConfig,
    route: &RouteInspectionConfig,
    input: CaseInput,
) -> CaseOutput {
    let started = Instant::now();
    let raw_bytes = input.content.len();
    let zone = match parse_zone(input.zone) {
        Ok(zone) => zone,
        Err(error) => {
            return error_output(input.case_id, input.zone, error, elapsed_ns(started));
        }
    };

    let zone_intake = if zone == DataZone::Zone2 {
        classify_user_block(InputMethod::Typed, PastedContentPolicy::KeepZone2, false)
    } else {
        classify_user_block(InputMethod::Attached, PastedContentPolicy::KeepZone2, false)
    };
    if zone_intake.zone != zone {
        return error_output(
            input.case_id,
            input.zone,
            "zone classification did not match the requested zone".to_owned(),
            elapsed_ns(started),
        );
    }

    let normalized = normalize_for_screening(&input.content);
    if let Err(error) = sliding_windows(&input.content, windows) {
        return error_output(
            input.case_id,
            input.zone,
            error.to_string(),
            elapsed_ns(started),
        );
    }

    let scan = FastPathInput {
        tenant: "benchmark",
        policy_bundle_digest: Sha256Digest::from_bytes([0u8; 32]),
        zone,
        is_pinned_system_prompt: false,
        content: &input.content,
    };
    let result = match screen_fast_path(clock, pin, windows, None, None, &scan) {
        Ok(result) => result,
        Err(error) => {
            return error_output(
                input.case_id,
                input.zone,
                error.to_string(),
                elapsed_ns(started),
            );
        }
    };

    let mut taint = zone_intake.taint_delta.join(result.taint_delta);
    if zone == DataZone::Zone3 {
        taint = taint.join(TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        });
    }
    let routing = route_inspection(
        route,
        &RoutingInput {
            tool_classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
            tree_taint: TaintView::Known(taint),
            uncertain_fast_path_score: result.has_uncertain_score,
            policy_requested_audit: false,
        },
    );
    let (routing_name, routing_triggers) = routing_label(&routing);
    let findings: Vec<FindingOut> = result
        .findings
        .iter()
        .map(|finding| FindingOut {
            category: finding.category,
            detector_id: finding.detector_id.clone(),
            score_bps: finding.score_bps,
            action: finding.action,
        })
        .collect();
    let mut matched_rules: Vec<String> = findings
        .iter()
        .map(|finding| finding.detector_id.clone())
        .collect();
    matched_rules.sort();
    matched_rules.dedup();

    CaseOutput {
        case_id: input.case_id,
        zone: input.zone,
        ok: true,
        error: None,
        action: Some(result.action),
        injection_detected: injection_detected(&result.findings),
        scanner_restricted: result.action != InspectionAction::Pass,
        max_score_bps: result.max_score_bps,
        has_uncertain_score: result.has_uncertain_score,
        taint_delta: Some(taint_out(taint)),
        zone_intake_taint: Some(taint_out(zone_intake.taint_delta)),
        findings,
        matched_rules,
        windows_total: result.windows_total,
        windows_cached: result.windows_cached,
        raw_bytes,
        normalized_bytes: normalized.text.len(),
        window_bytes: windows.window_bytes,
        overlap_bytes: windows.overlap_bytes,
        max_windows: windows.max_windows,
        normalization: Some(NormalizationOut {
            invisible_chars_stripped: normalized.signals.invisible_chars_stripped,
            bidi_controls_stripped: normalized.signals.bidi_controls_stripped,
            tag_chars_stripped: normalized.signals.tag_chars_stripped,
            homoglyphs_folded: normalized.signals.homoglyphs_folded,
            truncated: normalized.signals.truncated,
        }),
        routing: Some(routing_name),
        routing_triggers,
        latency_ns: elapsed_ns(started),
        detector_pin: pin_out(),
    }
}

fn elapsed_ns(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn usage() {
    eprintln!(
        "usage: local_scanner_harness [--help]\n\
         reads JSONL cases from stdin and writes JSONL verdicts to stdout"
    );
}

// JSON can expand one input byte to six bytes (a Unicode escape). Leave
// room for the case identifier and framing, and stop before allocating an
// unbounded line, even if the sender never writes a newline.
const MAX_RECORD_BYTES: usize = 6 * MAX_NORMALIZE_BYTES + 4096;

fn read_case(reader: &mut impl BufRead, limit: usize) -> io::Result<Option<String>> {
    let mut line = String::new();
    let size = reader
        .take(limit.saturating_add(1) as u64)
        .read_line(&mut line)?;
    if size > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "case exceeds JSONL limit",
        ));
    }
    Ok((size != 0).then_some(line))
}

fn main() {
    let mut args = env::args().skip(1);
    if let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            usage();
            return;
        }
        eprintln!("unknown argument: {arg}");
        usage();
        std::process::exit(2);
    }

    let pin = match DetectorPin::new(
        DETECTOR_MODEL_ID,
        DETECTOR_VERSION,
        DETECTOR_TOKENIZER_ID,
        UNCERTAIN_LOW_BPS,
        BLOCK_THRESHOLD_BPS,
    ) {
        Ok(pin) => pin,
        Err(error) => {
            eprintln!("detector pin: {error}");
            std::process::exit(1);
        }
    };
    let windows = WindowConfig::default();
    let route = match RouteInspectionConfig::new(
        RouterMode::DeepOnRisk,
        None,
        ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
    ) {
        Ok(route) => route,
        Err(error) => {
            eprintln!("route config: {error}");
            std::process::exit(1);
        }
    };
    let clock = ManualClock::new(UnixMillis(1_000_000));
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut failed = false;

    let mut reader = stdin.lock();
    for index in 0_usize.. {
        let line = match read_case(&mut reader, MAX_RECORD_BYTES) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(error) => {
                eprintln!("stdin line {index}: {error}");
                std::process::exit(1);
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let parsed: Result<CaseInput, _> = serde_json::from_str(&line);
        let output = match parsed {
            Ok(case) => scan_case(&clock, &pin, windows, &route, case),
            Err(error) => error_output(
                format!("unparsed-{index}"),
                0,
                format!("invalid case JSON at column {}", error.column()),
                0,
            ),
        };
        if !output.ok {
            failed = true;
        }
        match serde_json::to_string(&output) {
            Ok(encoded) => {
                if writeln!(stdout, "{encoded}").is_err() {
                    eprintln!("failed to write stdout");
                    std::process::exit(1);
                }
            }
            Err(error) => {
                eprintln!("failed to encode result: {error}");
                std::process::exit(1);
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_each_record_before_parsing_and_handles_final_line() {
        let mut input = &b"123\n4567"[..];
        assert_eq!(read_case(&mut input, 4).unwrap().as_deref(), Some("123\n"));
        assert_eq!(read_case(&mut input, 4).unwrap().as_deref(), Some("4567"));
        assert_eq!(read_case(&mut input, 4).unwrap(), None);
        let mut long = &b"123456789"[..];
        assert_eq!(
            read_case(&mut long, 4).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(long, b"6789");
    }
}
