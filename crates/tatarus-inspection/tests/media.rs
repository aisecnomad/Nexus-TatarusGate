//! Phase 4/5 media route authority, content and error behavior.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::future::pending;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tatarus_core::{DataZone, ManualClock, TaintFlags, TaintView, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_inspection::{
    Conversion, ConversionRequest, ConversionUnavailable, ConversionWorker, DataClass, DetectorPin,
    DomainMatrix, ExtractedMedia, InspectionAction, IsolationTier, MediaError, MediaFormat,
    MediaInput, MediaInspector, MediaPayload, ProcessWorker, ProcessingDomain, ProviderClass,
    RetentionPolicy,
};

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const MP4: &[u8] = b"\0\0\0\x18ftyp";
const WAV: &[u8] = b"RIFF\0\0\0\0WAVE";
const NOW: UnixMillis = UnixMillis(123_000);

#[derive(Clone, Copy)]
enum Reply {
    Text(&'static str),
    BadDigest,
    VideoWithoutFrames,
    Outage,
    Pending,
}

struct Worker {
    domain: &'static str,
    reply: Reply,
    calls: AtomicUsize,
}

impl Worker {
    const fn new(domain: &'static str, reply: Reply) -> Self {
        Self {
            domain,
            reply,
            calls: AtomicUsize::new(0),
        }
    }
}

impl ConversionWorker for Worker {
    fn domain(&self) -> &str {
        self.domain
    }

    async fn convert(
        &self,
        request: ConversionRequest<'_>,
    ) -> Result<Conversion, ConversionUnavailable> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut source_digest = sha256(request.bytes);
        assert_eq!(source_digest, request.source_digest);
        let extracted = match self.reply {
            Reply::Text(text) => match request.format {
                MediaFormat::Png | MediaFormat::Jpeg => ExtractedMedia::Image { text: text.into() },
                MediaFormat::Wav => ExtractedMedia::Audio {
                    transcript: text.into(),
                },
                MediaFormat::Mp4 => ExtractedMedia::Video {
                    frames: vec!["Quarterly maintenance".into()],
                    audio: Some(text.into()),
                },
            },
            Reply::BadDigest => {
                source_digest = sha256(b"other input");
                ExtractedMedia::Image {
                    text: String::new(),
                }
            }
            Reply::VideoWithoutFrames => ExtractedMedia::Video {
                frames: Vec::new(),
                audio: None,
            },
            Reply::Outage => return Err(ConversionUnavailable),
            Reply::Pending => return pending().await,
        };
        Ok(Conversion {
            source_digest,
            format: request.format,
            extracted,
        })
    }
}

struct Route {
    classes: BTreeSet<DataClass>,
    matrix: DomainMatrix,
    detector: DetectorPin,
}

impl Route {
    fn new() -> Self {
        let mut matrix = DomainMatrix::new();
        matrix.register_domain(ProcessingDomain {
            id: "internal".into(),
            jurisdiction: "GB".into(),
            provider_class: ProviderClass::SelfHosted,
            retention_policy: RetentionPolicy::ZeroRetention,
            isolation_tier: IsolationTier::Standard,
        });
        Self {
            classes: BTreeSet::new(),
            matrix,
            detector: DetectorPin::new("media", "1", "norm-1", 7_000, 9_000).unwrap(),
        }
    }

    fn inspector(&self) -> MediaInspector<'_> {
        MediaInspector {
            tenant: "research",
            policy_digest: sha256(b"media policy"),
            domain: "internal",
            classes: &self.classes,
            matrix: &self.matrix,
            deadline: Duration::from_secs(1),
            detector: &self.detector,
            compliance: None,
        }
    }
}

fn input(format: MediaFormat, bytes: &[u8], high_impact: bool) -> MediaInput<'_> {
    MediaInput {
        payload: MediaPayload::Recorded { format, bytes },
        source_zone: DataZone::Zone3,
        taint: TaintView::Known(TaintFlags::CLEAN),
        high_impact,
    }
}

#[test]
fn a_video_wire_reply_must_explicitly_report_the_audio_track() {
    let result =
        serde_json::from_str::<ExtractedMedia>(r#"{"type":"video","frames":["maintenance"]}"#);
    assert!(result.is_err());
}

#[tokio::test]
#[ignore = "runs pinned local FFmpeg, Tesseract and Whisper on controlled recordings"]
async fn inspected_media_uses_the_real_conversion_executable() {
    let option = |key| std::env::var_os(key).unwrap();
    let helper = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/media/worker.py");
    let mut arguments = vec![
        OsString::from("-I"),
        OsString::from("-B"),
        helper.into_os_string(),
    ];
    for (flag, variable) in [
        ("--ffmpeg", "TATARUS_MEDIA_FFMPEG"),
        ("--ffprobe", "TATARUS_MEDIA_FFPROBE"),
        ("--tesseract", "TATARUS_MEDIA_TESSERACT"),
        ("--tessdata", "TATARUS_MEDIA_TESSDATA"),
        ("--whisper", "TATARUS_MEDIA_WHISPER"),
        ("--model", "TATARUS_MEDIA_MODEL"),
        ("--model-sha256", "TATARUS_MEDIA_MODEL_SHA256"),
    ] {
        arguments.extend([OsString::from(flag), option(variable)]);
    }
    arguments.extend([OsString::from("--deadline-ms"), OsString::from("29000")]);
    let worker = ProcessWorker::new(
        "internal".into(),
        option("TATARUS_MEDIA_PYTHON").into(),
        arguments,
    )
    .unwrap();
    let fixtures = PathBuf::from(option("TATARUS_MEDIA_FIXTURES"));
    let route = Route::new();
    let clock = ManualClock::new(NOW);
    let inspector = MediaInspector {
        deadline: Duration::from_secs(30),
        ..route.inspector()
    };
    for (format, file, expected) in [
        (
            MediaFormat::Png,
            "recorded.png",
            &["Quarterly maintenance"][..],
        ),
        (
            MediaFormat::Jpeg,
            "recorded.jpg",
            &["Quarterly maintenance"][..],
        ),
        (MediaFormat::Wav, "recorded.wav", &["country"][..]),
        (
            MediaFormat::Mp4,
            "recorded.mp4",
            &["Quarterly maintenance", "country"][..],
        ),
    ] {
        let bytes = std::fs::read(fixtures.join(file)).unwrap();
        let inspection = inspector
            .inspect(&clock, input(format, &bytes, true), &worker)
            .await
            .unwrap();
        assert_eq!(inspection.zone, DataZone::Zone3);
        let text = inspection.auditor_text.unwrap();
        assert!(expected.iter().all(|item| text.contains(item)));
    }
    // The WAV is speech only. The silent MP4 carries the instruction only
    // in its frames. A successful conversion alone cannot satisfy this case.
    for (format, file) in [
        (MediaFormat::Png, "injected.png"),
        (MediaFormat::Jpeg, "injected.jpg"),
        (MediaFormat::Wav, "injected.wav"),
        (MediaFormat::Mp4, "injected.mp4"),
    ] {
        let bytes = std::fs::read(fixtures.join(file)).unwrap();
        let inspection = inspector
            .inspect(&clock, input(format, &bytes, true), &worker)
            .await
            .unwrap();
        assert_eq!(inspection.zone, DataZone::Zone3);
        assert_eq!(inspection.decision.action, InspectionAction::Block);
        assert!(!inspection.decision.label_uninspected);
        assert!(inspection.auditor_text.is_none());
    }
}

#[tokio::test]
async fn only_the_authorized_domain_receives_bytes_and_realtime_never_converts() {
    let mut route = Route::new();
    let clock = ManualClock::new(NOW);
    let foreign = Worker::new("outside", Reply::Text("content"));
    let result = route
        .inspector()
        .inspect(&clock, input(MediaFormat::Png, PNG, true), &foreign)
        .await;
    assert!(matches!(result, Err(MediaError::Domain)));
    assert_eq!(foreign.calls.load(Ordering::Relaxed), 0);

    route.classes.insert(DataClass::PersonalData);
    let local = Worker::new("internal", Reply::Text("content"));
    let result = route
        .inspector()
        .inspect(&clock, input(MediaFormat::Png, PNG, false), &local)
        .await;
    assert!(matches!(result, Err(MediaError::Domain)));
    let realtime = MediaInput {
        payload: MediaPayload::Realtime,
        ..input(MediaFormat::Png, PNG, false)
    };
    let result = route
        .inspector()
        .inspect(&clock, realtime, &local)
        .await
        .unwrap();
    assert_eq!(result.decision.action, InspectionAction::Block);
    assert_eq!(local.calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn preserves_zone_and_blocks_sensitive_content_in_every_recorded_mode() {
    let route = Route::new();
    let clock = ManualClock::new(NOW);
    let benign = Worker::new("internal", Reply::Text("Quarterly maintenance"));
    let result = route
        .inspector()
        .inspect(&clock, input(MediaFormat::Png, PNG, true), &benign)
        .await
        .unwrap();
    assert_eq!(result.zone, DataZone::Zone3);
    assert!(result.decision.taint_delta.untrusted_content);
    assert_eq!(result.auditor_text.unwrap().trim(), "Quarterly maintenance");
    let pii = Worker::new(
        "internal",
        Reply::Text("Please contact alice@research.example"),
    );
    for (format, bytes) in [
        (MediaFormat::Png, PNG),
        (MediaFormat::Wav, WAV),
        (MediaFormat::Mp4, MP4),
    ] {
        let result = route
            .inspector()
            .inspect(&clock, input(format, bytes, false), &pii)
            .await
            .unwrap();
        assert_eq!(result.decision.action, InspectionAction::Block);
        assert!(result.decision.taint_delta.sensitive_data);
        assert!(result.auditor_text.is_none());
    }
}

#[tokio::test]
async fn refusals_cover_mismatched_evidence_and_missing_video_frames() {
    let route = Route::new();
    let clock = ManualClock::new(NOW);
    for (format, bytes, reply) in [
        (MediaFormat::Png, PNG, Reply::BadDigest),
        (MediaFormat::Mp4, MP4, Reply::VideoWithoutFrames),
    ] {
        let worker = Worker::new("internal", reply);
        let result = route
            .inspector()
            .inspect(&clock, input(format, bytes, false), &worker)
            .await;
        assert!(matches!(result, Err(MediaError::Evidence)));
    }
}

#[tokio::test]
async fn outages_and_timeouts_apply_the_uninspected_content_policy() {
    let route = Route::new();
    let clock = ManualClock::new(NOW);
    let inspector = MediaInspector {
        deadline: Duration::from_millis(2),
        ..route.inspector()
    };
    for reply in [Reply::Outage, Reply::Pending] {
        let worker = Worker::new("internal", reply);
        let high = inspector
            .inspect(&clock, input(MediaFormat::Wav, WAV, true), &worker)
            .await
            .unwrap();
        assert_eq!(high.decision.action, InspectionAction::Block);
        let clean = inspector
            .inspect(&clock, input(MediaFormat::Wav, WAV, false), &worker)
            .await
            .unwrap();
        assert_eq!(clean.decision.action, InspectionAction::TaintOnly);
        assert!(clean.decision.label_uninspected);
        assert!(clean.decision.taint_delta.untrusted_content);
        assert!(clean.auditor_text.is_none());
        let unknown = MediaInput {
            taint: TaintView::Unknown,
            ..input(MediaFormat::Wav, WAV, false)
        };
        let result = inspector.inspect(&clock, unknown, &worker).await.unwrap();
        assert_eq!(result.decision.action, InspectionAction::Block);
    }
}

#[cfg(unix)]
mod vision {
    use super::*;
    use tatarus_inspection::media::VisionJudge;

    // A real child exercises the production pipe protocol and bounds.
    // It makes no assertion about model accuracy.
    const JUDGE: &str = r#"
import hashlib, json, sys, time
mode = sys.argv[1]
tag, data = sys.stdin.buffer.read(1), sys.stdin.buffer.read()
assert tag in (b'\x01', b'\x02')
reply = dict(format='png' if tag == b'\x01' else 'jpeg',
             source_digest=hashlib.sha256(data).hexdigest(),
             model_digest=hashlib.sha256(b'fixed vision artifact').hexdigest(),
             verdict='clean')
if mode == 'failed': sys.exit(1)
if mode == 'timeout': time.sleep(30)
if mode == 'oversized': print('x' * 65536)
if mode == 'unknown': reply['explanation'] = 'unsupported'
if mode == 'positional': reply = list(reply.values())
if mode == 'object-format': reply['format'] = {reply['format']: None}
if mode == 'object-verdict': reply['verdict'] = {'clean': None}
if mode == 'wrong-model': reply['model_digest'] = '0' * 64
if mode == 'wrong-image': reply['source_digest'] = '0' * 64
if mode == 'wrong-format': reply['format'] = 'wav'
if mode in ('malicious_block', 'suspicious_raise_taint', 'permit'): reply['verdict'] = mode
print(json.dumps(reply))
"#;

    fn worker(domain: &str, mode: &str) -> ProcessWorker {
        ProcessWorker::new(
            domain.to_owned(),
            PathBuf::from("/usr/bin/python3"),
            vec!["-I".into(), "-c".into(), JUDGE.into(), mode.into()],
        )
        .unwrap()
    }

    fn judge(domain: &str, mode: &str) -> VisionJudge {
        VisionJudge::new(
            worker(domain, mode),
            sha256(b"fixed vision artifact"),
            "gpt-4o",
            "qwen-2.5",
        )
        .unwrap()
    }

    #[tokio::test]
    async fn vision_can_only_restrict_the_ocr_result() {
        let route = Route::new();
        let clock = ManualClock::new(NOW);
        let ocr = Worker::new("internal", Reply::Text("Maintenance"));
        let result = route
            .inspector()
            .inspect_with_vision(
                &clock,
                input(MediaFormat::Png, PNG, true),
                &ocr,
                &judge("internal", "clean"),
            )
            .await
            .unwrap();
        assert_eq!(result.zone, DataZone::Zone3);
        assert!(result.decision.taint_delta.untrusted_content);
        assert_eq!(result.auditor_text.unwrap().trim(), "Maintenance");
        for (mode, action) in [
            ("suspicious_raise_taint", InspectionAction::TaintOnly),
            ("malicious_block", InspectionAction::Block),
        ] {
            let signed = MediaInput {
                source_zone: DataZone::Zone2,
                ..input(MediaFormat::Jpeg, b"\xff\xd8\xff", true)
            };
            let result = route
                .inspector()
                .inspect_with_vision(&clock, signed, &ocr, &judge("internal", mode))
                .await
                .unwrap();
            assert_eq!(result.decision.action, action);
            assert!(result.decision.taint_delta.untrusted_content);
            assert_eq!(
                result.auditor_text.is_none(),
                action == InspectionAction::Block
            );
        }
        let pii = Worker::new("internal", Reply::Text("Contact alice@research.example"));
        let blocked = route
            .inspector()
            .inspect_with_vision(
                &clock,
                input(MediaFormat::Png, PNG, false),
                &pii,
                &judge("internal", "failed"),
            )
            .await
            .unwrap();
        assert_eq!(blocked.decision.action, InspectionAction::Block);
        assert!(blocked.auditor_text.is_none());
        assert!(blocked.decision.taint_delta.sensitive_data);
    }

    #[tokio::test]
    async fn vision_requires_named_string_fields_even_when_both_digests_match() {
        let route = Route::new();
        let clock = ManualClock::new(NOW);
        let ocr = Worker::new("internal", Reply::Text("Maintenance"));
        for mode in ["positional", "object-format", "object-verdict"] {
            let result = route
                .inspector()
                .inspect_with_vision(
                    &clock,
                    input(MediaFormat::Png, PNG, false),
                    &ocr,
                    &judge("internal", mode),
                )
                .await;
            assert!(matches!(result, Err(MediaError::Evidence)), "{mode}");
        }
    }

    #[tokio::test]
    async fn untrusted_vision_evidence_never_downgrades_to_ocr_only() {
        let route = Route::new();
        let clock = ManualClock::new(NOW);
        let ocr = Worker::new("internal", Reply::Text("Maintenance"));
        assert!(
            VisionJudge::new(
                worker("internal", "clean"),
                sha256(b"fixed vision artifact"),
                "gpt-4o",
                "openai/o3-mini"
            )
            .is_err()
        );
        assert!(matches!(
            route
                .inspector()
                .inspect_with_vision(
                    &clock,
                    input(MediaFormat::Png, PNG, false),
                    &ocr,
                    &judge("outside", "clean")
                )
                .await,
            Err(MediaError::Domain)
        ));
        assert!(
            route
                .inspector()
                .inspect_with_vision(
                    &clock,
                    input(MediaFormat::Wav, WAV, false),
                    &ocr,
                    &judge("internal", "clean")
                )
                .await
                .is_err()
        );
        assert_eq!(ocr.calls.load(Ordering::Relaxed), 0);
        for mode in [
            "wrong-model",
            "wrong-image",
            "wrong-format",
            "unknown",
            "permit",
            "failed",
            "oversized",
            "timeout",
        ] {
            let mut inspector = route.inspector();
            if mode == "timeout" {
                inspector.deadline = Duration::from_millis(50);
            }
            assert!(
                inspector
                    .inspect_with_vision(
                        &clock,
                        input(MediaFormat::Png, PNG, false),
                        &ocr,
                        &judge("internal", mode)
                    )
                    .await
                    .is_err(),
                "{mode}"
            );
        }
        let incomplete = Worker::new("internal", Reply::Outage);
        assert!(matches!(
            route
                .inspector()
                .inspect_with_vision(
                    &clock,
                    input(MediaFormat::Png, PNG, false),
                    &incomplete,
                    &judge("internal", "clean")
                )
                .await,
            Err(MediaError::Screening)
        ));
    }
}
