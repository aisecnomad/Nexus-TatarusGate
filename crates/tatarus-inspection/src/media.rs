//! Domain-scoped conversion and screening of recorded media.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::future::Future;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{Clock, DataZone, Sha256Digest, TaintView};
use tatarus_crypto::sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

use crate::{
    ComplianceList, ContentModality, DataClass, DetectorPin, DomainMatrix, FastPathInput,
    InspectionAction, ModalityDecision, WindowConfig, evaluate_modality_policy, screen_fast_path,
    zone_for_derived_media,
};

mod vision;
pub use vision::VisionJudge;

/// Maximum recorded bytes sent to a conversion worker.
pub const MAX_MEDIA_BYTES: usize = 8 * 1024 * 1024;
/// Maximum UTF-8 bytes from all OCR samples and speech together, including separators.
pub const MAX_EXTRACTED_BYTES: usize = 64 * 1024;
/// Maximum frame samples reported for one recording.
pub const MAX_FRAME_SAMPLES: usize = 32;
/// Upper bound on the configured conversion deadline.
pub const MAX_CONVERSION_TIME: Duration = Duration::from_secs(30);

/// Fixed decoder formats. The worker treats bytes as the selected format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaFormat {
    /// Static Portable Network Graphics image.
    Png,
    /// Static JPEG image.
    Jpeg,
    /// Recorded WAV audio.
    Wav,
    /// Recorded MP4 video.
    Mp4,
}

impl MediaFormat {
    const fn modality(self) -> ContentModality {
        match self {
            Self::Png | Self::Jpeg => ContentModality::Image,
            Self::Wav => ContentModality::Audio,
            Self::Mp4 => ContentModality::Video,
        }
    }

    fn matches_header(self, bytes: &[u8]) -> bool {
        match self {
            Self::Png => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            Self::Jpeg => bytes.starts_with(b"\xff\xd8\xff"),
            Self::Wav => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE"),
            Self::Mp4 => bytes.get(4..8) == Some(b"ftyp"),
        }
    }

    const fn worker_tag(self) -> u8 {
        match self {
            Self::Png => 1,
            Self::Jpeg => 2,
            Self::Wav => 3,
            Self::Mp4 => 4,
        }
    }
}

/// Typed media supplied by the enforcement point.
pub enum MediaPayload<'a> {
    /// Retained bytes of one recorded upload.
    Recorded {
        /// Exact admitted decoder.
        format: MediaFormat,
        /// Original bytes of the upload.
        bytes: &'a [u8],
    },
    /// Realtime audio or video, which this enforcement path always blocks.
    Realtime,
    /// A format for which the route has no converter.
    Unsupported,
}

/// Request and authenticated source labels.
pub struct MediaInput<'a> {
    /// Classified media and original bytes.
    pub payload: MediaPayload<'a>,
    /// Source data zone from the enforcement point.
    pub source_zone: DataZone,
    /// Current delegation taint.
    pub taint: TaintView,
    /// Highest impact of the associated path.
    pub high_impact: bool,
}

/// Exact input passed to the isolated worker.
pub struct ConversionRequest<'a> {
    /// Format fixed by the route and checked against the input bytes.
    pub format: MediaFormat,
    /// Digest of the original bytes. The authenticated worker echoes this in its response.
    pub source_digest: Sha256Digest,
    /// Original recording bytes. A worker cannot access these through a URL or local path.
    pub bytes: &'a [u8],
}

/// Converted text with a modality-specific shape. An empty transcript is
/// valid for verified silence. A video with no audio track carries `None`.
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExtractedMedia {
    /// OCR of the static image.
    Image {
        /// Text extracted from the image.
        text: String,
    },
    /// Transcription of the entire admitted audio recording.
    Audio {
        /// Transcribed speech.
        transcript: String,
    },
    /// OCR of frame samples plus transcription of the admitted audio track.
    Video {
        /// OCR text in chronological order.
        frames: Vec<String>,
        /// Transcribed audio, absent when the decoder found no audio track.
        #[serde(deserialize_with = "audio_track")]
        audio: Option<String>,
    },
}

fn audio_track<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(decoder)
}

/// Complete result from the authenticated conversion worker.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conversion {
    /// SHA-256 of the bytes the worker actually decoded.
    pub source_digest: Sha256Digest,
    /// Format of those bytes.
    pub format: MediaFormat,
    /// Bounded extracted content.
    pub extracted: ExtractedMedia,
}

/// The conversion dependency did not produce complete evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("media conversion unavailable")]
pub struct ConversionUnavailable;

/// Same-domain worker resolved through trusted deployment identity and policy.
pub trait ConversionWorker {
    /// Verified processing domain of the worker identity.
    fn domain(&self) -> &str;

    /// Decode only this input and return a complete, bounded result. The
    /// implementation must bound its response before allocating or parsing it
    /// and cancel work when the future is dropped.
    fn convert(
        &self,
        request: ConversionRequest<'_>,
    ) -> impl Future<Output = Result<Conversion, ConversionUnavailable>> + Send;
}

/// One-shot worker reached through an operator-configured sandbox launcher.
/// The launcher and its arguments come from deployment configuration. The
/// launcher owns isolation and must terminate the whole job with its parent.
pub struct ProcessWorker {
    domain: String,
    launcher: PathBuf,
    arguments: Vec<OsString>,
}

impl ProcessWorker {
    /// Binds a trusted launcher to its verified domain. The launcher expects
    /// one media-format byte followed by all source bytes on stdin. A clean
    /// exit returns exactly one JSON conversion object on stdout.
    ///
    /// # Errors
    /// Refuses a relative executable path or empty processing domain.
    pub fn new(
        domain: String,
        launcher: PathBuf,
        arguments: Vec<OsString>,
    ) -> Result<Self, ConversionUnavailable> {
        if domain.is_empty() || !launcher.is_absolute() {
            return Err(ConversionUnavailable);
        }
        Ok(Self {
            domain,
            launcher,
            arguments,
        })
    }
}

impl ConversionWorker for ProcessWorker {
    fn domain(&self) -> &str {
        &self.domain
    }

    async fn convert(
        &self,
        request: ConversionRequest<'_>,
    ) -> Result<Conversion, ConversionUnavailable> {
        // JSON escaping can expand UTF-8 text by up to six times.
        const MAX_RESPONSE: u64 = 400 * 1024;
        const RESPONSE_LIMITS: Limits = Limits::new(400 * 1024, 12, 256);
        let response = self
            .exchange(request.format, request.bytes, MAX_RESPONSE)
            .await?;
        parse_as(&response, &RESPONSE_LIMITS).map_err(|_| ConversionUnavailable)
    }
}

impl ProcessWorker {
    async fn exchange(
        &self,
        format: MediaFormat,
        bytes: &[u8],
        max_response: u64,
    ) -> Result<Zeroizing<Vec<u8>>, ConversionUnavailable> {
        if bytes.len() > MAX_MEDIA_BYTES {
            return Err(ConversionUnavailable);
        }
        let mut child = Command::new(&self.launcher)
            .args(&self.arguments)
            .current_dir("/")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| ConversionUnavailable)?;
        let mut input = child.stdin.take().ok_or(ConversionUnavailable)?;
        let mut output = child
            .stdout
            .take()
            .ok_or(ConversionUnavailable)?
            .take(max_response.saturating_add(1));
        let mut response = Zeroizing::new(Vec::new());
        let send = async move {
            input.write_all(&[format.worker_tag()]).await?;
            input.write_all(bytes).await?;
            input.shutdown().await
        };
        let receive = output.read_to_end(&mut response);
        let (_, read) = tokio::try_join!(send, receive).map_err(|_| ConversionUnavailable)?;
        if u64::try_from(read).map_err(|_| ConversionUnavailable)? > max_response
            || !child
                .wait()
                .await
                .map_err(|_| ConversionUnavailable)?
                .success()
        {
            return Err(ConversionUnavailable);
        }
        Ok(response)
    }
}

/// Trusted configuration supplied by the route.
pub struct MediaInspector<'a> {
    /// Tenant from authenticated routing.
    pub tenant: &'a str,
    /// Current policy bundle fingerprint for the scanner.
    pub policy_digest: Sha256Digest,
    /// Verified domain in which the request was admitted.
    pub domain: &'a str,
    /// All trusted carried data classes, including classes from prior turns.
    pub classes: &'a BTreeSet<DataClass>,
    /// Current domain policy.
    pub matrix: &'a DomainMatrix,
    /// Maximum time the route waits for conversion.
    pub deadline: Duration,
    /// Pinned fast-path detectors.
    pub detector: &'a DetectorPin,
    /// Current restricted-list policy where required.
    pub compliance: Option<&'a ComplianceList>,
}

/// Evidence returned to the enforcement point. This action can only restrict
/// a route. Persist its taint delta before forwarding any permitted content.
pub struct MediaInspection {
    /// Restrict-only decision and taint.
    pub decision: ModalityDecision,
    /// Original zone, preserved through extraction.
    pub zone: DataZone,
    /// Screened text for a same-domain auditor, withheld on block or incomplete conversion.
    pub auditor_text: Option<Zeroizing<String>>,
}

/// Hard refusal reasons. The enforcement point maps all variants to a deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MediaError {
    /// The active domain policy did not authorize the selected worker.
    #[error("media conversion domain denied")]
    Domain,
    /// The configured route deadline is invalid.
    #[error("invalid media conversion deadline")]
    Deadline,
    /// The worker's response conflicts with the original input or response limits.
    #[error("invalid media conversion evidence")]
    Evidence,
    /// The normal text detector could not complete safely.
    #[error("media screening unavailable")]
    Screening,
}

impl MediaInspector<'_> {
    /// Authorizes conversion before sending bytes and applies the ordinary
    /// fast path to text carrying the original data zone.
    ///
    /// # Errors
    /// Denies disallowed domains, invalid route configuration or conversion
    /// evidence, and detector failures.
    pub async fn inspect(
        &self,
        clock: &dyn Clock,
        input: MediaInput<'_>,
        worker: &impl ConversionWorker,
    ) -> Result<MediaInspection, MediaError> {
        let (inspection, scanned) = self.inspect_labeled(clock, input, worker).await?;
        if inspection.decision.action != InspectionAction::Block
            && let Some(scan) = &scanned
        {
            self.matrix
                .check_allowed(&scan.detected_classes, self.domain)
                .map_err(|_| MediaError::Domain)?;
        }
        Ok(inspection)
    }

    /// Return the exact scan evidence used for the media decision, even
    /// when a block withholds the transcript. Commit its classes and the
    /// decision's taint together. Missing evidence means no completed scan.
    ///
    /// # Errors
    /// Same as [`Self::inspect`]. A caller must never release media on error.
    pub async fn inspect_labeled(
        &self,
        clock: &dyn Clock,
        input: MediaInput<'_>,
        worker: &impl ConversionWorker,
    ) -> Result<(MediaInspection, Option<crate::FastPathResult>), MediaError> {
        let zone = zone_for_derived_media(input.source_zone);
        let unavailable = |modality| {
            (
                MediaInspection {
                    decision: evaluate_modality_policy(
                        modality,
                        true,
                        &[],
                        input.high_impact,
                        input.taint,
                    ),
                    zone,
                    auditor_text: None,
                },
                None,
            )
        };
        let (format, bytes) = match input.payload {
            MediaPayload::Realtime => {
                return Ok(unavailable(ContentModality::RealtimeAudioVideo));
            }
            MediaPayload::Unsupported => return Ok(unavailable(ContentModality::Uninspectable)),
            MediaPayload::Recorded { format, bytes } => (format, bytes),
        };
        let modality = format.modality();
        self.matrix
            .check_conversion_worker(self.classes, self.domain, worker.domain())
            .map_err(|_| MediaError::Domain)?;
        if self.deadline.is_zero() || self.deadline > MAX_CONVERSION_TIME {
            return Err(MediaError::Deadline);
        }
        if bytes.len() > MAX_MEDIA_BYTES || !format.matches_header(bytes) {
            return Ok(unavailable(modality));
        }
        let deadline = Instant::now()
            .checked_add(self.deadline)
            .ok_or(MediaError::Deadline)?;
        let source_digest = sha256(bytes);
        let request = ConversionRequest {
            format,
            source_digest,
            bytes,
        };
        let Ok(Ok(converted)) = timeout_at(deadline, worker.convert(request)).await else {
            return Ok(unavailable(modality));
        };
        if Instant::now() >= deadline {
            return Ok(unavailable(modality));
        }
        if converted.source_digest != source_digest || converted.format != format {
            return Err(MediaError::Evidence);
        }
        let text = extract_text(converted.extracted, modality)?;
        let scanned = screen_fast_path(
            clock,
            self.detector,
            WindowConfig::default(),
            self.compliance,
            None,
            &FastPathInput {
                tenant: self.tenant,
                policy_bundle_digest: self.policy_digest,
                zone,
                is_pinned_system_prompt: false,
                content: &text,
            },
        )
        .map_err(|_| MediaError::Screening)?;
        let categories: Vec<_> = scanned
            .findings
            .iter()
            .map(|finding| finding.category)
            .collect();
        let mut decision =
            evaluate_modality_policy(modality, false, &categories, input.high_impact, input.taint);
        decision.action = decision.action.restrict(scanned.action);
        decision.taint_delta = decision.taint_delta.join(scanned.taint_delta);
        let auditor_text = (decision.action != InspectionAction::Block).then_some(text);
        Ok((
            MediaInspection {
                decision,
                zone,
                auditor_text,
            },
            Some(scanned),
        ))
    }
}

fn extract_text(
    extracted: ExtractedMedia,
    modality: ContentModality,
) -> Result<Zeroizing<String>, MediaError> {
    let mut text = Zeroizing::new(String::new());
    let mut append = |segment: String| {
        let segment = Zeroizing::new(segment);
        let total = text.len().saturating_add(segment.len()).saturating_add(1);
        if total > MAX_EXTRACTED_BYTES {
            return Err(MediaError::Evidence);
        }
        text.push_str(&segment);
        text.push('\n');
        Ok(())
    };
    match (extracted, modality) {
        (ExtractedMedia::Image { text }, ContentModality::Image)
        | (ExtractedMedia::Audio { transcript: text }, ContentModality::Audio) => append(text)?,
        (ExtractedMedia::Video { frames, audio }, ContentModality::Video)
            if !frames.is_empty() && frames.len() <= MAX_FRAME_SAMPLES =>
        {
            for frame in frames {
                append(frame)?;
            }
            if let Some(audio) = audio {
                append(audio)?;
            }
        }
        _ => return Err(MediaError::Evidence),
    }
    Ok(text)
}
