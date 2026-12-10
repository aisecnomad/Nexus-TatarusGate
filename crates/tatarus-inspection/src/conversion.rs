//! Source-bound image, audio and video conversion followed by normal screening.
//!
//! The worker port is an authenticated, bounded transport to a decoder outside
//! the Engine process. This module implements domain, binding, deadline and
//! inspection checks; it does not implement OCR or a speech model. Worker
//! identity and its domain come from trusted configuration, never its reply.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{Clock, DataZone, Namespace, OperationId, Sha256Digest, SpiffeId, TaintView};
use tatarus_crypto::sha256;
use tokio::time::{Instant, timeout_at};

use crate::{
    ComplianceList, ContentModality, DataClass, DetectorPin, DomainMatrix, DomainViolation,
    FastPathError, FastPathInput, FastPathResult, InspectionAction, ModalityDecision, WindowCache,
    WindowConfig, evaluate_modality_policy, screen_fast_path, zone_for_derived_media,
};

const MAX_SOURCE: usize = 32 * 1024 * 1024;
const MAX_TEXT: usize = 1024 * 1024;
const MAX_DEADLINE: Duration = Duration::from_secs(30);

/// Per-route conversion bounds, checked before dispatch.
#[derive(Debug, Clone, Copy)]
pub struct ConversionLimits {
    source_bytes: usize,
    text_bytes: usize,
    deadline: Duration,
}

impl ConversionLimits {
    /// Selects positive limits within 32 MiB source, 1 MiB text and 30 seconds.
    ///
    /// # Errors
    /// Returns [`ConversionError::Configuration`] for invalid limits.
    pub fn new(
        source_bytes: usize,
        text_bytes: usize,
        deadline: Duration,
    ) -> Result<Self, ConversionError> {
        if source_bytes == 0
            || source_bytes > MAX_SOURCE
            || text_bytes == 0
            || text_bytes > MAX_TEXT
            || deadline.is_zero()
            || deadline > MAX_DEADLINE
        {
            return Err(ConversionError::Configuration);
        }
        Ok(Self {
            source_bytes,
            text_bytes,
            deadline,
        })
    }
}

/// Trusted worker assignment, resolved from deployment/Registry configuration.
#[derive(Debug, Clone)]
pub struct ConversionEndpoint {
    /// Identity the transport must authenticate before transmitting source bytes.
    pub identity: SpiffeId,
    /// Worker processing domain from trusted deployment configuration.
    pub domain: String,
    /// Pinned decoder/model revision including its preprocessing configuration.
    pub revision: Sha256Digest,
}

/// Exact input/result correlation. No data-zone claim is accepted from the worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversionBinding {
    /// Unique operation in the caller's authenticated delegation context.
    pub operation: OperationId,
    /// Digest of the exact source bytes sent to the worker.
    pub source_digest: Sha256Digest,
    /// Configured converter and model revision.
    pub revision: Sha256Digest,
    /// Exact recorded modality; realtime streams are not accepted.
    pub modality: ContentModality,
}

/// Borrowed immutable source passed to the worker port.
pub struct ConversionRequest<'a> {
    /// Correlation that a successful reply must echo exactly.
    pub binding: &'a ConversionBinding,
    /// Exact bytes covered by the binding, held immutably across the conversion.
    pub source: &'a [u8],
    /// Maximum decoded text the worker and its transport may buffer.
    pub max_text_bytes: usize,
}

impl fmt::Debug for ConversionRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConversionRequest")
            .field("binding", &self.binding)
            .field("source_bytes", &self.source.len())
            .field("max_text_bytes", &self.max_text_bytes)
            .finish()
    }
}

/// A bounded reply from an authenticated decoder worker. Its text stays untrusted.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversionReply {
    /// Exact correlation, checked before the text reaches a scanner or cache.
    pub binding: ConversionBinding,
    /// Extracted text, including all configured video-frame and audio segments.
    pub text: String,
    /// Whether every configured conversion stage completed without truncation.
    pub complete: bool,
}

impl fmt::Debug for ConversionReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConversionReply")
            .field("binding", &self.binding)
            .field("text_bytes", &self.text.len())
            .field("complete", &self.complete)
            .finish()
    }
}

/// Worker failures contain no decoded content or process diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversionFailure {
    /// No complete result arrived before the route deadline.
    Deadline,
    /// The worker or its authenticated transport was unavailable.
    Unavailable,
    /// The decoder could not inspect every configured stage.
    Incomplete,
}

/// Authenticated decoder transport. Implementations must check the endpoint's
/// identity before sending content, bound wire/decoded bytes before allocating,
/// and cancel the remote job or close its transport when this future is dropped.
/// Decoder CPU work must run in an isolated worker, not block the async executor.
pub trait ConversionWorker: Sync {
    /// Converts the immutable request using only the configured endpoint.
    fn convert(
        &self,
        endpoint: &ConversionEndpoint,
        request: ConversionRequest<'_>,
        deadline: Instant,
    ) -> impl Future<Output = Result<ConversionReply, ConversionFailure>> + Send;
}

/// Authenticated request context. Source zone and classes are supplied by the
/// Engine's provenance/Registry state, not by the media uploader or worker.
pub struct MediaInput<'a> {
    /// Tenant owning the request and its scanner cache entries.
    pub tenant: &'a Namespace,
    /// Active signed policy bundle, also part of the scanner cache key.
    pub policy_bundle: Sha256Digest,
    /// Unique operation for this source within the delegation tree.
    pub operation: OperationId,
    /// Image, recorded audio, or recorded video.
    pub modality: ContentModality,
    /// Immutable source bytes. The caller's ingress must also bound these bytes.
    pub source: &'a [u8],
    /// Verified provenance zone of the original media.
    pub source_zone: DataZone,
    /// Known data classes; an empty, unclassified set is refused.
    pub classes: &'a BTreeSet<DataClass>,
}

/// Trusted route and current tree state for a conversion.
pub struct ConversionRoute<'a> {
    /// Resolved and pinned worker assignment.
    pub endpoint: &'a ConversionEndpoint,
    /// Current default-deny processing-domain policy.
    pub matrix: &'a DomainMatrix,
    /// Domain in which the original request was received.
    pub request_domain: &'a str,
    /// Route-specific byte and time limits.
    pub limits: ConversionLimits,
    /// Whether the route is high impact, resolved from Registry classes.
    pub high_impact: bool,
    /// Current tree watermark. An unknown watermark is treated as tainted.
    pub tree_taint: TaintView,
}

/// The existing text scanner's dependencies, with conversion time kept separate.
pub struct ConversionScreening<'a> {
    /// Clock used by compliance-list freshness checks.
    pub clock: &'a dyn Clock,
    /// Active pinned text detector configuration.
    pub detector: &'a DetectorPin,
    /// Normal text-window limits; conversion never bypasses them.
    pub windows: WindowConfig,
    /// Restricted/ambiguous list used on the ordinary request path.
    pub compliance: Option<&'a ComplianceList>,
    /// Optional normal tenant/policy/content-addressed window cache.
    pub cache: Option<&'a mut WindowCache>,
}

/// Successfully converted and screened media. Debug output omits extracted text.
pub struct InspectedMedia {
    binding: ConversionBinding,
    zone: DataZone,
    text: String,
    verdict: FastPathResult,
    conversion_elapsed: Duration,
    screening_elapsed: Duration,
}

impl fmt::Debug for InspectedMedia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InspectedMedia")
            .field("binding", &self.binding)
            .field("zone", &self.zone)
            .field("action", &self.verdict.action)
            .finish_non_exhaustive()
    }
}

impl InspectedMedia {
    /// Verified source/result binding for receipt metadata.
    #[must_use]
    pub const fn binding(&self) -> &ConversionBinding {
        &self.binding
    }

    /// The original media's zone, unchanged by conversion.
    #[must_use]
    pub const fn zone(&self) -> DataZone {
        self.zone
    }

    /// Full restrict-only scanner result and monotonic taint flags.
    #[must_use]
    pub const fn verdict(&self) -> &FastPathResult {
        &self.verdict
    }

    /// Text is available for a permitted result only. Approval-required and
    /// blocked results never expose their extracted content through this API.
    #[must_use]
    pub fn permitted_text(&self) -> Option<&str> {
        matches!(
            self.verdict.action,
            InspectionAction::Pass | InspectionAction::TaintOnly
        )
        .then_some(self.text.as_str())
    }

    /// Conversion and screening durations, measured separately for telemetry.
    #[must_use]
    pub const fn elapsed(&self) -> (Duration, Duration) {
        (self.conversion_elapsed, self.screening_elapsed)
    }
}

/// Conversion result. An uninspected result contains no purported clean text.
#[derive(Debug)]
pub enum ConversionOutcome {
    /// Converted content passed through the normal scanner and modality policy.
    Inspected(Box<InspectedMedia>),
    /// The route's uninspected-content policy decides the original media.
    Uninspected {
        /// Content-free reason for the failed conversion.
        failure: ConversionFailure,
        /// Block, or an explicit uninspected label with untrusted-content taint.
        decision: ModalityDecision,
    },
}

/// Hard refusals. No caller may interpret these errors as permission to forward.
#[derive(Debug, thiserror::Error)]
pub enum ConversionError {
    /// A configured bound was zero or outside the supported ceiling.
    #[error("invalid conversion configuration")]
    Configuration,
    /// Empty, oversized, unclassified or unsupported media input.
    #[error("invalid conversion source")]
    Source,
    /// Source/result operation, bytes, modality or revision differed.
    #[error("conversion result binding mismatch")]
    Binding,
    /// The worker exceeded the allowed extracted-text size.
    #[error("converted text exceeds the configured bound")]
    OutputLimit,
    /// Request or discovered classes are forbidden in the processing domain.
    #[error(transparent)]
    Domain(#[from] DomainViolation),
    /// Normal text screening failed; nothing is forwarded.
    #[error(transparent)]
    Screening(#[from] FastPathError),
}

/// Converts and inspects media with one route deadline and the normal fast path.
///
/// # Errors
/// Refuses invalid inputs, forbidden domains, substituted or oversized replies,
/// and scanner failures. Worker outages and timeouts return explicitly
/// uninspected outcomes subject to the route's current impact and taint state.
pub async fn inspect_media(
    worker: &impl ConversionWorker,
    route: &ConversionRoute<'_>,
    input: &MediaInput<'_>,
    screening: ConversionScreening<'_>,
) -> Result<ConversionOutcome, ConversionError> {
    if input.source.is_empty()
        || input.source.len() > route.limits.source_bytes
        || input.classes.is_empty()
        || input.classes.len() > 64
        || !matches!(
            input.modality,
            ContentModality::Image | ContentModality::Audio | ContentModality::Video
        )
    {
        return Err(ConversionError::Source);
    }
    route.matrix.check_conversion_worker(
        input.classes,
        route.request_domain,
        &route.endpoint.domain,
    )?;
    let started = Instant::now();
    let deadline = started
        .checked_add(route.limits.deadline)
        .ok_or(ConversionError::Configuration)?;
    let binding = ConversionBinding {
        operation: input.operation.clone(),
        source_digest: sha256(input.source),
        revision: route.endpoint.revision,
        modality: input.modality,
    };
    let uninspected = |failure| ConversionOutcome::Uninspected {
        failure,
        decision: evaluate_modality_policy(
            input.modality,
            true,
            &[],
            route.high_impact,
            route.tree_taint,
        ),
    };
    if Instant::now() >= deadline {
        return Ok(uninspected(ConversionFailure::Deadline));
    }
    let request = ConversionRequest {
        binding: &binding,
        source: input.source,
        max_text_bytes: route.limits.text_bytes,
    };
    let response = timeout_at(deadline, worker.convert(route.endpoint, request, deadline)).await;
    let conversion_elapsed = started.elapsed();
    // A future which blocks without yielding can return Ready after its timer.
    // Never accept such a late answer as inspected, even if timeout_at returns it.
    if Instant::now() >= deadline {
        return Ok(uninspected(ConversionFailure::Deadline));
    }
    let reply = match response {
        Err(_) => return Ok(uninspected(ConversionFailure::Deadline)),
        Ok(Err(failure)) => return Ok(uninspected(failure)),
        Ok(Ok(reply)) => reply,
    };
    if reply.binding != binding {
        return Err(ConversionError::Binding);
    }
    if reply.text.len() > route.limits.text_bytes {
        return Err(ConversionError::OutputLimit);
    }
    if !reply.complete {
        return Ok(uninspected(ConversionFailure::Incomplete));
    }
    let zone = zone_for_derived_media(input.source_zone);
    let scan_started = Instant::now();
    let mut verdict = screen_fast_path(
        screening.clock,
        screening.detector,
        screening.windows,
        screening.compliance,
        screening.cache,
        &FastPathInput {
            tenant: input.tenant.as_str(),
            policy_bundle_digest: input.policy_bundle,
            zone,
            is_pinned_system_prompt: false,
            content: &reply.text,
        },
    )?;
    let categories: Vec<_> = verdict
        .findings
        .iter()
        .map(|finding| finding.category)
        .collect();
    let modality = evaluate_modality_policy(
        input.modality,
        false,
        &categories,
        route.high_impact,
        route.tree_taint,
    );
    verdict.action = verdict.action.restrict(modality.action);
    verdict.taint_delta = verdict.taint_delta.join(modality.taint_delta);
    let all_classes = input
        .classes
        .union(&verdict.detected_classes)
        .cloned()
        .collect();
    route.matrix.check_conversion_worker(
        &all_classes,
        route.request_domain,
        &route.endpoint.domain,
    )?;
    Ok(ConversionOutcome::Inspected(Box::new(InspectedMedia {
        binding,
        zone,
        text: reply.text,
        verdict,
        conversion_elapsed,
        screening_elapsed: scan_started.elapsed(),
    })))
}
