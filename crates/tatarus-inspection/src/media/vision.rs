//! Opt-in, same-domain image classification after mandatory OCR.

use serde::Deserialize;
use tatarus_canon::{Limits, from_value, parse};
use tatarus_core::{Clock, Sha256Digest};
use tatarus_crypto::sha256;
use tokio::time::{Instant, timeout_at};

use super::{
    ConversionWorker, MAX_CONVERSION_TIME, MediaError, MediaFormat, MediaInput, MediaInspection,
    MediaInspector, MediaPayload, ProcessWorker,
};
use crate::{
    ContentClassifierVerdict, InspectionAction, apply_content_classifier_verdict,
    verify_distinct_model_family,
};

/// Operator-configured, isolated image classifier. The launcher must verify
/// the model and runtime against deployment pins before starting inference.
pub struct VisionJudge {
    worker: ProcessWorker,
    model: Sha256Digest,
}

impl VisionJudge {
    /// Bind the classifier to a fixed artifact and independently reviewed family.
    ///
    /// # Errors
    /// Rejects ambiguous or overlapping agent and judge model families.
    pub fn new(
        worker: ProcessWorker,
        model: Sha256Digest,
        agent_family: &str,
        judge_family: &str,
    ) -> Result<Self, MediaError> {
        verify_distinct_model_family(agent_family, judge_family)
            .map_err(|_| MediaError::Evidence)?;
        Ok(Self { worker, model })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    format: MediaFormat,
    source_digest: Sha256Digest,
    model_digest: Sha256Digest,
    verdict: ContentClassifierVerdict,
}

impl MediaInspector<'_> {
    /// Require a visual verdict in addition to OCR and ordinary text policy.
    /// Only recorded PNG and JPEG inputs qualify. No OCR or model error
    /// falls back to a less restrictive inspection profile.
    ///
    /// # Errors
    /// Refuses a mismatched domain, unbound result, invalid image, incomplete
    /// conversion or timeout. A model verdict can never lower taint or undo
    /// a refusal. The caller must still enforce policy and commit taint.
    pub async fn inspect_with_vision(
        &self,
        clock: &dyn Clock,
        input: MediaInput<'_>,
        converter: &impl ConversionWorker,
        judge: &VisionJudge,
    ) -> Result<MediaInspection, MediaError> {
        let MediaPayload::Recorded {
            format: format @ (MediaFormat::Png | MediaFormat::Jpeg),
            bytes,
        } = &input.payload
        else {
            return Err(MediaError::Evidence);
        };
        let (format, bytes) = (*format, *bytes);
        if self.deadline.is_zero() || self.deadline > MAX_CONVERSION_TIME {
            return Err(MediaError::Deadline);
        }
        let deadline = Instant::now()
            .checked_add(self.deadline)
            .ok_or(MediaError::Deadline)?;
        self.matrix
            .check_conversion_worker(self.classes, self.domain, judge.worker.domain())
            .map_err(|_| MediaError::Domain)?;
        let mut result = timeout_at(deadline, self.inspect(clock, input, converter))
            .await
            .map_err(|_| MediaError::Deadline)??;
        if result.decision.action == InspectionAction::Block {
            return Ok(result);
        }
        if result.decision.label_uninspected || result.auditor_text.is_none() {
            return Err(MediaError::Screening);
        }
        // Do not expose content first held by the OCR screen to a second worker.
        if result.decision.action == InspectionAction::RequireApproval {
            return Err(MediaError::Screening);
        }
        if Instant::now() >= deadline {
            return Err(MediaError::Deadline);
        }
        let response = timeout_at(deadline, judge.worker.exchange(format, bytes, 1024))
            .await
            .map_err(|_| MediaError::Deadline)?
            .map_err(|_| MediaError::Screening)?;
        // Serde also accepts positional structs and object-shaped unit
        // variants. The classifier protocol requires named string fields.
        let wire = parse(&response, &Limits::new(1024, 4, 16)).map_err(|_| MediaError::Evidence)?;
        let fields = wire.as_object().ok_or(MediaError::Evidence)?;
        if fields.iter().any(|(_, value)| value.as_str().is_none()) {
            return Err(MediaError::Evidence);
        }
        let reply: Reply = from_value(&wire).map_err(|_| MediaError::Evidence)?;
        if reply.source_digest != sha256(bytes)
            || reply.model_digest != judge.model
            || reply.format != format
        {
            return Err(MediaError::Evidence);
        }
        if Instant::now() >= deadline {
            return Err(MediaError::Deadline);
        }
        let additional = apply_content_classifier_verdict(reply.verdict);
        result.decision.action = result.decision.action.restrict(additional.action);
        result.decision.taint_delta = result.decision.taint_delta.join(additional.taint_delta);
        if result.decision.action == InspectionAction::Block {
            result.auditor_text = None;
        }
        Ok(result)
    }
}
