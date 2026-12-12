//! Recorded attachments on compartment-restricted, same-domain routes.
//! There is no streaming or fallback here. Conversion receives Zone 3 bytes
//! only after the tree is marked, and no transcript escapes a failed commit.

use std::collections::BTreeSet;

use tatarus_core::{BackendName, DataZone, Sha256Digest, TaintFlags, TaintView};
use tatarus_crypto::{Secret, sha256};
use tatarus_inspection::{
    ConversionWorker, DataClass, FindingCategory, InspectionAction, MediaFormat, MediaInput,
    MediaInspector, MediaPayload,
    media::{MAX_CONVERSION_TIME, MAX_MEDIA_BYTES},
};
use tokio::time::{Instant, timeout, timeout_at};
use zeroize::Zeroizing;

use super::{Authority, Exposure, IO_BUDGET, Label, ReadLease, Scope, Unavailable, step};

// The primary includes incomplete classifications in the pending result for
// recording observations. An older schema refuses this event.
const OBSERVE_RECORDING: &str = "observe_recording";

/// Fixed, authenticated route configuration. Never read its domain, class
/// labels, list, compartment or policy digest from the attachment.
pub struct RecordingRoute<'a> {
    /// Local protected worker pool and its mandatory restricted list.
    pub inspector: MediaInspector<'a>,
    /// One named information barrier. This path never crosses compartments.
    pub compartment: BackendName,
}

/// Exact bytes retained from ingress. The gate consumes them on refusal.
pub struct Recording {
    /// Decoder selected by the trusted adapter.
    pub format: MediaFormat,
    /// Buffered original, subject to the route's ingress limits.
    pub bytes: Zeroizing<Vec<u8>>,
}

/// Independent authorization is mandatory at both boundaries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Before the worker gets bytes, with all admitted labels applied.
    Conversion,
    /// After the primary confirms all new findings.
    Release,
}

/// Evidence presented to the trusted policy adapter. Contains no media.
pub struct Review<'a> {
    /// Which operation the policy must authorize.
    pub stage: Stage,
    /// Current, authenticated tenant, tree and revision.
    pub scope: &'a Scope,
    /// All flags, classes and compartments, including this recording.
    pub exposure: &'a Exposure,
    /// Digest of the retained upload.
    pub source_digest: Sha256Digest,
    /// Exact decoder used for that upload.
    pub format: MediaFormat,
    /// Active policy pin to compare against current trusted state.
    pub policy_digest: Sha256Digest,
    /// Only authorized processing domain for this request.
    pub domain: &'a str,
}

/// Deliver only to the original same-domain consumer. Does not authorize
/// a new request, a provider transfer, a tool call or a privileged mint.
#[must_use]
pub struct ScreenedRecording {
    /// Exact recording admitted and inspected.
    pub recording: Recording,
    /// Derived Zone 3 text for subsequent same-domain checks.
    pub transcript: Zeroizing<String>,
}

/// Preserve the distinction between a restricted-list refusal and a
/// required compliance hold. No variant permits access to the original.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Independent policy refused, the list matched, or the content was blocked.
    #[error("recording denied")]
    Denied,
    /// An ambiguous restricted-list result requires a recorded compliance review.
    #[error("recording requires compliance review")]
    ComplianceHold,
    /// Required evidence is incomplete or unavailable. Do not pass the recording.
    #[error("recording inspection unavailable")]
    Unavailable,
}

impl From<Unavailable> for Refusal {
    fn from(_: Unavailable) -> Self {
        Self::Unavailable
    }
}

impl RecordingRoute<'_> {
    fn classes(&self, exposure: &Exposure) -> Result<BTreeSet<DataClass>, Refusal> {
        let mut classes = BTreeSet::new();
        for label in &exposure.labels {
            match label {
                Label::Class(class) => {
                    classes.insert(class.clone());
                }
                Label::Compartment(name) if *name != self.compartment => {
                    return Err(Refusal::Denied);
                }
                Label::Compartment(_) => {}
            }
        }
        self.inspector
            .matrix
            .check_allowed(&classes, self.inspector.domain)
            .map_err(|_| Refusal::Denied)?;
        Ok(classes)
    }

    fn source(&self) -> Exposure {
        let mut labels: BTreeSet<_> = self
            .inspector
            .classes
            .iter()
            .cloned()
            .map(Label::Class)
            .collect();
        labels.insert(Label::Compartment(self.compartment.clone()));
        Exposure {
            flags: TaintFlags {
                untrusted_content: true,
                sensitive_data: self
                    .inspector
                    .classes
                    .iter()
                    .any(|class| !matches!(class, DataClass::Public | DataClass::Internal)),
            },
            labels,
        }
    }
}

impl Authority {
    /// Inspect one untrusted recording while enforcing a durable read lease.
    /// Resolve the scope and route from authenticated state. The policy
    /// callback must check current delegation, compartment membership, route
    /// and policy pins at both stages. It must be synchronous and side-effect
    /// free. Persist the updated revision floor even on denial.
    ///
    /// # Errors
    /// Refuses on a conflicting read, unknown authority, late or unbound result,
    /// unsupported content, failed policy, or an unconfirmed database write.
    /// An interrupted worker leaves an expiring lease. Never resume a response.
    pub async fn inspect_recording(
        &mut self,
        scope: &mut Scope,
        route: RecordingRoute<'_>,
        recording: Recording,
        worker: &impl ConversionWorker,
        mut authorize: impl FnMut(Review<'_>) -> bool,
    ) -> Result<ScreenedRecording, Refusal> {
        let config = &route.inspector;
        let clock = self.source.clock().clone();
        let list = config.compliance.ok_or(Refusal::Unavailable)?;
        if scope.tenant.as_str() != config.tenant
            || config.domain.is_empty()
            || config.domain != worker.domain()
            || config.classes.is_empty()
            || recording.bytes.len() > MAX_MEDIA_BYTES
            || config.deadline.is_zero()
            || config.deadline > MAX_CONVERSION_TIME
        {
            return Err(Refusal::Denied);
        }
        let end = Instant::now()
            .checked_add(config.deadline)
            .ok_or(Refusal::Unavailable)?;
        let digest = sha256(&recording.bytes);
        let mut permit = |stage, current: &Scope, exposure: &Exposure| {
            authorize(Review {
                stage,
                scope: current,
                exposure,
                source_digest: digest,
                format: recording.format,
                policy_digest: config.policy_digest,
                domain: config.domain,
            })
        };
        // The observation and reservation use the same tree lock. Never let
        // a concurrent source change the admitted class set between them.
        let begin = async {
            self.check()?;
            let tx = self.client.transaction().await.map_err(|_| Unavailable)?;
            let before = step(&tx, scope, OBSERVE_RECORDING, None, 0, &Exposure::default()).await?;
            if before.pending
                || (before.exposure.flags.sensitive_data
                    && !before.exposure.labels.iter().any(|label| {
                        matches!(label, Label::Class(class) if !matches!(class, DataClass::Public | DataClass::Internal))
                    }))
            {
                // Observation may have reaped a lost lease. Preserve that
                // recovery before refusing, without adding the new source.
                tx.commit().await.map_err(|_| Unavailable)?;
                scope.minimum = before.scope.minimum;
                return Err(Refusal::Unavailable);
            }
            let nonce = Secret::random().map_err(|_| Unavailable)?;
            let ms = i64::try_from(config.deadline.as_nanos().div_ceil(1_000_000))
                .map_err(|_| Unavailable)?;
            let state = step(
                &tx,
                &before.scope,
                "begin",
                Some(&nonce),
                ms,
                &route.source(),
            )
            .await?;
            let classes = route.classes(&state.exposure)?;
            if !permit(Stage::Conversion, &state.scope, &state.exposure) {
                return Err(Refusal::Denied);
            }
            list.check_freshness(clock.as_ref())
                .map_err(|_| Unavailable)?;
            tx.commit().await.map_err(|_| Unavailable)?;
            scope.minimum = state.scope.minimum;
            self.check()?;
            Ok((
                ReadLease {
                    scope: state.scope,
                    nonce,
                },
                state.exposure.flags,
                classes,
            ))
        };
        let (lease, flags, classes) =
            timeout(IO_BUDGET, begin).await.map_err(|_| Unavailable)??;
        list.check_freshness(clock.as_ref())
            .map_err(|_| Unavailable)?;
        let next = lease.scope.minimum.checked_add(1).ok_or(Unavailable)?;
        let inspector = MediaInspector {
            classes: &classes,
            deadline: end.saturating_duration_since(Instant::now()),
            ..route.inspector
        };
        let input = MediaInput {
            payload: MediaPayload::Recorded {
                format: recording.format,
                bytes: &recording.bytes,
            },
            source_zone: DataZone::Zone3,
            taint: TaintView::Known(flags),
            high_impact: true,
        };
        let Ok((report, Some(scan))) = inspector
            .inspect_labeled(clock.as_ref(), input, worker)
            .await
        else {
            // A completed but unclassifiable read is as restrictive as losing
            // the lease. An ambiguous write leaves expiry to the authority.
            let state = self
                .finish(
                    lease,
                    &Exposure {
                        flags: TaintFlags::ALL,
                        ..Exposure::default()
                    },
                )
                .await?;
            scope.minimum = state.scope.minimum;
            return Err(Refusal::Unavailable);
        };
        let delta = Exposure {
            flags: report.decision.taint_delta,
            labels: scan
                .detected_classes
                .into_iter()
                .map(Label::Class)
                .collect(),
        };
        let state = self.finish(lease, &delta).await?;
        scope.minimum = state.scope.minimum;
        if state.pending || scope.minimum != next || Instant::now() >= end {
            return Err(Refusal::Unavailable);
        }
        if report.decision.action == InspectionAction::Block {
            return Err(Refusal::Denied);
        }
        if scan
            .findings
            .iter()
            .any(|hit| hit.category == FindingCategory::AmbiguousMnpi)
        {
            return Err(Refusal::ComplianceHold);
        }
        route.classes(&state.exposure)?;
        if scan.has_uncertain_score
            || report.decision.action >= InspectionAction::RequireApproval
            || report.decision.label_uninspected
            || !permit(Stage::Release, scope, &state.exposure)
        {
            return Err(Refusal::Denied);
        }
        // The release policy ran after the findings committed. Establish a
        // final decision point under the tree lock, checking expiry, reads
        // and the exact revision the policy saw within the same deadline.
        if Instant::now() >= end {
            return Err(Refusal::Unavailable);
        }
        let current = timeout_at(
            end,
            self.change(scope, OBSERVE_RECORDING, None, 0, &Exposure::default()),
        )
        .await
        .map_err(|_| Unavailable)??;
        scope.minimum = current.scope.minimum;
        if current.pending || scope.minimum != next {
            return Err(Refusal::Unavailable);
        }
        list.check_freshness(clock.as_ref())
            .map_err(|_| Unavailable)?;
        self.check()?;
        if Instant::now() >= end {
            return Err(Refusal::Unavailable);
        }
        Ok(ScreenedRecording {
            recording,
            transcript: report.auditor_text.ok_or(Unavailable)?,
        })
    }
}
