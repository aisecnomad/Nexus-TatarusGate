//! The fast-path content classifier client (`INS-058..061`, `INS-120..126`,
//! `INS-162`, `INS-163`).
//!
//! Screening runs in two stages, and the second can only add restriction:
//!
//! 1. The deterministic scanners of [`screen_fast_path`] — secrets, personal
//!    data, stealth Unicode, compliance lists — always run, in this process,
//!    with the inspection crate's content-addressed [`WindowCache`].
//! 2. If a remote classifier is configured, the normalised windows that are
//!    not in the classifier's own [`WindowCache`] are sent to it, with the
//!    [`DetectorPin`], under a short deadline (100 ms by default, the
//!    specification's fast-path budget). Its answer must echo the pin and name
//!    a verdict for exactly the windows sent. Each verdict is restricted
//!    by the pin's score thresholds before it goes through
//!    [`apply_content_classifier_verdict`] and is combined with
//!    [`InspectionAction::restrict`] and [`TaintFlags::join`], so the result is
//!    never less restrictive than the deterministic one: a remote "clean" never
//!    clears a secret finding.
//!
//! When the remote classifier times out, fails, answers out of schema or
//! echoes another pin, the deterministic result stands, the outcome is
//! flagged [`RemoteScreen::Unavailable`], and the item takes the restriction
//! the inspection crate defines for content that has had only the fast path:
//! [`handle_inline_timeout_or_shed`], which raises `untrusted_content` taint.
//!
//! Both caches store verdicts only, keyed by [`WindowCacheKey`] (tenant,
//! policy bundle digest, detector pin digest, data zone and the digest of the
//! normalised window); no content is retained. Logs carry reasons and counts,
//! never content.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use serde::{Deserialize, Serialize};
use tatarus_core::{Clock, DataZone, TaintFlags};
use tatarus_inspection::{
    CachedWindowVerdict, ComplianceList, ContentClassifierVerdict, DEFAULT_CACHE_MAX_ENTRIES,
    DEFAULT_CACHE_TTL, DetectorPin, FastPathError, FastPathInput, FastPathResult, Finding,
    FindingCategory, InspectionAction, MAX_SCORE_BPS, WindowCache, WindowCacheKey, WindowConfig,
    apply_content_classifier_verdict, handle_inline_timeout_or_shed, normalize_for_screening,
    screen_fast_path, sliding_windows,
};
use tatarus_net::{Client, Destination};
use thiserror::Error;

use crate::transport::{self, ExchangeFault, TransportFault, deadline_after};

/// The path the classifier endpoint serves.
pub const CLASSIFY_PATH: &str = "/v1/classify";

/// The default deadline of one remote classification: the fast-path budget.
pub const DEFAULT_CLASSIFIER_DEADLINE: Duration = Duration::from_millis(100);

/// An incomplete classification with a confirmed block. Fail the whole
/// batch closed without inventing or caching verdicts for missing windows.
pub const CLASSIFY_BLOCKED_INCOMPLETE: StatusCode = StatusCode::FAILED_DEPENDENCY;

/// The most bytes read from a classifier's response.
pub const MAX_CLASSIFY_RESPONSE_BYTES: usize = 64 * 1024;

/// The schema name written into every classification request.
pub const CLASSIFY_REQUEST_SCHEMA: &str = "tatarus/classify-request/v1";

/// Where the remote classifier is, who must answer, and which detector must
/// answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifierEndpoint {
    /// The address, and the SPIFFE ID the server must prove.
    pub destination: Destination,
    /// The detector the endpoint must serve and echo.
    pub pin: DetectorPin,
}

/// Why a remote classification produced no verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClassifierFailure {
    /// The deadline passed.
    Timeout,
    /// The transport failed.
    Transport(TransportFault),
    /// The body was not the schema, too large, or did not cover the windows
    /// sent.
    Malformed,
    /// The answer did not echo the exact detector pin.
    PinMismatch,
    /// The endpoint answered with a status other than 200.
    Rejected(StatusCode),
}

/// What the remote classifier contributed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteScreen {
    /// No remote classifier is configured.
    NotConfigured,
    /// The content is the pinned Zone 1 system prompt, which is exempt
    /// (`INS-058..060`) and is not sent anywhere.
    Exempt,
    /// Every window has a verdict, from the cache or the endpoint.
    Verdict {
        /// The most restrictive verdict over all windows.
        verdict: ContentClassifierVerdict,
        /// Windows considered.
        windows_total: usize,
        /// Windows answered from the cache without a request.
        windows_cached: usize,
    },
    /// The classifier gave no usable answer; the deterministic result stands
    /// with the fast-path-only restriction applied.
    Unavailable(ClassifierFailure),
}

/// The result of [`ClassifierClient::screen`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenOutcome {
    /// The deterministic result, untouched.
    pub deterministic: FastPathResult,
    /// What the remote classifier contributed.
    pub remote: RemoteScreen,
    /// The combined action: never less restrictive than `deterministic.action`.
    pub action: InspectionAction,
    /// The combined taint: a superset of `deterministic.taint_delta`.
    pub taint_delta: TaintFlags,
    /// Whether any score, local or remote, fell in an uncertain band
    /// (`INS-137`).
    pub has_uncertain_score: bool,
    /// The highest score seen, local or remote.
    pub max_score_bps: u16,
    /// Every finding, local then remote. Never matched plaintext.
    pub findings: Vec<Finding>,
}

impl ScreenOutcome {
    fn from_deterministic(deterministic: FastPathResult) -> Self {
        Self {
            action: deterministic.action,
            taint_delta: deterministic.taint_delta,
            has_uncertain_score: deterministic.has_uncertain_score,
            max_score_bps: deterministic.max_score_bps,
            findings: deterministic.findings.clone(),
            remote: RemoteScreen::NotConfigured,
            deterministic,
        }
    }

    /// Whether the remote classifier was configured and gave no answer.
    #[must_use]
    pub const fn remote_unavailable(&self) -> bool {
        matches!(self.remote, RemoteScreen::Unavailable(_))
    }

    fn absorb(&mut self, verdict: &CachedWindowVerdict) {
        self.action = self.action.restrict(verdict.action);
        self.taint_delta = self.taint_delta.join(verdict.taint_delta);
        self.has_uncertain_score |= verdict.uncertain;
        self.max_score_bps = self.max_score_bps.max(verdict.max_score_bps);
        self.findings.extend(verdict.findings.iter().cloned());
    }
}

/// Why screening could not run at all. An error is a block: the content has
/// not been screened.
#[derive(Debug, Error)]
pub enum ScreenError {
    /// The deterministic fast path refused: window configuration, input size
    /// or a stale compliance list.
    #[error("fast path failed closed: {0}")]
    FastPath(#[from] FastPathError),
}

/// The body of a classification request.
#[derive(Serialize)]
struct ClassifyRequest<'a> {
    schema: &'static str,
    pin: &'a DetectorPin,
    zone: DataZone,
    deadline_ms: u64,
    windows: Vec<WindowWire<'a>>,
}

/// One normalised window, by index.
#[derive(Serialize)]
struct WindowWire<'a> {
    index: usize,
    text: &'a str,
}

/// The envelope a classifier answers with.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassifyEnvelope {
    pin: DetectorPin,
    verdicts: Vec<VerdictWire>,
}

/// One window's verdict.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerdictWire {
    index: usize,
    verdict: ContentClassifierVerdict,
    score_bps: u16,
}

/// The remote side of a [`ClassifierClient`].
struct Remote {
    client: Client,
    endpoint: ClassifierEndpoint,
    deadline: Duration,
    cache: Mutex<WindowCache>,
}

/// One window awaiting a verdict.
struct Slot<'a> {
    index: usize,
    span: (usize, usize),
    text: &'a str,
    key: WindowCacheKey,
    verdict: Option<CachedWindowVerdict>,
}

/// The fast-path screener: deterministic scanners, with an optional pinned
/// remote classifier whose verdicts can only restrict.
pub struct ClassifierClient {
    clock: Arc<dyn Clock>,
    local_pin: DetectorPin,
    window_config: WindowConfig,
    compliance_list: Option<ComplianceList>,
    local_cache: Mutex<WindowCache>,
    remote: Option<Remote>,
}

impl fmt::Debug for ClassifierClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClassifierClient")
            .field("local_pin", &self.local_pin)
            .field("window_config", &self.window_config)
            .field("has_compliance_list", &self.compliance_list.is_some())
            .field(
                "remote",
                &self.remote.as_ref().map(|remote| &remote.endpoint),
            )
            .finish_non_exhaustive()
    }
}

impl ClassifierClient {
    /// A screener with the deterministic scanners under `local_pin`, default
    /// windows and a 15-minute cache, and no remote classifier.
    #[must_use]
    pub fn new(local_pin: DetectorPin, clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            local_pin,
            window_config: WindowConfig::default(),
            compliance_list: None,
            local_cache: Mutex::new(WindowCache::new(
                DEFAULT_CACHE_TTL,
                DEFAULT_CACHE_MAX_ENTRIES,
            )),
            remote: None,
        }
    }

    /// Replaces the window configuration used by both stages.
    #[must_use]
    pub const fn with_window_config(mut self, window_config: WindowConfig) -> Self {
        self.window_config = window_config;
        self
    }

    /// Adds a compliance list to the deterministic stage (`INS-060`). A
    /// stale list fails screening closed.
    #[must_use]
    pub fn with_compliance_list(mut self, list: ComplianceList) -> Self {
        self.compliance_list = Some(list);
        self
    }

    /// Adds a remote classifier reached through `client`, with
    /// [`DEFAULT_CLASSIFIER_DEADLINE`] and a 15-minute verdict cache.
    #[must_use]
    pub fn with_remote(self, client: Client, endpoint: ClassifierEndpoint) -> Self {
        self.with_remote_deadline(client, endpoint, DEFAULT_CLASSIFIER_DEADLINE)
    }

    /// As [`ClassifierClient::with_remote`], with an explicit deadline for
    /// each remote call. A zero deadline is replaced by the default.
    #[must_use]
    pub fn with_remote_deadline(
        mut self,
        client: Client,
        endpoint: ClassifierEndpoint,
        deadline: Duration,
    ) -> Self {
        self.remote = Some(Remote {
            client,
            endpoint,
            deadline: if deadline.is_zero() {
                DEFAULT_CLASSIFIER_DEADLINE
            } else {
                deadline
            },
            cache: Mutex::new(WindowCache::new(
                DEFAULT_CACHE_TTL,
                DEFAULT_CACHE_MAX_ENTRIES,
            )),
        });
        self
    }

    /// The remote endpoint, if one is configured.
    #[must_use]
    pub fn remote_endpoint(&self) -> Option<&ClassifierEndpoint> {
        self.remote.as_ref().map(|remote| &remote.endpoint)
    }

    /// Screens `input`: the deterministic scanners first, then the remote
    /// classifier if configured, combined restrict-only.
    ///
    /// # Errors
    /// Returns [`ScreenError`] when the deterministic stage cannot run. The
    /// content is then unscreened and the caller must block it.
    pub async fn screen(&self, input: &FastPathInput<'_>) -> Result<ScreenOutcome, ScreenError> {
        let deterministic = {
            let mut cache = lock(&self.local_cache);
            screen_fast_path(
                self.clock.as_ref(),
                &self.local_pin,
                self.window_config,
                self.compliance_list.as_ref(),
                Some(&mut cache),
                input,
            )?
        };
        let mut outcome = ScreenOutcome::from_deterministic(deterministic);
        let Some(remote) = &self.remote else {
            return Ok(outcome);
        };
        if input.zone == DataZone::Zone1 && input.is_pinned_system_prompt {
            outcome.remote = RemoteScreen::Exempt;
            return Ok(outcome);
        }

        let normalized = normalize_for_screening(input.content).text;
        let windows =
            sliding_windows(&normalized, self.window_config).map_err(FastPathError::Normalize)?;
        let pin_digest = remote.endpoint.pin.pin_digest();
        let mut slots: Vec<Slot<'_>> = {
            let mut cache = lock(&remote.cache);
            windows
                .iter()
                .map(|window| {
                    let key = WindowCacheKey::for_window(
                        input.tenant,
                        input.policy_bundle_digest,
                        pin_digest,
                        input.zone,
                        window.slice,
                    );
                    let mut verdict = cache.get(self.clock.as_ref(), &key);
                    if let Some(hit) = &mut verdict {
                        // The cache key identifies content, not its current position.
                        for finding in &mut hit.findings {
                            finding.span = Some((window.byte_start, window.byte_end));
                        }
                    }
                    Slot {
                        index: window.index,
                        span: (window.byte_start, window.byte_end),
                        text: window.slice,
                        key,
                        verdict,
                    }
                })
                .collect()
        };
        let windows_total = slots.len();
        let to_send: Vec<WindowWire<'_>> = slots
            .iter()
            .filter(|slot| slot.verdict.is_none())
            .map(|slot| WindowWire {
                index: slot.index,
                text: slot.text,
            })
            .collect();
        let windows_cached = windows_total.saturating_sub(to_send.len());

        if !to_send.is_empty() {
            match self.classify_remote(remote, input.zone, to_send).await {
                Ok(verdicts) => {
                    let mut cache = lock(&remote.cache);
                    for slot in slots.iter_mut().filter(|slot| slot.verdict.is_none()) {
                        let Some(&(verdict, score_bps)) = verdicts.get(&slot.index) else {
                            drop(cache);
                            return Ok(self.unavailable(
                                outcome,
                                ClassifierFailure::Malformed,
                                windows_total,
                            ));
                        };
                        let cached =
                            cached_verdict(&remote.endpoint.pin, verdict, score_bps, slot.span);
                        cache.put(self.clock.as_ref(), slot.key.clone(), cached.clone());
                        slot.verdict = Some(cached);
                    }
                }
                Err(failure) => {
                    // A missing verdict for another window cannot lift a known block.
                    for verdict in slots.iter().filter_map(|slot| slot.verdict.as_ref()) {
                        outcome.absorb(verdict);
                    }
                    return Ok(self.unavailable(outcome, failure, windows_total));
                }
            }
        }

        let mut worst = ContentClassifierVerdict::Clean;
        for slot in &slots {
            if let Some(verdict) = &slot.verdict {
                outcome.absorb(verdict);
                worst = more_restrictive(worst, verdict_for_action(verdict.action));
            }
        }
        outcome.remote = RemoteScreen::Verdict {
            verdict: worst,
            windows_total,
            windows_cached,
        };
        tracing::debug!(
            model_id = remote.endpoint.pin.model_id,
            windows_total,
            windows_cached,
            remote_verdict = ?worst,
            action = ?outcome.action,
            "fast-path classification"
        );
        Ok(outcome)
    }

    /// The deterministic result with the fast-path-only restriction
    /// (`handle_inline_timeout_or_shed`) and the failure recorded.
    fn unavailable(
        &self,
        mut outcome: ScreenOutcome,
        failure: ClassifierFailure,
        windows_total: usize,
    ) -> ScreenOutcome {
        let fallback = handle_inline_timeout_or_shed();
        outcome.action = outcome.action.restrict(fallback.action);
        if failure == ClassifierFailure::Rejected(CLASSIFY_BLOCKED_INCOMPLETE) {
            outcome.action = InspectionAction::Block;
        }
        outcome.taint_delta = outcome.taint_delta.join(fallback.taint_delta);
        outcome.remote = RemoteScreen::Unavailable(failure);
        tracing::warn!(
            model_id = self
                .remote
                .as_ref()
                .map_or("", |remote| remote.endpoint.pin.model_id.as_str()),
            ?failure,
            windows_total,
            action = ?outcome.action,
            "fast-path classifier unavailable; deterministic result stands with taint"
        );
        outcome
    }

    /// One bounded call to the remote classifier. Returns a verdict and score
    /// per window index, exactly for the windows sent.
    async fn classify_remote(
        &self,
        remote: &Remote,
        zone: DataZone,
        windows: Vec<WindowWire<'_>>,
    ) -> Result<BTreeMap<usize, (ContentClassifierVerdict, u16)>, ClassifierFailure> {
        let expected: Vec<usize> = windows.iter().map(|window| window.index).collect();
        let body = serde_json::to_vec(&ClassifyRequest {
            schema: CLASSIFY_REQUEST_SCHEMA,
            pin: &remote.endpoint.pin,
            zone,
            deadline_ms: u64::try_from(remote.deadline.as_millis()).unwrap_or(u64::MAX),
            windows,
        })
        .map_err(|_| ClassifierFailure::Transport(TransportFault::InvalidRequest))?;
        let (status, bytes) = transport::exchange(
            &remote.client,
            &remote.endpoint.destination,
            CLASSIFY_PATH,
            Bytes::from(body),
            deadline_after(remote.deadline),
            MAX_CLASSIFY_RESPONSE_BYTES,
        )
        .await
        .map_err(|fault| match fault {
            ExchangeFault::Timeout => ClassifierFailure::Timeout,
            ExchangeFault::Transport(transport) => ClassifierFailure::Transport(transport),
            ExchangeFault::ResponseTooLarge => ClassifierFailure::Malformed,
        })?;
        if status != StatusCode::OK {
            return Err(ClassifierFailure::Rejected(status));
        }
        let limits = tatarus_canon::Limits {
            max_bytes: MAX_CLASSIFY_RESPONSE_BYTES,
            max_depth: 8,
            max_nodes: 16_384,
        };
        let wire =
            tatarus_canon::parse(&bytes, &limits).map_err(|_| ClassifierFailure::Malformed)?;
        if wire.get("pin").and_then(|v| v.as_object()).is_none()
            || !wire
                .get("verdicts")
                .and_then(|v| v.as_array())
                .is_some_and(|rows| {
                    rows.iter()
                        .all(|row| row.get("verdict").and_then(|v| v.as_str()).is_some())
                })
        {
            return Err(ClassifierFailure::Malformed);
        }
        let envelope = tatarus_canon::from_value::<ClassifyEnvelope>(&wire)
            .map_err(|_| ClassifierFailure::Malformed)?;
        if envelope.pin != remote.endpoint.pin {
            return Err(ClassifierFailure::PinMismatch);
        }
        if envelope.verdicts.len() != expected.len() {
            return Err(ClassifierFailure::Malformed);
        }
        let mut verdicts = BTreeMap::new();
        for wire in envelope.verdicts {
            if wire.score_bps > MAX_SCORE_BPS
                || !expected.contains(&wire.index)
                || verdicts
                    .insert(wire.index, (wire.verdict, wire.score_bps))
                    .is_some()
            {
                return Err(ClassifierFailure::Malformed);
            }
        }
        Ok(verdicts)
    }
}

/// The cache entry for one remote verdict: the restrict-only effect, the
/// score against the pin's calibrated bands, and a finding without content.
fn cached_verdict(
    pin: &DetectorPin,
    verdict: ContentClassifierVerdict,
    score_bps: u16,
    span: (usize, usize),
) -> CachedWindowVerdict {
    let effect = apply_content_classifier_verdict(verdict.restrict_by_score(pin, score_bps));
    let findings = if effect.action == InspectionAction::Pass {
        Vec::new()
    } else {
        vec![Finding {
            category: FindingCategory::InjectedInstruction,
            detector_id: format!("remote:{}", pin.model_id),
            score_bps,
            action: effect.action,
            span: Some(span),
        }]
    };
    CachedWindowVerdict {
        action: effect.action,
        max_score_bps: score_bps,
        uncertain: pin.is_uncertain(score_bps),
        taint_delta: effect.taint_delta,
        detected_classes: std::collections::BTreeSet::new(),
        findings,
    }
}

/// The verdict that produced a cached action. The classifier never produces
/// `RequireApproval`; if a cache ever holds one it reads as the stricter
/// verdict.
const fn verdict_for_action(action: InspectionAction) -> ContentClassifierVerdict {
    match action {
        InspectionAction::Pass => ContentClassifierVerdict::Clean,
        InspectionAction::TaintOnly => ContentClassifierVerdict::SuspiciousRaiseTaint,
        InspectionAction::RequireApproval | InspectionAction::Block => {
            ContentClassifierVerdict::MaliciousBlock
        }
    }
}

/// The more restrictive of two verdicts.
fn more_restrictive(
    a: ContentClassifierVerdict,
    b: ContentClassifierVerdict,
) -> ContentClassifierVerdict {
    let action_a = apply_content_classifier_verdict(a).action;
    let action_b = apply_content_classifier_verdict(b).action;
    if action_a.restrict(action_b) == action_a {
        a
    } else {
        b
    }
}

/// Takes a cache lock, recovering a poisoned one: the cache holds only
/// verdicts, and a panic elsewhere must not stop screening.
fn lock(cache: &Mutex<WindowCache>) -> MutexGuard<'_, WindowCache> {
    cache.lock().unwrap_or_else(PoisonError::into_inner)
}
