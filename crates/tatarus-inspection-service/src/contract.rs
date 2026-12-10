//! The messages between the Engine and the fast-path service.
//!
//! Both messages are JSON. The Engine sends a [`ScreenRequest`] and gets back
//! a [`ScreenReply`]. The reply comes from another process, so it is input
//! like any other: it is parsed strictly, bounded in size and count, and
//! checked against the request it answers before anything in it is used.
//! What the Engine uses is a [`ValidatedReply`], which [`ScreenReply::bind`]
//! alone makes. (Code that links this crate can still call
//! [`ScreenReply::from_result`] and `bind` without a service: the type is
//! not a proof that the bytes came over the channel, and the channel's
//! authentication is the transport's.)
//!
//! # What a reply is trusted for
//!
//! A reply is trusted to say what the *pinned detectors* found. It is
//! **never** trusted to grant anything:
//!
//! - Its action is one of the restrict-only
//!   [`InspectionAction`]s. `Pass` means "this check adds no restriction". It
//!   is not a permit, and the Engine combines it with its own decisions
//!   through [`InspectionAction::restrict`], never in place of them.
//! - Its taint can only add to what the Engine derives from the zone itself.
//!   A reply for Zone 3 content that says "no taint" still taints: see
//!   [`ValidatedReply::taint_delta`].
//! - It carries no field for a compliance watch-list alert. A reply that has
//!   one does not parse, and [`ScreenReply::from_result`] never reads one
//!   (the alerts belong to the compliance store, and the specification says
//!   they are never returned to a caller).
//!
//! A service that is compromised, or simply wrong, can still say `Pass` about
//! content that deserved better. That is a limit of any detector, and the
//! contract cannot close it. What the Engine can do is measure how often it
//! happens: the sampled audit in [`crate::sample`] exists for that.
//!
//! # What the checks catch
//!
//! A reply is refused, and the call is treated as a miss, when it:
//!
//! - is larger than 256 KiB, is not JSON of exactly the expected shape, has a
//!   field this crate does not know, or has a version other than 1;
//! - answers a different request (the request digest it echoes does not match)
//!   or was produced by a different detector from the pin the Engine expects;
//! - has a score above 10,000 basis points, a detector identifier or custom
//!   class name outside a short charset, more than 256 findings or more than
//!   32 classes, a span that runs backwards or ends past the content it
//!   answers, or more cached windows than windows;
//! - says an action milder than one of its own findings, a highest score
//!   below one of its own findings, or that findings were left out when its
//!   list is not full;
//! - contradicts the request it answers: it says no window was scanned for
//!   content the scan does not exempt (empty content and the pinned Zone 1
//!   system prompt are the only exemptions), or more windows than the content
//!   has bytes;
//! - passes content whose highest score is at or over the block threshold of
//!   the pinned detector.
//!
//! # What the Engine derives instead of trusting
//!
//! Where a field follows from others the Engine already holds, the Engine
//! computes it and takes the more restrictive of the two, so a reply that
//! leaves out a flag its own findings call for does not get away with it. The
//! taint carries `sensitive_data` whenever the reply reports personal data, a
//! secret or an MNPI class (as a class or as a finding), and
//! `untrusted_content` for an injected-instruction or stealth-obfuscation
//! finding and for any Zone 3 content. The uncertainty flag is set whenever
//! the highest score is in the pinned detector's uncertain band. Neither can
//! be lowered by the service.
//!
//! # What this module does not do
//!
//! It does no I/O and no scanning. It does not sign the messages: the
//! channel between the Engine and the service is expected to be
//! authenticated and encrypted by the transport (mutual TLS between workload
//! identities). The echoed request digest binds a reply to its request
//! inside one channel; it does not authenticate the sender.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::{DataZone, Namespace, Sha256Digest, TaintFlags};
use tatarus_crypto::{frame_fields, sha256};
use tatarus_inspection::{
    DataClass, DetectorPin, FastPathInput, FastPathResult, Finding, FindingCategory,
    InspectionAction, MAX_NORMALIZE_BYTES, MAX_SCORE_BPS,
};

use crate::deadline::Direction;

/// The version of the wire format. A message with another version is refused
/// rather than read as if it were this one.
pub const WIRE_VERSION: u8 = 1;

/// The most content a request may carry: what the fast path can scan.
/// Content over it is an inspection failure, never a pass.
pub const MAX_CONTENT_BYTES: usize = MAX_NORMALIZE_BYTES;

/// The most bytes of a request on the wire. A JSON string spends at most six
/// bytes (`\u00XX`) on one byte of content.
pub const MAX_REQUEST_BYTES: usize = MAX_CONTENT_BYTES * 6 + 4096;

/// The most bytes of a reply on the wire.
pub const MAX_REPLY_BYTES: usize = 256 * 1024;

/// The most findings a reply carries. The service drops the least restrictive
/// ones past this and says how many in `findings_omitted`.
pub const MAX_FINDINGS: usize = 256;

/// The most data classes a reply carries. A service that finds more fails the
/// reply rather than drop a class: a dropped class is a hidden one.
pub const MAX_CLASSES: usize = 32;

/// The longest detector identifier or custom class name, in bytes.
pub const MAX_IDENTIFIER_BYTES: usize = 64;

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    /// The tenant is not a valid namespace.
    #[error("the tenant is not a valid namespace")]
    BadTenant,
    /// The content is larger than the fast path scans.
    #[error("the content is larger than the fast path scans")]
    ContentTooLarge,
    /// Content outside Zone 1 is marked as the pinned system prompt, which
    /// would exempt it from the scans.
    #[error("only Zone 1 content may be marked as the pinned system prompt")]
    PinnedOutsideZone1,
    /// The message is larger than the contract allows.
    #[error("the message is larger than the contract allows")]
    TooLarge,
    /// The message is not a request of the expected shape.
    #[error("the message is not a valid request")]
    Malformed,
    /// The message has a version this crate does not speak.
    #[error("the message has an unsupported version")]
    UnsupportedVersion,
    /// The message could not be encoded.
    #[error("the request could not be encoded")]
    Encode,
}

/// Why a reply was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplyError {
    /// The message is larger than the contract allows.
    #[error("the reply is larger than the contract allows")]
    TooLarge,
    /// The message is not a reply of the expected shape, or has a field this
    /// crate does not know.
    #[error("the message is not a valid reply")]
    Malformed,
    /// The message has a version this crate does not speak.
    #[error("the reply has an unsupported version")]
    UnsupportedVersion,
    /// A score is above 10,000 basis points.
    #[error("a score is above 10,000 basis points")]
    ScoreOutOfRange,
    /// A detector identifier or a custom class name is empty, too long or
    /// outside the allowed characters.
    #[error("an identifier is empty, too long or has characters outside the allowed set")]
    BadIdentifier,
    /// The reply has more findings than allowed.
    #[error("the reply has too many findings")]
    TooManyFindings,
    /// The reply has more data classes than allowed.
    #[error("the reply has too many data classes")]
    TooManyClasses,
    /// A data class is listed twice.
    #[error("a data class is listed more than once")]
    DuplicateClass,
    /// A finding's span runs backwards or past the end of the content the
    /// request carried.
    #[error("a finding has an impossible span")]
    BadSpan,
    /// The reply's window counts cannot be true: more windows were cached
    /// than were scanned, or more windows were scanned than the content has
    /// bytes to start one at.
    #[error("the reply's window counts are impossible")]
    WindowCounts,
    /// The reply says no window was scanned, and the request had content that
    /// the scan does not exempt. A scanner that scanned nothing has not
    /// inspected anything, whatever else the reply says.
    #[error("the reply says nothing was scanned, for a request that had content to scan")]
    NothingScanned,
    /// The reply's highest score is below the score of one of its own
    /// findings.
    #[error("the reply's highest score is below the score of one of its findings")]
    ScoreBelowFinding,
    /// The reply passes content whose highest score is at or over the block
    /// threshold of the detector the Engine pinned.
    #[error("the reply passes content that scored at or over the block threshold")]
    PassAtBlockingScore,
    /// The reply says findings were left out, but its list of findings is not
    /// full, so nothing explains why any were left out.
    #[error("the reply says findings were left out but its list is not full")]
    OmittedWithoutFullList,
    /// The reply's action is milder than one of its own findings.
    #[error("the reply's action is milder than one of its findings")]
    ActionBelowFinding,
    /// The reply answers a different request.
    #[error("the reply does not answer this request")]
    RequestMismatch,
    /// The reply was produced by a different detector from the pinned one.
    #[error("the reply was produced by a different detector from the pinned one")]
    PinMismatch,
    /// The reply could not be built or encoded.
    #[error("the reply could not be built")]
    Encode,
}

fn is_identifier(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_IDENTIFIER_BYTES
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// What the Engine derives from the zone alone, whatever a service says:
/// Zone 3 content taints the tree as untrusted content.
fn zone_taint_floor(zone: DataZone) -> TaintFlags {
    match zone {
        DataZone::Zone3 => TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        },
        DataZone::Zone1 | DataZone::Zone2 => TaintFlags::CLEAN,
    }
}

// ---------------------------------------------------------------------------
// Request
// ---------------------------------------------------------------------------

/// A request to screen one piece of content.
///
/// The fields are private and the only constructors validate, so a value of
/// this type is a request the service may be sent. The content never appears
/// in `Debug` output: it may hold the secrets the scan is looking for.
#[derive(Clone, PartialEq, Eq)]
pub struct ScreenRequest {
    direction: Direction,
    tenant: Namespace,
    policy_bundle_digest: Sha256Digest,
    pin_digest: Sha256Digest,
    zone: DataZone,
    is_pinned_system_prompt: bool,
    content: String,
    digest: Sha256Digest,
}

impl fmt::Debug for ScreenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScreenRequest")
            .field("direction", &self.direction)
            .field("tenant", &self.tenant)
            .field("zone", &self.zone)
            .field("is_pinned_system_prompt", &self.is_pinned_system_prompt)
            .field("content_bytes", &self.content.len())
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct WireRequestOut<'a> {
    v: u8,
    direction: Direction,
    tenant: &'a Namespace,
    policy_bundle_digest: &'a Sha256Digest,
    pin_digest: &'a Sha256Digest,
    zone: DataZone,
    is_pinned_system_prompt: bool,
    content: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequestIn {
    v: u8,
    direction: Direction,
    tenant: Namespace,
    policy_bundle_digest: Sha256Digest,
    pin_digest: Sha256Digest,
    zone: DataZone,
    is_pinned_system_prompt: bool,
    content: String,
}

impl ScreenRequest {
    /// Builds the request for `input`, to be scanned by the detector `pin`
    /// names.
    ///
    /// # Errors
    /// [`RequestError`] when the tenant is not a valid namespace, the content
    /// is over [`MAX_CONTENT_BYTES`], or the content is marked as the pinned
    /// system prompt outside Zone 1.
    pub fn from_input(
        direction: Direction,
        pin: &DetectorPin,
        input: &FastPathInput<'_>,
    ) -> Result<Self, RequestError> {
        let tenant = Namespace::parse(input.tenant).map_err(|_| RequestError::BadTenant)?;
        Self::build(
            direction,
            tenant,
            input.policy_bundle_digest,
            pin.pin_digest(),
            input.zone,
            input.is_pinned_system_prompt,
            input.content.to_owned(),
        )
    }

    fn build(
        direction: Direction,
        tenant: Namespace,
        policy_bundle_digest: Sha256Digest,
        pin_digest: Sha256Digest,
        zone: DataZone,
        is_pinned_system_prompt: bool,
        content: String,
    ) -> Result<Self, RequestError> {
        if content.len() > MAX_CONTENT_BYTES {
            return Err(RequestError::ContentTooLarge);
        }
        // The library exempts the pinned system prompt from the scans only in
        // Zone 1. The contract refuses the combination that would ask for the
        // exemption anywhere else, so the exemption cannot be requested by a
        // mistake in the caller.
        if is_pinned_system_prompt && zone != DataZone::Zone1 {
            return Err(RequestError::PinnedOutsideZone1);
        }
        let digest = request_digest(
            direction,
            &tenant,
            &policy_bundle_digest,
            &pin_digest,
            zone,
            is_pinned_system_prompt,
            &content,
        );
        Ok(Self {
            direction,
            tenant,
            policy_bundle_digest,
            pin_digest,
            zone,
            is_pinned_system_prompt,
            content,
            digest,
        })
    }

    /// The input the service gives its scanner.
    #[must_use]
    pub fn as_input(&self) -> FastPathInput<'_> {
        FastPathInput {
            tenant: self.tenant.as_ref(),
            policy_bundle_digest: self.policy_bundle_digest,
            zone: self.zone,
            is_pinned_system_prompt: self.is_pinned_system_prompt,
            content: &self.content,
        }
    }

    /// Which scan this is.
    #[must_use]
    pub const fn direction(&self) -> Direction {
        self.direction
    }

    /// The zone of the content.
    #[must_use]
    pub const fn zone(&self) -> DataZone {
        self.zone
    }

    /// The digest of the detector pin the Engine expects the scan to use.
    #[must_use]
    pub const fn pin_digest(&self) -> &Sha256Digest {
        &self.pin_digest
    }

    /// The digest that a reply echoes to show which request it answers. It
    /// covers every field of the request.
    #[must_use]
    pub const fn digest(&self) -> &Sha256Digest {
        &self.digest
    }

    /// The length of the content in bytes.
    #[must_use]
    pub fn content_len(&self) -> usize {
        self.content.len()
    }

    /// The request as JSON.
    ///
    /// # Errors
    /// [`RequestError::Encode`] if encoding fails, which it cannot for a
    /// value of this type.
    pub fn to_json(&self) -> Result<Vec<u8>, RequestError> {
        serde_json::to_vec(&WireRequestOut {
            v: WIRE_VERSION,
            direction: self.direction,
            tenant: &self.tenant,
            policy_bundle_digest: &self.policy_bundle_digest,
            pin_digest: &self.pin_digest,
            zone: self.zone,
            is_pinned_system_prompt: self.is_pinned_system_prompt,
            content: &self.content,
        })
        .map_err(|_| RequestError::Encode)
    }

    /// Reads a request from JSON. This is the service's side of the contract.
    ///
    /// # Errors
    /// [`RequestError`] for a message over [`MAX_REQUEST_BYTES`], one that is
    /// not exactly the expected shape, one with another version, or one that
    /// [`ScreenRequest::from_input`] would have refused.
    pub fn from_json(bytes: &[u8]) -> Result<Self, RequestError> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(RequestError::TooLarge);
        }
        let wire: WireRequestIn =
            serde_json::from_slice(bytes).map_err(|_| RequestError::Malformed)?;
        if wire.v != WIRE_VERSION {
            return Err(RequestError::UnsupportedVersion);
        }
        Self::build(
            wire.direction,
            wire.tenant,
            wire.policy_bundle_digest,
            wire.pin_digest,
            wire.zone,
            wire.is_pinned_system_prompt,
            wire.content,
        )
    }
}

fn request_digest(
    direction: Direction,
    tenant: &Namespace,
    policy_bundle_digest: &Sha256Digest,
    pin_digest: &Sha256Digest,
    zone: DataZone,
    is_pinned_system_prompt: bool,
    content: &str,
) -> Sha256Digest {
    // The content is hashed on its own so that the framed bytes stay small.
    let content_digest = sha256(content.as_bytes());
    let zone = [zone.as_number()];
    let pinned = [u8::from(is_pinned_system_prompt)];
    sha256(&frame_fields(&[
        b"tatarus/fast-path-request/v1",
        direction.as_str().as_bytes(),
        tenant.as_ref().as_bytes(),
        policy_bundle_digest.as_bytes(),
        pin_digest.as_bytes(),
        &zone,
        &pinned,
        content_digest.as_bytes(),
    ]))
}

// ---------------------------------------------------------------------------
// Reply
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTaint {
    untrusted_content: bool,
    sensitive_data: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFinding {
    category: FindingCategory,
    detector_id: String,
    score_bps: u16,
    action: InspectionAction,
    span: Option<(usize, usize)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireReply {
    v: u8,
    request_digest: Sha256Digest,
    pin_digest: Sha256Digest,
    action: InspectionAction,
    max_score_bps: u16,
    has_uncertain_score: bool,
    taint_delta: WireTaint,
    detected_classes: Vec<DataClass>,
    findings: Vec<WireFinding>,
    findings_omitted: u32,
    windows_total: u32,
    windows_cached: u32,
}

impl From<TaintFlags> for WireTaint {
    fn from(flags: TaintFlags) -> Self {
        Self {
            untrusted_content: flags.untrusted_content,
            sensitive_data: flags.sensitive_data,
        }
    }
}

impl From<WireTaint> for TaintFlags {
    fn from(wire: WireTaint) -> Self {
        Self {
            untrusted_content: wire.untrusted_content,
            sensitive_data: wire.sensitive_data,
        }
    }
}

impl From<&Finding> for WireFinding {
    fn from(finding: &Finding) -> Self {
        Self {
            category: finding.category,
            detector_id: finding.detector_id.clone(),
            score_bps: finding.score_bps,
            action: finding.action,
            span: finding.span,
        }
    }
}

impl From<WireFinding> for Finding {
    fn from(wire: WireFinding) -> Self {
        Self {
            category: wire.category,
            detector_id: wire.detector_id,
            score_bps: wire.score_bps,
            action: wire.action,
            span: wire.span,
        }
    }
}

/// A reply that has been read and checked for shape, and not yet checked
/// against the request it answers. Call [`ScreenReply::bind`] for that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenReply {
    request_digest: Sha256Digest,
    pin_digest: Sha256Digest,
    action: InspectionAction,
    max_score_bps: u16,
    has_uncertain_score: bool,
    taint_delta: TaintFlags,
    detected_classes: BTreeSet<DataClass>,
    findings: Vec<Finding>,
    findings_omitted: u32,
    windows_total: u32,
    windows_cached: u32,
}

impl ScreenReply {
    /// Builds the reply to `request` from what the service's scanner found.
    /// This is the service's side of the contract.
    ///
    /// It reads the action, the score, the uncertainty flag, the taint, the
    /// classes, the findings and the window counts. It does not read the
    /// compliance surveillance alerts, so they cannot leave through it. When
    /// there are more than [`MAX_FINDINGS`] findings it keeps the most
    /// restrictive and counts the rest in `findings_omitted`.
    ///
    /// # Errors
    /// [`ReplyError`] when the result is not one a reply can carry: a score
    /// over 10,000, an identifier outside the charset, more than
    /// [`MAX_CLASSES`] classes, an action milder than one of its findings,
    /// or any of the contradictions [`ScreenReply::bind`] refuses (no window
    /// scanned for content that has to be scanned, a span past the end of the
    /// content, a pass at a blocking score). The service answers with an
    /// error and the Engine takes a miss: a result that cannot be told
    /// truthfully is not told.
    pub fn from_result(
        request: &ScreenRequest,
        pin: &DetectorPin,
        result: &FastPathResult,
    ) -> Result<Self, ReplyError> {
        let (findings, omitted) = keep_most_restrictive(&result.findings);
        let reply = Self {
            request_digest: request.digest,
            pin_digest: pin.pin_digest(),
            action: result.action,
            max_score_bps: result.max_score_bps,
            has_uncertain_score: result.has_uncertain_score,
            taint_delta: result.taint_delta,
            detected_classes: result.detected_classes.clone(),
            findings,
            findings_omitted: omitted,
            windows_total: saturating_u32(result.windows_total),
            windows_cached: saturating_u32(result.windows_cached),
        };
        reply.validate()?;
        reply.check_against(request, pin)?;
        Ok(reply)
    }

    /// The reply as JSON.
    ///
    /// # Errors
    /// [`ReplyError::Encode`] if encoding fails, which it cannot for a value
    /// of this type.
    pub fn to_json(&self) -> Result<Vec<u8>, ReplyError> {
        serde_json::to_vec(&WireReply {
            v: WIRE_VERSION,
            request_digest: self.request_digest,
            pin_digest: self.pin_digest,
            action: self.action,
            max_score_bps: self.max_score_bps,
            has_uncertain_score: self.has_uncertain_score,
            taint_delta: self.taint_delta.into(),
            detected_classes: self.detected_classes.iter().cloned().collect(),
            findings: self.findings.iter().map(WireFinding::from).collect(),
            findings_omitted: self.findings_omitted,
            windows_total: self.windows_total,
            windows_cached: self.windows_cached,
        })
        .map_err(|_| ReplyError::Encode)
    }

    /// Reads a reply from JSON and checks its shape. This is the Engine's
    /// side of the contract. The reply is not yet known to answer any
    /// request: call [`ScreenReply::bind`].
    ///
    /// # Errors
    /// [`ReplyError`] for any of the refusals listed in the module
    /// documentation that do not need the request.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ReplyError> {
        if bytes.len() > MAX_REPLY_BYTES {
            return Err(ReplyError::TooLarge);
        }
        let wire: WireReply = serde_json::from_slice(bytes).map_err(|_| ReplyError::Malformed)?;
        if wire.v != WIRE_VERSION {
            return Err(ReplyError::UnsupportedVersion);
        }
        if wire.detected_classes.len() > MAX_CLASSES {
            return Err(ReplyError::TooManyClasses);
        }
        if wire.findings.len() > MAX_FINDINGS {
            return Err(ReplyError::TooManyFindings);
        }
        let class_count = wire.detected_classes.len();
        let detected_classes: BTreeSet<DataClass> = wire.detected_classes.into_iter().collect();
        if detected_classes.len() != class_count {
            return Err(ReplyError::DuplicateClass);
        }
        let reply = Self {
            request_digest: wire.request_digest,
            pin_digest: wire.pin_digest,
            action: wire.action,
            max_score_bps: wire.max_score_bps,
            has_uncertain_score: wire.has_uncertain_score,
            taint_delta: wire.taint_delta.into(),
            detected_classes,
            findings: wire.findings.into_iter().map(Finding::from).collect(),
            findings_omitted: wire.findings_omitted,
            windows_total: wire.windows_total,
            windows_cached: wire.windows_cached,
        };
        reply.validate()?;
        Ok(reply)
    }

    fn validate(&self) -> Result<(), ReplyError> {
        if self.max_score_bps > MAX_SCORE_BPS {
            return Err(ReplyError::ScoreOutOfRange);
        }
        if self.detected_classes.len() > MAX_CLASSES {
            return Err(ReplyError::TooManyClasses);
        }
        for class in &self.detected_classes {
            if let DataClass::Custom(name) = class
                && !is_identifier(name)
            {
                return Err(ReplyError::BadIdentifier);
            }
        }
        if self.findings.len() > MAX_FINDINGS {
            return Err(ReplyError::TooManyFindings);
        }
        for finding in &self.findings {
            if finding.score_bps > MAX_SCORE_BPS {
                return Err(ReplyError::ScoreOutOfRange);
            }
            if !is_identifier(&finding.detector_id) {
                return Err(ReplyError::BadIdentifier);
            }
            if let Some((start, end)) = finding.span
                && (start > end || end > MAX_CONTENT_BYTES)
            {
                return Err(ReplyError::BadSpan);
            }
            if finding.action > self.action {
                return Err(ReplyError::ActionBelowFinding);
            }
        }
        // The highest score is the highest over every window and finding, so
        // it cannot be below one that the reply itself carries.
        if self
            .findings
            .iter()
            .any(|finding| finding.score_bps > self.max_score_bps)
        {
            return Err(ReplyError::ScoreBelowFinding);
        }
        // Findings are dropped only to fit the cap, so a reply that says some
        // were dropped has a full list.
        if self.findings_omitted > 0 && self.findings.len() != MAX_FINDINGS {
            return Err(ReplyError::OmittedWithoutFullList);
        }
        if self.windows_cached > self.windows_total {
            return Err(ReplyError::WindowCounts);
        }
        Ok(())
    }

    /// The checks that need the request and the pin the Engine holds: that
    /// the reply answers this request, that the pinned detector produced it,
    /// and that it does not contradict what the request carried.
    ///
    /// A reply that fails any of them is one no conforming scanner makes for
    /// this request, whatever it was asked to scan. The service runs the same
    /// checks before it sends a reply, so a result it could not tell
    /// truthfully is an error on its side rather than a miss on the Engine's.
    fn check_against(&self, request: &ScreenRequest, pin: &DetectorPin) -> Result<(), ReplyError> {
        if self.request_digest != request.digest {
            return Err(ReplyError::RequestMismatch);
        }
        // The Engine expects the detector it pinned. A reply from another
        // version, even a newer one, is a miss: its thresholds are not the
        // ones the Engine calibrated its escalation band against.
        if self.pin_digest != pin.pin_digest() || request.pin_digest != self.pin_digest {
            return Err(ReplyError::PinMismatch);
        }
        let content_len = request.content.len();
        // The Engine holds what the service was asked to scan, so it knows
        // what the scan cannot have been. Empty content and the pinned system
        // prompt are the only inputs the scanner reads as no window; for
        // anything else, "no windows" says the scan never ran.
        if self.windows_total == 0 && content_len > 0 && !request.is_pinned_system_prompt {
            return Err(ReplyError::NothingScanned);
        }
        // Windows start at distinct byte offsets and are not empty, so there
        // are never more of them than bytes.
        let windows_fit =
            usize::try_from(self.windows_total).is_ok_and(|windows| windows <= content_len);
        if !windows_fit {
            return Err(ReplyError::WindowCounts);
        }
        // A span is a position in the content, or in a window of it. It
        // cannot end beyond the content.
        if self
            .findings
            .iter()
            .filter_map(|finding| finding.span)
            .any(|(_, end)| end > content_len)
        {
            return Err(ReplyError::BadSpan);
        }
        // A blocking score is not a pass. The converse is not checked: a
        // score at the block threshold need not carry the action `Block`
        // (an ambiguous watch-list hit scores 7,500 and asks for approval).
        if self.action == InspectionAction::Pass && pin.is_blocking(self.max_score_bps) {
            return Err(ReplyError::PassAtBlockingScore);
        }
        Ok(())
    }

    /// What the findings and classes of this reply imply for the taint of the
    /// tree, whatever the reply's own `taint_delta` says. Every category and
    /// class is decided by name, so adding one to the scanner's vocabulary
    /// does not compile until someone decides what it implies.
    fn implied_taint(&self) -> TaintFlags {
        let mut implied = TaintFlags::CLEAN;
        for class in &self.detected_classes {
            match class {
                DataClass::PersonalData | DataClass::Secret | DataClass::Mnpi => {
                    implied.sensitive_data = true;
                }
                // These classes say the content is not sensitive, or name a
                // class this crate has no rule for: the service's own taint
                // stands for them.
                DataClass::Public | DataClass::Internal | DataClass::Custom(_) => {}
            }
        }
        for finding in &self.findings {
            match finding.category {
                FindingCategory::Secret
                | FindingCategory::PersonalData
                | FindingCategory::RestrictedList
                | FindingCategory::AmbiguousMnpi => implied.sensitive_data = true,
                FindingCategory::InjectedInstruction | FindingCategory::StealthObfuscation => {
                    implied.untrusted_content = true;
                }
                // A cloud guardrail says what it found in the taint it
                // returns; nothing is implied by the category alone.
                FindingCategory::CloudGuardrail => {}
            }
        }
        implied
    }

    /// Checks that this reply answers `request`, was produced by the pinned
    /// detector `pin` and does not contradict the request, and returns what
    /// the Engine may use.
    ///
    /// What comes back is never milder than what was sent. The taint is the
    /// reply's, joined with what the zone implies and with what the reply's
    /// own findings and classes imply, and the uncertainty flag is the
    /// reply's, or true when the reply's highest score is in the pinned
    /// detector's uncertain band. A service that leaves out a flag its own
    /// findings call for gets the flag set for it.
    ///
    /// # Errors
    /// [`ReplyError::RequestMismatch`] when the reply echoes the digest of
    /// another request, [`ReplyError::PinMismatch`] when it was produced by a
    /// detector other than `pin`, and for a reply that contradicts the
    /// request or itself: [`ReplyError::NothingScanned`] (no window scanned
    /// for content that has to be scanned), [`ReplyError::WindowCounts`]
    /// (more windows than bytes), [`ReplyError::BadSpan`] (a span past the
    /// end of the content) and [`ReplyError::PassAtBlockingScore`].
    pub fn bind(
        self,
        request: &ScreenRequest,
        pin: &DetectorPin,
    ) -> Result<ValidatedReply, ReplyError> {
        self.check_against(request, pin)?;
        let taint_delta = self
            .taint_delta
            .join(zone_taint_floor(request.zone))
            .join(self.implied_taint());
        let has_uncertain_score = self.has_uncertain_score || pin.is_uncertain(self.max_score_bps);
        Ok(ValidatedReply {
            request_digest: self.request_digest,
            action: self.action,
            max_score_bps: self.max_score_bps,
            has_uncertain_score,
            taint_delta,
            detected_classes: self.detected_classes,
            findings: self.findings,
            findings_omitted: self.findings_omitted,
            windows_total: self.windows_total,
            windows_cached: self.windows_cached,
        })
    }
}

fn saturating_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Keeps at most [`MAX_FINDINGS`] findings, the most restrictive first, in
/// their original order, and counts those left out.
fn keep_most_restrictive(findings: &[Finding]) -> (Vec<Finding>, u32) {
    if findings.len() <= MAX_FINDINGS {
        return (findings.to_vec(), 0);
    }
    let mut order: Vec<usize> = (0..findings.len()).collect();
    // Most restrictive action first, then highest score, then earliest.
    order.sort_by(|&a, &b| {
        let (fa, fb) = (findings.get(a), findings.get(b));
        let key = |f: Option<&Finding>| f.map(|f| (f.action, f.score_bps));
        key(fb).cmp(&key(fa)).then(a.cmp(&b))
    });
    order.truncate(MAX_FINDINGS);
    order.sort_unstable();
    let kept: Vec<Finding> = order
        .iter()
        .filter_map(|&index| findings.get(index).cloned())
        .collect();
    let omitted = saturating_u32(findings.len().saturating_sub(kept.len()));
    (kept, omitted)
}

/// A reply that has been checked against its request and the pinned detector.
/// It is the only form in which the Engine uses a fast-path answer, and the
/// only way to make one is [`ScreenReply::bind`].
///
/// It carries the digest of the request it answers, so code further along
/// (the router, the receipt) can check that the answer it was handed is the
/// answer to the call it is deciding. The type does not prove that the bytes
/// came from the service: [`ScreenReply::from_result`] and `bind` are public,
/// so code that links this crate can make one without a service, and the
/// authentication of the channel is the transport's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedReply {
    request_digest: Sha256Digest,
    action: InspectionAction,
    max_score_bps: u16,
    has_uncertain_score: bool,
    taint_delta: TaintFlags,
    detected_classes: BTreeSet<DataClass>,
    findings: Vec<Finding>,
    findings_omitted: u32,
    windows_total: u32,
    windows_cached: u32,
}

impl ValidatedReply {
    /// The digest of the request this reply answers: the same value as
    /// [`ScreenRequest::digest`] for the request it was bound to.
    #[must_use]
    pub const fn request_digest(&self) -> &Sha256Digest {
        &self.request_digest
    }

    /// The restrict-only action. `Pass` adds no restriction and grants
    /// nothing: combine it with [`InspectionAction::restrict`].
    #[must_use]
    pub const fn action(&self) -> InspectionAction {
        self.action
    }

    /// The highest score of any window, in basis points.
    #[must_use]
    pub const fn max_score_bps(&self) -> u16 {
        self.max_score_bps
    }

    /// Whether any window scored in the detector's uncertain band, which is
    /// one of the reasons to escalate to the deep path. It is the service's
    /// flag, or true when the highest score is in the pinned detector's
    /// uncertain band, so a service cannot suppress it.
    #[must_use]
    pub const fn has_uncertain_score(&self) -> bool {
        self.has_uncertain_score
    }

    /// The taint to join into the tree. It is the service's taint joined with
    /// what the zone alone implies and with what the reply's own findings and
    /// classes imply, so a service cannot lower it: Zone 3 content always
    /// carries `untrusted_content`, and a reply that reports personal data, a
    /// secret or an MNPI class always carries `sensitive_data`.
    #[must_use]
    pub const fn taint_delta(&self) -> TaintFlags {
        self.taint_delta
    }

    /// The sensitive data classes found.
    #[must_use]
    pub const fn detected_classes(&self) -> &BTreeSet<DataClass> {
        &self.detected_classes
    }

    /// The findings, without the text they matched.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// How many findings the service dropped to fit the reply.
    #[must_use]
    pub const fn findings_omitted(&self) -> u32 {
        self.findings_omitted
    }

    /// The windows scanned and how many of them came from the cache.
    #[must_use]
    pub const fn windows(&self) -> (u32, u32) {
        (self.windows_total, self.windows_cached)
    }
}
