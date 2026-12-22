//! Inference clients of Nexus TatarusGate: the fast-path content classifier
//! and the deep-path auditor, as clients of deployment-provided model
//! endpoints, holding the contracts of `tatarus-inspection`.
//!
//! # No model is in this repository
//!
//! This crate contains no model weights, no tokenizer and no prompt. A
//! deployment runs the classifier and the auditor as services of its own and
//! tells this crate where they are: an address, the SPIFFE ID the server must
//! prove, and a pin — a [`DetectorPin`] for the classifier, a [`ModelPin`]
//! (model identifier, weights digest, prompt-template digest and model family)
//! for the auditor. Every answer must echo the exact pin. An answer that
//! echoes another pin, or none, is refused, so a verdict from a model other
//! than the one that was measured and admitted never counts.
//!
//! # Every call has a deadline, and every failure fails closed
//!
//! Each remote call runs under `tokio::time::timeout` around connecting, both
//! TLS handshakes, sending and reading a bounded body. What a failure maps to
//! is fixed by the inspection crate, not chosen here:
//!
//! | Event | Auditor ([`AuditorClient`]) | Classifier ([`ClassifierClient`]) |
//! |---|---|---|
//! | Well-formed verdict, pin echoed | [`apply_audit_verdict`] | [`apply_content_classifier_verdict`], combined with [`InspectionAction::restrict`] |
//! | Deadline missed, inline mode | [`handle_inline_timeout_or_shed`] | deterministic result, flagged unavailable, plus [`handle_inline_timeout_or_shed`] |
//! | Deadline missed, hold mode | [`hold_timeout_outcome`]; the audit continues in a [`PendingAudit`] for the caller's pending ticket | — |
//! | Transport failure, HTTP status other than 200 | [`handle_deep_path_outage`] | deterministic result, flagged unavailable, plus taint. HTTP 424 preserves a known block for the whole batch |
//! | Body outside the fixed schema | [`AuditorResponse::parse_fail_closed`]: unsure, approval | deterministic result, flagged unavailable, plus taint |
//! | Pin not echoed, or auditor family is the proposer's | [`handle_deep_path_outage`] | deterministic result, flagged unavailable, plus taint |
//!
//! A model's verdict can only restrict, hold or raise taint. It never widens an
//! allow, never clears a deterministic finding and never grants a permit
//! (`INS-002`, `INS-003`, `INS-156..159`, `INS-163`).
//!
//! # What leaves this process, and what is logged
//!
//! The auditor receives the [`AuditorView`]'s public fields and the pin: goal
//! turns, approved purpose, tool name, argument zones (never values), the zone
//! and identifier of each source read, and the goal's assurance. Raw tool
//! output and the agent's reasoning are not in the view (`INS-140`,
//! `INS-141`). The classifier receives the normalised windows that are not
//! already in its verdict cache, the data zone and the pin. Caches hold
//! verdicts keyed by [`WindowCacheKey`], never content. Logs carry reasons,
//! status codes, counts and durations, never a body, a view or a secret.
//!
//! [`DetectorPin`]: tatarus_inspection::DetectorPin
//! [`WindowCacheKey`]: tatarus_inspection::WindowCacheKey
//! [`AuditorView`]: tatarus_inspection::AuditorView
//! [`AuditorResponse::parse_fail_closed`]: tatarus_inspection::AuditorResponse::parse_fail_closed
//! [`apply_audit_verdict`]: tatarus_inspection::apply_audit_verdict
//! [`apply_content_classifier_verdict`]: tatarus_inspection::apply_content_classifier_verdict
//! [`handle_inline_timeout_or_shed`]: tatarus_inspection::handle_inline_timeout_or_shed
//! [`handle_deep_path_outage`]: tatarus_inspection::handle_deep_path_outage
//! [`InspectionAction::restrict`]: tatarus_inspection::InspectionAction::restrict

pub mod auditor;
pub mod classifier;
pub mod pin;
mod transport;

pub use auditor::{
    AUDIT_PATH, AUDIT_REQUEST_SCHEMA, ApproverAvailability, AuditDecision, AuditOutcome,
    AuditReason, AuditorClient, AuditorConfigError, AuditorEndpoint, DEFAULT_HOLD_CONTINUATION,
    MAX_AUDIT_RESPONSE_BYTES, PendingAudit, hold_timeout_outcome,
};
pub use classifier::{
    CLASSIFY_BLOCKED_INCOMPLETE, CLASSIFY_PATH, CLASSIFY_REQUEST_SCHEMA, ClassifierClient,
    ClassifierEndpoint, ClassifierFailure, DEFAULT_CLASSIFIER_DEADLINE,
    MAX_CLASSIFY_RESPONSE_BYTES, RemoteScreen, ScreenError, ScreenOutcome,
};
pub use pin::{MAX_MODEL_FAMILY_BYTES, MAX_MODEL_ID_BYTES, MODEL_PIN_SCHEMA, ModelPin, PinError};
pub use transport::TransportFault;
