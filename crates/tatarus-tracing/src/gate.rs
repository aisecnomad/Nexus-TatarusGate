//! Per-gate span instrumentation.
//!
//! [`GateSpan`] wraps a single gate with a `tracing` span that records the
//! gate number, its human-readable name, the decision and the reason code.
//! The span is entered on creation and exited when the gate result is
//! recorded via [`GateSpan::allow`], [`GateSpan::deny`] or
//! [`GateSpan::outage`]. The fields are written as span attributes that an
//! OpenTelemetry subscriber will export.
//!
//! This module opens no socket and reads no clock — the `tracing` subscriber
//! controls how spans are exported and timestamped.

use tatarus_core::{Reason, ReasonKind, Stage};

use crate::attrs;

/// The decision a gate reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// The gate allowed the call to proceed.
    Allow,
    /// The gate denied the call with a deterministic decision.
    Deny,
    /// The gate could not decide because a dependency was unavailable.
    Outage,
    /// The call is held for human approval.
    Pending,
}

impl Decision {
    /// The attribute value written to the span.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Outage => "outage",
            Self::Pending => "pending",
        }
    }
}

impl From<ReasonKind> for Decision {
    fn from(kind: ReasonKind) -> Self {
        match kind {
            ReasonKind::Refusal => Self::Deny,
            ReasonKind::Throttled => Self::Deny,
            ReasonKind::Outage => Self::Outage,
            ReasonKind::Pending => Self::Pending,
            ReasonKind::OutcomeUnknown => Self::Outage,
        }
    }
}

/// A `tracing` span that covers one enforcement gate.
///
/// Create it at the start of a gate, then call exactly one of [`allow`],
/// [`deny`] or [`outage`] when the gate completes. The span is entered
/// immediately and exited when the result method is called.
///
/// [`allow`]: GateSpan::allow
/// [`deny`]: GateSpan::deny
/// [`outage`]: GateSpan::outage
#[must_use = "a gate span must be completed with allow, deny or outage"]
pub struct GateSpan {
    stage: Stage,
    _entered: tracing::span::EnteredSpan,
}

impl GateSpan {
    /// Opens a span for `stage`.
    ///
    /// The span is entered immediately. The caller must complete it with one
    /// of the result methods before it is dropped.
    pub fn enter(stage: Stage) -> Self {
        let span = tracing::info_span!(
            "tatarus.gate",
            { attrs::TATARUS_GATE } = stage.gate(),
            { attrs::TATARUS_GATE_NAME } = gate_name(stage),
            { attrs::TATARUS_DECISION } = tracing::field::Empty,
            { attrs::TATARUS_REASON } = tracing::field::Empty,
        );
        let entered = span.entered();
        Self {
            stage,
            _entered: entered,
        }
    }

    /// The gate the span covers.
    #[must_use]
    pub const fn stage(&self) -> Stage {
        self.stage
    }

    /// Records that the gate allowed the call.
    pub fn allow(self) {
        self.record_decision(Decision::Allow, None);
    }

    /// Records that the gate denied the call with `reason`.
    pub fn deny(self, reason: Reason) {
        let decision = Decision::from(reason.kind());
        self.record_decision(decision, Some(reason));
    }

    /// Records that the gate could not decide because a dependency was
    /// unavailable.
    pub fn outage(self) {
        self.record_decision(Decision::Outage, None);
    }

    fn record_decision(self, decision: Decision, reason: Option<Reason>) {
        let span = tracing::Span::current();
        span.record(attrs::TATARUS_DECISION, decision.as_str());
        if let Some(reason) = reason {
            span.record(attrs::TATARUS_REASON, reason.as_str());
        }
        // `self._entered` is dropped here, exiting the span.
    }
}

/// The human-readable name of a gate, for the `tatarus.gate.name` attribute.
const fn gate_name(stage: Stage) -> &'static str {
    match stage {
        Stage::Authenticate => "authenticate",
        Stage::VerifyTokens => "verify_token",
        Stage::Admit => "admit",
        Stage::Validate => "validate",
        Stage::Authorize => "authorize",
        Stage::InspectRequest => "inspect_request",
        Stage::Dispatch => "approve_dispatch",
        Stage::InspectAndRecord => "inspect_record_response",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_from_reason_kind_maps_correctly() {
        assert_eq!(Decision::from(ReasonKind::Refusal), Decision::Deny);
        assert_eq!(Decision::from(ReasonKind::Throttled), Decision::Deny);
        assert_eq!(Decision::from(ReasonKind::Outage), Decision::Outage);
        assert_eq!(Decision::from(ReasonKind::Pending), Decision::Pending);
        assert_eq!(
            Decision::from(ReasonKind::OutcomeUnknown),
            Decision::Outage,
        );
    }

    #[test]
    fn decision_as_str_is_lowercase_and_non_empty() {
        for decision in [
            Decision::Allow,
            Decision::Deny,
            Decision::Outage,
            Decision::Pending,
        ] {
            let s = decision.as_str();
            assert!(!s.is_empty());
            assert_eq!(s, s.to_ascii_lowercase(), "{s} not lowercase");
        }
    }

    #[test]
    fn gate_name_matches_every_stage() {
        for &stage in &[
            Stage::Authenticate,
            Stage::VerifyTokens,
            Stage::Admit,
            Stage::Validate,
            Stage::Authorize,
            Stage::InspectRequest,
            Stage::Dispatch,
            Stage::InspectAndRecord,
        ] {
            let name = gate_name(stage);
            assert!(!name.is_empty(), "gate {} has no name", stage.gate());
            assert!(
                !name.contains(char::is_whitespace),
                "gate {} name has whitespace",
                stage.gate(),
            );
        }
    }

    #[test]
    fn gate_span_enter_and_allow() {
        let span = GateSpan::enter(Stage::Authenticate);
        assert_eq!(span.stage(), Stage::Authenticate);
        span.allow();
    }

    #[test]
    fn gate_span_enter_and_deny() {
        let span = GateSpan::enter(Stage::Authorize);
        span.deny(Reason::PolicyDenied);
    }

    #[test]
    fn gate_span_enter_and_outage() {
        let span = GateSpan::enter(Stage::Validate);
        span.outage();
    }

    #[test]
    fn every_stage_produces_a_valid_gate_span() {
        for &stage in &[
            Stage::Authenticate,
            Stage::VerifyTokens,
            Stage::Admit,
            Stage::Validate,
            Stage::Authorize,
            Stage::InspectRequest,
            Stage::Dispatch,
            Stage::InspectAndRecord,
        ] {
            let span = GateSpan::enter(stage);
            assert_eq!(span.stage(), stage);
            span.allow();
        }
    }
}
