//! What a caller is told when a request does not go through.
//!
//! A caller gets a reason from a short fixed list, the stage that produced it
//! and the trace ID, and nothing else. Policy text, rule names, the content of
//! a finding and internal error messages stay in the receipt. Every service
//! and every enforcement point uses [`Refusal`] for that answer, so there is
//! one place where the rule is kept and no free-text field through which
//! detail could leak.

use serde::{Deserialize, Serialize};

use crate::ids::{OperationId, TraceId};
use crate::limits;
use crate::reason::{Reason, ReasonKind, Stage};

/// The answer to a request that was not served.
///
/// The type has no message field on purpose. Anything worth telling an
/// operator belongs in the receipt, which the operator reads with the trace
/// ID given here.
///
/// # Examples
///
/// ```
/// use tatarus_core::{Reason, Refusal, Stage};
///
/// let r = Refusal::new(Reason::PolicyDenied, Stage::Authorize);
/// assert_eq!(r.stage, Stage::Authorize);
/// assert!(r.retry_after_secs.is_none()); // policy denials are not retried
///
/// let outage = Refusal::new(Reason::DependencyUnavailable, Stage::VerifyTokens);
/// assert!(outage.retry_after_secs.is_some()); // outages carry a retry hint
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    /// Why, from the fixed list.
    pub reason: Reason,
    /// The gate that decided.
    pub stage: Stage,
    /// The trace to quote to an operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<TraceId>,
    /// Seconds after which a retry may succeed. Present exactly when the
    /// reason is one a caller should retry: an outage or a throttle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u32>,
    /// The operation whose outcome is unknown, for
    /// [`Reason::OutcomeUnknown`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
}

impl Refusal {
    /// A refusal for `reason` at `stage`.
    ///
    /// A reason that a caller should retry gets the default retry delay, and
    /// every other reason gets none, so a refusal can never invite a retry
    /// and an outage can never look final.
    #[must_use]
    pub fn new(reason: Reason, stage: Stage) -> Self {
        let retry_after_secs = reason
            .carries_retry_after()
            .then_some(limits::implementation::DEFAULT_RETRY_AFTER_SECS);
        Self {
            reason,
            stage,
            trace_id: None,
            retry_after_secs,
            operation_id: None,
        }
    }

    /// Adds the trace ID.
    #[must_use]
    pub fn with_trace(mut self, trace_id: TraceId) -> Self {
        self.trace_id = Some(trace_id);
        self
    }

    /// Sets how long the caller should wait before a retry. Ignored for a
    /// reason that must not be retried.
    #[must_use]
    pub fn with_retry_after_secs(mut self, secs: u32) -> Self {
        if self.reason.carries_retry_after() {
            self.retry_after_secs = Some(secs);
        }
        self
    }

    /// Names the operation whose outcome is unknown.
    #[must_use]
    pub fn with_operation(mut self, operation_id: OperationId) -> Self {
        self.operation_id = Some(operation_id);
        self
    }

    /// The HTTP status for this refusal.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        self.reason.http_status()
    }

    /// Whether this is a final answer that a retry of the same request will
    /// not change.
    #[must_use]
    pub fn is_final(&self) -> bool {
        match self.reason.kind() {
            ReasonKind::Refusal | ReasonKind::OutcomeUnknown => true,
            ReasonKind::Throttled | ReasonKind::Outage | ReasonKind::Pending => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_retryable_reasons_carry_a_retry_delay() {
        for reason in Reason::ALL {
            let refusal = Refusal::new(*reason, Stage::Authorize).with_retry_after_secs(7);
            assert_eq!(
                refusal.retry_after_secs.is_some(),
                reason.carries_retry_after(),
                "{reason}"
            );
        }
    }

    #[test]
    fn an_outage_is_never_final_and_a_denial_always_is() {
        assert!(Refusal::new(Reason::PolicyDenied, Stage::Authorize).is_final());
        assert!(Refusal::new(Reason::PolicyError, Stage::Authorize).is_final());
        assert!(Refusal::new(Reason::OutcomeUnknown, Stage::InspectAndRecord).is_final());
        assert!(!Refusal::new(Reason::DependencyUnavailable, Stage::Authorize).is_final());
        assert!(!Refusal::new(Reason::RateLimited, Stage::Admit).is_final());
    }

    #[test]
    fn wire_form_has_no_free_text() {
        let refusal = Refusal::new(Reason::PolicyDenied, Stage::Authorize)
            .with_trace(TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap());
        let json = serde_json::to_string(&refusal).unwrap();
        assert_eq!(
            json,
            r#"{"reason":"policy_denied","stage":"authorize","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}"#
        );
        let unknown = r#"{"reason":"policy_denied","stage":"authorize","message":"rule x"}"#;
        assert!(serde_json::from_str::<Refusal>(unknown).is_err());
    }
}
