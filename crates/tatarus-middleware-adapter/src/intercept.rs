//! Tool call interception.
//!
//! The adapter intercepts tool calls before they execute, sending
//! them to the Engine for a policy decision. The Engine responds with
//! allow, deny, or hold (wait for approval).

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, SpiffeId, ToolName, UnixMillis};

use crate::config::AssuranceLevel;

/// A tool call that the adapter intercepted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Intercept {
    /// The tool being called.
    tool_name: ToolName,
    /// Digest of the tool's canonical definition.
    tool_digest: Option<Sha256Digest>,
    /// The calling agent's workload identity.
    caller_id: SpiffeId,
    /// When the intercept was created.
    intercepted_at: UnixMillis,
    /// The assurance level of this enforcement point.
    assurance: AssuranceLevel,
}

impl Intercept {
    /// Creates a new intercept record.
    #[must_use]
    pub fn new(
        tool_name: ToolName,
        tool_digest: Option<Sha256Digest>,
        caller_id: SpiffeId,
        intercepted_at: UnixMillis,
        assurance: AssuranceLevel,
    ) -> Self {
        Self {
            tool_name,
            tool_digest,
            caller_id,
            intercepted_at,
            assurance,
        }
    }

    /// The tool name.
    #[must_use]
    pub fn tool_name(&self) -> &ToolName {
        &self.tool_name
    }

    /// The tool definition digest, if pinned.
    #[must_use]
    pub fn tool_digest(&self) -> Option<&Sha256Digest> {
        self.tool_digest.as_ref()
    }

    /// Who is calling.
    #[must_use]
    pub fn caller_id(&self) -> &SpiffeId {
        &self.caller_id
    }

    /// When the call was intercepted.
    #[must_use]
    pub fn intercepted_at(&self) -> UnixMillis {
        self.intercepted_at
    }

    /// The assurance level.
    #[must_use]
    pub fn assurance(&self) -> AssuranceLevel {
        self.assurance
    }
}

/// The result of sending an intercept to the Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InterceptResult {
    /// The call is allowed to proceed.
    Allow,
    /// The call is denied.
    Deny,
    /// The call is held pending human approval.
    Hold,
    /// The Engine was unreachable and the adapter failed open.
    FailedOpen,
    /// The Engine was unreachable and the adapter failed closed.
    FailedClosed,
}

impl InterceptResult {
    /// Whether the call may proceed.
    #[must_use]
    pub fn may_proceed(&self) -> bool {
        matches!(self, Self::Allow | Self::FailedOpen)
    }

    /// Whether the receipt should be marked lower assurance.
    #[must_use]
    pub fn lower_assurance(&self) -> bool {
        matches!(self, Self::FailedOpen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_may_proceed() {
        assert!(InterceptResult::Allow.may_proceed());
    }

    #[test]
    fn deny_may_not_proceed() {
        assert!(!InterceptResult::Deny.may_proceed());
    }

    #[test]
    fn hold_may_not_proceed() {
        assert!(!InterceptResult::Hold.may_proceed());
    }

    #[test]
    fn failed_open_may_proceed_but_lower_assurance() {
        assert!(InterceptResult::FailedOpen.may_proceed());
        assert!(InterceptResult::FailedOpen.lower_assurance());
    }

    #[test]
    fn failed_closed_may_not_proceed() {
        assert!(!InterceptResult::FailedClosed.may_proceed());
        assert!(!InterceptResult::FailedClosed.lower_assurance());
    }

    #[test]
    fn intercept_construction() {
        let intercept = Intercept::new(
            ToolName::parse("read_file").expect("valid"),
            None,
            SpiffeId::parse("spiffe://test.example/agent/a1").expect("valid"),
            UnixMillis(1_000_000),
            AssuranceLevel::Cooperative,
        );
        assert_eq!(intercept.tool_name().as_str(), "read_file");
        assert!(intercept.tool_digest().is_none());
        assert_eq!(intercept.assurance(), AssuranceLevel::Cooperative);
    }

    // --- Adversarial: exhaustive may_proceed/lower_assurance matrix ---

    #[test]
    fn all_results_may_proceed_matrix() {
        let cases: &[(InterceptResult, bool, bool)] = &[
            (InterceptResult::Allow, true, false),
            (InterceptResult::Deny, false, false),
            (InterceptResult::Hold, false, false),
            (InterceptResult::FailedOpen, true, true),
            (InterceptResult::FailedClosed, false, false),
        ];
        for (result, expect_proceed, expect_lower) in cases {
            assert_eq!(
                result.may_proceed(),
                *expect_proceed,
                "{result:?}.may_proceed()",
            );
            assert_eq!(
                result.lower_assurance(),
                *expect_lower,
                "{result:?}.lower_assurance()",
            );
        }
    }

    #[test]
    fn failed_open_always_lowers_assurance() {
        assert!(InterceptResult::FailedOpen.may_proceed());
        assert!(InterceptResult::FailedOpen.lower_assurance());
    }

    #[test]
    fn allow_does_not_lower_assurance() {
        assert!(InterceptResult::Allow.may_proceed());
        assert!(!InterceptResult::Allow.lower_assurance());
    }
}
