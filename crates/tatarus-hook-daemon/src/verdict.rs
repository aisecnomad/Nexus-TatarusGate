//! Hook verdict types.
//!
//! The daemon evaluates pre-tool and post-tool hooks and returns one of
//! four verdicts. In headless/CI sessions, `Ask` is promoted to `Deny`
//! because there is no human to answer.

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, SpiffeId, ToolName};

/// Which phase of the tool lifecycle this hook fires at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolPhase {
    /// Before the tool is invoked (gates 4-6).
    Pre,
    /// After the tool returns a result (gate 8).
    Post,
}

/// A tool request submitted to the hook daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRequest {
    /// The phase this hook fires at.
    pub phase: ToolPhase,
    /// Identity of the agent's delegation tree.
    pub tree_id: SpiffeId,
    /// The tool being invoked.
    pub tool_name: ToolName,
    /// Digest of the serialised arguments.
    pub argument_digest: Sha256Digest,
    /// Whether the tool will perform a network call.
    pub is_networked: bool,
}

/// The daemon's verdict on a hook request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HookVerdict {
    /// The tool call is allowed to proceed.
    Allow,
    /// The tool call is denied.
    Deny(HookDenyReason),
    /// The daemon needs the developer to answer a question before
    /// proceeding. In headless mode this becomes [`HookVerdict::Deny`].
    Ask {
        /// The question to present to the developer.
        question: String,
    },
    /// The tool call is allowed, but with modified arguments.
    Modify {
        /// Digest of the replacement arguments.
        replacement_digest: Sha256Digest,
    },
}

/// Why the hook daemon denied a tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HookDenyReason {
    /// The policy bundle denied the action.
    PolicyDenied {
        /// Which rule caused the denial.
        rule_id: String,
    },
    /// The policy bundle is stale and the offline profile denies
    /// networked actions.
    OfflineNetworkDenied,
    /// The skill digest does not match the Registry entry.
    SkillMismatch,
    /// The session has no transaction (skill verification failed at
    /// start, so no txn was obtained).
    NoTransaction,
    /// The tree or workload has been revoked.
    Revoked,
    /// The peer credential was not verified.
    PeerNotVerified,
}

/// Resolves an `Ask` verdict in a headless session.
///
/// In headless/CI runs there is no human to answer the question, so
/// `Ask` is promoted to `Deny`.
#[must_use]
pub fn resolve_headless(verdict: HookVerdict) -> HookVerdict {
    match verdict {
        HookVerdict::Ask { question } => HookVerdict::Deny(HookDenyReason::PolicyDenied {
            rule_id: format!("headless_promotion:{question}"),
        }),
        other @ (HookVerdict::Allow | HookVerdict::Deny(_) | HookVerdict::Modify { .. }) => other,
    }
}

/// Resolves a verdict in the offline profile.
///
/// When the policy bundle is stale, the offline profile allows local
/// (non-networked) operations but denies anything that would use the
/// network.
#[must_use]
pub fn resolve_offline(request: &ToolRequest) -> HookVerdict {
    if request.is_networked {
        HookVerdict::Deny(HookDenyReason::OfflineNetworkDenied)
    } else {
        HookVerdict::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/tree/t1").expect("valid")
    }

    fn tool() -> ToolName {
        ToolName::parse("file_read").expect("valid")
    }

    fn digest() -> Sha256Digest {
        Sha256Digest::from_bytes([1; 32])
    }

    fn request(networked: bool) -> ToolRequest {
        ToolRequest {
            phase: ToolPhase::Pre,
            tree_id: tree(),
            tool_name: tool(),
            argument_digest: digest(),
            is_networked: networked,
        }
    }

    #[test]
    fn headless_promotes_ask_to_deny() {
        let v = HookVerdict::Ask {
            question: "run rm -rf?".to_string(),
        };
        let resolved = resolve_headless(v);
        assert!(matches!(
            resolved,
            HookVerdict::Deny(HookDenyReason::PolicyDenied { .. })
        ));
    }

    #[test]
    fn headless_preserves_allow() {
        let v = HookVerdict::Allow;
        assert_eq!(resolve_headless(v), HookVerdict::Allow);
    }

    #[test]
    fn headless_preserves_deny() {
        let v = HookVerdict::Deny(HookDenyReason::Revoked);
        assert_eq!(
            resolve_headless(v),
            HookVerdict::Deny(HookDenyReason::Revoked)
        );
    }

    #[test]
    fn offline_denies_networked() {
        let req = request(true);
        let v = resolve_offline(&req);
        assert_eq!(v, HookVerdict::Deny(HookDenyReason::OfflineNetworkDenied));
    }

    #[test]
    fn offline_allows_local() {
        let req = request(false);
        let v = resolve_offline(&req);
        assert_eq!(v, HookVerdict::Allow);
    }

    #[test]
    fn post_phase_is_distinct() {
        let mut req = request(false);
        req.phase = ToolPhase::Post;
        assert_eq!(req.phase, ToolPhase::Post);
    }
}
