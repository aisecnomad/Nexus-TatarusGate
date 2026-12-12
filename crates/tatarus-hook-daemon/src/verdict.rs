//! Hook verdict types.
//!
//! The daemon evaluates pre-tool and post-tool hooks and returns one of
//! four verdicts. In headless/CI sessions, `Ask` is promoted to `Deny`
//! because there is no human to answer.

use crate::{BundleState, PeerCredential, SessionState, verify_peer};
use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, SpiffeId, ToolName, UnixMillis};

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
        HookVerdict::Ask { .. } => HookVerdict::Deny(HookDenyReason::PolicyDenied {
            rule_id: "headless_promotion".to_owned(),
        }),
        other @ (HookVerdict::Allow | HookVerdict::Deny(_) | HookVerdict::Modify { .. }) => other,
    }
}

/// An untrusted tool request alone has no offline authority. Use
/// [`resolve_managed_offline`] with verified daemon state for local work.
#[must_use]
pub fn resolve_offline(request: &ToolRequest) -> HookVerdict {
    if request.is_networked {
        HookVerdict::Deny(HookDenyReason::OfflineNetworkDenied)
    } else {
        HookVerdict::Deny(HookDenyReason::PolicyDenied {
            rule_id: "offline_profile_required".to_owned(),
        })
    }
}

/// Supplied by the administrator-owned daemon. Never decode from an event.
pub struct OfflineContext<'a> {
    /// Obtained from the connected socket.
    pub peer: PeerCredential,
    /// Session resolved from the authenticated connection.
    pub session: &'a SessionState,
    /// Last verified policy and revocation synchronization.
    pub bundle: &'a BundleState,
    /// Protected current time.
    pub now: UnixMillis,
}

/// Independent local Engine. There is no default permit implementation.
pub trait OfflineAuthority {
    /// Validate the signed profile, protected clock, tree, user, skill and
    /// device bindings against this session. Resolve the actual operation
    /// from the pinned tool and arguments. Only a confined edit or sandboxed
    /// test without credentials, network or remote MCP is eligible. Commit
    /// local inspection, taint and receipt before returning true. A missing
    /// check, approval prompt or storage failure must return false.
    fn authorize_and_record(&self, context: &OfflineContext<'_>, request: &ToolRequest) -> bool;
}

pub(crate) fn managed_session(context: &OfflineContext<'_>) -> Result<(), HookDenyReason> {
    let session = context.session;
    if verify_peer(&context.peer, session.config().allowed_uids()).is_err() {
        return Err(HookDenyReason::PeerNotVerified);
    }
    if !session.is_active()
        || context.now < session.created_at()
        || session.skill_digest().is_none()
    {
        return Err(HookDenyReason::NoTransaction);
    }
    Ok(())
}

/// Check daemon-owned prerequisites before asking the signed offline
/// authority to commit an exact operation. The caller records early denials.
#[must_use]
pub fn resolve_managed_offline(
    context: &OfflineContext<'_>,
    request: &ToolRequest,
    authority: &impl OfflineAuthority,
) -> HookVerdict {
    if let Err(reason) = managed_session(context) {
        return HookVerdict::Deny(reason);
    }
    if request.is_networked || !context.bundle.offline_window(context.now) {
        return resolve_offline(request);
    }
    if authority.authorize_and_record(context, request) {
        HookVerdict::Allow
    } else {
        resolve_offline(request)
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
    fn offline_allows_authorized_local_only_in_the_session_window() {
        use crate::{DEFAULT_PULL_INTERVAL_MS, SessionConfig};
        use std::cell::Cell;
        struct Policy(Cell<u32>);
        impl OfflineAuthority for Policy {
            fn authorize_and_record(&self, _: &OfflineContext<'_>, req: &ToolRequest) -> bool {
                self.0.set(self.0.get().saturating_add(1));
                req.argument_digest == digest() && req.tool_name == tool() && req.tree_id == tree()
            }
        }
        let mut session =
            SessionState::new(SessionConfig::new(tree(), vec![7], true), UnixMillis(0));
        let mut bundle = BundleState::new(DEFAULT_PULL_INTERVAL_MS);
        let policy = Policy(Cell::new(0));
        let check = |session: &SessionState, bundle: &BundleState, uid, now, req: &ToolRequest| {
            resolve_managed_offline(
                &OfflineContext {
                    peer: PeerCredential {
                        pid: 1,
                        uid,
                        gid: 7,
                    },
                    session,
                    bundle,
                    now: UnixMillis(now),
                },
                req,
                &policy,
            )
        };
        let req = request(false);
        let denied = |v| matches!(v, HookVerdict::Deny(_));
        assert!(denied(check(&session, &bundle, 7, 900_000, &req)));
        session.set_skill_digest(digest());
        assert!(denied(check(&session, &bundle, 7, 900_000, &req)));
        bundle.record_pull(digest(), UnixMillis(0));
        assert!(denied(check(&session, &bundle, 7, 899_999, &req)));
        assert!(denied(check(&session, &bundle, 7, 260_100_000, &req)));
        assert!(denied(check(&session, &bundle, 8, 900_000, &req)));
        assert!(denied(check(&session, &bundle, 7, 900_000, &request(true))));
        assert_eq!(policy.0.get(), 0);
        assert_eq!(
            check(&session, &bundle, 7, 900_000, &req),
            HookVerdict::Allow
        );
        assert_eq!(
            check(&session, &bundle, 7, 260_099_999, &req),
            HookVerdict::Allow
        );
        let mut changed = request(false);
        changed.argument_digest = Sha256Digest::from_bytes([3; 32]);
        assert!(denied(check(&session, &bundle, 7, 900_000, &changed)));
        session.end();
        assert!(denied(check(&session, &bundle, 7, 900_000, &req)));
        assert_eq!(policy.0.get(), 3);
    }

    #[test]
    fn post_phase_is_distinct() {
        let mut req = request(false);
        req.phase = ToolPhase::Post;
        assert_eq!(req.phase, ToolPhase::Post);
    }
}

#[cfg(test)]
mod offline_regression {
    use super::*;

    #[test]
    fn local_claim_alone_never_grants_execution() {
        let mut request = ToolRequest {
            phase: ToolPhase::Pre,
            tool_name: ToolName::parse("read_config").expect("valid"),
            tree_id: SpiffeId::parse("spiffe://test.example/tree/t1").expect("valid"),
            argument_digest: Sha256Digest::from_bytes([2; 32]),
            is_networked: false,
        };
        for phase in [ToolPhase::Pre, ToolPhase::Post] {
            request.phase = phase;
            assert!(matches!(resolve_offline(&request), HookVerdict::Deny(_)));
        }
    }

    #[test]
    fn denial_does_not_embed_untrusted_question() {
        let verdict = resolve_headless(HookVerdict::Ask {
            question: "untrusted content".into(),
        });
        assert!(
            matches!(verdict, HookVerdict::Deny(HookDenyReason::PolicyDenied { rule_id })
            if rule_id == "headless_promotion")
        );
    }
}
