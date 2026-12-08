//! Why an exchange was refused, and what the caller is told.

use tatarus_core::{Reason, Refusal, Stage};

/// Why the Token Service refused an exchange.
///
/// The variant is for the mint log and the operator who reads it. A caller is
/// told only [`ExchangeError::reason`], through a [`Refusal`], or the OAuth
/// error code from [`ExchangeError::oauth_error`]. Both come from short fixed
/// lists, so nothing about the rules or the tree reaches the caller; several
/// variants deliberately share one reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExchangeError {
    /// The revocation list names the tree, its user, the caller or the target.
    #[error("revoked")]
    Revoked,
    /// The parent token belongs to another tree, or names another subject than
    /// the tree's record.
    #[error("the parent token is not of this tree")]
    WrongTree,
    /// The lineage record read for the parent is not the parent's: it is kept
    /// for another `jti`, names another scope at the parent's audience, or
    /// names more audiences than the parent's actor chain allows. The mint
    /// log disagrees with a token the issuer signed, which an operator must
    /// look at.
    #[error("the lineage record is not the parent token's")]
    LineageMismatch,
    /// The `jti` the Token Service chose for the child is the parent's, so
    /// the child's lineage record would be stored in place of the parent's.
    /// The service's source of identifiers is at fault, which an operator
    /// must look at. The caller is told `policy_error`, as for any decision
    /// that could not be computed. A `jti` equal to an earlier token's other
    /// than the parent is not visible here: refusing it is the mint log's.
    #[error("the child's jti is the parent token's")]
    JtiReused,
    /// The tree's lifetime or the user's session has ended, or less than a
    /// second of it remains.
    #[error("the tree has ended")]
    TreeEnded,
    /// The tree is suspended after repeated denials.
    #[error("the tree is suspended")]
    TreeSuspended,
    /// The parent token has expired, or its expiry would leave the child
    /// under the minimum lifetime of one second.
    #[error("the parent token has expired or has too little time left")]
    ParentExpired,
    /// The parent token is not one these rules could have minted for this
    /// tree: another issuer, a lifetime that is not between one and sixty
    /// seconds, or more hops than the tree started with.
    #[error("the parent token is outside the platform's bounds")]
    ParentOutOfBounds,
    /// The tree may no longer reach the parent token's audience: that target
    /// was removed after the token was minted, so its holder cannot delegate
    /// onward.
    #[error("the parent token's audience was removed from the tree")]
    ParentAudienceRemoved,
    /// The tree has made every call its budget allows.
    #[error("the call budget is exhausted")]
    CallBudgetExhausted,
    /// The caller's SPIFFE ID has no Registry entry.
    #[error("the caller is not registered")]
    CallerNotRegistered,
    /// The caller is not the identity registered for the parent token's
    /// audience. A stolen token is useless to a sibling workload.
    #[error("the caller is not the parent token's audience")]
    NotAudience,
    /// The enforcement point vouched for the actor where the agent's own proof
    /// is required: on a high-assurance route, for an agent another agent
    /// delegated to, or after the renewal window closed.
    #[error("the agent's own proof is required")]
    AgentProofRequired,
    /// The caller proved no key, so the child could not be bound to one.
    #[error("no key to bind the token to")]
    NoKeyToBind,
    /// No resource, more than one, one not in its canonical spelling, one the
    /// Registry does not know, or one the tree may not reach.
    #[error("invalid target")]
    InvalidTarget,
    /// No scope was asked for, or a malformed one. Scope is never copied from
    /// the parent, so it must be asked for.
    #[error("malformed scope")]
    MalformedScope,
    /// The scope asked for is wider than the tree's ceiling at the target, the
    /// policy maximum for this actor there, or the scope of the nearest
    /// earlier token of the parent's lineage that was for the target (the
    /// parent itself, when the target is its audience).
    #[error("the scope is wider than allowed")]
    ScopeTooWide,
    /// The mint needs an approval: the scope includes one the Registry marks
    /// destructive, or the target is an external sink and the tree holds both
    /// untrusted content and sensitive data. Approvals are not built, so this
    /// mint is refused.
    #[error("an approval is required")]
    ApprovalRequired,
    /// The target is an agent and the parent token has no hops left.
    #[error("the hop budget is exhausted")]
    HopBudgetExhausted,
    /// The child's actor chain would be longer than any token may carry.
    #[error("the actor chain is too deep")]
    ChainTooDeep,
    /// The child's token would be longer than any reader accepts
    /// ([`MAX_TOKEN_LEN`](crate::MAX_TOKEN_LEN)): long identities in a deep
    /// chain, with a long audience or scope. Refused before the call is
    /// charged.
    #[error("the token would be too long")]
    TokenTooLong,
    /// The lifetime asked for is under two seconds.
    #[error("malformed lifetime")]
    MalformedLifetime,
}

impl ExchangeError {
    /// The reason a caller is given, from the platform's fixed list.
    #[must_use]
    pub const fn reason(self) -> Reason {
        match self {
            Self::Revoked => Reason::Revoked,
            Self::WrongTree
            | Self::LineageMismatch
            | Self::ParentExpired
            | Self::ParentOutOfBounds
            | Self::ParentAudienceRemoved
            | Self::NotAudience => Reason::InvalidToken,
            Self::TreeEnded => Reason::TreeExpired,
            Self::TreeSuspended => Reason::TreeSuspended,
            Self::CallBudgetExhausted => Reason::CallBudgetExhausted,
            Self::CallerNotRegistered => Reason::Unauthenticated,
            Self::AgentProofRequired | Self::NoKeyToBind => Reason::ProofRequired,
            Self::InvalidTarget => Reason::InvalidTarget,
            Self::MalformedScope | Self::MalformedLifetime => Reason::MalformedRequest,
            Self::ScopeTooWide => Reason::InsufficientScope,
            Self::ApprovalRequired => Reason::ApprovalRequired,
            Self::HopBudgetExhausted => Reason::HopBudgetExhausted,
            Self::ChainTooDeep | Self::TokenTooLong => Reason::PolicyDenied,
            Self::JtiReused => Reason::PolicyError,
        }
    }

    /// The OAuth `error` code of the token endpoint's response.
    ///
    /// RFC 8693 asks for `invalid_request` when the subject or actor token is
    /// invalid or unacceptable by policy, and `invalid_target` when no token
    /// can be issued for the target named (RFC 8707). Scope problems are
    /// `invalid_scope` and an unknown client is `invalid_client` (RFC 6749,
    /// section 5.2).
    #[must_use]
    pub const fn oauth_error(self) -> &'static str {
        match self {
            Self::InvalidTarget | Self::HopBudgetExhausted => "invalid_target",
            Self::MalformedScope | Self::ScopeTooWide | Self::ApprovalRequired => "invalid_scope",
            Self::CallerNotRegistered => "invalid_client",
            Self::Revoked
            | Self::WrongTree
            | Self::LineageMismatch
            | Self::JtiReused
            | Self::TreeEnded
            | Self::TreeSuspended
            | Self::ParentExpired
            | Self::ParentOutOfBounds
            | Self::ParentAudienceRemoved
            | Self::CallBudgetExhausted
            | Self::NotAudience
            | Self::AgentProofRequired
            | Self::NoKeyToBind
            | Self::ChainTooDeep
            | Self::TokenTooLong
            | Self::MalformedLifetime => "invalid_request",
        }
    }

    /// The refusal an enforcement point returns at `stage`: the reason, and
    /// nothing else.
    #[must_use]
    pub fn refusal(self, stage: Stage) -> Refusal {
        Refusal::new(self.reason(), stage)
    }
}
