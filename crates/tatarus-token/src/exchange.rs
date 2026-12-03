//! RFC 8693 token exchange: the twelve exchange rules (spec: *Delegation*).
//!
//! [`exchange`] is a pure function. The Token Service calls it inside its mint
//! transaction with everything it has looked up — the caller's verified
//! identity and key, the Registry identity of the parent token's audience,
//! the callee's kind, the policy scope ceiling, the tree record, the
//! revocation state and any approval it has verified — and either gets the
//! child claim set to sign or a refusal. Rules and where they are enforced:
//!
//! 1. *Actor pinning* — `act.sub` of the child is the caller's verified
//!    SPIFFE ID; the parent chain is nested unchanged; `sub` is preserved.
//! 2. *Only the audience exchanges* — the caller must be the Registry
//!    identity of the parent token's `aud`. A token stolen in transit to A
//!    cannot be exchanged by B (audience replay, confused deputy).
//! 3. *Single target* — exactly one RFC 8707 `resource`; it must be in the
//!    tree's target set. Zero or several → `invalid_target`.
//! 4. *Scope narrows* and 12. *Scope is meaningful only at its audience* —
//!    see below.
//! 5. *Lifetime* — at most 60 s, never past the tree's expiry or the user
//!    session. The child is not capped at the parent's remaining lifetime
//!    (the specification records that option as rejected).
//! 6. *Hops* — `hops_left` decrements when the callee is an agent or an
//!    `agentic: true` tool server; at 0 the caller may still call tools and
//!    models but not delegate to an agent; never above the tree ceiling (≤ 3).
//! 7. *Live lineage* — `txn` is copied; nothing is minted for a revoked,
//!    suspended or expired tree, or for a parent from another tree.
//! 8. *Key binding* — the child is always bound (`cnf`) to the caller's key.
//! 9. *No widening* — the only way to more authority is an approval or scope
//!    challenge, which produces a grant bound to one request (here: the
//!    approval digest `H` in the child).
//! 10. *Roots linked* — handled when a root is opened ([`crate::TxnRecord::link_root`]).
//! 11. *Approvals checked at mint* — when the Token Service says this mint
//!     needs approval (destructive tool, held call, external sink from a
//!     tainted tree holding sensitive data) or the scope includes a
//!     destructive scope, the request must carry `H` and it must equal the
//!     digest the Token Service verified and marked used; `H` is written into
//!     the child. A request carrying an unverified `H` is refused.
//!
//! # Rules 4 and 12 together
//!
//! Rule 4 says the child scope is a subset of the parent's; rule 12 says
//! scope strings must never be compared or copied across audiences. In a
//! delegation the parent's audience is the caller and the child's audience
//! is the target, so a literal "child ⊆ parent" comparison would compare
//! strings across audiences, which rule 12 forbids. This module resolves it
//! as follows:
//!
//! * The narrowing chain for an audience is the tree's **target set**: the
//!   scope ceiling recorded per target when the root was opened, which only
//!   shrinks (rule 4, "target set fixed at root, only shrinks"). The child
//!   scope must be a subset of that ceiling for the requested target, and of
//!   the policy maximum for (actor, target) — both expressed at the target's
//!   own audience.
//! * The parent token's scope is compared directly only when the child is
//!   for the **same audience** as the parent (re-exchange or renewal), where
//!   the comparison is meaningful.
//! * The scope is never copied from parent to child: the caller must request
//!   it explicitly.

use tatarus_crypto::Sha256Digest;

use crate::binding::Confirmation;
use crate::claims::{
    Actor, DelegationClaims, MAX_HOPS, MAX_TOKEN_LIFETIME_SECS, is_https_audience, is_spiffe_id,
};
use crate::error::ExchangeError;
use crate::jws::{DEFAULT_SKEW_SECS, VerifiedToken};
use crate::scope::Scope;
use crate::txn::TxnRecord;

/// What the callee (the child token's audience) is, from the Registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalleeKind {
    /// An agent (A2A, MCP or HTTP): spends a hop.
    Agent,
    /// A tool server registered `agentic: true`: spends a hop.
    AgenticTool,
    /// A tool server: no hop.
    Tool,
    /// A model: no hop.
    Model,
}

impl CalleeKind {
    /// Whether calling it spends a hop.
    #[must_use]
    pub fn spends_hop(self) -> bool {
        matches!(self, Self::Agent | Self::AgenticTool)
    }
}

/// How the actor's identity was established for this exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorProof {
    /// The agent itself proved possession (direct mTLS exchange, or DPoP /
    /// RFC 9421 signature with its SVID key). Reopens the renewal window.
    AgentProven,
    /// The enforcement point vouched for the actor from its mTLS peer
    /// (default mode). Accepted only inside the renewal window.
    EndpointAsserted,
}

/// The exchange request as received at the token endpoint.
#[derive(Debug, Clone)]
pub struct ExchangeRequest {
    /// RFC 8707 `resource` parameters.
    pub resources: Vec<String>,
    /// Requested scope at the target's audience. Required: scope is never
    /// copied from the parent.
    pub scope: Option<Scope>,
    /// Approval digest `H` the caller presents for a held call.
    pub approval: Option<Sha256Digest>,
    /// Requested lifetime in seconds (capped at 60).
    pub lifetime_secs: Option<u64>,
}

/// Facts the Token Service established before calling [`exchange`].
#[derive(Debug, Clone)]
pub struct ExchangeContext<'a> {
    /// Issuer for the child.
    pub issuer: &'a str,
    /// Fresh unique `jti` for the child.
    pub new_jti: &'a str,
    /// Caller's SPIFFE ID from the verified mTLS peer or agent proof.
    pub caller_spiffe_id: &'a str,
    /// Registry entry (client id) of the caller.
    pub caller_client_id: &'a str,
    /// Caller's pod instance.
    pub caller_pod_uid: &'a str,
    /// Caller's proven key: the child is bound to it.
    pub caller_key: Option<&'a Confirmation>,
    /// How the actor was established.
    pub proof: ActorProof,
    /// Whether the route to the target requires high-assurance mode (every
    /// high-impact route, and every exchange by a delegated-to agent).
    pub high_assurance_required: bool,
    /// Registry SPIFFE ID registered for the parent token's `aud`; `None`
    /// when the audience is not registered (then nobody may exchange).
    pub parent_audience_identity: Option<&'a str>,
    /// What the target is.
    pub callee_kind: CalleeKind,
    /// Policy maximum scope for (actor, target), at the target's audience.
    pub policy_max_scope: &'a Scope,
    /// Scopes at the target that are destructive: granted only on a token
    /// that carries a verified approval.
    pub destructive_scopes: Option<&'a Scope>,
    /// The Token Service determined this mint needs a verified approval
    /// (held call, or external sink from a tainted tree with sensitive data,
    /// from the authoritative taint watermark).
    pub approval_required: bool,
    /// The approval digest the Token Service verified and marked used.
    pub verified_approval: Option<Sha256Digest>,
    /// The tree record.
    pub txn: &'a TxnRecord,
    /// Whether the revocation list (read inside the mint transaction) names
    /// this tree, its user, the caller or the target.
    pub revoked: bool,
}

/// Applies the exchange rules and returns the child claims to sign.
///
/// The caller must have verified `parent` with [`crate::verify`] at the same
/// `now`, and must persist the call reservation and renewal-window update on
/// the tree record in the same transaction as the mint.
///
/// # Errors
/// [`ExchangeError`]; its [`ExchangeError::oauth_code`] is the token
/// endpoint's error response.
pub fn exchange(
    parent: &VerifiedToken,
    req: &ExchangeRequest,
    ctx: &ExchangeContext<'_>,
    now: u64,
) -> Result<DelegationClaims, ExchangeError> {
    let p = parent.claims();

    // Rule 7: live lineage.
    if ctx.revoked || ctx.txn.txn_id() != &p.txn || !ctx.txn.is_live(now) || ctx.txn.sub() != p.sub
    {
        return Err(ExchangeError::TreeNotLive);
    }
    if now >= p.exp.saturating_add(DEFAULT_SKEW_SECS) {
        return Err(ExchangeError::ParentExpired);
    }
    if ctx.txn.remaining_calls() == 0 {
        return Err(ExchangeError::CallBudgetExhausted);
    }

    // Rule 1: actor pinning.
    if !is_spiffe_id(ctx.caller_spiffe_id) {
        return Err(ExchangeError::ActorNotPinned);
    }

    // Rule 2: only the audience exchanges.
    if ctx.parent_audience_identity != Some(ctx.caller_spiffe_id) {
        return Err(ExchangeError::NotAudience);
    }

    // Default-mode renewal window and high-assurance requirement.
    match ctx.proof {
        ActorProof::AgentProven => {}
        ActorProof::EndpointAsserted => {
            if ctx.high_assurance_required || !ctx.txn.renewal_window_open(now) {
                return Err(ExchangeError::AgentProofRequired);
            }
        }
    }

    // Rule 3: exactly one registered target.
    let [target] = req.resources.as_slice() else {
        return Err(ExchangeError::InvalidTarget);
    };
    if !is_https_audience(target) {
        return Err(ExchangeError::InvalidTarget);
    }
    let ceiling = ctx
        .txn
        .target_scope(target)
        .ok_or(ExchangeError::InvalidTarget)?;

    // Rules 4 and 12: scope narrows, compared only at the same audience.
    let scope = req.scope.as_ref().ok_or(ExchangeError::ScopeWidening)?;
    if !scope.is_subset_of(ceiling) || !scope.is_subset_of(ctx.policy_max_scope) {
        return Err(ExchangeError::ScopeWidening);
    }
    if target == &p.aud && !scope.is_subset_of(&p.scope) {
        return Err(ExchangeError::ScopeWidening);
    }

    // Rule 6: hops.
    let hops_left = if ctx.callee_kind.spends_hop() {
        p.hops_left
            .checked_sub(1)
            .ok_or(ExchangeError::HopsExhausted)?
    } else {
        p.hops_left
    };
    let hops_left = hops_left.min(ctx.txn.hop_ceiling()).min(MAX_HOPS);

    // Rules 9 and 11: approvals checked at mint, never widened otherwise.
    let destructive = ctx.destructive_scopes.is_some_and(|d| scope.intersects(d));
    let approval = match (req.approval, ctx.verified_approval) {
        (Some(presented), Some(verified)) if presented == verified => Some(verified),
        (Some(_), _) => return Err(ExchangeError::ApprovalMismatch),
        (None, _) => None,
    };
    if (ctx.approval_required || destructive) && approval.is_none() {
        return Err(ExchangeError::ApprovalRequired);
    }

    // Rule 8: key binding.
    let cnf = ctx
        .caller_key
        .ok_or(ExchangeError::NoConfirmationKey)?
        .clone();

    // Rule 5: lifetime.
    let lifetime = req
        .lifetime_secs
        .unwrap_or(MAX_TOKEN_LIFETIME_SECS)
        .min(MAX_TOKEN_LIFETIME_SECS);
    let exp = now
        .saturating_add(lifetime)
        .min(ctx.txn.expires_at())
        .min(ctx.txn.session_expiry());
    if exp <= now {
        return Err(ExchangeError::NoLifetime);
    }

    // Rule 1 (continued): nest the chain unchanged under the new actor.
    let act = Actor {
        sub: ctx.caller_spiffe_id.to_owned(),
        act: p.act.clone().map(Box::new),
    };

    let child = DelegationClaims {
        iss: ctx.issuer.to_owned(),
        sub: p.sub.clone(),
        client_id: ctx.caller_client_id.to_owned(),
        aud: target.clone(),
        iat: now,
        exp,
        jti: ctx.new_jti.to_owned(),
        txn: p.txn.clone(),
        scope: scope.clone(),
        hops_left,
        pod_uid: ctx.caller_pod_uid.to_owned(),
        cnf,
        act: Some(act),
        approval,
    };
    // Defence in depth: the child must satisfy the profile (actor depth,
    // opaque fields) exactly as a verifier will check it.
    let reparsed = DelegationClaims::from_object(&child.to_object())
        .map_err(|_| ExchangeError::ChildInvalid)?;
    if reparsed != child {
        return Err(ExchangeError::ChildInvalid);
    }
    Ok(child)
}
