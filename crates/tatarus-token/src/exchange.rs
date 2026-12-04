//! One exchange: a parent token and a request in, a child token's claims out.

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_core::limits::delegation::TOKEN_MAX_TTL;
use tatarus_core::{
    BackendName, Jti, PodUid, ResourceUri, ScopeName, SpiffeId, TaintView, UnixMillis,
};

use crate::{ActorChain, Confirmation, DelegationClaims, ExchangeError, Scope, TreeRecord};

/// The shortest lifetime a token may be asked for. A token's `exp` is in whole
/// seconds, so anything shorter could expire at the second it was issued.
const MIN_TOKEN_LIFETIME: Duration = Duration::from_secs(1);

/// What a callee is, as the Registry records it. Whether a delegation spends
/// a hop depends on this and never on the wire protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CalleeKind {
    /// An agent, reached over A2A, MCP or plain HTTP.
    Agent,
    /// A tool server marked `agentic: true`, because it calls a model or an
    /// agent itself.
    AgenticToolServer,
    /// A tool server that calls no model and no agent.
    ToolServer,
    /// A model, behind a provider's API.
    Model,
}

impl CalleeKind {
    /// Whether delegating to this callee spends a hop.
    #[must_use]
    pub const fn spends_hop(self) -> bool {
        match self {
            Self::Agent | Self::AgenticToolServer => true,
            Self::ToolServer | Self::Model => false,
        }
    }

    /// The kind of a tool server from its Registry entry's `agentic` field. A
    /// field that is missing is read as `true`: an entry that has not said it
    /// calls no model is treated as one that does, so it spends a hop. This is
    /// the reading `tatarus-registry` gives the same field.
    #[must_use]
    pub const fn tool_server(agentic: Option<bool>) -> Self {
        match agentic {
            Some(false) => Self::ToolServer,
            Some(true) | None => Self::AgenticToolServer,
        }
    }
}

/// Who proved the actor's identity for this exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActorProof {
    /// High-assurance mode: the agent proved possession of its own key, by a
    /// direct mutual-TLS exchange or by a proof bound to this request.
    AgentProven,
    /// Default mode: an enforcement point vouched for the actor from the
    /// mutual-TLS peer it verified.
    EndpointVouched,
}

/// The parameters of a token-exchange request that these rules read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeRequest {
    /// Every `resource` parameter, as sent (RFC 8707). Exactly one is
    /// accepted, and only in its canonical spelling.
    pub resources: Vec<String>,
    /// The `scope` parameter, as sent. Required: scope is never copied from
    /// the parent.
    pub scope: Option<String>,
    /// The lifetime asked for. Sixty seconds unless shorter; a longer request
    /// gets sixty seconds.
    pub lifetime: Option<Duration>,
}

/// The workload asking for the token, as the Token Service verified it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The caller's verified SPIFFE ID, from mutual TLS or the agent's own
    /// proof. Never a client ID the request names.
    pub spiffe_id: SpiffeId,
    /// The caller's Registry entry, looked up by `spiffe_id`, or `None` when
    /// there is none.
    pub entry: Option<BackendName>,
    /// The caller's pod instance, as SPIRE attested it.
    pub pod_uid: PodUid,
    /// The key the caller proved, which the child is bound to, or `None` when
    /// it proved none.
    pub key: Option<Confirmation>,
    /// Who proved the caller's identity.
    pub proof: ActorProof,
}

/// The Registry's record of the requested target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The target's canonical resource URI.
    pub resource: ResourceUri,
    /// What the target is.
    pub kind: CalleeKind,
    /// The policy maximum for this caller at this target.
    pub policy_max: Scope,
    /// The scopes the Registry marks destructive at this target. Only a token
    /// that carries an approval may hold one.
    pub destructive: BTreeSet<ScopeName>,
    /// Whether the route to the target is high-impact, so the agent's own
    /// proof is required.
    pub high_assurance: bool,
    /// Whether the target sends data outside the trust domain.
    pub external_sink: bool,
}

/// What the Token Service read before the exchange.
///
/// Every field is a value already read from its source. A source the Token
/// Service could not reach is an outage, answered with 503, and this function
/// is not called in its place: a lookup that failed must never become a
/// `None`, a `false` or [`TaintView::Unknown`] here.
#[derive(Debug, Clone, Copy)]
pub struct ExchangeContext<'a> {
    /// The Token Service's own issuer URI.
    pub issuer: &'a ResourceUri,
    /// A fresh, random `jti` for the child.
    pub jti: &'a Jti,
    /// The verified caller.
    pub caller: &'a Caller,
    /// The SPIFFE ID the Registry holds for the parent token's `aud`, or
    /// `None` when that audience has no entry.
    pub audience_identity: Option<&'a SpiffeId>,
    /// The Registry's record of the one resource the request names, or `None`
    /// when the request names none, several, or one the Registry does not
    /// know.
    pub target: Option<&'a Target>,
    /// The tree's record, read under the parent's `txn`.
    pub tree: &'a TreeRecord,
    /// The tree's authoritative taint record. Missing, unsigned or stale is
    /// [`TaintView::Unknown`], which counts as fully tainted.
    pub taint: TaintView,
    /// Whether the revocation list names the tree, its user, the caller or the
    /// target.
    pub revoked: bool,
}

/// The result of an exchange that every rule allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minted {
    /// The child token's claims, to be signed.
    pub claims: DelegationClaims,
    /// The tree's record with this exchange charged to it.
    ///
    /// The Token Service stores it in place of the record it read, in the
    /// same transaction as its mint log and on the condition that the stored
    /// record has not changed since the read. It signs `claims` only after
    /// that commits. A failed condition means another exchange won the race,
    /// and this one starts again from the read; signing first would let two
    /// concurrent exchanges spend one call.
    pub tree: TreeRecord,
}

/// Applies the exchange rules to `parent` and `request` at `now`.
///
/// `parent` must be the claims of a token whose signature the Token Service
/// has already verified with its own key. The checks run in a fixed order:
/// first who is asking and whether the parent is a token they may exchange,
/// then the tree's state, then the request. A caller that is not the parent's
/// audience therefore learns nothing about the tree.
///
/// Nothing is clamped except the token's lifetime, which is capped at sixty
/// seconds and at the tree's end. Every other bound is refused when exceeded.
///
/// # Errors
/// The first rule the exchange breaks, as an [`ExchangeError`]. Only its
/// [`ExchangeError::reason`] or [`ExchangeError::oauth_error`] may reach the
/// caller.
pub fn exchange(
    parent: &DelegationClaims,
    request: &ExchangeRequest,
    ctx: &ExchangeContext<'_>,
    now: UnixMillis,
) -> Result<Minted, ExchangeError> {
    let caller = ctx.caller;
    let tree = ctx.tree;

    // Who is asking, and is the parent a token they may exchange?
    let Some(client_id) = caller.entry.as_ref() else {
        return Err(ExchangeError::CallerNotRegistered);
    };
    if now.as_secs() >= parent.exp {
        return Err(ExchangeError::ParentExpired);
    }
    if !parent_within_bounds(parent, ctx) {
        return Err(ExchangeError::ParentOutOfBounds);
    }
    // Rule 2, only the audience exchanges. The identity compared is the
    // caller's verified SPIFFE ID, which carries its namespace, so the same
    // service account name in another namespace is a different caller.
    if ctx.audience_identity != Some(&caller.spiffe_id) {
        return Err(ExchangeError::NotAudience);
    }
    if parent.txn != *tree.txn() || parent.sub != *tree.sub() {
        return Err(ExchangeError::WrongTree);
    }

    // The tree's state (rule 7, live lineage, and the call budget).
    if ctx.revoked {
        return Err(ExchangeError::Revoked);
    }
    if tree.is_suspended() {
        return Err(ExchangeError::TreeSuspended);
    }
    if !tree.is_live(now) {
        return Err(ExchangeError::TreeEnded);
    }
    if tree.ceiling(&parent.aud).is_none() {
        return Err(ExchangeError::ParentAudienceRemoved);
    }
    if tree.remaining_calls() == 0 {
        return Err(ExchangeError::CallBudgetExhausted);
    }

    // Rule 3, a single target the tree may reach.
    let (target, ceiling) = single_target(request, ctx)?;

    // Default and high-assurance modes.
    if caller.proof == ActorProof::EndpointVouched
        && (target.high_assurance || parent.act.is_some() || !tree.renewal_window_open(now))
    {
        return Err(ExchangeError::AgentProofRequired);
    }

    // Rule 6, the hop budget.
    let hops_left = if target.kind.spends_hop() {
        parent
            .hops_left
            .checked_sub(1)
            .ok_or(ExchangeError::HopBudgetExhausted)?
    } else {
        parent.hops_left
    };

    // Rules 4, 9 and 12: scope narrows, compared only at one audience.
    let scope = request
        .scope
        .as_deref()
        .ok_or(ExchangeError::MalformedScope)
        .and_then(|text| Scope::parse(text).map_err(|_| ExchangeError::MalformedScope))?;
    let within_parent = target.resource != parent.aud || scope.is_within(&parent.scope);
    if !scope.is_within(ceiling) || !scope.is_within(&target.policy_max) || !within_parent {
        return Err(ExchangeError::ScopeTooWide);
    }

    // Rule 11. Approvals are not built yet, so a mint that needs one is
    // refused rather than issued without it.
    if scope.contains_any(&target.destructive) {
        return Err(ExchangeError::ApprovalRequired);
    }
    if target.external_sink && ctx.taint.effective().is_exfiltration_risk() {
        return Err(ExchangeError::ApprovalRequired);
    }

    // Rule 8, key binding.
    let Some(cnf) = caller.key else {
        return Err(ExchangeError::NoKeyToBind);
    };

    // Rule 1, actor pinning: the caller in front, the chain behind unchanged.
    let act = match &parent.act {
        Some(chain) => chain
            .nest_under(caller.spiffe_id.clone())
            .ok_or(ExchangeError::ChainTooDeep)?,
        None => ActorChain::new(caller.spiffe_id.clone()),
    };

    // Rule 5, short tokens in a bounded tree.
    let lifetime = request.lifetime.unwrap_or(TOKEN_MAX_TTL);
    if lifetime < MIN_TOKEN_LIFETIME {
        return Err(ExchangeError::MalformedLifetime);
    }
    let iat = now.as_secs();
    let exp = now
        .plus(lifetime.min(TOKEN_MAX_TTL))
        .min(tree.ends_at())
        .as_secs();
    if exp <= iat {
        return Err(ExchangeError::TreeEnded);
    }

    let mut charged = tree.clone();
    charged.record_exchange(now, caller.proof == ActorProof::AgentProven);

    Ok(Minted {
        claims: DelegationClaims {
            iss: ctx.issuer.clone(),
            sub: parent.sub.clone(),
            client_id: client_id.clone(),
            aud: target.resource.clone(),
            iat,
            exp,
            jti: ctx.jti.clone(),
            txn: parent.txn.clone(),
            scope,
            hops_left,
            pod_uid: caller.pod_uid.clone(),
            cnf,
            act: Some(act),
            approval: None,
        },
        tree: charged,
    })
}

/// Whether `parent` is a token these rules could have minted for this tree:
/// this issuer, a lifetime of at most sixty seconds, and no more hops than
/// the tree started with.
fn parent_within_bounds(parent: &DelegationClaims, ctx: &ExchangeContext<'_>) -> bool {
    let max_secs = i64::try_from(TOKEN_MAX_TTL.as_secs()).unwrap_or(i64::MAX);
    let lifetime_ok = parent.exp > parent.iat && parent.exp.saturating_sub(parent.iat) <= max_secs;
    parent.iss == *ctx.issuer && lifetime_ok && parent.hops_left <= ctx.tree.hop_budget()
}

/// The one target the request names, with the tree's ceiling there.
fn single_target<'a>(
    request: &ExchangeRequest,
    ctx: &ExchangeContext<'a>,
) -> Result<(&'a Target, &'a Scope), ExchangeError> {
    let [resource] = request.resources.as_slice() else {
        return Err(ExchangeError::InvalidTarget);
    };
    let resource = ResourceUri::parse(resource).map_err(|_| ExchangeError::InvalidTarget)?;
    let target = ctx
        .target
        .filter(|target| target.resource == resource)
        .ok_or(ExchangeError::InvalidTarget)?;
    let ceiling = ctx
        .tree
        .ceiling(&target.resource)
        .ok_or(ExchangeError::InvalidTarget)?;
    Ok((target, ceiling))
}
