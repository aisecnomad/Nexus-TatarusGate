//! One exchange: a parent token and a request in, a child token's claims out.

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_core::limits::delegation::TOKEN_MAX_TTL;
use tatarus_core::{
    BackendName, Jti, PodUid, ResourceUri, ScopeName, Sha256Digest, SpiffeId, TaintView, UnixMillis,
};

use crate::signed::{fits, within_bounds};
use crate::{
    ActorChain, Confirmation, DelegationClaims, ExchangeError, Lineage, Scope, TreeRecord,
    VerifiedToken,
};

/// The least time a token is minted to live, counted from the moment of the
/// mint. A token that would expire sooner is useless to its holder and would
/// still be charged to the tree.
const MIN_TOKEN_LIFETIME: Duration = Duration::from_secs(1);

/// The shortest lifetime a request may ask for. A token's `exp` is in whole
/// seconds and is rounded down, which can take up to a second off; two
/// seconds is the shortest request that always leaves
/// [`MIN_TOKEN_LIFETIME`]. Only the tree's end or the parent's expiry can
/// then cut a token shorter, and those are [`ExchangeError::TreeEnded`] and
/// [`ExchangeError::ParentExpired`].
const MIN_REQUESTED_LIFETIME: Duration = Duration::from_secs(2);

/// Whether a token that expires at `exp`, in whole seconds, would have less
/// than [`MIN_TOKEN_LIFETIME`] left at `now`. One that has expired has none.
fn too_short(exp: i64, now: UnixMillis) -> bool {
    UnixMillis::from_secs(exp).since(now) < MIN_TOKEN_LIFETIME
}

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

/// Why the final child claims exceed the verified parent or destination grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChildBoundsError {
    /// The child belongs to another parent context or destination.
    #[error("child context or destination differs")]
    BindingMismatch,
    /// The destination does not grant the child this scope.
    #[error("child scope exceeds grant")]
    ScopeExceedsGrant,
    /// The child would remain valid after its parent expires.
    #[error("child expiry exceeds parent")]
    ExpiryExceedsParent,
}

impl Target {
    /// Recheck the final claims before signing. The full exchange additionally
    /// checks the tree, prior visits to this audience, approvals and hop budget.
    ///
    /// # Errors
    /// Returns the exact binding, scope or expiry violation.
    pub fn check_child_bounds(
        &self,
        parent: &DelegationClaims,
        child: &DelegationClaims,
    ) -> Result<(), ChildBoundsError> {
        if child.aud != self.resource
            || child.iss != parent.iss
            || child.txn != parent.txn
            || child.sub != parent.sub
        {
            return Err(ChildBoundsError::BindingMismatch);
        }
        if !child.scope.is_within(&self.policy_max)
            || (child.aud == parent.aud && !child.scope.is_within(&parent.scope))
        {
            return Err(ChildBoundsError::ScopeExceedsGrant);
        }
        if child.exp > parent.exp {
            return Err(ChildBoundsError::ExpiryExceedsParent);
        }
        Ok(())
    }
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
    /// A fresh, random `jti` for the child. The mint log refuses one it
    /// already holds; [`exchange`] refuses the parent's, the one reuse it can
    /// see ([`ExchangeError::JtiReused`]).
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
    /// The parent's lineage record, read from the mint log under the parent's
    /// `jti`. A record that could not be read is an outage, and never a new
    /// lineage in its place, which would forget what the earlier tokens held.
    /// [`Lineage::root`] makes one only for a root token.
    pub lineage: &'a Lineage,
    /// The tree's authoritative taint record. Missing, unsigned or stale is
    /// [`TaintView::Unknown`], which counts as fully tainted.
    pub taint: TaintView,
    /// Whether the revocation list names the tree, its user, the caller or the
    /// target.
    pub revoked: bool,
    /// The digest `H` of an approval the Token Service verified for itself,
    /// for the call this exchange is for, or `None`. The service sets it only
    /// once it has checked every approver's signature against its own approver
    /// roots and marked the ticket used; it is never a value read from the
    /// request, nor from a record an enforcement point wrote. The child carries
    /// it as its `approval` claim, and only with it does rule 11 issue a
    /// destructive scope, or mint toward an external sink for a tree that holds
    /// both untrusted content and sensitive data.
    pub approval: Option<Sha256Digest>,
    /// The dispatch the service bound to an attested intent, if any.
    pub operation: Option<&'a crate::OperationEnvelope>,
}

/// The result of an exchange that every rule allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minted {
    /// The child token's claims, to be signed.
    pub claims: DelegationClaims,
    /// The tree's record with this exchange charged to it.
    ///
    /// The Token Service stores it in place of the record it read, on the
    /// condition that the stored record has not changed since the read, and
    /// releases the token only after that commits and the mint log holds the
    /// mint ([`crate::mint`]). A failed condition means another exchange won
    /// the race, and this one starts again from the read; releasing a token
    /// before the commit would let two concurrent exchanges spend one call.
    pub tree: TreeRecord,
    /// The child's lineage record: the parent's, with the child's own scope
    /// at its audience. The Token Service stores it under the child's `jti`
    /// in the same transaction, and reads it back when the child is exchanged
    /// in turn.
    pub lineage: Lineage,
}

/// Applies the exchange rules to `parent` and `request` at `now`.
///
/// `parent` is a [`VerifiedToken`], which only [`crate::verify`] makes: its
/// signature verified under a key pinned for the issuer, its header and its
/// claims were checked, so a forged or altered parent never reaches these
/// rules. Verify it against the Token Service's own keys. The checks run in
/// a fixed order:
/// first who is asking and whether the parent is a token they may exchange,
/// then the tree's state, then the request. A caller that is not the parent's
/// audience therefore learns nothing about the tree.
///
/// Nothing is clamped except the token's lifetime, which is capped at sixty
/// seconds, at the tree's end and at the parent's expiry. Every other bound
/// is refused when exceeded.
///
/// A workload that exchanges a token for its own audience is nested in `act`
/// again, as rule 1 says of every exchange, so `act` records each exchange
/// that happened. Such a lineage stays bounded: by [`MAX_ACTOR_DEPTH`], by
/// the hop budget when the workload is an agent, and by the call budget,
/// since every mint is charged. Work that outlives its tokens is renewed
/// (rule 5), and renewal is not an exchange: the Token Service renews a
/// token that is still live, for the actor itself while the tree lives, and
/// for the edge or gateway that speaks for the actor only within the
/// fifteen-minute renewal window of the actor's last proof. A fresh token
/// for a workload that holds no live parent token is not built.
///
/// [`MAX_ACTOR_DEPTH`]: crate::MAX_ACTOR_DEPTH
///
/// # Errors
/// The first rule the exchange breaks, as an [`ExchangeError`]. Only its
/// [`ExchangeError::reason`] or [`ExchangeError::oauth_error`] may reach the
/// caller.
pub fn exchange(
    parent: &VerifiedToken,
    request: &ExchangeRequest,
    ctx: &ExchangeContext<'_>,
    now: UnixMillis,
) -> Result<Minted, ExchangeError> {
    let parent = parent.claims();
    let caller = ctx.caller;
    let tree = ctx.tree;

    // Who is asking, and is the parent a token they may exchange?
    let client_id = admit(parent, caller, ctx.audience_identity, now)?;
    if !parent_within_bounds(parent, ctx.issuer, tree.hop_budget()) {
        return Err(ExchangeError::ParentOutOfBounds);
    }
    if parent.txn != *tree.txn() || parent.sub != *tree.sub() {
        return Err(ExchangeError::WrongTree);
    }
    // The lineage record is the parent's: kept under its `jti`, naming its
    // own scope at its own audience, and no longer than the parent's actor
    // chain allows, since each exchange adds one actor and at most one
    // audience. The last condition keeps the child's record within
    // MAX_LINEAGE_AUDIENCES.
    let depth = parent.act.as_ref().map_or(0, ActorChain::depth);
    if ctx.lineage.jti() != &parent.jti
        || ctx.lineage.scope_at(&parent.aud) != Some(&parent.scope)
        || ctx.lineage.len() > depth.saturating_add(1)
    {
        return Err(ExchangeError::LineageMismatch);
    }
    // The child's record is stored under the child's `jti`, and the parent's
    // under the parent's: one `jti` for both would replace the parent's.
    if ctx.jti == &parent.jti {
        return Err(ExchangeError::JtiReused);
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

    // Rules 4, 9 and 12: scope narrows, and is compared only at one audience:
    // with the tree's ceiling and the policy maximum at the target, and with
    // the scope of the nearest earlier token of this lineage that was for the
    // target. When the target is the parent's own audience, that token is the
    // parent. A round trip through another audience therefore never widens
    // what the lineage held at this one.
    let scope = request
        .scope
        .as_deref()
        .ok_or(ExchangeError::MalformedScope)
        .and_then(|text| Scope::parse(text).map_err(|_| ExchangeError::MalformedScope))?;
    let within_lineage = ctx
        .lineage
        .scope_at(&target.resource)
        .is_none_or(|earlier| scope.is_within(earlier));
    if !scope.is_within(ceiling) || !scope.is_within(&target.policy_max) || !within_lineage {
        return Err(ExchangeError::ScopeTooWide);
    }

    // Rule 11. A destructive scope, and a mint toward an external sink for a
    // tree that holds both untrusted content and sensitive data, go only to a
    // token that carries an approval: the one the Token Service verified and
    // gave as `ctx.approval`. Without one the mint is refused, never issued
    // unapproved. The approval lifts this rule and no other.
    if ctx.approval.is_none() {
        if scope.contains_any(&target.destructive) {
            return Err(ExchangeError::ApprovalRequired);
        }
        if target.external_sink && ctx.taint.effective().is_exfiltration_risk() {
            return Err(ExchangeError::ApprovalRequired);
        }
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

    // Rule 5, short tokens: no longer than asked for, than sixty seconds,
    // than the tree, or than the parent (INV-02).
    let lifetime = request.lifetime.unwrap_or(TOKEN_MAX_TTL);
    if lifetime < MIN_REQUESTED_LIFETIME {
        return Err(ExchangeError::MalformedLifetime);
    }
    let iat = now.as_secs();
    let tree_capped_exp = now
        .plus(lifetime.min(TOKEN_MAX_TTL))
        .min(tree.ends_at())
        .as_secs();
    if too_short(tree_capped_exp, now) {
        return Err(ExchangeError::TreeEnded);
    }
    // The minimum is asked of the token that is minted, so it is asked
    // again after the parent's cap. `admit` has refused such a parent
    // already; this keeps the rule where the lifetime is decided, and ahead
    // of the charge below.
    let exp = tree_capped_exp.min(parent.exp);
    if too_short(exp, now) {
        return Err(ExchangeError::ParentExpired);
    }

    let claims = DelegationClaims {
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
        approval: ctx.approval,
        operation: ctx.operation.cloned(),
    };
    // Checked before the call is charged: a token that no reader would
    // accept is never minted, so the tree never pays for one.
    if !fits(&claims) {
        return Err(ExchangeError::TokenTooLong);
    }

    let mut charged = tree.clone();
    charged.record_exchange(now, caller.proof == ActorProof::AgentProven);
    let lineage = ctx
        .lineage
        .child(claims.jti.clone(), claims.aud.clone(), claims.scope.clone());

    Ok(Minted {
        claims,
        tree: charged,
        lineage,
    })
}

/// The first checks of [`exchange`], the ones that need nothing the Token
/// Service stores: the caller is registered, the parent has at least
/// [`MIN_TOKEN_LIFETIME`] left, and the caller is the parent's audience.
/// Returns the caller's Registry entry.
///
/// A child expires no later than its parent, so a parent with less than a
/// second left could only yield a token that is useless to its holder and
/// is still charged to the tree. It is refused as expired.
///
/// [`crate::mint`] makes them before it reads the store, so a caller that
/// may not exchange the parent causes no read and learns nothing of what the
/// store holds for the parent's tree.
///
/// # Errors
/// [`ExchangeError::CallerNotRegistered`], [`ExchangeError::ParentExpired`]
/// or [`ExchangeError::NotAudience`], the first that applies.
pub(crate) fn admit<'a>(
    parent: &DelegationClaims,
    caller: &'a Caller,
    audience_identity: Option<&SpiffeId>,
    now: UnixMillis,
) -> Result<&'a BackendName, ExchangeError> {
    let Some(client_id) = caller.entry.as_ref() else {
        return Err(ExchangeError::CallerNotRegistered);
    };
    // A one-call credential cannot be turned back into delegation authority.
    if parent.operation.is_some() {
        return Err(ExchangeError::ParentOutOfBounds);
    }
    if too_short(parent.exp, now) {
        return Err(ExchangeError::ParentExpired);
    }
    // Rule 2, only the audience exchanges. The identity compared is the
    // caller's verified SPIFFE ID, which carries its namespace, so the same
    // service account name in another namespace is a different caller.
    if audience_identity != Some(&caller.spiffe_id) {
        return Err(ExchangeError::NotAudience);
    }
    Ok(client_id)
}

/// Whether `parent` is a token these rules could have minted for this tree:
/// this issuer, no more hops than the tree started with, and the bounds every
/// token keeps (a lifetime of one to sixty seconds, the platform's hop
/// ceiling). [`crate::verify`] has already checked those bounds; they are
/// checked again here, with the same function, so that this guarantee does
/// not rest on how the parent was verified.
fn parent_within_bounds(parent: &DelegationClaims, issuer: &ResourceUri, hop_budget: u8) -> bool {
    parent.iss == *issuer && within_bounds(parent) && parent.hops_left <= hop_budget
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

#[cfg(test)]
mod tests {
    use tatarus_core::{Sha256Digest, Subject, Txn, UserHandle};

    use super::*;

    const ISSUER: &str = "https://tokens.tatarusgate.example";

    fn parent() -> DelegationClaims {
        DelegationClaims {
            operation: None,
            iss: ResourceUri::parse(ISSUER).unwrap(),
            sub: Subject::User(UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap()),
            client_id: BackendName::parse("edge-gateway").unwrap(),
            aud: ResourceUri::parse("https://finops-coordinator.agents.corp.example/a2a").unwrap(),
            iat: 1_795_478_400,
            exp: 1_795_478_460,
            jti: Jti::parse("5a0c9e14-2b7f-4d63-8e1a-3f6b2c9d8e70").unwrap(),
            txn: Txn::parse("del-99481a0c-3e12-4b77-88c1-0029a8f71c44").unwrap(),
            scope: Scope::parse("agent:invoke").unwrap(),
            hops_left: 2,
            pod_uid: PodUid::parse("edge-gateway-4c2a").unwrap(),
            cnf: Confirmation::SvidThumbprint(Sha256Digest::from_bytes([0xE0; 32])),
            act: None,
            approval: None,
        }
    }

    #[test]
    fn final_child_is_bounded_by_its_own_destination_and_parent() {
        let parent = parent();
        let mut child = parent.clone();
        child.aud = ResourceUri::parse("https://records.internal/mcp").unwrap();
        child.scope = Scope::parse("records:read").unwrap();
        let mut target = Target {
            resource: child.aud.clone(),
            kind: CalleeKind::ToolServer,
            policy_max: child.scope.clone(),
            destructive: BTreeSet::new(),
            high_assurance: false,
            external_sink: false,
        };
        let check = |candidate: &DelegationClaims| target.check_child_bounds(&parent, candidate);
        assert_eq!(check(&child), Ok(()));
        assert_eq!(check(&parent), Err(ChildBoundsError::BindingMismatch));
        let mut late = child.clone();
        late.iat = parent.iat + 1;
        late.exp = parent.exp + 1;
        assert_eq!(check(&late), Err(ChildBoundsError::ExpiryExceedsParent));
        child.scope = Scope::parse("records:read records:write").unwrap();
        assert_eq!(check(&child), Err(ChildBoundsError::ScopeExceedsGrant));

        // A catalog permission cannot restore scope lost at this audience.
        target.resource = parent.aud.clone();
        child.aud = parent.aud.clone();
        target.policy_max = child.scope.clone();
        assert_eq!(
            target.check_child_bounds(&parent, &child),
            Err(ChildBoundsError::ScopeExceedsGrant)
        );
    }

    /// A parent that `verify` would refuse never reaches `exchange` through
    /// the public API, so the second check of its bounds is tested here.
    #[test]
    fn a_parent_outside_the_bounds_is_refused_however_it_arrived() {
        let issuer = ResourceUri::parse(ISSUER).unwrap();
        assert!(parent_within_bounds(&parent(), &issuer, 2));
        let edits: [fn(&mut DelegationClaims); 6] = [
            |p| p.exp = p.iat + 61,
            |p| p.exp = p.iat,
            |p| p.iat = p.exp + 1,
            |p| p.hops_left = 3,
            |p| p.iss = ResourceUri::parse("https://tokens.elsewhere.example").unwrap(),
            |p| {
                p.iat = 0;
                p.exp = 60;
            },
        ];
        for edit in edits {
            let mut parent = parent();
            edit(&mut parent);
            assert!(!parent_within_bounds(&parent, &issuer, 2), "{parent:?}");
        }
        let mut sixty = parent();
        sixty.exp = sixty.iat + 60;
        assert!(parent_within_bounds(&sixty, &issuer, 2));
    }
}
