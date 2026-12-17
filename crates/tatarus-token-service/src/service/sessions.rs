//! Identity-provider session policy, expiry and delegation-tree ceilings.
//! Session checks and pending revocations keep their existing ordering.

use tatarus_core::{Namespace, Subject, Txn, UnixMillis};
use tatarus_idp_events::IssuerName;
use tatarus_idp_session::{
    Ceiling, Introspector, MAX_LIVE_TREES, Refusal as SessionRefusal, Session, SessionIdentity,
    SessionKey, SessionPolicy, TreeRevocationSink, check_session, retry_ending,
};

use super::{ENDED_SESSION_RETENTION, MintError, RootMintRequest, SessionSweep, TokenService};

impl TokenService {
    /// Configures the session rules of the identity provider named `issuer`: whether it
    /// pushes session events, whether it is polled, and how often (ADR 0024). A user's root
    /// mint that names a provider with no policy is refused
    /// ([`MintError::UnknownSessionIssuer`]). Returns the policy replaced, if any; sessions
    /// on record follow the new one from the next check.
    pub fn set_session_policy(
        &mut self,
        issuer: IssuerName,
        policy: SessionPolicy,
    ) -> Option<SessionPolicy> {
        self.session_policies.insert(issuer, policy)
    }

    /// Whether a user's root mint must name the identity-provider session the edge verified
    /// ([`RootMintRequest::session`]). Off for a new service, so that an edge that records no
    /// session keeps minting under `session_ends_at` alone; a deployment whose edges all
    /// record sessions turns it on, and from then a user's root without one is refused
    /// ([`MintError::SessionRequired`]).
    pub fn require_edge_sessions(&mut self, required: bool) {
        self.edge_sessions_required = required;
    }

    /// When the next session check is due, for the host's scheduler: `None` when no session
    /// is polled. `now` when an ended session still owes the revocation list the end of its
    /// trees, so that the host sweeps again at once.
    #[must_use]
    pub fn next_session_check(&self, now: UnixMillis) -> Option<UnixMillis> {
        self.sessions
            .values()
            .filter_map(|session| {
                if !session.trees_to_end().is_empty() {
                    return Some(now);
                }
                let policy = self.session_policies.get(&session.identity().issuer)?;
                session.next_check(policy)
            })
            .min()
    }

    /// Checks every session whose check is due at `now` against its provider through
    /// `introspector`, and writes the end of the trees of each session the provider ended
    /// to the revocation list through `sink` (ADR 0024). A session the provider ended has
    /// its trees ended here too, so that no token of theirs is minted or renewed whether or
    /// not the list took them yet; a session whose check failed or got no answer is under
    /// the expiry rule from now, which [`TokenService::exchange`] and [`TokenService::renew`]
    /// apply. Sessions with no live tree, and ended sessions past
    /// [`ENDED_SESSION_RETENTION`], are dropped.
    ///
    /// The host calls this when [`TokenService::next_session_check`] falls due. One
    /// introspection call is made per due session, each taking at most the policy's check
    /// timeout, so the host runs it off the request path.
    pub fn check_due_sessions(
        &mut self,
        introspector: &dyn Introspector,
        sink: &dyn TreeRevocationSink,
        now: UnixMillis,
    ) -> SessionSweep {
        let mut sweep = SessionSweep::default();
        let mut ended_now: Vec<(SessionKey, UnixMillis)> = Vec::new();
        for (key, session) in &mut self.sessions {
            let Some(policy) = self.session_policies.get(&session.identity().issuer) else {
                continue;
            };
            let was_ended = session.is_ended();
            if session.next_check(policy).is_some_and(|due| due <= now) {
                let report = check_session(session, introspector, sink, now);
                sweep.checked = sweep.checked.saturating_add(1);
                if report.ending_pending {
                    sweep.endings_pending = sweep.endings_pending.saturating_add(1);
                }
            } else if retry_ending(session, sink) {
                sweep.endings_pending = sweep.endings_pending.saturating_add(1);
            }
            if !was_ended && session.is_ended() {
                sweep.sessions_ended = sweep.sessions_ended.saturating_add(1);
                if let Err(SessionRefusal::SessionEnded { at }) = session.ceiling(now, policy) {
                    ended_now.push((key.as_ref().clone(), at));
                }
            }
        }
        for (key, at) in ended_now {
            let trees: Vec<Txn> = self
                .tree_sessions
                .iter()
                .filter(|(_, session_key)| **session_key == key)
                .map(|(txn, _)| txn.clone())
                .collect();
            sweep.trees_ended = sweep
                .trees_ended
                .saturating_add(self.store.end_session_trees(&trees, at));
        }
        sweep.sessions_dropped = self.prune_sessions(now);
        sweep
    }

    /// Drops the sessions with no live tree that have not ended, which a later root mint
    /// recreates from the edge's claims with nothing lost, and the ended ones past
    /// [`ENDED_SESSION_RETENTION`] whose trees the list has taken.
    pub(super) fn prune_sessions(&mut self, now: UnixMillis) -> usize {
        let before = self.sessions.len();
        let policies = &self.session_policies;
        self.sessions.retain(|_, session| {
            if !session.trees_to_end().is_empty() {
                return true;
            }
            if !session.is_ended() {
                return !session.live_trees().is_empty();
            }
            let Some(policy) = policies.get(&session.identity().issuer) else {
                return false;
            };
            match session.ceiling(now, policy) {
                Err(SessionRefusal::SessionEnded { at }) => now < at.plus(ENDED_SESSION_RETENTION),
                Ok(_) | Err(_) => false,
            }
        });
        before.saturating_sub(self.sessions.len())
    }

    /// The bound the identity-provider session of `txn` puts on a token minted at `now`, or
    /// `None` for a tree under no session or a session whose rules set no bound.
    ///
    /// # Errors
    /// [`MintError::SessionRefused`] when the session allows no token, and
    /// [`MintError::TreeExpiredOrExhausted`] when the tree names a session or policy no
    /// longer on record, which no live tree does.
    pub(super) fn session_bound(
        &self,
        txn: &Txn,
        now: UnixMillis,
    ) -> Result<Option<UnixMillis>, MintError> {
        let Some(key) = self.tree_sessions.get(txn) else {
            return Ok(None);
        };
        let session = self
            .sessions
            .get(key)
            .ok_or(MintError::TreeExpiredOrExhausted)?;
        let policy = self
            .session_policies
            .get(&session.identity().issuer)
            .ok_or(MintError::TreeExpiredOrExhausted)?;
        match session.ceiling(now, policy)? {
            Ceiling::Unbounded => Ok(None),
            Ceiling::Until { at, .. } => Ok(Some(at)),
        }
    }

    /// Takes the session a user's root mint names, without recording it: the session as it
    /// will stand once the mint succeeds, and the ceiling it puts on the tree.
    ///
    /// # Errors
    /// The session refusals of [`MintError`]; `Ok(None)` when the mint names no session and
    /// none is required.
    pub(super) fn plan_edge_session(
        &self,
        req: &RootMintRequest,
        tenant: &Namespace,
        edge_token_expires: UnixMillis,
        now: UnixMillis,
    ) -> Result<Option<(Session, Ceiling)>, MintError> {
        let (user, edge) = match (&req.sub, &req.session) {
            (Subject::User(user), Some(edge)) => (user, edge),
            (Subject::User(_), None) if self.edge_sessions_required => {
                return Err(MintError::SessionRequired);
            }
            (Subject::User(_), None) => return Ok(None),
            (Subject::Service(_), Some(_)) => {
                return Err(MintError::InvalidParameter(
                    "a scheduled service's tree has no identity-provider session",
                ));
            }
            (Subject::Service(_), None) => return Ok(None),
        };
        let policy = self
            .session_policies
            .get(&edge.issuer)
            .ok_or_else(|| MintError::UnknownSessionIssuer(edge.issuer.clone()))?;
        let session = match self.sessions.get(&edge.key) {
            Some(held) => {
                let identity = held.identity();
                let same = identity.tenant == *tenant
                    && identity.user == *user
                    && identity.issuer == edge.issuer
                    && identity.expect.issuer() == edge.expect.issuer()
                    && identity.expect.subject() == edge.expect.subject()
                    && identity.expect.client_id() == edge.expect.client_id();
                if !same {
                    return Err(MintError::SessionIdentityMismatch);
                }
                let mut session = held.clone();
                session
                    .present_edge_token_claims(
                        edge_token_expires,
                        edge.expect.sid(),
                        edge.expect.jti(),
                    )
                    .map_err(|_| {
                        MintError::InvalidParameter(
                            "the session's sid or jti is not the one on record",
                        )
                    })?;
                session
            }
            None => Session::new(
                SessionIdentity {
                    key: edge.key.clone(),
                    tenant: tenant.clone(),
                    user: user.clone(),
                    issuer: edge.issuer.clone(),
                    expect: edge.expect.clone(),
                },
                edge_token_expires,
                now,
            ),
        };
        let ceiling = session.ceiling(now, policy)?;
        if session.live_trees().len() >= MAX_LIVE_TREES {
            return Err(MintError::SessionRefused(SessionRefusal::TooManyTrees));
        }
        Ok(Some((session, ceiling)))
    }
}
