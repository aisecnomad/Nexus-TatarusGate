//! Session admission, deadlines and sweeps for active and ended trees.

use std::time::Duration;

use tatarus_core::limits::delegation::TREE_MAX_TTL;
use tatarus_core::{Namespace, Subject, Txn, UnixMillis};
use tatarus_idp_events::IssuerName;
use tatarus_idp_session::{
    Ceiling, Expectation, Introspector, MAX_LIVE_TREES, Refusal as SessionRefusal, Session,
    SessionIdentity, SessionKey, SessionPolicy, TreeRevocationSink, check_session, retry_ending,
};

use super::{MintError, RootMintRequest, TokenService};

#[cfg(doc)]
use super::StoreSize;

/// The identity-provider session an edge verified for a root mint, as the edge saw it.
#[derive(Clone)]
pub struct EdgeSession {
    /// The Token Service's key for the session, opaque here: the edge derives it from the
    /// session (`sid`) or, failing one, the token it verified.
    pub key: SessionKey,
    /// The identity provider, by the name its [`SessionPolicy`] is configured under
    /// ([`TokenService::set_session_policy`]).
    pub issuer: IssuerName,
    /// What an `active` introspection answer about the session must agree with: the
    /// provider's issuer, the person's subject at the provider, this service's client id,
    /// and the `sid` and `jti` of the edge token when it carries them.
    pub expect: Expectation,
}

impl std::fmt::Debug for EdgeSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeSession")
            .field("key", &self.key)
            .field("issuer", &self.issuer)
            .field("expect", &self.expect)
            .finish()
    }
}

/// What one sweep of the sessions did ([`TokenService::check_due_sessions`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionSweep {
    /// Sessions whose check was due and was made.
    pub checked: usize,
    /// Sessions the provider ended in this sweep.
    pub sessions_ended: usize,
    /// Trees of those sessions ended here: no token of theirs is minted or renewed from now.
    pub trees_ended: usize,
    /// Ended sessions whose trees the revocation list has not yet taken. The next sweep
    /// writes them again; the sessions refuse every mint meanwhile.
    pub endings_pending: usize,
    /// Sessions dropped from memory: those with no live tree, and ended ones kept
    /// [`ENDED_SESSION_RETENTION`] past their end.
    pub sessions_dropped: usize,
}

/// How long an ended session is remembered after the provider ended it, so that an edge
/// token of the ended session presented again in that time opens no tree. As long as a
/// tree may live: the longest an edge token this service accepts is expected to outlive
/// its session.
pub const ENDED_SESSION_RETENTION: Duration = TREE_MAX_TTL;

impl TokenService {
    /// Drops every delegation tree that has ended by `now`, with the lineage records of its
    /// tokens, and says how many trees went.
    ///
    /// [`mint_root`](Self::mint_root) does this before it opens a tree, so the trees and
    /// lineage records held do not grow with the trees that have ever been opened. A pod's
    /// binding is kept ([`StoreSize::pod_bindings`]). A host with long quiet periods may also
    /// call it on a timer. Nothing can be minted from what is dropped: a tree's end is fixed
    /// when it is opened, no token outlives its tree, and a parent whose tree is gone is refused
    /// as one whose tree has ended is.
    ///
    /// `now` is taken as given. A time ahead of the real one drops trees that are still live,
    /// and their tokens are refused from then on: pass the clock the mints are given.
    pub fn drop_ended_trees(&mut self, now: UnixMillis) -> usize {
        let dropped = self.expire_trees(now);
        self.prune_sessions(now);
        dropped
    }

    // A mint only visits the sessions of trees whose deadline passed. The
    // full sweep also collects ended sessions past their retention period.
    pub(super) fn expire_trees(&mut self, now: UnixMillis) -> usize {
        let dropped = self.store.drop_ended_trees(now);
        for txn in &dropped {
            if let Some(key) = self.tree_sessions.remove(txn)
                && let Some(session) = self.sessions.get_mut(&key)
            {
                session.end_tree(txn);
                if !session.is_ended()
                    && session.live_trees().is_empty()
                    && session.trees_to_end().is_empty()
                {
                    self.sessions.remove(&key);
                }
            }
        }
        dropped.len()
    }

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
    /// `None` when the tree is under no session. [`Ceiling::Unbounded`] is matched so the
    /// enum stays exhaustive; [`Session::ceiling`] does not return it.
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
