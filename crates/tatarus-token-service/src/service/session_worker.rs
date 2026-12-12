//! Two-phase session checks. Take the pending work under the service lock, do
//! network I/O outside it and compare the snapshot again before committing.

use std::collections::{BTreeMap, btree_map::Entry};
use std::sync::Arc;
use std::time::Instant;

use tatarus_core::{Clock, UnixMillis};
use tatarus_idp_events::IssuerName;
use tatarus_idp_session::{
    Answer, CheckFailure, Effect, Introspector, SessionIdentity, SessionKey, SessionPolicy,
    TreeEnding, TreeRevocationSink, judge,
};

use super::{MintedToken, TokenService};

/// A due check. A session may outlive every tree present when the check
/// started. Hold its map key to distinguish a replacement at the same tick.
pub struct SessionProbe {
    identity: SessionIdentity,
    instance: Arc<SessionKey>,
    generation: u64,
    due: UnixMillis,
    policy: SessionPolicy,
}

/// The response stays bound to the check that obtained it.
pub struct Observation {
    probe: SessionProbe,
    answer: Answer,
    at: UnixMillis,
}

impl SessionProbe {
    /// Calls only the configured provider, with the edge token generation
    /// that was current when the service scheduled this check.
    pub fn check(self, provider: &dyn Introspector, clock: &dyn Clock) -> Observation {
        let started = clock.now();
        let timer = Instant::now();
        let result = provider.introspect_generation(&self.identity.key, self.generation);
        let at = clock.now();
        let timeout = self.policy.check_timeout();
        let answer = match result {
            Ok(reply)
                if at >= started && at < started.plus(timeout) && timer.elapsed() < timeout =>
            {
                judge(&reply, &self.identity.expect, at)
            }
            _ => Answer::Failed(CheckFailure::NoAnswer),
        };
        Observation {
            probe: self,
            answer,
            at,
        }
    }
}

/// A queued, idempotent revocation. This is retained by the service until the
/// sink confirms the entire set.
pub struct PendingEnding {
    key: SessionKey,
    ending: TreeEnding,
}

/// Evidence that the configured sink durably recorded one specific set.
pub struct Delivered(PendingEnding);

impl PendingEnding {
    /// Retries an outstanding revocation without holding the service lock.
    #[must_use]
    pub fn deliver(self, sink: &dyn TreeRevocationSink) -> Option<Delivered> {
        sink.end_trees(&self.ending).ok().map(|()| Delivered(self))
    }
}

impl TokenService {
    /// Require a verified session on every user root and use only the host's
    /// explicit issuer policies, replacing any defaults from signed routes.
    pub fn configure_hosted_sessions(&mut self, policies: &BTreeMap<IssuerName, SessionPolicy>) {
        self.session_policies.clone_from(policies);
        self.require_edge_sessions(true);
    }

    /// Rechecks a user mint after asynchronous logging. Its session can
    /// end or receive a shorter-lived credential while the log is committing.
    #[must_use]
    pub fn session_allows_release(&self, minted: &MintedToken, now: UnixMillis) -> bool {
        let txn = &minted.claims.txn;
        let expires = UnixMillis::from_secs(minted.claims.exp);
        now < expires
            && self.tree_sessions.contains_key(txn)
            && self
                .store
                .trees
                .get(txn)
                .is_some_and(|(tree, _, _)| tree.ends_at() >= expires)
            && self
                .session_bound(txn, now)
                .is_ok_and(|limit| limit.is_none_or(|until| expires <= until))
    }

    /// Collects only session keys. Each worker checks eligibility again when
    /// its turn arrives, before taking a snapshot of sensitive state.
    pub fn due_session_keys(&mut self, now: UnixMillis) -> Vec<SessionKey> {
        self.drop_ended_trees(now);
        self.sessions
            .iter()
            .filter_map(|(key, session)| {
                // A change of policy cannot cancel a revocation already owed.
                let due = !session.trees_to_end().is_empty()
                    || self
                        .session_policies
                        .get(&session.identity().issuer)
                        .and_then(|policy| session.next_check(policy))
                        .is_some_and(|due| due <= now);
                due.then(|| key.as_ref().clone())
            })
            .collect()
    }

    /// Prepares a due provider call for the host.
    #[must_use]
    pub fn session_probe(&self, key: &SessionKey, now: UnixMillis) -> Option<SessionProbe> {
        let (instance, session) = self.sessions.get_key_value(key)?;
        let policy = *self.session_policies.get(&session.identity().issuer)?;
        let due = session.next_check(&policy).filter(|due| *due <= now)?;
        Some(SessionProbe {
            identity: session.identity().clone(),
            instance: Arc::clone(instance),
            generation: session.token_generation(),
            due,
            policy,
        })
    }

    /// Commits this result only if it belongs to the same pending check.
    /// Inactivity ends every current tree before any revocation I/O starts.
    pub fn record_session_observation(&mut self, observation: Observation) {
        let Observation { probe, answer, at } = observation;
        let Entry::Occupied(held) = self.sessions.entry(Arc::clone(&probe.instance)) else {
            return;
        };
        if !Arc::ptr_eq(held.key(), &probe.instance) {
            return;
        }
        let session = held.into_mut();
        if self.session_policies.get(&probe.identity.issuer) != Some(&probe.policy)
            || session.identity() != &probe.identity
            || session.next_check(&probe.policy) != Some(probe.due)
            || at < probe.due
        {
            return;
        }
        if let Effect::EndTrees(trees) = session.record_for_generation(probe.generation, answer, at)
        {
            self.store.end_session_trees(&trees, at);
        }
    }

    /// Delivers the end of a session even if no live trees remain to poll.
    #[must_use]
    pub fn pending_session_ending(&self, key: &SessionKey) -> Option<PendingEnding> {
        let session = self.sessions.get(key)?;
        if session.trees_to_end().is_empty() {
            return None;
        }
        let identity = session.identity();
        Some(PendingEnding {
            key: key.clone(),
            ending: TreeEnding {
                tenant: identity.tenant.clone(),
                user: identity.user.clone(),
                issuer: identity.issuer.clone(),
                trees: session.trees_to_end().to_vec(),
            },
        })
    }

    /// Acknowledges just the durable set. A stale delivery cannot acknowledge
    /// new work for a subsequently reused session key.
    pub fn acknowledge_session_ending(&mut self, Delivered(pending): Delivered) {
        if let Some(session) = self.sessions.get_mut(&pending.key)
            && session.identity().tenant == pending.ending.tenant
            && session.identity().user == pending.ending.user
            && session.identity().issuer == pending.ending.issuer
            && session.trees_to_end() == pending.ending.trees
        {
            session.trees_ended();
        }
    }
}
