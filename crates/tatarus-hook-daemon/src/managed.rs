//! Linux hook dispatch for an administrator-managed offline registration.
//! A host event supplies neither credentials nor trusted isolation facts.

use tatarus_core::{Sha256Digest, Txn, UnixMillis};
use tatarus_middleware::{
    Authority, Check, Decision, HookPeer, Peer, Scope,
    hooks::{Agent, Event},
    offline::{LocalEngine, OfflineReceipt, State, VerifiedProfile},
};

use crate::{BundleState, OfflineContext, PeerCredential, SessionState, verdict::managed_session};

/// The trusted local Engine persists a monotonic clock even on refusal.
pub trait ManagedEngine: LocalEngine {
    /// Compare and advance the sealed watermark atomically. Reject rollback,
    /// a different device, a stale registration or unavailable durable state.
    fn advance_clock(&self, state: &State, now: UnixMillis) -> bool;
}

/// Facts from the daemon's authenticated host registration, never from
/// the event being evaluated. Revoke the registration when the tree closes.
pub struct Registration<'a> {
    /// Allowed coding host.
    pub agent: Agent,
    /// Host session authenticated at registration.
    pub host_session: &'a str,
    /// Exact approved working directory. OS confinement is still required.
    pub workspace: &'a str,
    /// Verified live delegation.
    pub tree: &'a Txn,
    /// Current reviewed skill pin, independent of the loaded bytes.
    pub skill: &'a Sha256Digest,
    /// Daemon session and peer allowlist.
    pub session: &'a SessionState,
    /// Last fully synchronized authority.
    pub bundle: &'a BundleState,
    /// Device state loaded independently of the signed profile.
    pub state: &'a State,
    /// Two-signature profile.
    pub profile: &'a VerifiedProfile,
}

impl Registration<'_> {
    /// Call from the middleware's authenticated hook callback for both stages.
    /// A failed receipt or clock write prevents execution. The local Engine
    /// owns atomic invocation replay protection and before/after correlation.
    #[must_use]
    pub fn decide(
        &self,
        caller: HookPeer,
        event: &Event,
        now: UnixMillis,
        engine: &impl ManagedEngine,
    ) -> Decision {
        let peer = caller.account();
        let context = OfflineContext {
            peer: PeerCredential {
                pid: caller.pid(),
                uid: peer.uid(),
                gid: peer.gid(),
            },
            session: self.session,
            bundle: self.bundle,
            now,
        };
        let clock = engine.advance_clock(self.state, now);
        if !clock
            || managed_session(&context).is_err()
            || self.session.config().workstation_id() != &self.state.device
            || self.session.skill_digest() != Some(self.skill)
            || self.bundle.bundle_digest() != Some(&self.state.bundle)
            || self.bundle.synchronized_at() != Some(self.state.synchronized)
            || !self.bundle.offline_window(now)
            || self.host_session != event.session
            || self.agent != event.agent
            || self.workspace != event.cwd
        {
            let decision = if clock {
                Decision::Deny
            } else {
                Decision::Outage
            };
            if !engine.record(OfflineReceipt {
                peer,
                event,
                tree: None,
                offline_tainted: true,
                decision,
            }) {
                return Decision::Outage;
            }
            return decision;
        }
        self.profile
            .decide_for_tree(self.state, now, peer, event, engine, self.tree)
    }
}

/// Administrator-owned registration lookup. Use authenticated local process
/// state. A session identifier supplied in the event is only a lookup hint.
pub trait Workstation: ManagedEngine + Send + Sync + 'static {
    /// Reject unenrolled accounts before reading a frame.
    fn enrolled(&self, peer: Peer) -> bool;
    /// Resolve the exact active host process, approved workspace and skill.
    fn lookup(&self, caller: HookPeer, event: &Event) -> Option<Registration<'_>>;
    /// Read the device's protected clock.
    fn now(&self) -> UnixMillis;
}

/// Hook-only middleware authority for a disconnected managed workstation.
/// Online requests and generic framework registration cannot use this path.
pub struct OfflineDaemon<W>(pub W);

impl<W: Workstation> Authority for OfflineDaemon<W> {
    fn accepts_peer(&self, peer: Peer) -> bool {
        self.0.enrolled(peer)
    }

    async fn register(&self, _: &Scope) -> Option<std::time::Duration> {
        None
    }

    async fn authorize(&self, _: &Scope, _: Check<'_>) -> Decision {
        Decision::Deny
    }

    async fn authenticated_hook(&self, caller: HookPeer, event: &Event) -> Decision {
        let peer = caller.account();
        if self.accepts_peer(peer)
            && let Some(registration) = self.0.lookup(caller, event)
        {
            return registration.decide(caller, event, self.0.now(), &self.0);
        }
        if self.0.record(OfflineReceipt {
            peer,
            event,
            tree: None,
            offline_tainted: true,
            decision: Decision::Deny,
        }) {
            Decision::Deny
        } else {
            Decision::Outage
        }
    }
}
