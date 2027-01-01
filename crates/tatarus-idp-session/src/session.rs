//! One identity-provider session: its live trees, what is known of its
//! liveness, and how far its trees may be renewed.

use std::collections::BTreeSet;
use std::fmt;

use tatarus_core::{Namespace, Txn, UnixMillis, UserHandle};
use tatarus_idp_events::IssuerName;

use crate::introspection::{Answer, CheckFailure, Expectation, ExpectationError};
use crate::policy::SessionPolicy;

/// The most live trees one session may hold. A tree lives 15 minutes by
/// default, so this is far above what one person starts, and it bounds the
/// state an enforcement point that misbehaves can make the Token Service
/// keep.
pub const MAX_LIVE_TREES: usize = 1024;

/// The Token Service's identifier for an identity-provider session: 1 to 128
/// bytes of visible ASCII. Opaque here.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionKey(String);

/// Why a session key was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a session key is 1 to 128 bytes of visible ASCII")]
pub struct SessionKeyError;

impl SessionKey {
    /// Parses a key.
    ///
    /// # Errors
    /// [`SessionKeyError`] for a key outside that form.
    pub fn parse(key: &str) -> Result<Self, SessionKeyError> {
        if (1..=128).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic()) {
            Ok(Self(key.to_owned()))
        } else {
            Err(SessionKeyError)
        }
    }

    /// The key as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKey([REDACTED])")
    }
}

/// Who a session belongs to, and what its provider's answers must agree
/// with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionIdentity {
    /// The Token Service's key for the session.
    pub key: SessionKey,
    /// The tenant the session's trees run in.
    pub tenant: Namespace,
    /// The person's opaque handle.
    pub user: UserHandle,
    /// The identity provider, by its configured name.
    pub issuer: IssuerName,
    /// What an `active` introspection answer must agree with.
    pub expect: Expectation,
}

/// What is known of the session's liveness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Liveness {
    /// No check has been recorded.
    Unchecked,
    /// The last check answered `active` at this time for `generation`.
    Alive {
        at: UnixMillis,
        exp: Option<UnixMillis>,
        generation: u64,
    },
    /// The last check, at this time, proved nothing for `generation`.
    Unconfirmed {
        at: UnixMillis,
        failure: CheckFailure,
        generation: u64,
    },
    /// The provider said the session was over at this time. Final.
    Ended { at: UnixMillis },
}

/// How far a tree of the session may be renewed, or started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceiling {
    /// These rules set no bound. Retained so a caller can match it.
    /// [`Session::ceiling`] does not return it: a push-only provider is under
    /// the edge-token expiry rule, so a lost push cannot renew a tree for
    /// the tree's own lifetime.
    Unbounded,
    /// Not past `at`. The Token Service gives no token, and no txn record,
    /// a life beyond it.
    Until {
        /// The bound.
        at: UnixMillis,
        /// The proof it rests on.
        basis: Basis,
    },
}

/// The proof of life a [`Ceiling::Until`] rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// An `active` answer at this time, good for one interval plus the
    /// check timeout (clamped by any `exp` reported by the provider).
    SessionCheck {
        /// When the answer came.
        at: UnixMillis,
    },
    /// The expiry of the last access token the session presented at the
    /// edge: the expiry rule.
    EdgeToken,
}

/// Why a tree of the session may not be renewed or started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The provider said the session was over.
    #[error("the identity provider ended the session")]
    SessionEnded {
        /// When it said so.
        at: UnixMillis,
    },
    /// Under the expiry rule, and the last access token presented at the
    /// edge has expired. `failed_check` names the check that put the session
    /// under the rule, for the receipt, when there was one.
    #[error("the session's last access token has expired and no check proves the session alive")]
    EdgeTokenExpired {
        /// The expiry of that token.
        expired_at: UnixMillis,
        /// The failed session check, if a failure is why the rule applies.
        failed_check: Option<CheckFailure>,
    },
    /// The session already holds [`MAX_LIVE_TREES`] live trees.
    #[error("the session holds the most live trees it may")]
    TooManyTrees,
}

/// What recording an answer requires of the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Nothing more.
    None,
    /// The session is over: end these trees on the revocation list now. The
    /// same trees stay in [`Session::trees_to_end`] until the caller reports
    /// the write with [`Session::trees_ended`].
    EndTrees(Vec<Txn>),
}

/// One identity-provider session as the Token Service tracks it.
#[derive(Debug, Clone)]
pub struct Session {
    identity: SessionIdentity,
    started_at: UnixMillis,
    edge_token_expires: UnixMillis,
    token_generation: u64,
    live: BTreeSet<Txn>,
    liveness: Liveness,
    to_end: Vec<Txn>,
}

impl Session {
    /// A session first seen at `now`, at the edge, with an access token that
    /// expires at `edge_token_expires`.
    #[must_use]
    pub fn new(identity: SessionIdentity, edge_token_expires: UnixMillis, now: UnixMillis) -> Self {
        Self {
            identity,
            started_at: now,
            edge_token_expires,
            token_generation: 1,
            live: BTreeSet::new(),
            liveness: Liveness::Unchecked,
            to_end: Vec::new(),
        }
    }

    /// Who the session belongs to.
    #[must_use]
    pub fn identity(&self) -> &SessionIdentity {
        &self.identity
    }

    /// The monotonic generation of the currently active edge token.
    /// Incremented whenever a newer access token is presented at the edge.
    #[must_use]
    pub fn token_generation(&self) -> u64 {
        self.token_generation
    }

    /// The session's live trees.
    #[must_use]
    pub fn live_trees(&self) -> &BTreeSet<Txn> {
        &self.live
    }

    /// Whether the provider has ended the session.
    #[must_use]
    pub fn is_ended(&self) -> bool {
        matches!(self.liveness, Liveness::Ended { .. })
    }

    /// The session presented an access token at the edge. The expiry rule
    /// uses the last token presented, as the specification words it, not the
    /// latest-expiring one. Nothing revives an ended session.
    ///
    /// A token that expires at another moment than the last one is a new
    /// token: it advances [`Session::token_generation`], so that an answer
    /// still in flight about the older token is set aside. The same token
    /// presented again (the same expiry) changes nothing, so that a client
    /// that keeps presenting its token while a check is in flight cannot set
    /// aside, one check after another, the answer that would end the
    /// session.
    pub fn present_edge_token(&mut self, expires: UnixMillis) {
        if self.is_ended() || expires == self.edge_token_expires {
            return;
        }
        self.edge_token_expires = expires;
        self.token_generation = self.token_generation.saturating_add(1);
        self.identity.expect.clear_jti();
    }

    /// Like [`Session::present_edge_token`], additionally updating the
    /// expected `sid` and `jti` for introspection correlation. A token with
    /// the same expiry and the same `jti` as the last one is the same token
    /// and does not advance [`Session::token_generation`].
    ///
    /// # Errors
    /// [`ExpectationError`] if `sid` or `jti` is invalid, or if `sid` differs
    /// from an already-bound `sid` on this session.
    pub fn present_edge_token_claims(
        &mut self,
        expires: UnixMillis,
        sid: Option<&str>,
        jti: Option<&str>,
    ) -> Result<(), ExpectationError> {
        if self.is_ended() {
            let mut probe = self.identity.expect.clone();
            probe.update_token_claims(sid, jti)?;
            return Ok(());
        }
        let same_token = expires == self.edge_token_expires && self.identity.expect.jti() == jti;
        self.identity.expect.update_token_claims(sid, jti)?;
        if !same_token {
            self.edge_token_expires = expires;
            self.token_generation = self.token_generation.saturating_add(1);
        }
        Ok(())
    }

    /// How far a tree of the session may be renewed or started at `now`.
    ///
    /// # Errors
    /// [`Refusal::SessionEnded`] once the provider has ended the session, and
    /// [`Refusal::EdgeTokenExpired`] when the session is under the expiry
    /// rule and its last edge token has expired.
    pub fn ceiling(&self, now: UnixMillis, policy: &SessionPolicy) -> Result<Ceiling, Refusal> {
        let signals = policy.signals();
        let failed_check = match self.liveness {
            Liveness::Ended { at } => return Err(Refusal::SessionEnded { at }),
            // Push-only providers are not polled. A lost push must not leave
            // the tree renewable until its own lifetime: the edge token's
            // expiry is the backstop (the same rule as a provider that
            // offers neither signal).
            _ if !signals.polls() => None,
            Liveness::Alive {
                at,
                exp,
                generation,
            } if generation == self.token_generation => {
                let proof_horizon = at.plus(policy.proof_lifetime());
                let horizon = exp.map_or(proof_horizon, |exp| proof_horizon.min(exp));
                // Strictly before: at the horizon itself the proof has run
                // out, and a ceiling equal to now would allow nothing.
                if now < horizon {
                    return Ok(if horizon >= self.edge_token_expires {
                        Ceiling::Until {
                            at: horizon,
                            basis: Basis::SessionCheck { at },
                        }
                    } else {
                        Ceiling::Until {
                            at: self.edge_token_expires,
                            basis: Basis::EdgeToken,
                        }
                    });
                }
                if exp.is_some_and(|exp| now >= exp && exp < proof_horizon) {
                    Some(CheckFailure::Expired)
                } else {
                    Some(CheckFailure::Overdue)
                }
            }
            Liveness::Unconfirmed {
                failure,
                generation,
                ..
            } if generation == self.token_generation => Some(failure),
            Liveness::Alive { .. } | Liveness::Unconfirmed { .. } | Liveness::Unchecked => None,
        };
        if now < self.edge_token_expires {
            Ok(Ceiling::Until {
                at: self.edge_token_expires,
                basis: Basis::EdgeToken,
            })
        } else {
            Err(Refusal::EdgeTokenExpired {
                expired_at: self.edge_token_expires,
                failed_check,
            })
        }
    }

    /// A tree of the session starts at `now`, if the ceiling allows one.
    ///
    /// # Errors
    /// The refusals of [`Session::ceiling`], and [`Refusal::TooManyTrees`].
    pub fn start_tree(
        &mut self,
        txn: Txn,
        now: UnixMillis,
        policy: &SessionPolicy,
    ) -> Result<Ceiling, Refusal> {
        let ceiling = self.ceiling(now, policy)?;
        if !self.live.contains(&txn) && self.live.len() >= MAX_LIVE_TREES {
            return Err(Refusal::TooManyTrees);
        }
        self.live.insert(txn);
        Ok(ceiling)
    }

    /// A tree of the session ended on its own (expiry, completion).
    pub fn end_tree(&mut self, txn: &Txn) {
        self.live.remove(txn);
    }

    /// When the next check of the session is due, or `None` when it is not
    /// polled: the provider offers no introspection, the session has no live
    /// tree, or the provider has ended it.
    #[must_use]
    pub fn next_check(&self, policy: &SessionPolicy) -> Option<UnixMillis> {
        if !policy.signals().polls() || self.live.is_empty() {
            return None;
        }
        match self.liveness {
            Liveness::Ended { .. } => None,
            Liveness::Unchecked => Some(self.started_at),
            Liveness::Alive { at, generation, .. }
            | Liveness::Unconfirmed { at, generation, .. } => {
                if generation == self.token_generation {
                    Some(at.plus(policy.check_interval()))
                } else {
                    Some(self.started_at)
                }
            }
        }
    }

    /// Records the answer of a check made at `now` for the current token
    /// generation.
    ///
    /// An `active` answer is a proof of life; a failed check moves the
    /// session under the expiry rule at once; an `inactive` answer ends the
    /// session for good and asks the caller to end its live trees. An answer
    /// that arrives after the session ended changes nothing.
    pub fn record(&mut self, answer: Answer, now: UnixMillis) -> Effect {
        self.record_for_generation(self.token_generation, answer, now)
    }

    /// Records the answer of a check made at `now` for `generation`.
    ///
    /// If `generation` does not match [`Session::token_generation`] (because a
    /// newer edge token was presented while the check was in flight), or if
    /// the session has already ended, the stale answer is ignored and
    /// [`Effect::None`] is returned.
    pub fn record_for_generation(
        &mut self,
        generation: u64,
        answer: Answer,
        now: UnixMillis,
    ) -> Effect {
        if self.is_ended() || generation != self.token_generation {
            return Effect::None;
        }
        match answer {
            Answer::Active { exp } => {
                self.liveness = Liveness::Alive {
                    at: now,
                    exp,
                    generation,
                };
                Effect::None
            }
            Answer::Failed(failure) => {
                self.liveness = Liveness::Unconfirmed {
                    at: now,
                    failure,
                    generation,
                };
                Effect::None
            }
            Answer::Inactive => {
                self.liveness = Liveness::Ended { at: now };
                self.to_end = std::mem::take(&mut self.live).into_iter().collect();
                Effect::EndTrees(self.to_end.clone())
            }
        }
    }

    /// The trees of an ended session whose end has not yet been written to
    /// the revocation list.
    #[must_use]
    pub fn trees_to_end(&self) -> &[Txn] {
        &self.to_end
    }

    /// The caller wrote the end of [`Session::trees_to_end`] to the list.
    pub fn trees_ended(&mut self) {
        self.to_end.clear();
    }
}
