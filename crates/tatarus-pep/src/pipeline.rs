//! The gates, in order.
//!
//! Each step takes the value the previous step returned and the answer of
//! one dependency, and returns either the next step or a [`Refused`]. The
//! match in every step lists every case; none has a branch that lets an
//! unexpected answer through.
//!
//! **Known gap:** the reservation the limiter creates is not tracked until
//! [`Verified::admit`] receives it. Its documentation says what the adapter
//! must do about that.

use std::fmt;

use tatarus_core::{OperationId, Outcome, Reason, ReasonKind, Refusal, Stage, TraceId};

use crate::call::{Call, CallTag, Caller, Target};
use crate::freshness::Freshness;
use crate::obligation::{Debtor, Duty, Handoff, Orphan, OrphanSink};
use crate::ports::{
    AdmissionAnswer, Allowed, EngineAnswer, EngineReply, Port, PortFailure, Ports, Reservation,
    RevocationView, RouteRules, TokenAnswer, TokenFacts,
};
use crate::verdict::{Forward, Paused, Refused, Verdict, with_given_delay};

/// Gate 1: the caller must be someone the transport proved.
///
/// # Errors
/// Returns `unauthenticated` when the call has no proved caller.
pub fn authenticate<'c>(call: &'c Call<'c>) -> Result<Authenticated<'c>, Refused> {
    match &call.caller {
        Some(caller) => Ok(Authenticated {
            call,
            caller,
            tag: CallTag::mint(),
        }),
        None => Err(Refused::local(
            Reason::Unauthenticated,
            Stage::Authenticate,
            &call.trace_id,
        )),
    }
}

/// A call that passed gate 1.
#[derive(Debug)]
#[must_use]
pub struct Authenticated<'c> {
    call: &'c Call<'c>,
    caller: &'c Caller,
    tag: CallTag,
}

impl<'c> Authenticated<'c> {
    /// Whether the adapter has a token to hand to the verifier: the caller
    /// is a workload and presented one.
    #[must_use]
    pub const fn needs_token_verification(&self) -> bool {
        matches!(self.caller, Caller::Workload { .. }) && self.call.token.is_some()
    }

    /// Gate 2, first half: the delegation token.
    ///
    /// `answer` is the verifier's result, or `None` if the verifier was not
    /// asked. A workload must present a token and it must verify. A user at
    /// the edge starts a tree and must present none: a delegation token on
    /// such a call was issued to somebody else.
    ///
    /// # Errors
    /// Returns `invalid_token`, `proof_required` or `tree_expired`. A
    /// verifier that was not asked when it should have been, or whose answer
    /// cannot be read, is `invalid_token`. A verifier that is down or late
    /// is `dependency_unavailable`, an outage.
    pub fn token(self, answer: Option<Port<TokenAnswer>>) -> Result<TokenChecked<'c>, Refused> {
        let Self { call, caller, tag } = self;
        let refuse =
            |reason: Reason| Err(Refused::local(reason, Stage::VerifyTokens, &call.trace_id));
        match (caller, call.token.is_some(), answer) {
            (Caller::Workload { id, .. }, true, Some(Ok(TokenAnswer::Valid(facts)))) => {
                if facts.actor.as_ref().is_some_and(|actor| actor != id) {
                    return refuse(Reason::InvalidToken);
                }
                Ok(TokenChecked {
                    call,
                    tag,
                    token: Some(facts),
                })
            }
            (Caller::Workload { .. }, true, Some(Ok(TokenAnswer::ProofRequired))) => {
                refuse(Reason::ProofRequired)
            }
            (Caller::Workload { .. }, true, Some(Ok(TokenAnswer::TreeExpired))) => {
                refuse(Reason::TreeExpired)
            }
            (
                Caller::Workload { .. },
                true,
                Some(Err(PortFailure::Unavailable | PortFailure::DeadlineExceeded)),
            ) => refuse(Reason::DependencyUnavailable),
            (
                Caller::Workload { .. },
                true,
                Some(Ok(TokenAnswer::Invalid) | Err(PortFailure::Malformed)) | None,
            )
            | (Caller::Workload { .. }, false, _)
            | (Caller::EdgeUser { .. }, true, _)
            | (Caller::EdgeUser { .. }, false, Some(_)) => refuse(Reason::InvalidToken),
            (Caller::EdgeUser { .. }, false, None) => Ok(TokenChecked {
                call,
                tag,
                token: None,
            }),
        }
    }
}

/// A call whose token, if it needs one, verified.
#[derive(Debug)]
#[must_use]
pub struct TokenChecked<'c> {
    call: &'c Call<'c>,
    tag: CallTag,
    token: Option<TokenFacts>,
}

impl<'c> TokenChecked<'c> {
    /// What the verified token says, for the revocation lookup. `None` for a
    /// user at the edge, whose call starts a tree.
    #[must_use]
    pub const fn token(&self) -> Option<&TokenFacts> {
        self.token.as_ref()
    }

    /// Gate 2, second half: the revocation list and how current it is.
    ///
    /// # Errors
    /// Returns `revoked` when the call is on the list. Returns
    /// `stale_freshness`, an outage, when the node's copy is too stale for
    /// this call or could not be read at all. Any write is too much for a
    /// copy past its budget: see [`Freshness::permits_without_stale_writes`].
    ///
    /// The call counts as part of a live tree only if it carries a verified
    /// token and the view says the tree began before the copy's last
    /// heartbeat.
    pub fn revocation(self, view: Port<RevocationView>) -> Result<Verified<'c>, Refused> {
        let Self { call, tag, token } = self;
        let refuse =
            |reason: Reason| Err(Refused::local(reason, Stage::VerifyTokens, &call.trace_id));
        match view {
            Err(_) => refuse(Reason::StaleFreshness),
            Ok(RevocationView { listed: true, .. }) => refuse(Reason::Revoked),
            Ok(RevocationView {
                listed: false,
                freshness,
                tree_predates_heartbeat,
            }) => {
                let tree_live = token.is_some() && tree_predates_heartbeat;
                // This path has no partition mode: a node that cannot see a
                // kill writes nothing (ADR 0027, decision 5).
                if freshness.permits_without_stale_writes(&call.target, tree_live) {
                    Ok(Verified {
                        call,
                        tag,
                        token,
                        freshness,
                        tree_live,
                    })
                } else {
                    refuse(Reason::StaleFreshness)
                }
            }
        }
    }
}

/// A call that passed gates 1 and 2.
#[derive(Debug)]
#[must_use]
pub struct Verified<'c> {
    call: &'c Call<'c>,
    tag: CallTag,
    token: Option<TokenFacts>,
    freshness: Freshness,
    tree_live: bool,
}

impl<'c> Verified<'c> {
    /// What the verified token says, when the call has one.
    #[must_use]
    pub const fn token(&self) -> Option<&TokenFacts> {
        self.token.as_ref()
    }

    /// Gate 3, first half: limits and the budget reservation.
    ///
    /// The limiter reserves when it answers, and this crate learns of the
    /// reservation only when that answer is passed in here. Until then no
    /// step holds it: if the adapter's wait on the limiter is cancelled,
    /// as it is when the caller hangs up, the answer is lost with the wait,
    /// no sink is told and [`abandoned`](crate::abandoned) does not move.
    /// A caller could tie up its tree's budget that way until the
    /// reservations expire. From the returned [`Reserved`] on, this crate
    /// tracks the reservation.
    ///
    /// # What the adapter must do
    ///
    /// Make the wait on the limiter one that a caller cannot cancel. Either:
    ///
    /// 1. run the request to the limiter detached from the caller's
    ///    connection, and release a reservation that arrives after the
    ///    caller has gone; or
    /// 2. use a limiter that ties the reservation to the request and
    ///    releases it when the request is cancelled.
    ///
    /// # Errors
    /// Returns the limit that was hit. Admission that is down, late or
    /// unreadable is `dependency_unavailable`, an outage.
    pub fn admit(self, answer: Port<AdmissionAnswer>) -> Result<Reserved<'c>, Refused> {
        let Self {
            call,
            tag,
            token,
            freshness,
            tree_live,
        } = self;
        let refuse = |reason: Reason| Err(Refused::local(reason, Stage::Admit, &call.trace_id));
        let limited = |reason: Reason, given: Option<u32>| {
            Err(Refused::local_after(
                reason,
                Stage::Admit,
                &call.trace_id,
                given,
            ))
        };
        match answer {
            Ok(AdmissionAnswer::Admitted(reservation)) => Ok(Reserved {
                call,
                tag,
                token,
                freshness,
                tree_live,
                reservation,
                obligation: Duty::open(),
            }),
            Ok(AdmissionAnswer::RateLimited { retry_after_secs }) => {
                limited(Reason::RateLimited, retry_after_secs)
            }
            Ok(AdmissionAnswer::CallBudgetExhausted { retry_after_secs }) => {
                limited(Reason::CallBudgetExhausted, retry_after_secs)
            }
            Ok(AdmissionAnswer::BudgetExhausted { retry_after_secs }) => {
                limited(Reason::BudgetExhausted, retry_after_secs)
            }
            Ok(AdmissionAnswer::Overloaded { retry_after_secs }) => {
                limited(Reason::Overloaded, retry_after_secs)
            }
            Err(_) => refuse(Reason::DependencyUnavailable),
        }
    }
}

/// A call within its limits, with budget reserved.
///
/// From here on the call holds a reservation. Finish it through this crate:
/// dropping it instead is counted by [`abandoned`](crate::abandoned).
#[derive(Debug)]
#[must_use = "this call holds a reservation: continue it or abandon it"]
pub struct Reserved<'c> {
    call: &'c Call<'c>,
    tag: CallTag,
    token: Option<TokenFacts>,
    freshness: Freshness,
    tree_live: bool,
    reservation: Reservation,
    obligation: Duty,
}

impl<'c> Reserved<'c> {
    /// Names who is told if this call is dropped before it has ended.
    ///
    /// The sink stays with the call through every later step, up to the end
    /// of gate 8, and with the refusal or the pause the call ends in, until
    /// the adapter takes its debt. If any of those values is dropped first,
    /// the sink receives an [`Orphan`] that says what to do with the
    /// reservation and which operation to close, and the drop is not counted
    /// by [`abandoned`](crate::abandoned). An adapter that waits on its
    /// dependencies asynchronously should call this before the first wait:
    /// a caller that hangs up cancels the wait and drops the step.
    ///
    /// A refusal is held across waits too: the one that answers the caller,
    /// and the one that reports the outcome to the Engine. Either take its
    /// debt where it cannot be lost, or leave it and let the sink have it:
    /// see [`Refused::take_debt`].
    #[must_use = "this call holds a reservation: continue it or abandon it"]
    pub fn watched(self, sink: OrphanSink) -> Self {
        let Self {
            call,
            tag,
            token,
            freshness,
            tree_live,
            reservation,
            obligation,
        } = self;
        drop(obligation.discharge());
        Self {
            call,
            tag,
            token,
            freshness,
            tree_live,
            reservation,
            obligation: Duty::watched(sink, tag, &call.trace_id, reservation, false),
        }
    }

    /// Gate 3, second half: the route's require rules.
    ///
    /// A rule that could not be evaluated is a rule that did not hold. The
    /// upstream proxy's own deny rules fail open on an evaluation error,
    /// which is why the result is checked here.
    ///
    /// # Errors
    /// Returns `route_forbidden` when a rule does not hold or its result
    /// cannot be read, and `dependency_unavailable`, an outage, when the
    /// evaluator is down or late. Both carry the reservation to release.
    pub fn route_rules(self, rules: Port<RouteRules>) -> Result<Admitted<'c>, Refused> {
        let Self {
            call,
            tag,
            token,
            freshness,
            tree_live,
            reservation,
            obligation,
        } = self;
        let reason = match rules {
            Ok(RouteRules::Pass) => {
                return Ok(Admitted {
                    call,
                    tag,
                    token,
                    freshness,
                    tree_live,
                    reservation,
                    obligation: obligation.engine_can_be_asked(),
                });
            }
            Ok(RouteRules::Fail) | Err(PortFailure::Malformed) => Reason::RouteForbidden,
            Err(PortFailure::Unavailable | PortFailure::DeadlineExceeded) => {
                Reason::DependencyUnavailable
            }
        };
        let debtor = Debtor {
            tag,
            trace_id: &call.trace_id,
            watch: obligation.discharge(),
        };
        Err(Refused::local(reason, Stage::Admit, &call.trace_id).releasing(reservation, debtor))
    }

    /// Gives the call up: the caller went away, or the adapter is shutting
    /// down. Returns what the call owes, which is what its sink would have
    /// been told had the step been dropped: the reservation to release. The
    /// Engine cannot have been asked, so there is no outcome to report.
    pub fn abandon(self) -> Orphan {
        drop(self.obligation.discharge());
        Orphan::given_up(self.tag, &self.call.trace_id, self.reservation, None, None)
    }
}

/// A call that passed gates 1 to 3 and is ready for the Engine.
#[derive(Debug)]
#[must_use = "this call holds a reservation: ask the Engine or abandon it"]
pub struct Admitted<'c> {
    call: &'c Call<'c>,
    tag: CallTag,
    token: Option<TokenFacts>,
    freshness: Freshness,
    tree_live: bool,
    reservation: Reservation,
    obligation: Duty,
}

impl<'c> Admitted<'c> {
    /// The tag to send with the Engine request. The Engine's reply must
    /// carry it back.
    ///
    /// Send the request **once**. A client that sends it again after a broken
    /// connection, as a transport-level retry does, can make the Engine
    /// decide the call twice and open two operations under one tag. Either
    /// reply matches here, and the operation of the other is never closed.
    /// Turn automatic retries off for this request. A request that failed
    /// is a [`PortFailure`]: the call is refused as an outage, and the
    /// caller's retry is a new call with a new tag.
    ///
    /// `TG-AUD B2-002`: `Forward` deliberately has no `Clone` or `Copy`,
    /// so the type system prevents replaying a completed forward.  The
    /// once-only constraint here covers the *Engine request* path before a
    /// `Forward` is produced, where duplication is a convention-level
    /// invariant that adapters must uphold.
    #[must_use]
    pub const fn tag(&self) -> CallTag {
        self.tag
    }

    /// What the verified token says, when the call has one.
    #[must_use]
    pub const fn token(&self) -> Option<&TokenFacts> {
        self.token.as_ref()
    }

    /// The freshness state gate 2 saw. The Engine needs it to refuse a call
    /// the ladder refuses before it mints anything for that call.
    #[must_use]
    pub const fn freshness(&self) -> Freshness {
        self.freshness
    }

    /// Whether the call belongs to a delegation tree this node counts as
    /// live: it carries a verified token and the tree began before the
    /// revocation copy's last heartbeat. The Engine needs it for the same
    /// reason it needs the freshness state.
    #[must_use]
    pub const fn tree_is_live(&self) -> bool {
        self.tree_live
    }

    /// Gives the call up, whether or not the Engine request has gone out.
    /// Returns what the call owes, which is what its sink would have been
    /// told had the step been dropped: the reservation to release, and
    /// "not sent" to report to the Engine under [`Orphan::tag`].
    ///
    /// Report it even if the request may not have reached the Engine. This
    /// step is the same value before and after the request goes out, so
    /// this crate cannot tell which it was, and an Engine that allowed a
    /// call nobody is waiting for has opened an operation that only this
    /// report closes.
    pub fn abandon(self) -> Orphan {
        drop(self.obligation.discharge());
        Orphan::given_up(
            self.tag,
            &self.call.trace_id,
            self.reservation,
            Some(Outcome::NotSent),
            None,
        )
    }

    /// Ends a request the enforcement point answers itself: an MCP method
    /// that belongs to the gateway as the server its caller talks to, such
    /// as `initialize` or `tools/list` (ADR 0013). The Engine is not asked and
    /// nothing is forwarded.
    ///
    /// The revocation copy is checked again as it is now, with the ladder
    /// [`Cleared::revocation`] applies before a dispatch, judged against the
    /// route's target. On success the call owes only its slot, which stays
    /// taken: the enforcement point did the work, so a caller cannot repeat
    /// it without limit. A deployment that has already given the slot back
    /// has to bound repetition itself. On a refusal the slot is released.
    ///
    /// # Errors
    /// - A kill in the copy is `revoked`.
    /// - A lookup that failed in any way, or a route the ladder refuses now,
    ///   is `stale_freshness`, an outage.
    pub fn answered(self, now: Port<RevocationView>) -> Result<Orphan, Refused> {
        let Self {
            call,
            tag,
            token: _,
            freshness,
            tree_live,
            reservation,
            obligation,
        } = self;
        let watch = obligation.discharge();
        let trace_id = &call.trace_id;
        let reason = match now {
            Ok(view) if view.listed => Reason::Revoked,
            Ok(view)
                if freshness.max(view.freshness).permits_without_stale_writes(
                    &call.target,
                    tree_live && view.tree_predates_heartbeat,
                ) =>
            {
                drop(watch);
                return Ok(Orphan::served(tag, trace_id, reservation));
            }
            Ok(_) | Err(_) => Reason::StaleFreshness,
        };
        let debtor = Debtor {
            tag,
            trace_id,
            watch,
        };
        Err(Refused::local(reason, Stage::Dispatch, trace_id)
            .releasing(reservation, debtor)
            .closing(Outcome::NotSent))
    }

    /// Gates 4 to 7: the Engine's reply.
    ///
    /// The call goes on only on [`EngineAnswer::Allow`], in a reply that
    /// carries this call's tag. It goes on as a [`Cleared`] step, which still
    /// has to pass the node's revocation copy as it is now. Every other case
    /// releases the reservation:
    ///
    /// - An Engine that is down or late is `dependency_unavailable`, an
    ///   outage.
    /// - A reply that cannot be used is `policy_error`, a deny. That covers
    ///   an unreadable reply, a reply about another call, a refusal the
    ///   Engine cannot have made, and a pause whose reason does not mean
    ///   "held for approval".
    ///
    /// A refusal this function makes itself reports that nothing was sent.
    /// A refusal or a pause the Engine decided carries no outcome: the
    /// Engine already knows.
    pub fn engine<P>(self, reply: Port<EngineReply<P>>) -> Ruling<'c, P> {
        let Self {
            call,
            tag,
            token,
            freshness,
            tree_live,
            reservation,
            obligation,
        } = self;
        let watch = obligation.discharge();
        let trace_id = &call.trace_id;
        let debtor = |watch: Option<Handoff>| Debtor {
            tag,
            trace_id,
            watch,
        };
        let not_sent = |reason: Reason, watch: Option<Handoff>| {
            Refused::local(reason, Stage::Authorize, trace_id)
                .releasing(reservation, debtor(watch))
                .closing(Outcome::NotSent)
        };
        let reply = match reply {
            Ok(reply) => reply,
            Err(PortFailure::Unavailable | PortFailure::DeadlineExceeded) => {
                return Ruling::Refuse(not_sent(Reason::DependencyUnavailable, watch));
            }
            Err(PortFailure::Malformed) => {
                return Ruling::Refuse(not_sent(Reason::PolicyError, watch));
            }
        };
        if !tag.is_echoed_by(reply.tag) {
            return Ruling::Refuse(not_sent(Reason::PolicyError, watch));
        }
        match reply.answer {
            EngineAnswer::Allow(allowed) => {
                // A known route must agree with the Engine even for adapters
                // that do not exchange a credential. An unresolved route at
                // admission may be resolved only by the Engine.
                if call.target.audience.is_some() && call.target.audience != allowed.target.audience
                {
                    return Ruling::Refuse(
                        not_sent(Reason::PolicyError, watch).for_operation(allowed.operation),
                    );
                }
                let obligation = Duty::resumed(watch).allowed_as(&allowed.operation);
                Ruling::Allow(Cleared {
                    trace_id,
                    allowed,
                    tag,
                    token,
                    freshness,
                    tree_live,
                    reservation,
                    obligation,
                })
            }
            EngineAnswer::Refuse(refusal) => match engine_refusal(refusal, trace_id) {
                Some(refusal) => Ruling::Refuse(
                    Refused::from_engine(refusal).releasing(reservation, debtor(watch)),
                ),
                None => Ruling::Refuse(not_sent(Reason::PolicyError, watch)),
            },
            EngineAnswer::Pause(pending) => match engine_pause(&pending.refusal, trace_id) {
                Some(refusal) => Ruling::Pause(Paused::new(
                    refusal,
                    pending.ticket,
                    reservation,
                    debtor(watch),
                )),
                None => Ruling::Refuse(not_sent(Reason::PolicyError, watch)),
            },
        }
    }
}

/// What the Engine's reply means for a call: the result of
/// [`Admitted::engine`].
#[must_use]
pub enum Ruling<'c, P> {
    /// The Engine allowed this call. It is not forwarded yet: see
    /// [`Cleared::revocation`].
    Allow(Cleared<'c, P>),
    /// Refuse the call.
    Refuse(Refused),
    /// Hold the call for approval.
    Pause(Paused),
}

impl<P> fmt::Debug for Ruling<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow(cleared) => f.debug_tuple("Allow").field(cleared).finish(),
            Self::Refuse(refused) => f.debug_tuple("Refuse").field(refused).finish(),
            Self::Pause(paused) => f.debug_tuple("Pause").field(paused).finish(),
        }
    }
}

/// A call the Engine allowed, which the node has not yet checked against
/// its revocation copy as it is now.
///
/// The Engine may have taken long enough for the copy to change: the caller
/// may have been killed, or the copy may have gone stale. The only way from
/// here to a [`Forward`] is [`Cleared::revocation`].
///
/// The payload stays inside. Code outside this crate cannot make a
/// `Cleared`, or reach the payload of one (`E0599`, pinned in
/// `tests/ui/peek_cleared.rs`, `TG-AUD-082`).
#[must_use = "this call holds a reservation and an open operation: check it or abandon it"]
pub struct Cleared<'c, P> {
    trace_id: &'c TraceId,
    allowed: Allowed<P>,
    tag: CallTag,
    token: Option<TokenFacts>,
    freshness: Freshness,
    tree_live: bool,
    reservation: Reservation,
    obligation: Duty,
}

impl<P> fmt::Debug for Cleared<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cleared")
            .field("operation", &self.allowed.operation)
            .field("target", &self.allowed.target)
            .field("payload", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl<P> Cleared<'_, P> {
    /// The operation the Engine opened for the call.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.allowed.operation
    }

    /// What the call is addressed to, as the Engine resolved it. The
    /// revocation lookup is about this target, not the one the adapter read
    /// from the request.
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.allowed.target
    }

    /// What the verified token says, when the call has one.
    #[must_use]
    pub const fn token(&self) -> Option<&TokenFacts> {
        self.token.as_ref()
    }

    /// Gives the call up: the caller went away, or the adapter is shutting
    /// down. Returns what the call owes, which is what its sink would have
    /// been told had the step been dropped: the reservation to release and
    /// the operation to close as not sent.
    pub fn abandon(self) -> Orphan {
        drop(self.obligation.discharge());
        Orphan::given_up(
            self.tag,
            self.trace_id,
            self.reservation,
            Some(Outcome::NotSent),
            Some(self.allowed.operation),
        )
    }

    /// Gate 7, before the send: the node's revocation copy as it is now.
    ///
    /// `now` is the copy's answer about the verified caller and the target
    /// the Engine resolved, read after the Engine's reply arrived. A view
    /// read before that says nothing gate 2 has not already judged. Dispatch
    /// at once when this returns a [`Forward`].
    ///
    /// The call is forwarded only if the copy lists nothing about it and the
    /// freshness ladder permits the resolved target in the staler of the
    /// state gate 2 saw and the state now. As at gate 2, a write is not
    /// forwarded on a stale heartbeat.
    ///
    /// # Errors
    /// Each refusal releases the reservation and closes the operation as
    /// not sent:
    ///
    /// - A current kill is `revoked`.
    /// - A lookup that failed in any way, or a target the ladder refuses,
    ///   is `stale_freshness`, an outage.
    /// - An Engine reply with no destination or whose request digest
    ///   differs from the frozen payload is a `policy_error`.
    pub fn revocation(self, now: Port<RevocationView>) -> Result<Forward, Refused>
    where
        P: AsRef<[u8]>,
    {
        let Self {
            trace_id,
            allowed,
            tag,
            token: _,
            freshness,
            tree_live,
            reservation,
            obligation,
        } = self;
        let watch = obligation.discharge();
        let reason = match now {
            Ok(view) if view.listed => Reason::Revoked,
            Ok(view)
                if freshness.max(view.freshness).permits_without_stale_writes(
                    &allowed.target,
                    tree_live && view.tree_predates_heartbeat,
                ) =>
            {
                return Forward::new(allowed, tag, reservation, trace_id, watch);
            }
            Ok(_) | Err(_) => Reason::StaleFreshness,
        };
        let debtor = Debtor {
            tag,
            trace_id,
            watch,
        };
        Err(Refused::local(reason, Stage::Dispatch, trace_id)
            .releasing(reservation, debtor)
            .closing(Outcome::NotSent)
            .for_operation(allowed.operation))
    }
}

/// Whether the Engine runs this gate on the request side.
///
/// Every stage is listed, so a new one forces a decision here.
const fn is_engine_request_stage(stage: Stage) -> bool {
    match stage {
        Stage::Validate | Stage::Authorize | Stage::InspectRequest | Stage::Dispatch => true,
        Stage::Authenticate | Stage::VerifyTokens | Stage::Admit | Stage::InspectAndRecord => false,
    }
}

/// The first gate at which the Engine can give this reason, or `None` when
/// the Engine cannot give it at all.
///
/// A gate cannot report what a later gate checks, so a reason is accepted
/// from its own gate and from the ones after it, which check some things
/// again: gate 7 confirms the route, the Registry entry and the policy
/// bundle, and on an approval retry checks the token, the revocation list
/// and the policy once more. A missed deadline, a missing record and a stale
/// copy or bundle can stop any gate.
///
/// Four reasons are the enforcement point's alone: the peer check at gate 1,
/// the route rules at gate 3, the connection to the backend, and the
/// response at gate 8.
///
/// Every reason known today is listed. The list of reasons can grow, and a
/// reason this crate does not know is not accepted from the Engine.
const fn earliest_engine_gate(reason: Reason) -> Option<u8> {
    match reason {
        Reason::Unauthenticated
        | Reason::RouteForbidden
        | Reason::BackendUnavailable
        | Reason::ResponseWithheld => None,
        Reason::InvalidToken
        | Reason::Revoked
        | Reason::ProofRequired
        | Reason::TreeExpired
        | Reason::RateLimited
        | Reason::CallBudgetExhausted
        | Reason::BudgetExhausted
        | Reason::Overloaded
        | Reason::MalformedRequest
        | Reason::HeaderBodyMismatch
        | Reason::TooLarge
        | Reason::InvalidArguments
        | Reason::ToolUnavailable
        | Reason::UnsupportedOperation
        | Reason::DependencyUnavailable
        | Reason::RecordUnavailable
        | Reason::StaleFreshness
        | Reason::StaleBundle => Some(4),
        Reason::PolicyDenied
        | Reason::PolicyError
        | Reason::InsufficientScope
        | Reason::InvalidTarget
        | Reason::HopBudgetExhausted
        | Reason::TreeSuspended
        | Reason::EvaluationKeyCustody
        | Reason::ApprovalRequired
        | Reason::ApprovalPendingGroup => Some(5),
        Reason::InspectionBlocked => Some(6),
        Reason::ApprovalDenied
        | Reason::ApprovalExpired
        | Reason::ApprovalVoid
        | Reason::ApproverUnavailable
        | Reason::ApprovalLimit
        | Reason::ApprovalCapacity
        | Reason::OutcomeUnknown => Some(7),
        _ => None,
    }
}

/// Whether the Engine can give `reason` from `stage`.
const fn engine_can_say(reason: Reason, stage: Stage) -> bool {
    match earliest_engine_gate(reason) {
        Some(earliest) => is_engine_request_stage(stage) && stage.gate() >= earliest,
        None => false,
    }
}

/// What the caller is told when the Engine refuses, or `None` when the
/// Engine cannot have made this refusal.
///
/// The refusal must come from a gate at which the Engine can give its
/// reason. A "held" reason belongs in a pause, which carries the ticket. An
/// unknown outcome must name an operation: it is what the Token Service
/// reports for a second call against an unresolved one. That an operation is
/// named is all this function can check; whether it is the open one is the
/// Engine's to get right.
///
/// The refusal is built again here and not passed through. Only what fits
/// the reason survives: the Engine's retry delay, up to five minutes, on a
/// reason a caller may retry, the operation on an unknown outcome, and the
/// call's own trace. A denial therefore never invites a retry, whatever the
/// Engine sent.
fn engine_refusal(given: Refusal, trace_id: &TraceId) -> Option<Refusal> {
    if !engine_can_say(given.reason, given.stage) {
        return None;
    }
    let rebuilt = Refusal::new(given.reason, given.stage).with_trace(trace_id.clone());
    match given.reason.kind() {
        ReasonKind::Refusal => Some(rebuilt),
        ReasonKind::Throttled | ReasonKind::Outage => {
            Some(with_given_delay(rebuilt, given.retry_after_secs))
        }
        ReasonKind::OutcomeUnknown => given
            .operation_id
            .map(|operation| rebuilt.with_operation(operation)),
        ReasonKind::Pending => None,
    }
}

/// What the caller is told when the Engine holds the call, or `None` when
/// the reason does not mean "held for approval" or comes from a gate that
/// cannot require one. Gate 4 only validates; approval is first required at
/// gate 5.
fn engine_pause(given: &Refusal, trace_id: &TraceId) -> Option<Refusal> {
    if !engine_can_say(given.reason, given.stage) {
        return None;
    }
    match given.reason.kind() {
        ReasonKind::Pending => {
            Some(Refusal::new(given.reason, given.stage).with_trace(trace_id.clone()))
        }
        ReasonKind::Refusal
        | ReasonKind::Throttled
        | ReasonKind::Outage
        | ReasonKind::OutcomeUnknown => None,
    }
}

/// Runs gates 1 to 7 for one call against `ports`.
///
/// Each port is asked at most once and only if every earlier step allowed
/// the call. An Engine allow is checked against the current revocation
/// view before forwarding. A refusal whose [`Refused::decider`] is the enforcement point
/// has no receipt until the adapter spools one.
///
/// Production adapters that hold returned verdicts across async waits or
/// cancellation boundaries should use [`decide_watched`] so dropped Gate 3
/// reservations and Gate 5c operations are reported to an [`OrphanSink`].
pub fn decide<P: AsRef<[u8]>>(call: &Call<'_>, ports: &mut impl Ports<P>) -> Verdict {
    decide_inner(call, ports, None)
}

/// Runs gates 1 to 7 for one call against `ports`, attaching `orphans` as
/// soon as Gate 3 reserves budget (`M-60-1` / `AG-AUD-013`).
///
/// Any returned [`Forward`], [`Paused`], or [`Refused`] carries `orphans` so
/// dropping it without settling/releasing the reservation or closing an open
/// Engine operation reports an [`Orphan`] instead of silently leaking budget.
pub fn decide_watched<P: AsRef<[u8]>>(
    call: &Call<'_>,
    ports: &mut impl Ports<P>,
    orphans: OrphanSink,
) -> Verdict {
    decide_inner(call, ports, Some(orphans))
}

fn decide_inner<P: AsRef<[u8]>>(
    call: &Call<'_>,
    ports: &mut impl Ports<P>,
    orphans: Option<OrphanSink>,
) -> Verdict {
    let step = match authenticate(call) {
        Ok(step) => step,
        Err(refused) => return Verdict::Refuse(refused),
    };
    let token = step
        .needs_token_verification()
        .then(|| ports.verify_token(call));
    let step = match step.token(token) {
        Ok(step) => step,
        Err(refused) => return Verdict::Refuse(refused),
    };
    let view = ports.revocation(call, step.token());
    let step = match step.revocation(view) {
        Ok(step) => step,
        Err(refused) => return Verdict::Refuse(refused),
    };
    let admission = ports.admit(call, step.token());
    let step = match step.admit(admission) {
        Ok(step) => match orphans {
            Some(sink) => step.watched(sink),
            None => step,
        },
        Err(refused) => return Verdict::Refuse(refused),
    };
    let rules = ports.route_rules(call);
    let step = match step.route_rules(rules) {
        Ok(step) => step,
        Err(refused) => return Verdict::Refuse(refused),
    };
    let reply = ports.engine(call, &step);
    let step = match step.engine(reply) {
        Ruling::Allow(step) => step,
        Ruling::Refuse(refused) => return Verdict::Refuse(refused),
        Ruling::Pause(paused) => return Verdict::Pause(paused),
    };
    let now = ports.revocation_at_dispatch(call, step.token(), step.operation(), step.target());
    match step.revocation(now) {
        Ok(forward) => Verdict::Forward(forward),
        Err(refused) => Verdict::Refuse(refused),
    }
}

#[cfg(test)]
mod tests {
    use tatarus_core::OperationId;

    use super::*;

    const ALL_STAGES: [Stage; 8] = [
        Stage::Authenticate,
        Stage::VerifyTokens,
        Stage::Admit,
        Stage::Validate,
        Stage::Authorize,
        Stage::InspectRequest,
        Stage::Dispatch,
        Stage::InspectAndRecord,
    ];

    fn trace() -> TraceId {
        TraceId::parse("0af7651916cd43dd8448eb211c80319c").unwrap()
    }

    #[test]
    fn the_engine_stages_are_gates_four_to_seven() {
        for stage in ALL_STAGES {
            assert_eq!(
                is_engine_request_stage(stage),
                (4..=7).contains(&stage.gate()),
                "{stage}"
            );
        }
    }

    /// The gate each reason belongs to in the specification's lifecycle
    /// table, written out by hand, and `0` for the four reasons the
    /// enforcement point alone gives.
    const HOME_GATE: [(Reason, u8); 39] = [
        (Reason::Unauthenticated, 0),
        (Reason::InvalidToken, 4),
        (Reason::Revoked, 4),
        (Reason::ProofRequired, 4),
        (Reason::TreeExpired, 4),
        (Reason::RateLimited, 4),
        (Reason::CallBudgetExhausted, 4),
        (Reason::BudgetExhausted, 4),
        (Reason::Overloaded, 4),
        (Reason::RouteForbidden, 0),
        (Reason::MalformedRequest, 4),
        (Reason::HeaderBodyMismatch, 4),
        (Reason::TooLarge, 4),
        (Reason::InvalidArguments, 4),
        (Reason::ToolUnavailable, 4),
        (Reason::UnsupportedOperation, 4),
        (Reason::PolicyDenied, 5),
        (Reason::PolicyError, 5),
        (Reason::InsufficientScope, 5),
        (Reason::InvalidTarget, 5),
        (Reason::HopBudgetExhausted, 5),
        (Reason::TreeSuspended, 5),
        (Reason::EvaluationKeyCustody, 5),
        (Reason::InspectionBlocked, 6),
        (Reason::ApprovalRequired, 5),
        (Reason::ApprovalPendingGroup, 5),
        (Reason::ApprovalDenied, 7),
        (Reason::ApprovalExpired, 7),
        (Reason::ApprovalVoid, 7),
        (Reason::ApproverUnavailable, 7),
        (Reason::ApprovalLimit, 7),
        (Reason::ApprovalCapacity, 7),
        (Reason::DependencyUnavailable, 4),
        (Reason::RecordUnavailable, 4),
        (Reason::StaleFreshness, 4),
        (Reason::StaleBundle, 4),
        (Reason::BackendUnavailable, 0),
        (Reason::OutcomeUnknown, 7),
        (Reason::ResponseWithheld, 0),
    ];

    #[test]
    fn the_table_of_home_gates_lists_every_reason_once() {
        let listed: Vec<Reason> = HOME_GATE.iter().map(|(reason, _)| *reason).collect();
        assert_eq!(listed, Reason::ALL);
    }

    #[test]
    fn a_reason_is_accepted_from_its_own_gate_onward_and_from_no_other() {
        let operation = OperationId::parse("op-123e4567-e89b-42d3-a456-426614174001").unwrap();
        for (reason, home) in HOME_GATE {
            for stage in ALL_STAGES {
                let fits = home != 0 && (home..=7).contains(&stage.gate());
                let given = Refusal::new(reason, stage).with_operation(operation.clone());
                let as_refusal = engine_refusal(given.clone(), &trace()).is_some();
                let as_pause = engine_pause(&given, &trace()).is_some();
                let held = matches!(reason.kind(), ReasonKind::Pending);
                assert_eq!(as_refusal, fits && !held, "{reason} at {stage}");
                assert_eq!(as_pause, fits && held, "{reason} at {stage}");
            }
        }
    }

    #[test]
    fn an_unknown_outcome_that_names_no_operation_is_not_accepted() {
        let given = Refusal::new(Reason::OutcomeUnknown, Stage::Dispatch);
        assert_eq!(given.operation_id, None);
        assert_eq!(engine_refusal(given, &trace()), None);
    }

    #[test]
    fn a_retry_delay_from_the_engine_is_passed_on_up_to_five_minutes() {
        for reason in [Reason::DependencyUnavailable, Reason::RateLimited] {
            for (sent, kept) in [
                (0, 1),
                (1, 1),
                (7, 7),
                (300, 300),
                (301, 300),
                (u32::MAX, 300),
            ] {
                let mut given = Refusal::new(reason, Stage::Dispatch);
                given.retry_after_secs = Some(sent);
                let passed = engine_refusal(given, &trace()).unwrap();
                assert_eq!(passed.retry_after_secs, Some(kept), "{reason} {sent}");
            }
        }
    }
}
