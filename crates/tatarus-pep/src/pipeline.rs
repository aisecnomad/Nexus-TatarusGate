//! The gates, in order.
//!
//! Each step takes the value the previous step returned and the answer of
//! one dependency, and returns either the next step or a [`Refused`]. The
//! match in every step lists every case; none has a branch that lets an
//! unexpected answer through.

use tatarus_core::{Outcome, Reason, ReasonKind, Refusal, Stage, TraceId};

use crate::call::{Call, CallTag, Caller};
use crate::freshness::Freshness;
use crate::obligation::Obligation;
use crate::ports::{
    AdmissionAnswer, EngineAnswer, EngineReply, Port, PortFailure, Ports, Reservation,
    RevocationView, RouteRules, TokenAnswer, TokenFacts,
};
use crate::verdict::{Forward, Paused, Refused, Verdict};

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
            (Caller::Workload { .. }, true, Some(Ok(TokenAnswer::Valid(facts)))) => {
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
    /// this call or could not be read at all.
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
            }) => {
                if freshness.permits(&call.target, token.is_some()) {
                    Ok(Verified {
                        call,
                        tag,
                        token,
                        freshness,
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
}

impl<'c> Verified<'c> {
    /// What the verified token says, when the call has one.
    #[must_use]
    pub const fn token(&self) -> Option<&TokenFacts> {
        self.token.as_ref()
    }

    /// Gate 3, first half: limits and the budget reservation.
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
        } = self;
        let refuse = |reason: Reason| Err(Refused::local(reason, Stage::Admit, &call.trace_id));
        match answer {
            Ok(AdmissionAnswer::Admitted(reservation)) => Ok(Reserved {
                call,
                tag,
                token,
                freshness,
                reservation,
                obligation: Obligation::open(),
            }),
            Ok(AdmissionAnswer::RateLimited) => refuse(Reason::RateLimited),
            Ok(AdmissionAnswer::CallBudgetExhausted) => refuse(Reason::CallBudgetExhausted),
            Ok(AdmissionAnswer::BudgetExhausted) => refuse(Reason::BudgetExhausted),
            Ok(AdmissionAnswer::Overloaded) => refuse(Reason::Overloaded),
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
    reservation: Reservation,
    obligation: Obligation,
}

impl<'c> Reserved<'c> {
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
                    reservation,
                    obligation,
                });
            }
            Ok(RouteRules::Fail) | Err(PortFailure::Malformed) => Reason::RouteForbidden,
            Err(PortFailure::Unavailable | PortFailure::DeadlineExceeded) => {
                Reason::DependencyUnavailable
            }
        };
        obligation.discharge();
        Err(Refused::local(reason, Stage::Admit, &call.trace_id).releasing(reservation))
    }

    /// Gives the call up: the caller went away, or the adapter is shutting
    /// down. Returns the reservation to release.
    #[must_use = "the reservation must be released"]
    pub fn abandon(self) -> Reservation {
        self.obligation.discharge();
        self.reservation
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
    reservation: Reservation,
    obligation: Obligation,
}

impl Admitted<'_> {
    /// The tag to send with the Engine request. The Engine's reply must
    /// carry it back.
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

    /// Gives the call up before the Engine was asked. Returns the
    /// reservation to release.
    #[must_use = "the reservation must be released"]
    pub fn abandon(self) -> Reservation {
        self.obligation.discharge();
        self.reservation
    }

    /// Gates 4 to 7: the Engine's reply.
    ///
    /// The call is forwarded only on [`EngineAnswer::Allow`], in a reply
    /// that carries this call's tag, for a target the freshness ladder still
    /// permits. Everything else releases the reservation and reports that
    /// nothing was sent:
    ///
    /// - An Engine that is down or late is `dependency_unavailable`, an
    ///   outage.
    /// - A reply that cannot be used is `policy_error`, a deny. That covers
    ///   an unreadable reply, a reply about another call, a refusal the
    ///   Engine cannot have made, and a pause whose reason does not mean
    ///   "held for approval".
    /// - An allow for a target the ladder refuses in the state gate 2 saw is
    ///   `stale_freshness`, an outage. Gate 2 judged the target the adapter
    ///   read before the body was validated; this judges the one the Engine
    ///   resolved from the validated body.
    pub fn engine<P>(self, reply: Port<EngineReply<P>>) -> Verdict<P> {
        let Self {
            call,
            tag,
            token,
            freshness,
            reservation,
            obligation,
        } = self;
        obligation.discharge();
        let trace_id = &call.trace_id;
        let not_sent = |reason: Reason, stage: Stage| {
            Verdict::Refuse(
                Refused::local(reason, stage, trace_id)
                    .releasing(reservation)
                    .closing(Outcome::NotSent),
            )
        };
        let reply = match reply {
            Ok(reply) => reply,
            Err(PortFailure::Unavailable | PortFailure::DeadlineExceeded) => {
                return not_sent(Reason::DependencyUnavailable, Stage::Authorize);
            }
            Err(PortFailure::Malformed) => {
                return not_sent(Reason::PolicyError, Stage::Authorize);
            }
        };
        if reply.tag != tag {
            return not_sent(Reason::PolicyError, Stage::Authorize);
        }
        match reply.answer {
            EngineAnswer::Allow(allowed) => {
                if freshness.permits(&allowed.target, token.is_some()) {
                    Verdict::Forward(Forward::new(allowed, reservation, trace_id))
                } else {
                    not_sent(Reason::StaleFreshness, Stage::Dispatch)
                }
            }
            EngineAnswer::Refuse(refusal) => match engine_refusal(refusal, trace_id) {
                Some(refusal) => {
                    Verdict::Refuse(Refused::from_engine(refusal).releasing(reservation))
                }
                None => not_sent(Reason::PolicyError, Stage::Authorize),
            },
            EngineAnswer::Pause(pending) => match engine_pause(&pending.refusal, trace_id) {
                Some(refusal) => Verdict::Pause(Paused::new(refusal, pending.ticket, reservation)),
                None => not_sent(Reason::PolicyError, Stage::Authorize),
            },
        }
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

/// Whether only the enforcement point can give this reason: the peer check
/// at gate 1, the route rules at gate 3, the connection to the backend, and
/// the response at gate 8.
const fn is_enforcement_point_reason(reason: Reason) -> bool {
    matches!(
        reason,
        Reason::Unauthenticated
            | Reason::RouteForbidden
            | Reason::BackendUnavailable
            | Reason::ResponseWithheld
    )
}

/// What the caller is told when the Engine refuses, or `None` when the
/// Engine cannot have made this refusal.
///
/// The refusal must come from one of the Engine's own gates, with a reason
/// the Engine can give. A "held" reason belongs in a pause, which carries the
/// ticket. An unknown outcome is accepted only from the dispatch gate and
/// only with the operation that is still open, which is what the Token
/// Service reports for a second call against an unresolved one.
///
/// The refusal is built again here and not passed through. Only what fits
/// the reason survives: the Engine's retry delay on a reason a caller may
/// retry, the operation on an unknown outcome, and the call's own trace.
/// A denial therefore never invites a retry, whatever the Engine sent.
fn engine_refusal(given: Refusal, trace_id: &TraceId) -> Option<Refusal> {
    if !is_engine_request_stage(given.stage) || is_enforcement_point_reason(given.reason) {
        return None;
    }
    let rebuilt = Refusal::new(given.reason, given.stage).with_trace(trace_id.clone());
    match given.reason.kind() {
        ReasonKind::Refusal => Some(rebuilt),
        ReasonKind::Throttled | ReasonKind::Outage => Some(match given.retry_after_secs {
            Some(secs) if secs > 0 => rebuilt.with_retry_after_secs(secs),
            Some(_) | None => rebuilt,
        }),
        ReasonKind::OutcomeUnknown => {
            let operation = given.operation_id?;
            matches!(given.stage, Stage::Dispatch).then(|| rebuilt.with_operation(operation))
        }
        ReasonKind::Pending => None,
    }
}

/// What the caller is told when the Engine holds the call, or `None` when
/// the reason does not mean "held for approval" or the gate is not one the
/// Engine runs.
fn engine_pause(given: &Refusal, trace_id: &TraceId) -> Option<Refusal> {
    if !is_engine_request_stage(given.stage) {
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
/// the call. A refusal whose [`Refused::decider`] is the enforcement point
/// has no receipt until the adapter spools one.
pub fn decide<P>(call: &Call<'_>, ports: &mut impl Ports<P>) -> Verdict<P> {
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
        Ok(step) => step,
        Err(refused) => return Verdict::Refuse(refused),
    };
    let rules = ports.route_rules(call);
    let step = match step.route_rules(rules) {
        Ok(step) => step,
        Err(refused) => return Verdict::Refuse(refused),
    };
    let reply = ports.engine(call, &step);
    step.engine(reply)
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn every_reason_is_a_refusal_or_a_pause_or_neither_and_never_both() {
        for reason in Reason::ALL {
            for stage in ALL_STAGES {
                let given = Refusal::new(*reason, stage);
                let as_refusal = engine_refusal(given.clone(), &trace()).is_some();
                let as_pause = engine_pause(&given, &trace()).is_some();
                assert!(!(as_refusal && as_pause), "{reason} at {stage}");
                if !is_engine_request_stage(stage) {
                    assert!(!as_refusal && !as_pause, "{reason} at {stage}");
                    continue;
                }
                match reason.kind() {
                    ReasonKind::Refusal | ReasonKind::Throttled | ReasonKind::Outage => {
                        assert_eq!(
                            as_refusal,
                            !is_enforcement_point_reason(*reason),
                            "{reason} at {stage}"
                        );
                    }
                    ReasonKind::Pending => assert!(as_pause, "{reason} at {stage}"),
                    // Without the open operation it names nothing.
                    ReasonKind::OutcomeUnknown => assert!(!as_refusal, "{reason} at {stage}"),
                }
            }
        }
    }

    #[test]
    fn the_reasons_only_the_enforcement_point_gives_are_these_four() {
        let own: Vec<&Reason> = Reason::ALL
            .iter()
            .filter(|reason| is_enforcement_point_reason(**reason))
            .collect();
        assert_eq!(
            own,
            [
                &Reason::Unauthenticated,
                &Reason::RouteForbidden,
                &Reason::BackendUnavailable,
                &Reason::ResponseWithheld,
            ]
        );
    }
}
