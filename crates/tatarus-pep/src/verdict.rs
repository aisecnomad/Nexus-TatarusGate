//! What comes out of the hook: forward, refuse or pause, and how a forwarded
//! call ends.

use std::fmt;

use tatarus_core::{OperationId, Outcome, Reason, Refusal, Stage, TicketId, TraceId};

use crate::call::Target;
use crate::obligation::Obligation;
use crate::ports::{Allowed, Port, PortFailure, Reservation, ResponseAnswer, ResponseReply};

/// Who made a decision, and so who must record it.
///
/// The Engine writes the receipt for what it decides. A decision the
/// enforcement point makes on its own, at gates 1 to 3 or because the Engine
/// gave no usable answer, has no receipt until the adapter spools one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decider {
    /// The enforcement point decided. The adapter must spool the record.
    EnforcementPoint,
    /// The Engine decided and recorded it.
    Engine,
}

/// What the adapter must do with the budget reserved at gate 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Budget {
    /// Gate 3 reserved nothing. There is nothing to do.
    Untouched,
    /// The call was not sent. Give the reservation back.
    Release(Reservation),
    /// The call was sent and what it cost is not known. Keep the reservation
    /// counted until the Engine settles it or it expires. Never give it back
    /// early: the backend may have done the work.
    Hold(Reservation),
    /// The Engine settled the reservation against the actual cost at gate 8.
    /// There is nothing to do.
    Settled(Reservation),
}

/// A call that is not served.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a refusal must be sent to the caller, and its budget dealt with"]
pub struct Refused {
    refusal: Refusal,
    decider: Decider,
    budget: Budget,
    outcome: Option<Outcome>,
}

impl Refused {
    /// A refusal the enforcement point decided itself.
    pub(crate) fn local(reason: Reason, stage: Stage, trace_id: &TraceId) -> Self {
        Self {
            refusal: Refusal::new(reason, stage).with_trace(trace_id.clone()),
            decider: Decider::EnforcementPoint,
            budget: Budget::Untouched,
            outcome: None,
        }
    }

    /// A refusal the Engine decided, already rebuilt for the caller.
    pub(crate) const fn from_engine(refusal: Refusal) -> Self {
        Self {
            refusal,
            decider: Decider::Engine,
            budget: Budget::Untouched,
            outcome: None,
        }
    }

    pub(crate) const fn releasing(mut self, reservation: Reservation) -> Self {
        self.budget = Budget::Release(reservation);
        self
    }

    pub(crate) const fn holding(mut self, reservation: Reservation) -> Self {
        self.budget = Budget::Hold(reservation);
        self
    }

    pub(crate) const fn settled(mut self, reservation: Reservation) -> Self {
        self.budget = Budget::Settled(reservation);
        self
    }

    pub(crate) const fn closing(mut self, outcome: Outcome) -> Self {
        self.outcome = Some(outcome);
        self
    }

    pub(crate) const fn decided_by(mut self, decider: Decider) -> Self {
        self.decider = decider;
        self
    }

    pub(crate) fn naming(mut self, operation: OperationId) -> Self {
        self.refusal = self.refusal.with_operation(operation);
        self
    }

    /// What the caller is told.
    #[must_use]
    pub const fn refusal(&self) -> &Refusal {
        &self.refusal
    }

    /// Who decided, and so who records the decision.
    #[must_use]
    pub const fn decider(&self) -> Decider {
        self.decider
    }

    /// What to do with the budget reserved at gate 3.
    #[must_use]
    pub const fn budget(&self) -> Budget {
        self.budget
    }

    /// What the enforcement point knows about how the call ended, for the
    /// Engine to close a dispatch intent with if it opened one. `None` when
    /// the Engine was never asked, or when the Engine made the decision and
    /// so already knows.
    #[must_use]
    pub const fn outcome(&self) -> Option<Outcome> {
        self.outcome
    }
}

/// A call held for approval.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a pause must be sent to the caller, and its reservation released"]
pub struct Paused {
    refusal: Refusal,
    ticket: TicketId,
    release: Reservation,
}

impl Paused {
    pub(crate) const fn new(refusal: Refusal, ticket: TicketId, release: Reservation) -> Self {
        Self {
            refusal,
            ticket,
            release,
        }
    }

    /// What the caller is told.
    #[must_use]
    pub const fn refusal(&self) -> &Refusal {
        &self.refusal
    }

    /// The approval ticket the caller retries with.
    #[must_use]
    pub const fn ticket(&self) -> &TicketId {
        &self.ticket
    }

    /// The reservation to release. A held call is not sent, and its retry
    /// reserves again.
    #[must_use]
    pub const fn release(&self) -> Reservation {
        self.release
    }
}

/// What a forwarded call carries from the allow to its end.
#[derive(Debug)]
struct InFlight {
    operation: OperationId,
    state_changing: bool,
    reservation: Reservation,
    trace_id: TraceId,
    obligation: Obligation,
}

impl InFlight {
    /// The call ended through this crate. Returns what the ending needs.
    fn end(self) -> (OperationId, bool, Reservation, TraceId) {
        self.obligation.discharge();
        (
            self.operation,
            self.state_changing,
            self.reservation,
            self.trace_id,
        )
    }
}

/// A call that every gate allowed. This is the only value that lets an
/// adapter send anything to a model, a tool or an agent.
///
/// It has no public constructor. The one place that builds it is
/// [`Admitted::engine`](crate::Admitted::engine), on an explicit allow from
/// the Engine. The payload cannot be read while it is inside: the one way to
/// it is [`Forward::dispatch`], which hands it over together with the
/// [`Dispatched`] value that must then say how the send went.
///
/// Code that only reads a forward compiles:
///
/// ```
/// fn log(seen: &tatarus_pep::Forward<()>) -> String {
///     seen.operation().to_string()
/// }
/// ```
///
/// Code outside this crate cannot make one, or copy one into another:
///
/// ```compile_fail
/// fn forge(seen: tatarus_pep::Forward<()>) -> tatarus_pep::Forward<()> {
///     tatarus_pep::Forward { ..seen }
/// }
/// ```
///
/// Nor can it read the payload without taking on the duty to end the call:
///
/// ```compile_fail
/// fn peek(seen: &tatarus_pep::Forward<String>) -> &String {
///     seen.payload()
/// }
/// ```
#[must_use = "a forward must be dispatched and then ended"]
pub struct Forward<P> {
    payload: P,
    target: Target,
    flight: InFlight,
}

impl<P> fmt::Debug for Forward<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Forward")
            .field("operation", &self.flight.operation)
            .field("target", &self.target)
            .field("payload", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl<P> Forward<P> {
    pub(crate) fn new(allowed: Allowed<P>, reservation: Reservation, trace_id: &TraceId) -> Self {
        let Allowed {
            operation,
            target,
            payload,
        } = allowed;
        Self {
            payload,
            flight: InFlight {
                operation,
                state_changing: target.is_state_changing(),
                reservation,
                trace_id: trace_id.clone(),
                obligation: Obligation::open(),
            },
            target,
        }
    }

    /// The operation this call is recorded under.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.flight.operation
    }

    /// What the call is addressed to, as the Engine resolved it.
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Hands over what to send. The [`Dispatched`] value that comes with it
    /// must be ended by exactly one of [`Dispatched::not_sent`],
    /// [`Dispatched::no_answer`] and [`Dispatched::answered`].
    #[must_use = "the dispatched call must be ended"]
    pub fn dispatch(self) -> (P, Dispatched) {
        (
            self.payload,
            Dispatched {
                flight: self.flight,
            },
        )
    }
}

/// A call whose payload the adapter has taken in order to send it.
#[derive(Debug)]
#[must_use = "a dispatched call must be ended by not_sent, no_answer or answered"]
pub struct Dispatched {
    flight: InFlight,
}

impl Dispatched {
    /// The operation this call is recorded under.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.flight.operation
    }

    /// Nothing left the enforcement point: the backend could not be reached,
    /// or the caller went away first. The caller may retry.
    pub fn not_sent(self) -> Refused {
        let (_, _, reservation, trace_id) = self.flight.end();
        Refused::local(Reason::BackendUnavailable, Stage::Dispatch, &trace_id)
            .releasing(reservation)
            .closing(Outcome::NotSent)
    }

    /// The call was sent, in whole or in part, and no answer came.
    ///
    /// For a call that can change state the caller is told `outcome_unknown`
    /// with the operation to resolve, and must not retry. For any other call
    /// the backend is reported as unavailable and the caller may retry.
    /// Either way the reservation stays held: the backend may have done the
    /// work.
    pub fn no_answer(self) -> Refused {
        let (operation, state_changing, reservation, trace_id) = self.flight.end();
        let refused = if state_changing {
            Refused::local(Reason::OutcomeUnknown, Stage::Dispatch, &trace_id).naming(operation)
        } else {
            Refused::local(Reason::BackendUnavailable, Stage::Dispatch, &trace_id)
        };
        refused.holding(reservation).closing(Outcome::Unknown)
    }

    /// The backend answered. Nothing may return to the caller until gate 8
    /// has released it.
    pub fn answered(self) -> Answered {
        Answered {
            flight: self.flight,
        }
    }
}

/// A call whose backend answered and whose response gate 8 has not yet
/// released.
#[derive(Debug)]
#[must_use = "a response must be released or withheld by gate 8"]
pub struct Answered {
    flight: InFlight,
}

impl Answered {
    /// The operation this call is recorded under. The Engine's reply on the
    /// response must name it.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.flight.operation
    }

    /// Applies the Engine's reply on the response.
    ///
    /// The response is delivered only on an explicit release that names this
    /// call's operation, and what is delivered is the response the Engine
    /// released, not the one the backend sent.
    ///
    /// - When the Engine withholds the response, the caller gets
    ///   `response_withheld`. The Engine has recorded the call and settled
    ///   its cost.
    /// - When the Engine gives no usable reply, nothing has recorded what
    ///   the backend did. For a call that can change state the caller gets
    ///   `outcome_unknown` with the operation to resolve. For any other call
    ///   an Engine that is down or late is an outage, and an unreadable reply
    ///   or a reply about another operation is `response_withheld`. The
    ///   reservation stays held in each of these cases.
    pub fn record<R>(self, reply: Port<ResponseReply<R>>) -> Completion<R> {
        let (operation, state_changing, reservation, trace_id) = self.flight.end();
        let local = |reason: Reason| Refused::local(reason, Stage::InspectAndRecord, &trace_id);
        let unusable = match reply {
            Ok(reply) if reply.operation == operation => match reply.answer {
                ResponseAnswer::Release(response) => {
                    return Completion::Deliver(Delivery {
                        response,
                        operation,
                        settled: reservation,
                    });
                }
                ResponseAnswer::Withhold => {
                    return Completion::Withhold(
                        local(Reason::ResponseWithheld)
                            .decided_by(Decider::Engine)
                            .settled(reservation),
                    );
                }
            },
            Ok(_) | Err(PortFailure::Malformed) => Reason::ResponseWithheld,
            Err(PortFailure::Unavailable | PortFailure::DeadlineExceeded) => {
                Reason::DependencyUnavailable
            }
        };
        let refused = if state_changing {
            local(Reason::OutcomeUnknown).naming(operation)
        } else {
            local(unusable)
        };
        Completion::Withhold(refused.holding(reservation).closing(Outcome::Unknown))
    }
}

/// A response the Engine released for the caller.
///
/// It has no public constructor: the one place that builds it is
/// [`Answered::record`], on an explicit release.
///
/// ```compile_fail
/// fn forge(response: String, seen: tatarus_pep::Delivery<String>) -> tatarus_pep::Delivery<String> {
///     tatarus_pep::Delivery { response, ..seen }
/// }
/// ```
#[must_use = "a released response must be returned to the caller"]
pub struct Delivery<R> {
    response: R,
    operation: OperationId,
    settled: Reservation,
}

impl<R> fmt::Debug for Delivery<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delivery")
            .field("operation", &self.operation)
            .field("settled", &self.settled)
            .field("response", &"<redacted>")
            .finish()
    }
}

impl<R> Delivery<R> {
    /// The operation the call was recorded under.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.operation
    }

    /// The reservation the Engine settled against the actual cost.
    #[must_use]
    pub const fn settled(&self) -> Reservation {
        self.settled
    }

    /// The response to return to the caller.
    #[must_use]
    pub fn into_response(self) -> R {
        self.response
    }
}

/// How a call that reached its backend ends for the caller.
#[must_use]
pub enum Completion<R> {
    /// Return the response the Engine released.
    Deliver(Delivery<R>),
    /// Return nothing from the backend.
    Withhold(Refused),
}

impl<R> fmt::Debug for Completion<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deliver(delivery) => f.debug_tuple("Deliver").field(delivery).finish(),
            Self::Withhold(refused) => f.debug_tuple("Withhold").field(refused).finish(),
        }
    }
}

/// The result of the request side of the hook.
#[must_use]
pub enum Verdict<P> {
    /// Send the call.
    Forward(Forward<P>),
    /// Refuse the call.
    Refuse(Refused),
    /// Hold the call for approval.
    Pause(Paused),
}

impl<P> fmt::Debug for Verdict<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forward(forward) => f.debug_tuple("Forward").field(forward).finish(),
            Self::Refuse(refused) => f.debug_tuple("Refuse").field(refused).finish(),
            Self::Pause(paused) => f.debug_tuple("Pause").field(paused).finish(),
        }
    }
}
