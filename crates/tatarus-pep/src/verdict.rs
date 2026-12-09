//! What comes out of the hook: forward, refuse or pause, and how a forwarded
//! call ends.

use std::fmt;

use tatarus_core::{OperationId, Outcome, Reason, Refusal, Sha256Digest, Stage, TicketId, TraceId};

use crate::call::{CallTag, Target};
use crate::obligation::{Debt, Debtor, Duty, Handoff, Orphan, OrphanSink};
use crate::ports::{Allowed, Port, PortFailure, Reservation, ResponseAnswer, ResponseReply};

/// The longest retry delay passed on from another component, in seconds. A
/// longer one is cut to this. The specification sets no upper bound; five
/// minutes is this crate's choice, so that one bad reply cannot park a
/// caller for years.
pub(crate) const RETRY_AFTER_CAP_SECS: u32 = 300;

/// `refusal` with the retry delay another component gave, if it gave a
/// usable one.
///
/// A missing delay or a zero keeps the default. A longer one than
/// [`RETRY_AFTER_CAP_SECS`] is cut. A reason that must not invite a retry
/// keeps none, whatever was given.
pub(crate) fn with_given_delay(refusal: Refusal, given: Option<u32>) -> Refusal {
    match given {
        Some(secs) if secs > 0 => refusal.with_retry_after_secs(secs.min(RETRY_AFTER_CAP_SECS)),
        Some(_) | None => refusal,
    }
}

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
///
/// A refusal has two halves. [`Refused::refusal`] is what the caller is
/// told. [`Refused::take_debt`] is what the call still owes: a reservation
/// to release or hold, and an outcome to report to the Engine. The debt
/// stays with the refusal until the adapter takes it. A refusal dropped
/// before that, as a cancelled wait drops it, tells the call's
/// [`OrphanSink`] if the call was watched, and otherwise counts as
/// [`abandoned`](crate::abandoned).
#[derive(Debug)]
#[must_use = "a refusal must be sent to the caller, and its debt taken"]
pub struct Refused {
    refusal: Refusal,
    decider: Decider,
    budget: Budget,
    outcome: Option<Outcome>,
    operation: Option<OperationId>,
    debt: Debt,
}

impl Refused {
    /// A refusal the enforcement point decided itself.
    pub(crate) fn local(reason: Reason, stage: Stage, trace_id: &TraceId) -> Self {
        Self {
            refusal: Refusal::new(reason, stage).with_trace(trace_id.clone()),
            decider: Decider::EnforcementPoint,
            budget: Budget::Untouched,
            outcome: None,
            operation: None,
            debt: Debt::none(),
        }
    }

    /// A refusal for a limit that gate 3 hit, with the delay the limiter gave.
    pub(crate) fn local_after(
        reason: Reason,
        stage: Stage,
        trace_id: &TraceId,
        given: Option<u32>,
    ) -> Self {
        let mut refused = Self::local(reason, stage, trace_id);
        refused.refusal = with_given_delay(refused.refusal, given);
        refused
    }

    /// A refusal the Engine decided, already rebuilt for the caller.
    pub(crate) const fn from_engine(refusal: Refusal) -> Self {
        Self {
            refusal,
            decider: Decider::Engine,
            budget: Budget::Untouched,
            outcome: None,
            operation: None,
            debt: Debt::none(),
        }
    }

    /// The call of `debtor` was not sent, and its reservation goes back.
    pub(crate) fn releasing(mut self, reservation: Reservation, debtor: Debtor<'_>) -> Self {
        self.budget = Budget::Release(reservation);
        self.owing(debtor)
    }

    /// The call of `debtor` may have been sent, and its reservation stays
    /// counted.
    pub(crate) fn holding(mut self, reservation: Reservation, debtor: Debtor<'_>) -> Self {
        self.budget = Budget::Hold(reservation);
        self.owing(debtor)
    }

    /// The debt for `self.budget`, with the outcome and the operation known
    /// so far, so that the order of the builder calls does not matter.
    fn owing(mut self, debtor: Debtor<'_>) -> Self {
        self.debt = Debt::owing(debtor, self.budget);
        if let Some(outcome) = self.outcome {
            self.debt.closing(outcome);
        }
        if let Some(operation) = &self.operation {
            self.debt.for_operation(operation);
        }
        self
    }

    pub(crate) const fn settled(mut self, reservation: Reservation) -> Self {
        self.budget = Budget::Settled(reservation);
        self
    }

    pub(crate) fn closing(mut self, outcome: Outcome) -> Self {
        self.outcome = Some(outcome);
        self.debt.closing(outcome);
        self
    }

    pub(crate) const fn decided_by(mut self, decider: Decider) -> Self {
        self.decider = decider;
        self
    }

    /// Records the operation the Engine opened for the call.
    pub(crate) fn for_operation(mut self, operation: OperationId) -> Self {
        self.debt.for_operation(&operation);
        self.operation = Some(operation);
        self
    }

    /// Also names the operation to the caller.
    pub(crate) fn naming_it_to_the_caller(mut self) -> Self {
        if let Some(operation) = self.operation.clone() {
            self.refusal = self.refusal.with_operation(operation);
        }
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

    /// What became of the budget reserved at gate 3.
    ///
    /// This is a look, for a log line or a metric. It does not take the
    /// duty on, and it may be read any number of times. Act on the
    /// reservation through [`Refused::take_debt`], which hands it over
    /// once.
    #[must_use]
    pub const fn budget(&self) -> Budget {
        self.budget
    }

    /// Takes on what the call still owes: the reservation to release or
    /// hold, and the outcome to report to the Engine. Returns `None` when
    /// the call owes nothing, which is when gate 3 reserved nothing or the
    /// Engine settled the reservation at gate 8.
    ///
    /// The debt is handed over once: a second call returns `None`. From
    /// here on it is the adapter's, and no sink is told and nothing is
    /// counted if the adapter loses it. So take it where it cannot be lost:
    /// hand the [`Orphan`] to the queue that settles debts in the same
    /// breath, with no wait between. An adapter whose calls are watched can
    /// also leave it: a refusal dropped with its debt untaken tells the
    /// call's sink.
    #[must_use = "the debt is handed over once: deal with it"]
    pub fn take_debt(&mut self) -> Option<Orphan> {
        self.debt.take()
    }

    /// What the enforcement point knows about how the call ended, for the
    /// Engine to close [`Refused::operation`] with. `None` when the Engine
    /// was never asked, or when the Engine made the decision and so already
    /// knows.
    #[must_use]
    pub const fn outcome(&self) -> Option<Outcome> {
        self.outcome
    }

    /// The operation the Engine opened for this call, when it had allowed
    /// the call before the call ended here. The adapter reports
    /// [`Refused::outcome`] to the Engine against it, whether or not the
    /// caller is told the operation: the Token Service keeps the mint open
    /// until it hears.
    #[must_use]
    pub const fn operation(&self) -> Option<&OperationId> {
        self.operation.as_ref()
    }
}

/// A call held for approval.
///
/// A pause holds a reservation to release, as a debt: see
/// [`Paused::take_debt`]. A pause dropped before its debt was taken tells
/// the call's [`OrphanSink`] if the call was watched, and otherwise counts
/// as [`abandoned`](crate::abandoned).
#[derive(Debug)]
#[must_use = "a pause must be sent to the caller, and its debt taken"]
pub struct Paused {
    refusal: Refusal,
    ticket: TicketId,
    release: Reservation,
    debt: Debt,
}

impl Paused {
    pub(crate) fn new(
        refusal: Refusal,
        ticket: TicketId,
        release: Reservation,
        debtor: Debtor<'_>,
    ) -> Self {
        Self {
            refusal,
            ticket,
            release,
            debt: Debt::owing(debtor, Budget::Release(release)),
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

    /// The reservation the pause gives back. A held call is not sent, and
    /// its retry reserves again.
    ///
    /// This is a look. Act on the reservation through
    /// [`Paused::take_debt`], which hands it over once.
    #[must_use]
    pub const fn release(&self) -> Reservation {
        self.release
    }

    /// Takes on what the call owes: the reservation to release. The Engine
    /// decided the pause, so there is no outcome to report.
    ///
    /// The debt is handed over once: a second call returns `None`. See
    /// [`Refused::take_debt`] for where to take it.
    #[must_use = "the debt is handed over once: deal with it"]
    pub fn take_debt(&mut self) -> Option<Orphan> {
        self.debt.take()
    }
}

/// What a forwarded call carries from the allow to its end.
#[derive(Debug)]
struct InFlight {
    tag: CallTag,
    operation: OperationId,
    must_resolve: bool,
    reservation: Reservation,
    trace_id: TraceId,
    obligation: Duty,
}

/// What is left of a forwarded call once it has ended.
struct Ended {
    tag: CallTag,
    operation: OperationId,
    must_resolve: bool,
    reservation: Reservation,
    trace_id: TraceId,
    watch: Option<Handoff>,
}

impl Ended {
    /// Whose debt a refusal of this call carries. The watch goes with it.
    fn debtor(&mut self) -> Debtor<'_> {
        Debtor {
            tag: self.tag,
            trace_id: &self.trace_id,
            watch: self.watch.take(),
        }
    }
}

impl InFlight {
    /// The call ended through this crate.
    fn end(self) -> Ended {
        let Self {
            tag,
            operation,
            must_resolve,
            reservation,
            trace_id,
            obligation,
        } = self;
        Ended {
            tag,
            operation,
            must_resolve,
            reservation,
            trace_id,
            watch: obligation.discharge(),
        }
    }
}

/// A call that every gate allowed. This is the only value that lets an
/// adapter send anything to a model, a tool or an agent.
///
/// It has no public constructor. The one place that builds it is
/// [`Cleared::revocation`](crate::Cleared::revocation): after an explicit
/// allow from the Engine, and after the node's revocation copy was read
/// again. The payload cannot be read while it is inside: the one way to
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
/// ```compile_fail,E0451
/// fn forge(seen: tatarus_pep::Forward<()>) -> tatarus_pep::Forward<()> {
///     tatarus_pep::Forward { ..seen }
/// }
/// ```
///
/// Nor can it read the payload without taking on the duty to end the call:
///
/// ```compile_fail,E0599
/// fn peek(seen: &tatarus_pep::Forward<String>) -> &String {
///     seen.payload()
/// }
/// ```
///
/// Nor can it copy one, or make one from nothing. A forward is one call,
/// and it is sent once:
///
/// ```compile_fail,E0277
/// fn twice(seen: &tatarus_pep::Forward<()>) -> tatarus_pep::Forward<()> {
///     Clone::clone(seen)
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn from_nothing() -> tatarus_pep::Forward<()> {
///     Default::default()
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
    pub(crate) fn new(
        allowed: Allowed<P>,
        tag: CallTag,
        reservation: Reservation,
        trace_id: &TraceId,
        watch: Option<Handoff>,
    ) -> Self {
        let Allowed {
            operation,
            target,
            payload,
        } = allowed;
        let obligation = Duty::resumed(watch).allowed_as(&operation);
        Self {
            payload,
            flight: InFlight {
                tag,
                operation,
                must_resolve: target.outcome_must_be_resolved(),
                reservation,
                trace_id: trace_id.clone(),
                obligation,
            },
            target,
        }
    }

    /// Names who is told if this call is dropped before it has ended. It
    /// replaces a sink given at [`Reserved::watched`](crate::Reserved::watched).
    ///
    /// Dropped before [`Forward::dispatch`], the call was not sent: the sink
    /// is told to release the reservation and to close the operation as not
    /// sent. Dropped after it, nothing here knows what reached the backend:
    /// the sink is told to hold the reservation and to close the operation
    /// as unknown, as [`Dispatched::no_answer`] would have. The sink stays
    /// with the refusal the call ends in, until its debt is taken. See
    /// [`Orphan`].
    #[must_use = "a forward must be dispatched and then ended"]
    pub fn watched(self, sink: OrphanSink) -> Self {
        let Self {
            payload,
            target,
            flight,
        } = self;
        let InFlight {
            tag,
            operation,
            must_resolve,
            reservation,
            trace_id,
            obligation,
        } = flight;
        drop(obligation.discharge());
        let obligation =
            Duty::watched(sink, tag, &trace_id, reservation, true).allowed_as(&operation);
        Self {
            payload,
            target,
            flight: InFlight {
                tag,
                operation,
                must_resolve,
                reservation,
                trace_id,
                obligation,
            },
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
    ///
    /// This path hands the payload over unbound: nothing ties the bytes the
    /// adapter then sends to this decision. An adapter whose payload is the
    /// bytes it sends should take [`Forward::bind`] instead, whose
    /// [`Bound::dispatch`] comes with the [`Binding`] the egress point checks
    /// the sent bytes against.
    #[must_use = "the dispatched call must be ended"]
    pub fn dispatch(self) -> (P, Dispatched) {
        let Self {
            payload,
            target: _,
            mut flight,
        } = self;
        flight.obligation.payload_taken();
        (payload, Dispatched { flight })
    }
}

impl<P: AsRef<[u8]>> Forward<P> {
    /// Binds this forward to the bytes it will send.
    ///
    /// `sha256` is the workspace's SHA-256 (`tatarus_crypto::sha256`), which
    /// this crate does not link; it is applied here, to the payload this
    /// forward holds and to nothing else, so the digest in the [`Binding`]
    /// is the digest of exactly the bytes the Engine allowed. `intent` is the
    /// sequence number of the record the WAL holds for this decision. The
    /// egress point refuses to send bytes whose digest is not the one in the
    /// binding, and the receipt carries both values, so a verifier can match
    /// what was sent to what was decided.
    #[must_use = "a bound forward must be dispatched and then ended"]
    pub fn bind(self, intent: IntentSeq, sha256: impl FnOnce(&[u8]) -> Sha256Digest) -> Bound<P> {
        let digest = sha256(self.payload.as_ref());
        Bound {
            forward: self,
            binding: Binding { digest, intent },
        }
    }
}

/// The sequence number of the record the WAL holds for a decision: the
/// dispatch intent, or the receipt, that was written for the call before it
/// is sent. The adapter that wrote the record supplies it; this crate only
/// carries it next to the body digest, so that a verifier reading the
/// receipt can find the record the sent bytes belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IntentSeq(pub u64);

/// What ties a forwarded call to the bytes it sends: the SHA-256 digest of
/// the canonical body the Engine allowed, and the WAL record of the
/// decision.
///
/// A binding is a statement, not a capability: it sends nothing and ends no
/// call, so it may be copied into a receipt or handed to the egress point.
/// Only [`Forward::bind`] makes one, over the payload a [`Forward`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    digest: Sha256Digest,
    intent: IntentSeq,
}

impl Binding {
    /// The SHA-256 digest of the exact bytes that were authorised.
    #[must_use]
    pub const fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// The WAL record of the decision.
    #[must_use]
    pub const fn intent(&self) -> IntentSeq {
        self.intent
    }
}

/// A [`Forward`] bound to the bytes it sends.
///
/// It is made only by [`Forward::bind`], from a forward that every gate
/// allowed, and it carries the [`Binding`] of that forward's payload. Like a
/// forward it has no public constructor, no `Clone` and no `Default`, and
/// the payload leaves it only through [`Bound::dispatch`]:
///
/// ```compile_fail,E0451
/// fn forge(seen: tatarus_pep::Bound<Vec<u8>>) -> tatarus_pep::Bound<Vec<u8>> {
///     tatarus_pep::Bound { ..seen }
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn twice(seen: &tatarus_pep::Bound<Vec<u8>>) -> tatarus_pep::Bound<Vec<u8>> {
///     Clone::clone(seen)
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn from_nothing() -> tatarus_pep::Bound<Vec<u8>> {
///     Default::default()
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn peek(seen: &tatarus_pep::Bound<Vec<u8>>) -> &Vec<u8> {
///     seen.payload()
/// }
/// ```
#[must_use = "a bound forward must be dispatched and then ended"]
pub struct Bound<P> {
    forward: Forward<P>,
    binding: Binding,
}

impl<P> fmt::Debug for Bound<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bound")
            .field("forward", &self.forward)
            .field("binding", &self.binding)
            .finish()
    }
}

impl<P> Bound<P> {
    /// Names who is told if this call is dropped before it has ended. See
    /// [`Forward::watched`].
    #[must_use = "a bound forward must be dispatched and then ended"]
    pub fn watched(self, sink: OrphanSink) -> Self {
        let Self { forward, binding } = self;
        Self {
            forward: forward.watched(sink),
            binding,
        }
    }

    /// What ties this call to the bytes it sends. Give it to the egress
    /// point with the bytes, and write it in the receipt.
    #[must_use]
    pub const fn binding(&self) -> Binding {
        self.binding
    }

    /// The operation this call is recorded under.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        self.forward.operation()
    }

    /// What the call is addressed to, as the Engine resolved it.
    #[must_use]
    pub const fn target(&self) -> &Target {
        self.forward.target()
    }

    /// Hands over what to send: the very bytes [`Bound::binding`] digests.
    /// The [`Dispatched`] value that comes with it must be ended by exactly
    /// one of [`Dispatched::not_sent`], [`Dispatched::no_answer`] and
    /// [`Dispatched::answered`].
    #[must_use = "the dispatched call must be ended"]
    pub fn dispatch(self) -> (P, Dispatched) {
        self.forward.dispatch()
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
    /// or the caller went away first. The caller may retry. The refusal
    /// names the operation to close as not sent.
    pub fn not_sent(self) -> Refused {
        let mut ended = self.flight.end();
        Refused::local(Reason::BackendUnavailable, Stage::Dispatch, &ended.trace_id)
            .releasing(ended.reservation, ended.debtor())
            .closing(Outcome::NotSent)
            .for_operation(ended.operation)
    }

    /// The call was sent, in whole or in part, and no answer came.
    ///
    /// For a call that can change state, and for a high-impact call, the
    /// caller is told `outcome_unknown` with the operation to resolve, and
    /// must not retry. For any other call the backend is reported as
    /// unavailable and the caller may retry. Either way the reservation
    /// stays held, because the backend may have done the work, and the
    /// refusal names the operation to close as unknown.
    pub fn no_answer(self) -> Refused {
        let mut ended = self.flight.end();
        let reason = if ended.must_resolve {
            Reason::OutcomeUnknown
        } else {
            Reason::BackendUnavailable
        };
        let refused = Refused::local(reason, Stage::Dispatch, &ended.trace_id)
            .holding(ended.reservation, ended.debtor())
            .closing(Outcome::Unknown)
            .for_operation(ended.operation);
        if ended.must_resolve {
            refused.naming_it_to_the_caller()
        } else {
            refused
        }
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
    /// The tag to send with the request to inspect the response. The
    /// Engine's reply must carry it back. It is the tag the call's request
    /// carried.
    #[must_use]
    pub const fn tag(&self) -> CallTag {
        self.flight.tag
    }

    /// The operation this call is recorded under. The Engine's reply on the
    /// response must name it.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.flight.operation
    }

    /// Applies the Engine's reply on the response.
    ///
    /// The response is delivered only on an explicit release in a reply that
    /// carries this call's tag and names its operation. What is delivered is
    /// the response inside that reply.
    ///
    /// - When the Engine withholds the response, the caller gets
    ///   `response_withheld`. The Engine has recorded the call and settled
    ///   its cost.
    /// - When the Engine gives no usable reply, nothing has recorded what
    ///   the backend did. For a call that can change state, and for a
    ///   high-impact call, the caller gets `outcome_unknown` with the
    ///   operation to resolve. For any other call an Engine that is down or
    ///   late is an outage, and an unreadable reply or a reply about another
    ///   call or operation is `response_withheld`. The reservation stays
    ///   held in each of these cases, and the refusal names the operation to
    ///   close as unknown.
    pub fn record<R>(self, reply: Port<ResponseReply<R>>) -> Completion<R> {
        let mut ended = self.flight.end();
        let local =
            |reason: Reason| Refused::local(reason, Stage::InspectAndRecord, &ended.trace_id);
        let unusable = match reply {
            Ok(reply)
                if ended.tag.is_echoed_by(reply.tag) && reply.operation == ended.operation =>
            {
                match reply.answer {
                    ResponseAnswer::Release(response) => {
                        return Completion::Deliver(Delivery {
                            response,
                            operation: ended.operation,
                            settled: ended.reservation,
                        });
                    }
                    ResponseAnswer::Withhold => {
                        return Completion::Withhold(
                            local(Reason::ResponseWithheld)
                                .decided_by(Decider::Engine)
                                .settled(ended.reservation)
                                .for_operation(ended.operation),
                        );
                    }
                }
            }
            Ok(_) | Err(PortFailure::Malformed) => Reason::ResponseWithheld,
            Err(PortFailure::Unavailable | PortFailure::DeadlineExceeded) => {
                Reason::DependencyUnavailable
            }
        };
        let reason = if ended.must_resolve {
            Reason::OutcomeUnknown
        } else {
            unusable
        };
        let refused = local(reason)
            .holding(ended.reservation, ended.debtor())
            .closing(Outcome::Unknown)
            .for_operation(ended.operation);
        Completion::Withhold(if ended.must_resolve {
            refused.naming_it_to_the_caller()
        } else {
            refused
        })
    }
}

/// A response the Engine released for the caller.
///
/// It has no public constructor: the one place that builds it is
/// [`Answered::record`], on an explicit release.
///
/// ```compile_fail,E0451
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

#[cfg(test)]
mod tests {
    use super::*;

    fn trace() -> TraceId {
        TraceId::parse("0af7651916cd43dd8448eb211c80319c").unwrap()
    }

    fn operation() -> OperationId {
        OperationId::parse("op-123e4567-e89b-42d3-a456-426614174001").unwrap()
    }

    /// A delay someone else gave never turns a refusal into an invitation to
    /// retry, and never exceeds the cap.
    #[test]
    fn a_given_delay_is_kept_only_where_a_retry_is_invited_and_never_past_the_cap() {
        for &reason in Reason::ALL {
            for given in [None, Some(0), Some(1), Some(7), Some(300), Some(u32::MAX)] {
                let told = with_given_delay(Refusal::new(reason, Stage::Admit), given);
                match told.retry_after_secs {
                    None => assert!(!reason.carries_retry_after(), "{reason} {given:?}"),
                    Some(secs) => {
                        assert!(reason.carries_retry_after(), "{reason} {given:?}");
                        assert!((1..=RETRY_AFTER_CAP_SECS).contains(&secs), "{reason}");
                    }
                }
            }
        }
    }

    /// A refusal owes the same debt whatever order its builder calls come in.
    #[test]
    fn a_refusal_owes_the_same_debt_in_any_builder_order() {
        let trace = trace();
        let debtor = || Debtor {
            tag: CallTag::mint(),
            trace_id: &trace,
            watch: None,
        };
        let refused = || Refused::local(Reason::DependencyUnavailable, Stage::Dispatch, &trace);
        let mut first = refused()
            .releasing(Reservation(41), debtor())
            .closing(Outcome::NotSent)
            .for_operation(operation());
        let mut last = refused()
            .closing(Outcome::NotSent)
            .for_operation(operation())
            .releasing(Reservation(41), debtor());
        let first = first.take_debt().unwrap();
        let last = last.take_debt().unwrap();
        assert_eq!(first.outcome(), Some(Outcome::NotSent));
        assert_eq!(first.operation(), Some(&operation()));
        assert_eq!(last.outcome(), first.outcome(), "outcome");
        assert_eq!(last.operation(), first.operation(), "operation");
        assert_eq!(last.budget(), first.budget(), "budget");
    }
}
