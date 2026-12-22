//! What happens to a call that was started and never finished.
//!
//! Rust cannot stop a value from being dropped. An adapter that drops a
//! [`Reserved`](crate::Reserved) step, a [`Forward`](crate::Forward) it never
//! ended, or a [`Refused`](crate::Refused) whose debt it never took, has
//! left a reservation that nobody will release and, after gate 7, an
//! operation that nobody will close. That can happen without a bug in sight:
//! a cancelled future drops whatever it held, and a caller that hangs up
//! cancels the future that was serving it.
//!
//! This module does two things about it.
//!
//! - **It hands the debt on.** A step that an adapter holds while it waits
//!   for a dependency can be given an [`OrphanSink`]. If the step, or any
//!   later step of the same call, is dropped before the call ended, the sink
//!   receives an [`Orphan`]: the reservation, what to do with it, and the
//!   operation to close. The same holds for the refusal or the pause the
//!   call ended in, until the adapter takes its debt with
//!   [`Refused::take_debt`](crate::Refused::take_debt). See
//!   [`Reserved::watched`](crate::Reserved::watched) and
//!   [`Forward::watched`](crate::Forward::watched).
//! - **It counts what nobody was told about.** A value dropped with no sink,
//!   or with a sink that did not take the debt, adds one to [`abandoned`].
//!
//! A value passed to [`std::mem::forget`] is never dropped, so it is neither
//! handed on nor counted. Nothing in safe Rust can prevent that.

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tatarus_core::{OperationId, Outcome, TraceId};

use crate::call::CallTag;
use crate::ports::Reservation;
use crate::verdict::Budget;

static ABANDONED: AtomicU64 = AtomicU64::new(0);

/// How many values in this process were dropped while they still held a
/// budget reservation nobody had been told about: a step or a forward that
/// was not continued or ended, or a refusal or a pause whose debt was not
/// taken, in each case with no [`OrphanSink`], or with one that gave the
/// debt back or panicked.
///
/// A correct adapter keeps this at zero. Export it as a metric and alert on
/// any increase: each count is a reservation that was not released and may
/// be an operation that was not closed.
#[must_use]
pub fn abandoned() -> u64 {
    ABANDONED.load(Ordering::Relaxed)
}

/// What a call still owed when the value that held it was dropped.
///
/// An [`OrphanSink`] receives one for each such call. A step that is given
/// up on purpose returns one, and so does a refusal or a pause whose debt
/// the adapter takes: see [`Admitted::abandon`](crate::Admitted::abandon)
/// and [`Refused::take_debt`](crate::Refused::take_debt). Whoever holds it does
/// what the adapter would have done had the call ended through this crate:
/// deal with the reservation as [`Orphan::budget`] says, and report
/// [`Orphan::outcome`] to the Engine.
///
/// A debt is paid once. An `Orphan` cannot be cloned, so that a sink which
/// hands it to two workers has to do so on purpose.
///
/// | The call was dropped | Budget | Outcome | Operation |
/// |---|---|---|---|
/// | after gate 3 reserved, before the Engine could be asked | release | none | none |
/// | once it could be sent to the Engine, before an allow | release | not sent | none |
/// | after the allow, before the payload was taken | release | not sent | named |
/// | after the payload was taken, answered or not | hold | unknown | named |
/// | as a refusal or a pause, before its debt was taken | as the result says | as the result says | as the result says |
///
/// The last row holds the reservation even if the adapter knows it sent
/// nothing. This crate cannot know that: once the payload has left a
/// [`Forward`](crate::Forward), only [`Dispatched::not_sent`](crate::Dispatched::not_sent)
/// says so.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "this is a reservation to deal with and an outcome to report"]
pub struct Orphan {
    tag: CallTag,
    trace_id: TraceId,
    budget: Budget,
    outcome: Option<Outcome>,
    operation: Option<OperationId>,
}

impl Orphan {
    /// What a step that is given up on purpose owes. Nothing of the call
    /// can have been sent to a backend, so the reservation is released.
    pub(crate) fn given_up(
        tag: CallTag,
        trace_id: &TraceId,
        reservation: Reservation,
        outcome: Option<Outcome>,
        operation: Option<OperationId>,
    ) -> Self {
        Self {
            tag,
            trace_id: trace_id.clone(),
            budget: Budget::Release(reservation),
            outcome,
            operation,
        }
    }

    /// What a request the enforcement point answered itself owes. Nothing
    /// was sent, and the slot gate 3 gave it stays taken, so the request
    /// cannot be repeated without limit. Settling a slot the deployment gave
    /// back earlier does nothing, and such a deployment bounds repeats itself.
    pub(crate) fn served(tag: CallTag, trace_id: &TraceId, reservation: Reservation) -> Self {
        Self {
            tag,
            trace_id: trace_id.clone(),
            budget: Budget::Settled(reservation),
            outcome: None,
            operation: None,
        }
    }

    /// The tag the call carried to the Engine, if the Engine was asked. An
    /// Engine that is still working on the request knows the call by it.
    #[must_use]
    pub const fn tag(&self) -> CallTag {
        self.tag
    }

    /// The trace the call belongs to.
    #[must_use]
    pub const fn trace_id(&self) -> &TraceId {
        &self.trace_id
    }

    /// What to do with the reservation: [`Budget::Release`] when nothing can
    /// have been sent, [`Budget::Hold`] when something may have been, and
    /// [`Budget::Settled`] when the enforcement point answered the request
    /// itself and its slot stays taken.
    #[must_use]
    pub const fn budget(&self) -> Budget {
        self.budget
    }

    /// How the call ended, for the Engine. `None` when the call was dropped
    /// before the adapter could have asked the Engine about it.
    #[must_use]
    pub const fn outcome(&self) -> Option<Outcome> {
        self.outcome
    }

    /// The operation to close with [`Orphan::outcome`], once the Engine had
    /// allowed the call.
    #[must_use]
    pub const fn operation(&self) -> Option<&OperationId> {
        self.operation.as_ref()
    }
}

/// Where the debts of dropped calls go.
///
/// The sink is called from a destructor, on whatever thread dropped the
/// call, and possibly while that thread is unwinding from a panic. It must
/// return quickly and must not block: push the [`Orphan`] onto a queue that
/// a task of the adapter drains.
///
/// **A sink that cannot take the debt gives it back.** Return
/// `Err(orphan)` when the queue is full or closed, or when its lock is
/// poisoned. The call is then counted by [`abandoned`], so the metric moves
/// exactly when debts are being lost: at shutdown, or after the task that
/// drains the queue has died. A sink that swallows the failure and returns
/// `Ok(())` hides the loss.
///
/// **A sink must never panic.** The release profile of this workspace
/// aborts on a panic, so a sink that panics there takes the node down, and
/// every other call in flight with it, told or not. Where a panic unwinds
/// instead, it is caught and the call is counted, but anything the sink
/// held locked stays poisoned. Use `try_send` and `try_lock` and return
/// the error; do not `unwrap` either.
pub type OrphanSink = Arc<dyn Fn(Orphan) -> Result<(), Orphan> + Send + Sync>;

/// A sink together with what it is to be told.
struct Watch {
    sink: OrphanSink,
    orphan: Orphan,
}

/// The watch of a step that moved on, for the step that carries the call
/// from there.
pub(crate) struct Handoff(Box<Watch>);

/// Whose debt a result carries: the call's tag and trace, and the watch the
/// call had when it ended.
pub(crate) struct Debtor<'a> {
    pub(crate) tag: CallTag,
    pub(crate) trace_id: &'a TraceId,
    pub(crate) watch: Option<Handoff>,
}

/// What a result owes, and who is told if nobody takes it.
struct Owed {
    orphan: Orphan,
    sink: Option<OrphanSink>,
}

/// The debt of a result: a refusal or a pause that holds a reservation.
///
/// A result is handed to the adapter in one piece, and the adapter may
/// still be cancelled while it holds it: at the wait that answers the
/// caller, or the one that reports the outcome to the Engine. So the debt
/// stays here until the adapter takes it, and a result dropped before that
/// tells the call's sink, or is counted.
///
/// It is one pointer, so that a refusal stays small. A result that owes
/// nothing allocates nothing.
pub(crate) struct Debt(Option<Box<Owed>>);

impl fmt::Debug for Debt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Debt")
            .field("owed", &self.0.is_some())
            .field(
                "watched",
                &self.0.as_ref().is_some_and(|owed| owed.sink.is_some()),
            )
            .finish()
    }
}

impl Debt {
    /// Nothing is held.
    pub(crate) const fn none() -> Self {
        Self(None)
    }

    /// The call of `debtor` holds a reservation, to be dealt with as
    /// `budget` says. No outcome and no operation are known yet.
    pub(crate) fn owing(debtor: Debtor<'_>, budget: Budget) -> Self {
        let Debtor {
            tag,
            trace_id,
            watch,
        } = debtor;
        Self(Some(Box::new(Owed {
            orphan: Orphan {
                tag,
                trace_id: trace_id.clone(),
                budget,
                outcome: None,
                operation: None,
            },
            sink: watch.map(|Handoff(watch)| watch.sink),
        })))
    }

    /// The Engine is to be told how the call ended.
    pub(crate) fn closing(&mut self, outcome: Outcome) {
        if let Some(owed) = &mut self.0 {
            owed.orphan.outcome = Some(outcome);
        }
    }

    /// The Engine had opened `operation` for the call.
    pub(crate) fn for_operation(&mut self, operation: &OperationId) {
        if let Some(owed) = &mut self.0 {
            owed.orphan.operation = Some(operation.clone());
        }
    }

    /// The adapter takes the debt on. Returns it once.
    pub(crate) fn take(&mut self) -> Option<Orphan> {
        self.0.take().map(|owed| owed.orphan)
    }
}

impl Drop for Debt {
    fn drop(&mut self) {
        if let Some(owed) = self.0.take() {
            let Owed { orphan, sink } = *owed;
            hand_on(sink, orphan);
        }
    }
}

/// Tells `sink` what a dropped value owed. A value with no sink, or whose
/// sink did not take the debt, is counted.
fn hand_on(sink: Option<OrphanSink>, orphan: Orphan) {
    let told = sink.is_some_and(|sink| {
        match catch_unwind(AssertUnwindSafe(|| sink(orphan))) {
            Ok(taken) => taken.is_ok(),
            Err(payload) => {
                // Dropping a panic's payload runs code the sink's author
                // chose, and a second panic in a destructor aborts.
                std::mem::forget(payload);
                false
            }
        }
    });
    if !told {
        ABANDONED.fetch_add(1, Ordering::Relaxed);
    }
}

/// The duty of a step to see its call through: a reserved or admitted step,
/// or a forwarded call up to the end of gate 8.
///
/// A step is held across waits, so it can name a sink. The watch is boxed
/// and handed from step to step, so a call allocates for it once.
pub(crate) struct Duty {
    open: bool,
    watch: Option<Box<Watch>>,
}

impl fmt::Debug for Duty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Duty")
            .field("open", &self.open)
            .field("watched", &self.watch.is_some())
            .finish()
    }
}

impl Duty {
    /// A reservation is held, and a drop is counted.
    pub(crate) const fn open() -> Self {
        Self {
            open: true,
            watch: None,
        }
    }

    /// A reservation is held, and the watch of the step before, if it had
    /// one, carries on.
    pub(crate) fn resumed(handoff: Option<Handoff>) -> Self {
        Self {
            open: true,
            watch: handoff.map(|Handoff(watch)| watch),
        }
    }

    /// A drop tells `sink` instead of being counted. The call holds
    /// `reservation` and nothing of it can have been sent. `asked` says
    /// whether the adapter can have sent the call to the Engine.
    pub(crate) fn watched(
        sink: OrphanSink,
        tag: CallTag,
        trace_id: &TraceId,
        reservation: Reservation,
        asked: bool,
    ) -> Self {
        Self {
            open: true,
            watch: Some(Box::new(Watch {
                sink,
                orphan: Orphan {
                    tag,
                    trace_id: trace_id.clone(),
                    budget: Budget::Release(reservation),
                    outcome: asked.then_some(Outcome::NotSent),
                    operation: None,
                },
            })),
        }
    }

    /// The adapter can now send the call to the Engine.
    pub(crate) fn engine_can_be_asked(mut self) -> Self {
        if let Some(watch) = &mut self.watch {
            watch.orphan.outcome = Some(Outcome::NotSent);
        }
        self
    }

    /// The Engine allowed the call and opened `operation` for it.
    pub(crate) fn allowed_as(mut self, operation: &OperationId) -> Self {
        if let Some(watch) = &mut self.watch {
            watch.orphan.outcome = Some(Outcome::NotSent);
            watch.orphan.operation = Some(operation.clone());
        }
        self
    }

    /// The payload has left this crate. Whether it was sent is no longer
    /// known here.
    pub(crate) fn payload_taken(&mut self) {
        if let Some(watch) = &mut self.watch {
            if let Budget::Release(reservation) = watch.orphan.budget {
                watch.orphan.budget = Budget::Hold(reservation);
            }
            watch.orphan.outcome = Some(Outcome::Unknown);
        }
    }

    /// The call moved on through this crate. Returns the watch, for the
    /// step that carries the call from here.
    pub(crate) fn discharge(mut self) -> Option<Handoff> {
        self.open = false;
        self.watch.take().map(Handoff)
    }
}

impl Drop for Duty {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        match self.watch.take() {
            Some(watch) => {
                let Watch { sink, orphan } = *watch;
                hand_on(Some(sink), orphan);
            }
            None => {
                ABANDONED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
