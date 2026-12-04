//! What happens to a call that was started and never finished.
//!
//! Rust cannot stop a value from being dropped. An adapter that drops a
//! [`Reserved`](crate::Reserved) step, a [`Forward`](crate::Forward) it never
//! ended, or a [`Refused`](crate::Refused) whose budget it never looked at,
//! has left a reservation that nobody will release and, after gate 7, an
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
//!   operation to close. See [`Reserved::watched`](crate::Reserved::watched)
//!   and [`Forward::watched`](crate::Forward::watched).
//! - **It counts what nobody was told about.** A value dropped with no sink,
//!   or with a sink that did not take the debt, adds one to [`abandoned`].
//!   So does a refusal or a pause whose reservation was never read: those
//!   are results, handed over in one piece, and have no sink.
//!
//! A value passed to [`std::mem::forget`] is never dropped, so it is neither
//! handed on nor counted. Nothing in safe Rust can prevent that.

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tatarus_core::{OperationId, Outcome, TraceId};

use crate::call::CallTag;
use crate::ports::Reservation;
use crate::verdict::Budget;

static ABANDONED: AtomicU64 = AtomicU64::new(0);

/// How many values in this process were dropped while they still held a
/// budget reservation nobody had been told about: a step or a forward with
/// no [`OrphanSink`] that was not continued or ended, a step or a forward
/// whose sink gave the debt back or panicked, or a refusal or pause whose
/// reservation was never read.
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
/// An [`OrphanSink`] receives one for each such call, and a step that is
/// given up on purpose returns one: see
/// [`Admitted::abandon`](crate::Admitted::abandon). Whoever holds it does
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
    /// have been sent, [`Budget::Hold`] when something may have been.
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

/// The duty of a result to have its reservation read: a refusal or a pause.
///
/// It is a flag and nothing else, so that a refusal stays small. A result
/// has no sink: the adapter holds it in one piece and reads it at once.
#[derive(Debug)]
pub(crate) struct Obligation {
    open: AtomicBool,
}

impl Obligation {
    /// A reservation is held and nobody has been told.
    pub(crate) const fn open() -> Self {
        Self {
            open: AtomicBool::new(true),
        }
    }

    /// Nothing is held.
    pub(crate) const fn none() -> Self {
        Self {
            open: AtomicBool::new(false),
        }
    }

    /// The adapter read what it has to do with the reservation.
    pub(crate) fn acknowledge(&self) {
        self.open.store(false, Ordering::Relaxed);
    }
}

impl Drop for Obligation {
    fn drop(&mut self) {
        if *self.open.get_mut() {
            ABANDONED.fetch_add(1, Ordering::Relaxed);
        }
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
        let told = self.watch.take().is_some_and(|watch| {
            let Watch { sink, orphan } = *watch;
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
}
