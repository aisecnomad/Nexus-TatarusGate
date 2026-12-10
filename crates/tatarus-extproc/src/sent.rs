//! A call that was sent: the pep's hold on it and its durable intent, ended
//! together.

use tatarus_core::OperationId;
use tatarus_dispatch_record::{BackendResult, IntentByDigest, OutcomeRecord};
use tatarus_envoy::{EnvoyImmediateResponse, ExtProcResponseOutcome};
use tatarus_pep::{Answered, CallTag, Completion, Dispatched, Port, Refused, ResponseReply};

/// A call whose payload was released to Envoy.
///
/// It holds the two things that must end together: the pep's
/// [`Dispatched`], which settles the call with the Engine, and the durable
/// intent, which the Receipt WAL closes with an outcome. End it by exactly
/// one of [`SentCall::not_sent`], [`SentCall::no_answer`] and
/// [`SentCall::answered`]. Each writes the matching outcome, so the log and
/// the caller are never told different things.
///
/// Dropped without being ended, the pep tells the call's sink that the
/// outcome is unknown, and the intent stays without an outcome for
/// reconciliation to report after the call's deadline.
///
/// It has no public constructor: only [`crate::RecordedForward::dispatch`]
/// builds it.
///
/// ```compile_fail,E0451
/// fn forge(
///     dispatched: tatarus_pep::Dispatched,
///     intent: tatarus_extproc::IntentByDigest,
/// ) -> tatarus_extproc::SentCall {
///     tatarus_extproc::SentCall { dispatched, intent }
/// }
/// ```
#[derive(Debug)]
#[must_use = "a sent call must be ended by not_sent, no_answer or answered"]
pub struct SentCall {
    pub(crate) dispatched: Dispatched,
    pub(crate) intent: IntentByDigest,
}

impl SentCall {
    /// The operation the call is recorded under.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        self.dispatched.operation()
    }

    /// The reply never reached Envoy, so nothing left the enforcement
    /// point. The outcome is recorded as `not_sent` before the pep's refusal
    /// is returned.
    pub async fn not_sent(self) -> Ended<Refused> {
        let Self { dispatched, intent } = self;
        let refused = dispatched.not_sent();
        let record = intent.not_sent().await;
        Ended {
            value: refused,
            record,
        }
    }

    /// The call was sent, in whole or in part, and no answer came. The
    /// outcome is recorded as `unknown` before the pep's refusal is
    /// returned.
    pub async fn no_answer(self) -> Ended<Refused> {
        let Self { dispatched, intent } = self;
        let refused = dispatched.no_answer();
        let record = intent.no_answer().await;
        Ended {
            value: refused,
            record,
        }
    }

    /// The backend answered. Nothing may return to the caller until gate 8
    /// has released it through [`AnsweredCall::record`].
    pub fn answered(self) -> AnsweredCall {
        let Self { dispatched, intent } = self;
        AnsweredCall {
            answered: dispatched.answered(),
            intent,
        }
    }
}

/// A sent call whose backend answered and whose response gate 8 has not yet
/// released.
#[derive(Debug)]
#[must_use = "a response must be released or withheld by gate 8"]
pub struct AnsweredCall {
    answered: Answered,
    intent: IntentByDigest,
}

impl AnsweredCall {
    /// The tag to send with the request to inspect the response.
    #[must_use]
    pub const fn tag(&self) -> CallTag {
        self.answered.tag()
    }

    /// The operation the call is recorded under.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        self.answered.operation()
    }

    /// Applies the Engine's reply on the response (gate 8, decided by
    /// [`Answered::record`]), then records the outcome before the result is
    /// handed back.
    ///
    /// The recorded outcome is what the backend said it did. The response is
    /// recorded as withheld whenever gate 8 did not deliver it, so a
    /// committed action whose response was withheld is recorded as both.
    ///
    /// The response is handed back even when the outcome is not durable:
    /// the backend has already acted, and keeping its answer from the caller
    /// would not undo that. [`Ended::record`] is then
    /// [`OutcomeRecord::Unrecorded`], and until an outcome is durable
    /// reconciliation reports the intent. See [`Ended::into_parts`] for what
    /// can and cannot be retried.
    pub async fn record<R>(
        self,
        backend: BackendResult,
        reply: Port<ResponseReply<R>>,
    ) -> Ended<ExtProcResponseOutcome<R>> {
        let Self { answered, intent } = self;
        // The same mapping as `tatarus_envoy::process_ext_proc_response`,
        // which takes the call before its tag can be read.
        let (outcome, withheld) = match answered.record(reply) {
            Completion::Deliver(delivery) => (ExtProcResponseOutcome::Deliver(delivery), false),
            Completion::Withhold(refused) => (
                ExtProcResponseOutcome::Withhold {
                    response: EnvoyImmediateResponse::from_pep_refused(&refused),
                    refused,
                },
                true,
            ),
        };
        let record = intent.answered(backend, withheld).await;
        Ended {
            value: outcome,
            record,
        }
    }
}

/// How a sent call ended, with what became of its outcome record.
#[derive(Debug)]
#[must_use = "the result must be returned to Envoy and an unrecorded outcome retried"]
pub struct Ended<T> {
    value: T,
    record: OutcomeRecord,
}

impl<T> Ended<T> {
    /// What became of the outcome record.
    #[must_use]
    pub const fn record(&self) -> &OutcomeRecord {
        &self.record
    }

    /// The result and the outcome record.
    ///
    /// An [`OutcomeRecord::Unrecorded`] is not always something to retry.
    /// Read its `cause()` or `is_retryable()` first:
    ///
    /// - When no quorum acknowledged it, it holds the only copy of the
    ///   signed outcome. Retry it with
    ///   [`DispatchRecorder::retry`](tatarus_dispatch_record::DispatchRecorder::retry).
    /// - When the node key would not sign it (the key went out of force
    ///   while the call was open, for example), nothing was signed and a
    ///   retry returns `NotSigned`. Nothing on this node can close the
    ///   intent: reconciliation reports it after the call's deadline, and a
    ///   person resolves it.
    pub fn into_parts(self) -> (T, OutcomeRecord) {
        (self.value, self.record)
    }
}
