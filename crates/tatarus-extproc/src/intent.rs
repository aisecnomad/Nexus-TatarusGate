//! The Envoy adapter's dispatch-intent port over the signed Receipt WAL.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tatarus_core::{BackendName, OperationId, Reason, ResourceUri, ToolName};
use tatarus_dispatch_record::{
    CallByDigest, DispatchRecorder, IntentByDigest, IntentFacts, IntentRefused, OutcomeRecord,
};
use tatarus_envoy::{DispatchIntentPort, DispatchIntentRequest};
use tatarus_pep::{Caller, Port, PortFailure};
use tokio::runtime::Handle;

use crate::blocking::run_within;

// ---- The Engine's facts for one call ------------------------------------------

/// Where the Engine port of one call leaves the facts of the operation it
/// allowed, for that call's [`WalIntentPort`] to draw once.
///
/// `tatarus_envoy::process_ext_proc_request` hands the intent port the
/// operation, the target and the digest of the payload. The signed intent
/// also names the backend, the tool, its pin, the Registry and policy
/// versions, the revocation sequence, the call's deadline and the approval.
/// Only the Engine knows those, and it answers through another port. A slot
/// is how one call's two ports share them. It is per call: it holds at most
/// one operation and is dropped with the call, so nothing accumulates and one
/// call cannot draw another's facts.
#[derive(Clone, Default)]
pub struct FactsSlot {
    held: Arc<Mutex<Option<(OperationId, IntentFacts)>>>,
    exchange: Arc<Mutex<Option<(OperationId, ExchangeFacts)>>>,
}

/// What the token exchange of one call needs of the Engine's facts: which backend and tool the
/// Engine resolved the call to, and the destination it resolved them to.
///
/// The intent port and the exchange port of a call each draw from the slot once, so one cannot
/// take what the other is waiting for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExchangeFacts {
    pub(crate) backend: BackendName,
    pub(crate) tool: ToolName,
    pub(crate) target: ResourceUri,
}

impl fmt::Debug for FactsSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("FactsSlot")
            .field("operation", &held.as_ref().map(|(operation, _)| operation))
            .finish()
    }
}

impl FactsSlot {
    /// An empty slot for one call.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Leaves the facts of `operation`, which the Engine has just allowed.
    ///
    /// # Errors
    /// Returns [`SlotOccupied`] and empties the slot when it already holds
    /// facts. An Engine port answers once per call, so a second deposit is a
    /// defect in the assembly, and the call is refused when its intent port
    /// finds the slot empty.
    pub fn put(&self, operation: OperationId, facts: IntentFacts) -> Result<(), SlotOccupied> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let mut exchange = self.exchange.lock().unwrap_or_else(PoisonError::into_inner);
        if held.take().is_some() | exchange.take().is_some() {
            return Err(SlotOccupied);
        }
        *exchange = Some((
            operation.clone(),
            ExchangeFacts {
                backend: facts.backend.clone(),
                tool: facts.tool.clone(),
                target: facts.target.clone(),
            },
        ));
        *held = Some((operation, facts));
        Ok(())
    }

    /// The facts the token exchange needs for `operation`, once. Facts left for another
    /// operation are dropped and `None` is returned.
    pub(crate) fn take_exchange_for(&self, operation: &OperationId) -> Option<ExchangeFacts> {
        let (held_for, facts) = self
            .exchange
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        (held_for == *operation).then_some(facts)
    }

    /// The facts left for `operation`, once. Facts left for another
    /// operation are dropped and `None` is returned.
    fn take_for(&self, operation: &OperationId) -> Option<IntentFacts> {
        let (held_for, facts) = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        (held_for == *operation).then_some(facts)
    }
}

/// A [`FactsSlot`] was given facts twice. It has been emptied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotOccupied;

impl fmt::Display for SlotOccupied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the slot already held the facts of an operation")
    }
}

impl std::error::Error for SlotOccupied {}

// ---- The port ---------------------------------------------------------------------

/// Why a [`WalIntentPort`] did not record an intent.
#[derive(Debug)]
#[non_exhaustive]
pub enum IntentFailure {
    /// The Engine port left no facts for the operation, or the port was
    /// asked for a second intent.
    NoFacts,
    /// The call carries no verified delegation token, so there is no tree
    /// and no subject to record it under.
    NoToken,
    /// The Engine's facts name another tree, subject or actor than the one
    /// the adapter authenticated, or another destination than the audience
    /// the call is forwarded to.
    FactsMismatch,
    /// The recorder's [`RecordPolicy`](tatarus_dispatch_record::RecordPolicy)
    /// does not record a call to this target, so it wrote nothing. On this
    /// path a call is forwarded only with an intent a WAL quorum
    /// acknowledged, so the call is refused. Give the port a recorder whose
    /// policy is `EveryCall`.
    NotRecorded,
    /// The recorder refused: the deadline was unusable, the node key would
    /// not sign, or no WAL quorum acknowledged the intent.
    Refused(IntentRefused),
    /// The recorder did not answer inside the port's wait. An intent that
    /// becomes durable afterwards is closed as `not_sent` by the task that
    /// wrote it. One that reached only a minority of replicas is not closed
    /// here: reconciliation reports it after the call's deadline.
    NoAnswer,
}

/// The first implementation of [`DispatchIntentPort`] that is not a test
/// double: it signs the dispatch intent with the node's audit key and makes
/// it durable on the Receipt WAL quorum before
/// `tatarus_envoy::process_ext_proc_request` asks for a token or releases the
/// payload.
///
/// One port serves one call. It records at most one intent and keeps the
/// open [`IntentByDigest`] until [`crate::process_request`] collects it.
///
/// Give it a recorder whose policy is
/// [`RecordPolicy::EveryCall`](tatarus_dispatch_record::RecordPolicy), the
/// default. Under a policy that records only some calls, a call the policy
/// skips is refused with [`IntentFailure::NotRecorded`], because this path
/// forwards nothing without an acknowledged intent.
///
/// The request path is synchronous and the recorder is not. The port starts
/// the append on the runtime it is given and blocks its own thread for at
/// most `wait`. Run the request path on a thread that may block, such as one
/// from [`tokio::task::spawn_blocking`]. Called on a runtime worker thread it
/// still fails closed: the wait ends and the call is refused.
pub struct WalIntentPort {
    recorder: DispatchRecorder,
    runtime: Handle,
    wait: Duration,
    facts: FactsSlot,
    open: Option<IntentByDigest>,
    failure: Option<IntentFailure>,
    asked: bool,
}

impl fmt::Debug for WalIntentPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalIntentPort")
            .field("recorder", &self.recorder)
            .field("wait", &self.wait)
            .field("facts", &self.facts)
            .field("open", &self.open)
            .field("failure", &self.failure)
            .finish_non_exhaustive()
    }
}

impl WalIntentPort {
    /// A port for one call.
    ///
    /// `facts` is the slot the call's Engine port fills. `wait` bounds how
    /// long the request path blocks for the WAL: set it a little above the
    /// WAL client's own deadline, which is what normally ends the append.
    #[must_use]
    pub fn new(
        recorder: DispatchRecorder,
        runtime: Handle,
        wait: Duration,
        facts: FactsSlot,
    ) -> Self {
        Self {
            recorder,
            runtime,
            wait,
            facts,
            open: None,
            failure: None,
            asked: false,
        }
    }

    /// The intent this port made durable and that nothing has closed yet.
    pub(crate) fn take_open(&mut self) -> Option<IntentByDigest> {
        self.open.take()
    }

    /// Why the port refused, where it did.
    pub(crate) fn take_failure(&mut self) -> Option<IntentFailure> {
        self.failure.take()
    }

    /// Closes `open` as `not_sent`, waiting up to the port's wait. `None`
    /// means the close is still in flight on the runtime: it finishes there,
    /// or reconciliation reports the intent.
    pub(crate) fn close_not_sent(&self, open: IntentByDigest) -> Option<OutcomeRecord> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        drop(self.runtime.spawn(async move {
            // The receiver may be gone. The outcome is written either way.
            drop(sender.send(open.not_sent().await));
        }));
        receiver.recv_timeout(self.wait).ok()
    }

    fn refuse(&mut self, failure: IntentFailure) -> PortFailure {
        let told = match &failure {
            IntentFailure::NoFacts | IntentFailure::NoToken | IntentFailure::FactsMismatch => {
                PortFailure::Malformed
            }
            // The port's answer has no third value, so a refusal for
            // evaluation key custody reaches the caller as
            // `record_unavailable`. The true reason is kept here.
            IntentFailure::Refused(refused) => {
                if refused.reason() == Reason::PolicyError {
                    PortFailure::Malformed
                } else {
                    PortFailure::Unavailable
                }
            }
            // No record exists and no retry will make one, but the port has
            // no value for a recorder that is configured not to record. The
            // caller is told the record is unavailable, which is true.
            IntentFailure::NotRecorded => PortFailure::Unavailable,
            IntentFailure::NoAnswer => PortFailure::DeadlineExceeded,
        };
        self.failure = Some(failure);
        told
    }

    /// Runs the recorder on the runtime and waits for it.
    fn record(
        &self,
        operation: OperationId,
        target: tatarus_pep::Target,
        request_digest: tatarus_core::Sha256Digest,
        facts: IntentFacts,
    ) -> Result<IntentByDigest, IntentFailure> {
        let recorder = self.recorder.clone();
        let outcome = run_within(
            &self.runtime,
            self.wait,
            async move {
                recorder
                    .record_by_digest(
                        CallByDigest {
                            operation: &operation,
                            target: &target,
                            request_digest: &request_digest,
                        },
                        facts,
                    )
                    .await
            },
            // Nobody will send this call. An intent that became durable after the request path
            // stopped waiting is closed here, so it is not left for reconciliation to report as
            // unknown.
            |late: Result<IntentByDigest, IntentRefused>| async move {
                if let Ok(open) = late {
                    drop(open.not_sent().await);
                }
            },
        );
        match outcome {
            Some(Ok(open)) => Ok(open),
            Some(Err(refused)) => Err(IntentFailure::Refused(refused)),
            None => Err(IntentFailure::NoAnswer),
        }
    }
}

impl DispatchIntentPort for WalIntentPort {
    fn record_intent(&mut self, request: &DispatchIntentRequest<'_>) -> Port<()> {
        // One call, one intent. A second request is not this call's.
        if std::mem::replace(&mut self.asked, true) {
            return Err(self.refuse(IntentFailure::NoFacts));
        }
        let Some(facts) = self.facts.take_for(request.operation) else {
            return Err(self.refuse(IntentFailure::NoFacts));
        };
        let Some(token) = request.token else {
            return Err(self.refuse(IntentFailure::NoToken));
        };
        // The Engine's facts are trusted for what only the Engine knows.
        // Who is calling and for whom was established at gates 1 and 2, and
        // a record that names anyone else is not written.
        let actor_matches = match request.caller {
            Some(Caller::Workload { id, .. }) => *id == facts.actor,
            Some(Caller::EdgeUser { .. }) | None => false,
        };
        // Where the call goes was checked against the Registry before this
        // port was asked (`CCA-011`): `request.audience` is the audience the
        // credential is minted for and the request is forwarded to. The
        // signed `target` must be that destination and no other.
        let destination_matches = facts.target == *request.audience;
        if facts.txn != token.txn
            || facts.sub != token.subject
            || !actor_matches
            || !destination_matches
        {
            return Err(self.refuse(IntentFailure::FactsMismatch));
        }
        match self.record(
            request.operation.clone(),
            request.target.clone(),
            *request.request_digest,
            facts,
        ) {
            // A recorder whose policy skips this target answers `Ok` with
            // nothing written. Accepting that would forward a call with no
            // record while every replica may be down, so only a quorum
            // acknowledgement counts.
            Ok(open) if open.intent().is_some() => {
                self.open = Some(open);
                Ok(())
            }
            Ok(_unwritten) => Err(self.refuse(IntentFailure::NotRecorded)),
            Err(failure) => Err(self.refuse(failure)),
        }
    }
}
