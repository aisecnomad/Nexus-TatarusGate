//! The recorder: intent before payload, outcome after the call.

use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use tatarus_core::{
    Clock, OperationId, Outcome, Reason, Refusal, Sha256Digest, SpiffeId, Stage, UnixMillis,
};
use tatarus_pep::{
    Answered, AuthorizedDispatch, Budget, CallTag, Completion, Dispatched, Forward, Orphan, Port,
    Refused, ResponseReply, Target,
};
use tatarus_wal::outbox::{OutcomeJournal, OutcomeSlot};
use tatarus_wal::statement::{BackendReference, DispatchIntent, DispatchOutcome, GrantRecord};
use tatarus_wal::{Durable, NodeSigner, SignerError, Statement, WalClient, WalError, WalRecord};

use crate::facts::{IntentFacts, RecorderConfig};

/// Failure while rotating the node signer alongside a companion signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairedRotationError<E> {
    /// The primary [`NodeSigner`] failed validation before the companion ran.
    Signer(SignerError),
    /// The companion signer failed to rotate; the primary signer was left unchanged.
    Companion(E),
}

impl<E: fmt::Display> fmt::Display for PairedRotationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signer(error) => fmt::Display::fmt(error, f),
            Self::Companion(error) => write!(f, "companion signer rotation failed: {error}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for PairedRotationError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Signer(error) => Some(error),
            Self::Companion(error) => Some(error),
        }
    }
}

// ---- The recorder -----------------------------------------------------------

struct Inner {
    wal: WalClient,
    subject: SpiffeId,
    signer: RwLock<Arc<NodeSigner>>,
    clock: Arc<dyn Clock>,
    config: RecorderConfig,
    journal: Option<Arc<OutcomeJournal>>,
}

/// Writes the dispatch intent before a forward's payload is released and the
/// outcome after the call ended, on the node's Receipt WAL quorum.
///
/// It is cheap to clone: clones share the WAL client, the node key and the
/// clock.
#[derive(Clone)]
pub struct DispatchRecorder {
    inner: Arc<Inner>,
}

impl fmt::Debug for DispatchRecorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchRecorder")
            .field("node", &self.inner.subject)
            .field("wal", &self.inner.wal)
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl DispatchRecorder {
    /// A recorder that signs with `signer`, appends to `wal`, reads the time
    /// from `clock` and records the calls `config` names.
    #[must_use]
    pub fn new(
        wal: WalClient,
        signer: NodeSigner,
        clock: Arc<dyn Clock>,
        config: RecorderConfig,
    ) -> Self {
        let subject = signer.subject().clone();
        Self {
            inner: Arc::new(Inner {
                wal,
                subject,
                signer: RwLock::new(Arc::new(signer)),
                clock,
                config,
                journal: None,
            }),
        }
    }

    /// Reserve durable retry space before each recorded dispatch. Subsequent
    /// clones share the journal and signer rotations. Earlier clones keep
    /// their own signer so they cannot rotate the journal's writer. The owner
    /// must run recovery periodically with the same WAL client.
    #[must_use]
    pub fn with_outcome_journal(self, journal: Arc<OutcomeJournal>) -> Self {
        Self {
            inner: Arc::new(Inner {
                wal: self.inner.wal.clone(),
                subject: self.inner.subject.clone(),
                signer: RwLock::new(self.current_signer()),
                clock: self.inner.clock.clone(),
                config: self.inner.config,
                journal: Some(journal),
            }),
        }
    }

    /// The enforcement point whose key signs the records.
    #[must_use]
    pub fn node(&self) -> &SpiffeId {
        &self.inner.subject
    }

    /// Rotates the active [`NodeSigner`] in place, so that new intents are
    /// signed under the renewed node audit key and outcome recording is not
    /// interrupted (`NTG-SWARM-045`).
    ///
    /// A replica holds an operation to one instance of the node: the pod
    /// the signing key is certified for, or the key itself where its
    /// certificate names no pod ([`tatarus_wal::Writer`]). So the outcome
    /// of a call that is open across the rotation is signed by the renewed
    /// key where both certificates name the same pod, and otherwise by the
    /// key that signed the call's intent, for as long as that key is in
    /// force. Where certificates name no pod, renew a key at least one call
    /// window before it expires: past its expiry nothing can sign the
    /// outcome of a call it opened, the outcome is returned as
    /// [`OutcomeRecord::Unrecorded`], and reconciliation reports the intent.
    ///
    /// # Errors
    /// Returns [`SignerError::NodeMismatch`] if `next` belongs to a different node identity,
    /// changes the writer bound to an attached outcome journal, or
    /// [`SignerError::KeyNotInForce`] if `next` is not valid at the current clock or does not
    /// extend key validity relative to the current signer.
    pub fn rotate_signer(&self, next: NodeSigner) -> Result<(), SignerError> {
        self.rotate_signer_with(next, || Ok::<(), std::convert::Infallible>(()))
            .map_err(|err| match err {
                PairedRotationError::Signer(signer) => signer,
                PairedRotationError::Companion(infallible) => match infallible {},
            })
    }

    /// Validates and installs `next`, running `commit` under the signer write
    /// lock before the install so a companion signer (such as the receipt
    /// spool's) can be rotated first. If `commit` returns `Err`, the previous
    /// signer remains active. This is atomic only with respect to this
    /// recorder's readers and a synchronous `commit`: a companion whose
    /// rotation is queued asynchronously (the receipt spool's writer thread)
    /// still flips after this signer is installed, and can fail after `commit`
    /// has returned `Ok`.
    ///
    /// # Errors
    /// Returns [`PairedRotationError::Signer`] if `next` fails rotation checks,
    /// or [`PairedRotationError::Companion`] if `commit` fails.
    pub fn rotate_signer_with<F, E>(
        &self,
        next: NodeSigner,
        commit: F,
    ) -> Result<(), PairedRotationError<E>>
    where
        F: FnOnce() -> Result<(), E>,
    {
        if next.subject() != &self.inner.subject {
            return Err(PairedRotationError::Signer(SignerError::NodeMismatch));
        }
        let now = self.inner.clock.now();
        if !next.is_valid_at(now) {
            return Err(PairedRotationError::Signer(SignerError::KeyNotInForce));
        }
        let mut guard = self
            .inner
            .signer
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if self.inner.journal.is_some() && next.writer() != guard.writer() {
            return Err(PairedRotationError::Signer(SignerError::NodeMismatch));
        }
        if next.not_after() < guard.not_after() {
            return Err(PairedRotationError::Signer(SignerError::KeyNotInForce));
        }
        commit().map_err(PairedRotationError::Companion)?;
        *guard = Arc::new(next);
        Ok(())
    }

    fn current_signer(&self) -> Arc<NodeSigner> {
        Arc::clone(
            &*self
                .inner
                .signer
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// The signer of the outcome of a call whose intent `of_intent` signed:
    /// the current signer where it is the same instance of the node, and
    /// the signer of the intent where it is not. A replica refuses an
    /// outcome from another instance than the one that wrote the intent, so
    /// a record signed by one would never be durable.
    fn outcome_signer(&self, of_intent: &Arc<NodeSigner>) -> Arc<NodeSigner> {
        let current = self.current_signer();
        if current.writer() == of_intent.writer() {
            current
        } else {
            Arc::clone(of_intent)
        }
    }

    /// The configuration in force.
    #[must_use]
    pub fn config(&self) -> RecorderConfig {
        self.inner.config
    }

    /// Makes the call's intent durable and only then releases its payload.
    ///
    /// When the configured [`RecordPolicy`](crate::RecordPolicy) does not
    /// require a record for the forward's target, the payload is released
    /// without one and the returned [`OpenIntent`] writes no outcome.
    ///
    /// # Errors
    /// Returns [`RecordRefused`] for a destination or version mismatch
    /// (`policy_error`) or when a required intent could not be made
    /// durable: the facts name a deadline that is not after now or is beyond
    /// the configured call window (`policy_error`), the node key would not
    /// sign it (`record_unavailable`, or `evaluation_key_custody` for a
    /// high-impact intent under an evaluation key), or no WAL quorum
    /// acknowledged it inside the deadline (`record_unavailable`). Nothing was
    /// sent and the payload has been dropped.
    pub async fn dispatch(
        &self,
        forward: Forward,
        facts: IntentFacts,
    ) -> Result<Recorded, RecordRefused> {
        let operation = forward.operation().clone();
        let target = forward.target().clone();
        let required = self.inner.config.policy().requires(&target, &facts);
        let (payload, dispatched) = forward.dispatch();
        // Even where the recording policy allows an internal read without
        // an intent, never release a request under another decision's facts.
        if payload.audience() != &facts.target
            || payload.registry_version() != facts.registry_version
            || Some(payload.policy_version()) != facts.policy_bundle_versions.digest()
        {
            return Err(RecordRefused::new(dispatched, Reason::PolicyError, None));
        }
        if !required {
            return Ok(Recorded {
                payload,
                open: OpenIntent {
                    dispatched,
                    operation,
                    written: None,
                    recorder: self.clone(),
                },
            });
        }

        let request_digest = payload.payload_digest();
        match self
            .write_intent(&operation, &target, facts, request_digest)
            .await
        {
            Ok(written) => Ok(Recorded {
                payload,
                open: OpenIntent {
                    dispatched,
                    operation,
                    written: Some(written),
                    recorder: self.clone(),
                },
            }),
            Err(failure) => {
                drop(payload);
                Err(RecordRefused::new(
                    dispatched,
                    failure.reason,
                    failure.close.map(|close| *close),
                ))
            }
        }
    }

    /// Makes durable the intent of a call whose payload stays with the
    /// adapter, named by the digest of that payload.
    ///
    /// This is the entry point for an adapter that cannot hand the
    /// [`Forward`] over, because the forward is still inside the function
    /// that will release it: the Envoy external-processing path records the
    /// intent, then exchanges the token, and only then is given the payload.
    /// Where the adapter holds the forward, use [`DispatchRecorder::dispatch`]
    /// instead, which reads all three values from the forward itself.
    ///
    /// When the configured [`RecordPolicy`](crate::RecordPolicy) does not
    /// require a record for the call's target, nothing is written and the
    /// returned [`IntentByDigest`] writes no outcome.
    ///
    /// # Errors
    /// Returns [`IntentRefused`] for the reasons [`DispatchRecorder::dispatch`]
    /// refuses: an unusable deadline (`policy_error`), a node key that would
    /// not sign (`record_unavailable`, or `evaluation_key_custody`), or no WAL
    /// quorum inside the deadline (`record_unavailable`). The caller must not
    /// send the call.
    pub async fn record_by_digest(
        &self,
        call: CallByDigest<'_>,
        facts: IntentFacts,
    ) -> Result<IntentByDigest, IntentRefused> {
        let operation = call.operation.clone();
        if call.target.audience.as_ref() != Some(&facts.target) {
            return Err(IntentRefused {
                operation,
                reason: Reason::PolicyError,
                close: None,
            });
        }
        if !self.inner.config.policy().requires(call.target, &facts) {
            return Ok(IntentByDigest {
                operation,
                written: None,
                recorder: self.clone(),
            });
        }
        match self
            .write_intent(&operation, call.target, facts, *call.request_digest)
            .await
        {
            Ok(written) => Ok(IntentByDigest {
                operation,
                written: Some(written),
                recorder: self.clone(),
            }),
            Err(failure) => Err(IntentRefused {
                operation,
                reason: failure.reason,
                close: failure.close,
            }),
        }
    }

    /// Signs the intent of `operation` and appends it to the WAL quorum.
    async fn write_intent(
        &self,
        operation: &OperationId,
        target: &Target,
        facts: IntentFacts,
        request_digest: Sha256Digest,
    ) -> Result<Written, IntentFailure> {
        let now = self.inner.clock.now();
        let mut facts = facts;
        let grant = facts.task_grant.take();
        let mut intent = self
            .intent(operation, target, facts, request_digest, now)
            .map_err(IntentFailure::unsigned)?;
        let signer = self.current_signer();
        let slot = self
            .inner
            .journal
            .as_ref()
            .map(|journal| {
                journal
                    .reserve(signer.writer())
                    .ok_or_else(|| IntentFailure::unsigned(Reason::RecordUnavailable))
            })
            .transpose()?;
        if let Some(grant) = grant {
            let evidence = GrantRecord {
                operation_id: operation.clone(),
                node: self.node().clone(),
                time: now,
                grant: *grant,
            };
            intent.task_grant_digest = evidence.subject_digest();
            if !evidence.covers(&intent) {
                return Err(IntentFailure::unsigned(Reason::PolicyError));
            }
            // Bound the lifetime of a token minted from this intent by
            // the authority that led to the decision.
            intent.call_deadline = intent.call_deadline.min(evidence.grant.expires_at());
            let record = signer
                .sign(
                    &Statement::TaskGrant(Box::new(evidence)),
                    self.inner.clock.as_ref(),
                )
                .map_err(|error| IntentFailure::unsigned(error.reason()))?;
            self.inner
                .wal
                .append(&record)
                .await
                .map_err(|error| IntentFailure::unsigned(error.reason()))?;
            if self.inner.clock.now() >= intent.call_deadline {
                return Err(IntentFailure::unsigned(Reason::PolicyError));
            }
        }
        let record = signer
            .sign(&Statement::Intent(intent), self.inner.clock.as_ref())
            .map_err(|error| IntentFailure::unsigned(error.reason()))?;
        match self.inner.wal.append(&record).await {
            Ok(durable) => Ok(Written {
                time: now,
                durable,
                signer,
                slot,
            }),
            Err(error) => {
                // The intent may be on a minority of replicas. A signed
                // `not_sent` outcome lets the adapter close it once the WAL
                // is back, instead of leaving reconciliation to report an
                // unknown outcome for a call that never left the node.
                let close =
                    self.sign_outcome(operation, &signer, now, Outcome::NotSent, None, false);
                // An adapter may drop the refusal or stop waiting. Retain
                // the close when at least one replica confirmed the intent.
                // With zero acknowledgements, automatic replay could create
                // an outcome with no intent anywhere in the replica union.
                if let WalError::NoQuorum { acked: 1.., .. } = error
                    && let (Some(slot), Some(record)) = (slot, close.record.as_ref())
                {
                    slot.defer(record).await;
                }
                Err(IntentFailure {
                    reason: error.reason(),
                    close: Some(Box::new(close)),
                })
            }
        }
    }

    /// Sends a signed outcome that did not reach a quorum again. The bytes
    /// are the same, so a replica that already holds the record acknowledges
    /// it without storing it twice.
    ///
    /// # Errors
    /// Returns [`RetryError::NotSigned`] when the outcome was never signed,
    /// [`RetryError::OtherNode`] when it was signed by another node, and
    /// [`RetryError::NoQuorum`] when the WAL still does not acknowledge it.
    pub async fn retry(&self, pending: &PendingOutcome) -> Result<Durable, RetryError> {
        let record = pending.record.as_ref().ok_or(RetryError::NotSigned)?;
        if pending.node != *self.node() {
            return Err(RetryError::OtherNode);
        }
        self.inner
            .wal
            .append(record)
            .await
            .map_err(RetryError::NoQuorum)
    }

    fn intent(
        &self,
        operation: &OperationId,
        target: &Target,
        facts: IntentFacts,
        request_digest: Sha256Digest,
        now: UnixMillis,
    ) -> Result<DispatchIntent, Reason> {
        let latest = now.plus(self.inner.config.max_call_window());
        if facts.call_deadline <= now || facts.call_deadline > latest {
            return Err(Reason::PolicyError);
        }
        let IntentFacts {
            txn,
            sub,
            actor,
            backend,
            tool,
            target: resource,
            idempotency_key_digest,
            tool_pin,
            registry_version,
            policy_bundle_versions,
            revocation_seq,
            call_deadline,
            approval_h,
            task_grant: _,
        } = facts;
        Ok(DispatchIntent {
            operation_id: operation.clone(),
            node: self.node().clone(),
            time: now,
            txn,
            sub,
            actor,
            backend,
            tool,
            target: resource,
            request_digest,
            idempotency_key_digest,
            tool_pin,
            registry_version,
            policy_bundle_versions,
            revocation_seq,
            call_deadline,
            task_grant_digest: None,
            high_impact: target.classes.is_high_impact() || approval_h.is_some(),
            approval_h,
        })
    }

    /// Signs the outcome of `operation`, whose intent `of_intent` signed, at
    /// a time no earlier than `not_before`.
    fn sign_outcome(
        &self,
        operation: &OperationId,
        of_intent: &Arc<NodeSigner>,
        not_before: UnixMillis,
        outcome: Outcome,
        backend_reference: Option<BackendReference>,
        response_withheld: bool,
    ) -> PendingOutcome {
        let time = self.inner.clock.now().max(not_before);
        let statement = Statement::Outcome(DispatchOutcome {
            operation_id: operation.clone(),
            node: self.node().clone(),
            time,
            outcome,
            backend_reference,
            response_withheld,
            resolved_by: None,
        });
        let signer = self.outcome_signer(of_intent);
        match signer.sign(&statement, self.inner.clock.as_ref()) {
            Ok(record) => PendingOutcome {
                operation: operation.clone(),
                node: self.node().clone(),
                outcome,
                record: Some(record),
                cause: UnrecordedCause::NotSent,
            },
            Err(error) => PendingOutcome {
                operation: operation.clone(),
                node: self.node().clone(),
                outcome,
                record: None,
                cause: UnrecordedCause::Signing(error),
            },
        }
    }

    /// Signs and appends the outcome that closes `written`.
    async fn close(
        &self,
        operation: &OperationId,
        written: Option<Written>,
        outcome: Outcome,
        backend_reference: Option<BackendReference>,
        response_withheld: bool,
    ) -> OutcomeRecord {
        let Some(written) = written else {
            return OutcomeRecord::NotRequired;
        };
        let mut pending = self.sign_outcome(
            operation,
            &written.signer,
            written.time,
            outcome,
            backend_reference,
            response_withheld,
        );
        let Some(record) = pending.record.as_ref() else {
            return OutcomeRecord::Unrecorded(pending);
        };
        let result = match written.slot {
            Some(slot) => slot.append(&self.inner.wal, record).await,
            None => self.inner.wal.append(record).await,
        };
        match result {
            Ok(durable) => OutcomeRecord::Durable(durable),
            Err(error) => {
                pending.cause = UnrecordedCause::NoQuorum(error);
                OutcomeRecord::Unrecorded(pending)
            }
        }
    }
}

// ---- A call whose intent is durable ------------------------------------------

/// Why an intent was not made durable, and the signed `not_sent` outcome that
/// closes it where it may be on a minority of replicas.
struct IntentFailure {
    reason: Reason,
    close: Option<Box<PendingOutcome>>,
}

impl IntentFailure {
    /// Nothing was signed, so no replica holds anything to close.
    const fn unsigned(reason: Reason) -> Self {
        Self {
            reason,
            close: None,
        }
    }
}

#[derive(Debug)]
struct Written {
    slot: Option<OutcomeSlot>,
    time: UnixMillis,
    durable: Durable,
    /// The signer of the intent, which is the instance of the node the
    /// replicas hold the operation to.
    signer: Arc<NodeSigner>,
}

/// A call whose intent is durable, or that the policy does not record, with
/// its payload released.
///
/// It has no public constructor: the one place that builds it is
/// [`DispatchRecorder::dispatch`], after the intent reached a quorum.
///
/// ```compile_fail,E0451
/// fn forge(
///     payload: tatarus_pep::AuthorizedDispatch,
///     open: tatarus_dispatch_record::OpenIntent,
/// ) -> tatarus_dispatch_record::Recorded {
///     tatarus_dispatch_record::Recorded { payload, open }
/// }
/// ```
#[must_use = "the payload must be sent and the call ended through its OpenIntent"]
pub struct Recorded {
    payload: AuthorizedDispatch,
    open: OpenIntent,
}

impl fmt::Debug for Recorded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recorded")
            .field("open", &self.open)
            .field("payload", &"<redacted>")
            .finish()
    }
}

impl Recorded {
    /// The operation the call is recorded under.
    #[must_use]
    pub fn operation(&self) -> &OperationId {
        &self.open.operation
    }

    /// The payload to send, and the call to end once the send is over.
    pub fn into_parts(self) -> (AuthorizedDispatch, OpenIntent) {
        (self.payload, self.open)
    }
}

/// A call that was handed to the adapter to send, and that must be ended by
/// exactly one of [`OpenIntent::not_sent`], [`OpenIntent::no_answer`] and
/// [`OpenIntent::answered`].
///
/// Dropped without being ended, the pep tells the call's sink that the
/// outcome is unknown, and the intent stays without an outcome for
/// reconciliation to report.
#[must_use = "a dispatched call must be ended by not_sent, no_answer or answered"]
pub struct OpenIntent {
    dispatched: Dispatched,
    operation: OperationId,
    written: Option<Written>,
    recorder: DispatchRecorder,
}

impl fmt::Debug for OpenIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenIntent")
            .field("operation", &self.operation)
            .field("intent", &self.written.as_ref().map(|w| w.durable.digest()))
            .field("node", self.recorder.node())
            .finish()
    }
}

impl OpenIntent {
    /// The operation the call is recorded under.
    #[must_use]
    pub fn operation(&self) -> &OperationId {
        &self.operation
    }

    /// The quorum acknowledgement of the intent, or `None` when the policy
    /// did not require one.
    #[must_use]
    pub fn intent(&self) -> Option<&Durable> {
        self.written.as_ref().map(|w| &w.durable)
    }

    /// Nothing left the enforcement point. The outcome is recorded as
    /// `not_sent` before the pep's refusal is returned.
    pub async fn not_sent(self) -> Closed<Refused> {
        let Self {
            dispatched,
            operation,
            written,
            recorder,
        } = self;
        let refused = dispatched.not_sent();
        let record = recorder
            .close(&operation, written, Outcome::NotSent, None, false)
            .await;
        Closed {
            value: refused,
            record,
        }
    }

    /// The call was sent, in whole or in part, and no answer came. The
    /// outcome is recorded as `unknown` before the pep's refusal is
    /// returned.
    pub async fn no_answer(self) -> Closed<Refused> {
        let Self {
            dispatched,
            operation,
            written,
            recorder,
        } = self;
        let refused = dispatched.no_answer();
        let record = recorder
            .close(&operation, written, Outcome::Unknown, None, false)
            .await;
        Closed {
            value: refused,
            record,
        }
    }

    /// The backend answered. Nothing may return to the caller until gate 8
    /// has released it through [`AnsweredIntent::record`].
    pub fn answered(self) -> AnsweredIntent {
        let Self {
            dispatched,
            operation,
            written,
            recorder,
        } = self;
        AnsweredIntent {
            answered: dispatched.answered(),
            operation,
            written,
            recorder,
        }
    }
}

/// What the backend said it did with a call it answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendOutcome {
    /// The backend confirmed the action.
    Committed,
    /// The backend refused and nothing changed.
    Rejected,
}

impl From<BackendOutcome> for Outcome {
    fn from(value: BackendOutcome) -> Self {
        match value {
            BackendOutcome::Committed => Self::Committed,
            BackendOutcome::Rejected => Self::Rejected,
        }
    }
}

/// The backend's answer, as the adapter read it from the response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendResult {
    /// Whether the backend committed or rejected the action.
    pub outcome: BackendOutcome,
    /// The backend's own reference for the effect, where it returned one.
    pub reference: Option<BackendReference>,
}

/// A recorded call whose backend answered and whose response gate 8 has not
/// yet released.
#[must_use = "a response must be released or withheld by gate 8"]
pub struct AnsweredIntent {
    answered: Answered,
    operation: OperationId,
    written: Option<Written>,
    recorder: DispatchRecorder,
}

impl fmt::Debug for AnsweredIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnsweredIntent")
            .field("operation", &self.operation)
            .field("intent", &self.written.as_ref().map(|w| w.durable.digest()))
            .finish_non_exhaustive()
    }
}

impl AnsweredIntent {
    /// The tag to send with the request to inspect the response.
    #[must_use]
    pub const fn tag(&self) -> CallTag {
        self.answered.tag()
    }

    /// The operation the call is recorded under.
    #[must_use]
    pub fn operation(&self) -> &OperationId {
        &self.operation
    }

    /// Applies the Engine's reply on the response, then records the outcome
    /// before the result is handed back.
    ///
    /// The recorded outcome is what the backend said it did. The response is
    /// recorded as withheld whenever gate 8 did not deliver it, so a
    /// committed action whose response was withheld is recorded as both.
    pub async fn record<R>(
        self,
        backend: BackendResult,
        reply: Port<ResponseReply<R>>,
    ) -> Closed<Completion<R>> {
        let Self {
            answered,
            operation,
            written,
            recorder,
        } = self;
        let completion = answered.record(reply);
        let withheld = matches!(completion, Completion::Withhold(_));
        let record = recorder
            .close(
                &operation,
                written,
                backend.outcome.into(),
                backend.reference,
                withheld,
            )
            .await;
        Closed {
            value: completion,
            record,
        }
    }
}

// ---- A call recorded by the digest of its payload ------------------------------

/// A call as an adapter names it when the payload stays with the adapter.
///
/// [`DispatchRecorder::dispatch`] reads the operation, the target and the
/// payload from the [`Forward`] it consumes, so its intent cannot describe
/// another call. Here the recorder is told all three, and it cannot check
/// them. They are trusted for one thing: that the adapter took each from the
/// forward it is about to release, the digest by
/// [`Forward::payload_digest`]. `tatarus_envoy::process_ext_proc_request`
/// does so and gives its intent port nothing else to build this from.
#[derive(Debug, Clone, Copy)]
pub struct CallByDigest<'a> {
    /// The operation the Engine opened for the call.
    pub operation: &'a OperationId,
    /// The target the Engine resolved. It decides whether the call is
    /// recorded and whether its intent is marked high-impact.
    pub target: &'a Target,
    /// The SHA-256 digest of the exact bytes that will be sent.
    pub request_digest: &'a Sha256Digest,
}

/// The durable intent of a call recorded by [`DispatchRecorder::record_by_digest`],
/// or the fact that the policy required none.
///
/// It must be ended by exactly one of [`IntentByDigest::not_sent`],
/// [`IntentByDigest::no_answer`] and [`IntentByDigest::answered`]. Dropped
/// without being ended, the intent stays without an outcome and
/// reconciliation reports it after the call's deadline. Unlike
/// [`OpenIntent`] it does not hold the pep's [`Dispatched`]: the adapter that
/// kept the payload also keeps that, and ends it itself.
#[must_use = "a recorded call must be ended by not_sent, no_answer or answered"]
pub struct IntentByDigest {
    operation: OperationId,
    written: Option<Written>,
    recorder: DispatchRecorder,
}

impl fmt::Debug for IntentByDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntentByDigest")
            .field("operation", &self.operation)
            .field("intent", &self.written.as_ref().map(|w| w.durable.digest()))
            .field("node", self.recorder.node())
            .finish()
    }
}

impl IntentByDigest {
    /// The operation the call is recorded under.
    #[must_use]
    pub fn operation(&self) -> &OperationId {
        &self.operation
    }

    /// The quorum acknowledgement of the intent, or `None` when the policy
    /// did not require one.
    #[must_use]
    pub fn intent(&self) -> Option<&Durable> {
        self.written.as_ref().map(|w| &w.durable)
    }

    /// Nothing left the enforcement point: the outcome is `not_sent`.
    pub async fn not_sent(self) -> OutcomeRecord {
        self.close(Outcome::NotSent, None, false).await
    }

    /// The call was sent, in whole or in part, and no answer came: the
    /// outcome is `unknown`.
    pub async fn no_answer(self) -> OutcomeRecord {
        self.close(Outcome::Unknown, None, false).await
    }

    /// The backend answered. `response_withheld` is whether gate 8 kept the
    /// response from the caller, so a committed action whose response was
    /// withheld is recorded as both.
    pub async fn answered(self, backend: BackendResult, response_withheld: bool) -> OutcomeRecord {
        self.close(backend.outcome.into(), backend.reference, response_withheld)
            .await
    }

    async fn close(
        self,
        outcome: Outcome,
        backend_reference: Option<BackendReference>,
        response_withheld: bool,
    ) -> OutcomeRecord {
        self.recorder
            .close(
                &self.operation,
                self.written,
                outcome,
                backend_reference,
                response_withheld,
            )
            .await
    }
}

/// A call recorded by digest whose intent could not be made durable. The
/// caller must not send it.
#[derive(Debug)]
#[must_use = "the call must be refused, and a signed close retried"]
pub struct IntentRefused {
    operation: OperationId,
    reason: Reason,
    close: Option<Box<PendingOutcome>>,
}

impl IntentRefused {
    /// The operation the Engine opened for the call.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.operation
    }

    /// Why: `policy_error`, `record_unavailable` or `evaluation_key_custody`.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        self.reason
    }

    /// A signed `not_sent` outcome for an intent that may be on a minority
    /// of replicas, to send with [`DispatchRecorder::retry`] once the WAL is
    /// back. `None` when no intent was signed, or this was already taken.
    pub fn take_close(&mut self) -> Option<PendingOutcome> {
        self.close.take().map(|close| *close)
    }
}

// ---- Results ----------------------------------------------------------------

/// The pep's result for a call that ended, with what became of its outcome
/// record.
#[derive(Debug)]
#[must_use = "the result must be returned to the caller and an unrecorded outcome retried"]
pub struct Closed<T> {
    value: T,
    record: OutcomeRecord,
}

impl<T> Closed<T> {
    /// What became of the outcome record.
    #[must_use]
    pub const fn record(&self) -> &OutcomeRecord {
        &self.record
    }

    /// The pep's result and the outcome record.
    pub fn into_parts(self) -> (T, OutcomeRecord) {
        (self.value, self.record)
    }
}

/// What became of a call's outcome record.
#[derive(Debug)]
pub enum OutcomeRecord {
    /// The call had no intent, so it has no outcome to record.
    NotRequired,
    /// A quorum acknowledged the outcome.
    Durable(Durable),
    /// The outcome is not durable. Its intent stays open until it is: retry
    /// with [`DispatchRecorder::retry`], or leave it to reconciliation.
    Unrecorded(PendingOutcome),
}

/// Why an outcome is not durable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnrecordedCause {
    /// It was signed and has not been sent: the intent it closes never
    /// reached a quorum.
    NotSent,
    /// The node key would not sign it.
    Signing(SignerError),
    /// It was signed and no quorum acknowledged it.
    NoQuorum(WalError),
}

/// An outcome that is not durable yet.
#[derive(Debug)]
pub struct PendingOutcome {
    operation: OperationId,
    node: tatarus_core::SpiffeId,
    outcome: Outcome,
    record: Option<WalRecord>,
    cause: UnrecordedCause,
}

impl PendingOutcome {
    /// The operation whose intent it closes.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.operation
    }

    /// The outcome it records.
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Why it is not durable.
    #[must_use]
    pub const fn cause(&self) -> &UnrecordedCause {
        &self.cause
    }

    /// Whether [`DispatchRecorder::retry`] can send it: it was signed.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        self.record.is_some()
    }
}

/// Why a retried outcome is still not durable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RetryError {
    /// The outcome was never signed, so there is nothing to send.
    #[error("the outcome was never signed")]
    NotSigned,
    /// The outcome was signed by another node than this recorder's.
    #[error("the outcome was signed by another node")]
    OtherNode,
    /// No quorum acknowledged it.
    #[error(transparent)]
    NoQuorum(WalError),
}

/// A call refused because its intent could not be made durable. Nothing was
/// sent.
///
/// [`RecordRefused::refusal`] is what the caller is told. The pep's own
/// refusal for the call, which closes the operation as not sent and releases
/// the reservation, stays inside: its debt is taken through
/// [`RecordRefused::take_debt`], and dropping this value with the debt
/// untaken tells the call's sink as the pep's refusal would.
#[derive(Debug)]
#[must_use = "a refusal must be sent to the caller, and its debt taken"]
pub struct RecordRefused {
    refusal: Refusal,
    inner: Box<Refused>,
    close: Option<Box<PendingOutcome>>,
}

impl RecordRefused {
    fn new(dispatched: Dispatched, reason: Reason, close: Option<PendingOutcome>) -> Self {
        let inner = dispatched.not_sent();
        let mut refusal = Refusal::new(reason, Stage::Dispatch);
        if let Some(trace) = inner.refusal().trace_id.clone() {
            refusal = refusal.with_trace(trace);
        }
        Self {
            refusal,
            inner: Box::new(inner),
            close: close.map(Box::new),
        }
    }

    /// What the caller is told.
    #[must_use]
    pub const fn refusal(&self) -> &Refusal {
        &self.refusal
    }

    /// What became of the budget reserved at gate 3: it is released.
    #[must_use]
    pub const fn budget(&self) -> Budget {
        self.inner.budget()
    }

    /// How the call ended for the Engine: not sent.
    #[must_use]
    pub const fn outcome(&self) -> Option<Outcome> {
        self.inner.outcome()
    }

    /// The operation the Engine opened for the call.
    #[must_use]
    pub const fn operation(&self) -> Option<&OperationId> {
        self.inner.operation()
    }

    /// Takes on what the call still owes. See [`Refused::take_debt`].
    #[must_use = "the debt is handed over once: deal with it"]
    pub fn take_debt(&mut self) -> Option<Orphan> {
        self.inner.take_debt()
    }

    /// A signed `not_sent` outcome for an intent that may be on a minority
    /// of replicas, to send with [`DispatchRecorder::retry`] once the WAL is
    /// back. `None` when no intent was signed, or this was already taken.
    pub fn take_close(&mut self) -> Option<PendingOutcome> {
        self.close.take().map(|close| *close)
    }
}
