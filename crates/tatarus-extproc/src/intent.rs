//! The Envoy adapter's dispatch-intent port over the signed Receipt WAL.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tatarus_core::{
    BackendName, OperationId, Reason, ResourceUri, Sha256Digest, SpiffeId, Subject, ToolName, Txn,
    UnixMillis,
};
use tatarus_dispatch_record::{
    CallByDigest, DispatchRecorder, IntentByDigest, IntentFacts, IntentRefused, OutcomeRecord,
};
use tatarus_envoy::{DispatchIntentPort, DispatchIntentRequest};
use tatarus_pep::{Caller, Port, PortFailure, Target};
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
    state: Arc<Mutex<SlotState>>,
}

#[derive(Default)]
enum SlotState {
    #[default]
    Empty,
    Prepared(Box<Prepared>),
    Recording,
    Ready(OperationId, Box<ExchangeFacts>),
    Spent,
}

struct Prepared {
    operation: OperationId,
    facts: IntentFacts,
    exchange: Option<Box<ExchangeFacts>>,
}

/// Private copy of the fields the exchange port must independently check.
/// One mutex installs both views of the same decision atomically.
pub(crate) struct ExchangeFacts {
    pub(crate) backend: BackendName,
    pub(crate) tool: ToolName,
    pub(crate) target: ResourceUri,
    pub(crate) actor: SpiffeId,
    pub(crate) txn: Txn,
    pub(crate) subject: Subject,
    pub(crate) resolved: Target,
    pub(crate) digest: Sha256Digest,
    pub(crate) registry_version: u64,
    pub(crate) policy_version: Option<Sha256Digest>,
    pub(crate) intent_digest: Option<Sha256Digest>,
    pub(crate) approval_h: Option<Sha256Digest>,
    pub(crate) call_deadline: UnixMillis,
    pub(crate) body: Vec<u8>,
    pub(crate) proof: Option<String>,
}

/// The acknowledged intent of one call, as an egress credential broker may
/// check a release against it (`ARCH-176`, `VH1`).
///
/// A value exists only once the Engine allowed the operation, Gate 5 bound
/// the decision to the exact bytes, and a WAL quorum acknowledged the signed
/// intent: [`FactsSlot::take_acknowledged_for`] gives it out once, for the
/// operation it was recorded for, and the slot is spent afterwards. It
/// carries no credential, no body and no signed proof: those belong to the
/// Token Service exchange alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcknowledgedIntent {
    /// The operation the intent was recorded for.
    pub operation: OperationId,
    /// The Registry entry of the target.
    pub backend: BackendName,
    /// The tool called.
    pub tool: ToolName,
    /// The destination the credential is minted for and the request is sent to.
    pub target: ResourceUri,
    /// The workload Gate 1 authenticated.
    pub actor: SpiffeId,
    /// The delegation tree the call belongs to.
    pub txn: Txn,
    /// The user the tree acts for.
    pub subject: Subject,
    /// The target the Engine resolved and allowed.
    pub resolved: Target,
    /// The digest of the exact bytes the Engine allowed.
    pub request_digest: Sha256Digest,
    /// The Registry version the decision used.
    pub registry_version: u64,
    /// The digest of the policy bundle versions the decision used.
    pub policy_version: Option<Sha256Digest>,
    /// The digest of the signed intent the quorum acknowledged.
    pub intent_digest: Sha256Digest,
    /// The digest H of the approved request, when the call was approved.
    pub approval_h: Option<Sha256Digest>,
    /// When the call must have ended; the sealed dispatch deadline.
    pub call_deadline: UnixMillis,
}

impl fmt::Debug for FactsSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let operation = match &*state {
            SlotState::Prepared(call) => Some(&call.operation),
            SlotState::Ready(operation, _) => Some(operation),
            SlotState::Empty | SlotState::Recording | SlotState::Spent => None,
        };
        f.debug_struct("FactsSlot")
            .field("operation", &operation)
            .finish()
    }
}

impl FactsSlot {
    /// An empty slot for one call.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Leaves facts for a recorder only. Without an approved body this
    /// cannot authorise an exchange.
    ///
    /// # Errors
    /// A second deposit empties both views and returns [`SlotOccupied`].
    pub fn put(&self, operation: OperationId, facts: IntentFacts) -> Result<(), SlotOccupied> {
        self.install(operation, facts, None)
    }

    /// Binds the Engine's decision to the resolved target and the exact
    /// canonical bytes used for evaluation. Neither consumer can replace
    /// those bytes by supplying the same operation ID with a new digest.
    ///
    /// # Errors
    /// A second deposit empties both views and returns [`SlotOccupied`].
    pub fn put_bound(
        &self,
        operation: OperationId,
        facts: IntentFacts,
        resolved: &Target,
        body: &[u8],
    ) -> Result<(), SlotOccupied> {
        self.bind(operation, facts, resolved, body, None)
    }

    /// Like the read binding, with the actor's compact signed proof for
    /// the exact approved write. Only the Token Service accepts that proof.
    ///
    /// # Errors
    /// Returns an error for a reused slot.
    pub fn put_approved(
        &self,
        operation: OperationId,
        facts: IntentFacts,
        resolved: &Target,
        body: &[u8],
        proof: String,
    ) -> Result<(), SlotOccupied> {
        self.bind(operation, facts, resolved, body, Some(proof))
    }

    fn bind(
        &self,
        operation: OperationId,
        facts: IntentFacts,
        resolved: &Target,
        body: &[u8],
        proof: Option<String>,
    ) -> Result<(), SlotOccupied> {
        let exchange = ExchangeFacts {
            // A read needs only its digest. An approved call also needs the
            // exact request for H and the actor's request-bound proof.
            body: if proof.is_some() {
                body.to_vec()
            } else {
                Vec::new()
            },
            proof,
            backend: facts.backend.clone(),
            tool: facts.tool.clone(),
            target: facts.target.clone(),
            actor: facts.actor.clone(),
            txn: facts.txn.clone(),
            subject: facts.sub.clone(),
            resolved: resolved.clone(),
            digest: tatarus_crypto::sha256(body),
            registry_version: facts.registry_version,
            policy_version: facts.policy_bundle_versions.digest(),
            intent_digest: None,
            approval_h: facts.approval_h,
            call_deadline: facts.call_deadline,
        };
        self.install(operation, facts, Some(exchange))
    }

    fn install(
        &self,
        operation: OperationId,
        facts: IntentFacts,
        exchange: Option<ExchangeFacts>,
    ) -> Result<(), SlotOccupied> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match *state {
            SlotState::Empty => {
                *state = SlotState::Prepared(Box::new(Prepared {
                    operation,
                    facts,
                    exchange: exchange.map(Box::new),
                }));
                Ok(())
            }
            SlotState::Prepared(_) => {
                *state = SlotState::Empty;
                Err(SlotOccupied)
            }
            SlotState::Recording | SlotState::Ready(..) | SlotState::Spent => {
                *state = SlotState::Spent;
                Err(SlotOccupied)
            }
        }
    }

    pub(crate) fn take_exchange_for(&self, operation: &OperationId) -> Option<Box<ExchangeFacts>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let SlotState::Ready(held_for, facts) = std::mem::replace(&mut *state, SlotState::Spent)
        else {
            return None;
        };
        (held_for == *operation).then_some(facts)
    }

    /// The acknowledged intent of `operation`, once.
    ///
    /// `Some` only while the slot is ready: the Engine allowed `operation`,
    /// Gate 5 bound the decision to the bytes, and a WAL quorum acknowledged
    /// the signed intent. Any other state, another operation, or a second
    /// call answers `None`, and the slot is spent either way, so an exchange
    /// and a brokered release can never both draw on one intent.
    #[must_use]
    pub fn take_acknowledged_for(&self, operation: &OperationId) -> Option<AcknowledgedIntent> {
        let facts = self.take_exchange_for(operation)?;
        // `Ready` is only entered through `acknowledged` with the digest set;
        // a facts view without one is not an acknowledged intent.
        let intent_digest = facts.intent_digest?;
        Some(AcknowledgedIntent {
            operation: operation.clone(),
            backend: facts.backend,
            tool: facts.tool,
            target: facts.target,
            actor: facts.actor,
            txn: facts.txn,
            subject: facts.subject,
            resolved: facts.resolved,
            request_digest: facts.digest,
            registry_version: facts.registry_version,
            policy_version: facts.policy_version,
            intent_digest,
            approval_h: facts.approval_h,
            call_deadline: facts.call_deadline,
        })
    }

    // Take both views off the slot while the WAL is in flight. Only the
    // successful quorum branch below can put back an exchange capability.
    fn take_for(
        &self,
        request: &DispatchIntentRequest<'_>,
    ) -> Result<Box<Prepared>, IntentFailure> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let SlotState::Prepared(call) = std::mem::replace(&mut *state, SlotState::Spent) else {
            return Err(IntentFailure::NoFacts);
        };
        if call.operation != *request.operation {
            return Err(IntentFailure::NoFacts);
        }
        if let Some(binding) = &call.exchange
            && (binding.digest != *request.request_digest || binding.resolved != *request.target)
        {
            return Err(IntentFailure::FactsMismatch);
        }
        *state = SlotState::Recording;
        Ok(call)
    }

    /// Spend and drop the prepared facts of `operation` when a post-deposit
    /// failure aborts the call before the intent port records it.
    pub fn discard(&self, operation: &OperationId) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(&*state, SlotState::Prepared(prepared) if prepared.operation == *operation) {
            *state = SlotState::Spent;
        }
    }

    fn acknowledged(&self, operation: OperationId, exchange: Option<Box<ExchangeFacts>>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*state, SlotState::Recording) {
            *state = match exchange {
                Some(binding) => SlotState::Ready(operation, binding),
                None => SlotState::Spent,
            };
        }
    }
}

/// A duplicate deposit or a deposit after recording. Neither can mint.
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
    /// the adapter authenticated, or the destination, target or payload
    /// differs from the approved call.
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
        let Prepared {
            operation,
            facts,
            exchange,
        } = *self
            .facts
            .take_for(request)
            .map_err(|failure| self.refuse(failure))?;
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
            || facts.policy_bundle_versions.digest() != Some(request.policy_version)
            || facts.registry_version != request.registry_version
            || request.target.audience.as_ref() != Some(request.audience)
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
            Ok(open) => {
                let Some(durable) = open.intent() else {
                    return Err(self.refuse(IntentFailure::NotRecorded));
                };
                let mut exchange = exchange;
                if let Some(binding) = &mut exchange {
                    binding.intent_digest = Some(durable.digest());
                }
                self.open = Some(open);
                self.facts.acknowledged(operation, exchange);
                Ok(())
            }
            Err(failure) => Err(self.refuse(failure)),
        }
    }
}

#[cfg(test)]
mod tests {
    use tatarus_core::{ActionClasses, Effect};
    use tatarus_pep::TargetKind;

    use super::*;

    fn operation(n: u8) -> OperationId {
        OperationId::parse(&format!("op-00000000-0000-4000-8000-0000000000{n:02}")).unwrap()
    }

    fn facts(intent_digest: Option<Sha256Digest>) -> Box<ExchangeFacts> {
        let target = ResourceUri::parse("https://billing.acme.internal/mcp").unwrap();
        Box::new(ExchangeFacts {
            backend: BackendName::parse("billing").unwrap(),
            tool: ToolName::parse("get_record").unwrap(),
            target: target.clone(),
            actor: SpiffeId::parse("spiffe://acme.internal/ns/agents/sa/billing-agent").unwrap(),
            txn: Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap(),
            subject: Subject::parse("usr_0123456789abcdef").unwrap(),
            resolved: Target {
                audience: Some(target),
                kind: TargetKind::Tool,
                classes: ActionClasses::from_recorded(Some(&[])),
                effect: Effect::ReadOnly,
            },
            digest: Sha256Digest::from_bytes([7; 32]),
            registry_version: 3,
            policy_version: Some(Sha256Digest::from_bytes([8; 32])),
            intent_digest,
            approval_h: None,
            call_deadline: UnixMillis::from_secs(1_800_000_060),
            body: Vec::new(),
            proof: None,
        })
    }

    fn slot_in(state: SlotState) -> FactsSlot {
        let slot = FactsSlot::new();
        *slot.state.lock().unwrap() = state;
        slot
    }

    #[test]
    fn an_acknowledged_intent_is_given_out_once_for_its_own_operation() {
        let digest = Sha256Digest::from_bytes([9; 32]);
        let slot = slot_in(SlotState::Ready(operation(1), facts(Some(digest))));
        let intent = slot
            .take_acknowledged_for(&operation(1))
            .expect("a ready slot answers for its operation");
        assert_eq!(intent.operation, operation(1));
        assert_eq!(intent.intent_digest, digest);
        assert_eq!(intent.request_digest, Sha256Digest::from_bytes([7; 32]));
        assert_eq!(intent.call_deadline, UnixMillis::from_secs(1_800_000_060));
        assert_eq!(intent.backend, BackendName::parse("billing").unwrap());
        // The slot is spent: neither view can draw on the intent again.
        assert!(slot.take_acknowledged_for(&operation(1)).is_none());
        assert!(slot.take_exchange_for(&operation(1)).is_none());
    }

    #[test]
    fn another_operation_gets_nothing_and_spends_the_slot() {
        let slot = slot_in(SlotState::Ready(
            operation(1),
            facts(Some(Sha256Digest::from_bytes([9; 32]))),
        ));
        assert!(slot.take_acknowledged_for(&operation(2)).is_none());
        assert!(
            slot.take_acknowledged_for(&operation(1)).is_none(),
            "a wrong draw spends the slot for the right one too"
        );
    }

    #[test]
    fn a_slot_that_is_not_ready_answers_nothing() {
        for state in [SlotState::Empty, SlotState::Recording, SlotState::Spent] {
            let slot = slot_in(state);
            assert!(slot.take_acknowledged_for(&operation(1)).is_none());
        }
    }

    #[test]
    fn a_ready_view_without_an_acknowledged_digest_is_not_an_intent() {
        let slot = slot_in(SlotState::Ready(operation(1), facts(None)));
        assert!(slot.take_acknowledged_for(&operation(1)).is_none());
    }

    #[test]
    fn discard_spends_only_the_matching_prepared_operation() {
        let intent_facts = IntentFacts {
            txn: Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap(),
            sub: Subject::parse("usr_0123456789abcdef").unwrap(),
            actor: SpiffeId::parse("spiffe://prod.example/ns/fin/agent/a").unwrap(),
            backend: BackendName::parse("billing").unwrap(),
            tool: ToolName::parse("get_invoice").unwrap(),
            tool_pin: Sha256Digest::from_bytes([1; 32]),
            target: ResourceUri::parse("https://billing.acme.internal/mcp").unwrap(),
            idempotency_key_digest: None,
            registry_version: 1,
            policy_bundle_versions: tatarus_wal::statement::BundleVersions::new(
                std::collections::BTreeMap::from([(
                    tatarus_core::Namespace::parse("platform").unwrap(),
                    1,
                )]),
            )
            .unwrap(),
            revocation_seq: 0,
            call_deadline: UnixMillis::from_secs(1_800_000_060),
            approval_h: None,
            task_grant: None,
        };
        let slot = slot_in(SlotState::Prepared(Box::new(Prepared {
            operation: operation(1),
            facts: intent_facts,
            exchange: Some(facts(None)),
        })));
        slot.discard(&operation(2));
        assert!(matches!(
            *slot.state.lock().unwrap(),
            SlotState::Prepared(_)
        ));
        slot.discard(&operation(1));
        assert!(matches!(*slot.state.lock().unwrap(), SlotState::Spent));
        assert!(slot.take_acknowledged_for(&operation(1)).is_none());
        assert!(slot.take_exchange_for(&operation(1)).is_none());
    }
}
