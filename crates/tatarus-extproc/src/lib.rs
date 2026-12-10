//! The assembly of the Release 1a path: the Envoy external-processing
//! request path joined to the signed Receipt WAL.
//!
//! [ADR 0027](https://github.com/aisecnomad/Nexus-TatarusGate/blob/main/docs/adr/0027-release-1a-is-one-qualified-path.md)
//! fixes Release 1a as one path on stock Envoy. [`tatarus_envoy`] holds that
//! path's decisions as synchronous state machines over ports, and until this
//! crate only test doubles answered those ports. This crate is where real
//! services are put behind them. It decides nothing: every refusal on the
//! path is still made by [`tatarus_pep`] and [`tatarus_envoy`].
//!
//! # What is here
//!
//! - [`WalIntentPort`] answers [`tatarus_envoy::DispatchIntentPort`] with
//!   [`tatarus_dispatch_record::DispatchRecorder`]: the dispatch intent is
//!   signed by the node's audit key and acknowledged by a WAL quorum before
//!   the token exchange is asked for a credential.
//! - [`FactsSlot`] carries the Engine's facts for the operation from the
//!   call's Engine port to its intent port.
//! - [`process_request`] runs `tatarus_envoy::process_ext_proc_request` with
//!   that port and ties the recorded intent to what the request path decided.
//!
//! # What the types guarantee
//!
//! - **A forward leaves with its intent.** [`process_request`] returns
//!   [`RequestOutcome::Forward`] only with the [`IntentByDigest`] the WAL
//!   quorum acknowledged for that operation. There is no way to obtain the
//!   forward from it without the intent. This holds under every recorder
//!   policy: a call that the recorder's policy would leave unrecorded is
//!   refused, not forwarded without a record.
//! - **A call that is stopped after its intent was written is closed.** When
//!   the token exchange fails, or anything else stops the call once the
//!   intent is durable, the intent gets a signed `not_sent` outcome before
//!   [`process_request`] returns, so the log does not claim an unknown
//!   outcome for a call that never left.
//! - **The intent names the bytes that are sent.** The digest is the one
//!   `process_ext_proc_request` takes from the forward itself
//!   ([`tatarus_pep::Forward::payload_digest`]). The port adds nothing to it
//!   and computes nothing in its place.
//! - **The record names the caller the adapter authenticated and the
//!   destination the call is forwarded to.** The Engine's facts are refused
//!   when their tree, subject or actor differ from the verified token and
//!   the mutual-TLS peer, or when their target is not the audience the
//!   Registry gives the route, which is where the credential and the request
//!   go. The backend name and the tool in the record are the Engine's word:
//!   the request path has nothing to check them against.
//!
//! # What this crate does not do yet
//!
//! It opens no socket: the gRPC server for `ext_authz` and `ext_proc`, the
//! Token Service client behind [`tatarus_envoy::TokenExchangePort`], the
//! Engine behind [`tatarus_pep::Ports`], the response half that writes the
//! outcome after gate 8, the connector and the shipped floor are the
//! increments that follow. Until they exist no release-contract claim is
//! shown on a deployed path, and the contract says so.
//!
//! Three limits of this increment are worth knowing:
//!
//! - A refusal for evaluation key custody reaches the caller as
//!   `503 record_unavailable`, because the Envoy intent port can say only
//!   "unavailable", "deadline" or "malformed". The call is refused either
//!   way. [`Stopped::intent_failure`] keeps the true reason.
//! - The port needs a verified delegation token and a workload caller. A
//!   call from an edge user with no token is refused at the intent.
//! - The request path blocks its thread for the WAL append, for at most the
//!   port's wait.

mod intent;

use tatarus_envoy::{
    EnvoyForward, EnvoyImmediateResponse, ExchangeBinding, ExtProcRequestOutcome,
    InboundHeaderNames, RouteAudiencePort, StreamSettings, TokenExchangePort,
    process_ext_proc_request,
};
use tatarus_pep::{Admitted, Call, Ports};

pub use intent::{FactsSlot, IntentFailure, SlotOccupied, WalIntentPort};
pub use tatarus_dispatch_record::{IntentByDigest, OutcomeRecord};

/// A call every gate passed, with the durable intent that must be closed
/// once the call has been sent.
///
/// It has no public constructor: [`process_request`] builds it, and only
/// with an intent a WAL quorum acknowledged.
///
/// ```compile_fail,E0451
/// fn forge(
///     forward: tatarus_envoy::EnvoyForward<Vec<u8>>,
///     intent: tatarus_extproc::IntentByDigest,
/// ) -> tatarus_extproc::RecordedForward<Vec<u8>> {
///     tatarus_extproc::RecordedForward { forward, intent }
/// }
/// ```
#[derive(Debug)]
#[must_use = "the call must be sent and its intent closed"]
pub struct RecordedForward<P> {
    forward: EnvoyForward<P>,
    intent: IntentByDigest,
}

impl<P> RecordedForward<P> {
    /// The forward to release with [`EnvoyForward::dispatch`], and the
    /// intent to end by `not_sent`, `no_answer` or `answered` afterwards.
    pub fn into_parts(self) -> (EnvoyForward<P>, IntentByDigest) {
        (self.forward, self.intent)
    }

    /// The forward, to read its operation and target.
    #[must_use]
    pub const fn forward(&self) -> &EnvoyForward<P> {
        &self.forward
    }

    /// The durable intent.
    #[must_use]
    pub const fn intent(&self) -> &IntentByDigest {
        &self.intent
    }
}

/// A call that is not forwarded.
#[derive(Debug)]
#[must_use = "the response must be returned to Envoy and the debt of the refusal settled"]
pub struct Stopped<P> {
    outcome: ExtProcRequestOutcome<P>,
    intent_failure: Option<IntentFailure>,
    closed: Option<OutcomeRecord>,
}

impl<P> Stopped<P> {
    /// What the request path decided. It is never
    /// [`ExtProcRequestOutcome::Forward`].
    ///
    /// This drops the intent failure and the close. Where either holds a
    /// signed record to retry, take it first: [`Stopped::take_closed`], and
    /// `take_close` on the refusal inside [`Stopped::intent_failure`].
    pub fn into_outcome(self) -> ExtProcRequestOutcome<P> {
        self.outcome
    }

    /// What the request path decided.
    #[must_use]
    pub const fn outcome(&self) -> &ExtProcRequestOutcome<P> {
        &self.outcome
    }

    /// Why the intent was not recorded, when that is what stopped the call.
    /// It holds the reason the caller could not be told and, where an intent
    /// may be on a minority of replicas, the signed close to retry.
    pub fn intent_failure(&mut self) -> Option<&mut IntentFailure> {
        self.intent_failure.as_mut()
    }

    /// What became of the `not_sent` outcome, when the call was stopped
    /// after its intent was durable. `None` when no intent was written, or
    /// when the close was still in flight at the end of the port's wait.
    #[must_use]
    pub const fn closed(&self) -> Option<&OutcomeRecord> {
        self.closed.as_ref()
    }

    /// Takes what [`Stopped::closed`] shows, leaving `None`.
    ///
    /// An outcome that no quorum acknowledged is
    /// [`OutcomeRecord::Unrecorded`], and the signed record inside it is the
    /// only copy. Take it before [`Stopped::into_outcome`], which drops what
    /// is left, so that it can be retried with
    /// [`DispatchRecorder::retry`](tatarus_dispatch_record::DispatchRecorder::retry)
    /// while the refusal is returned to Envoy.
    pub const fn take_closed(&mut self) -> Option<OutcomeRecord> {
        self.closed.take()
    }
}

/// What became of an `ext_proc` request.
#[derive(Debug)]
pub enum RequestOutcome<P> {
    /// Every gate passed and the intent is durable.
    Forward(Box<RecordedForward<P>>),
    /// The call is not forwarded.
    Stopped(Box<Stopped<P>>),
}

/// Runs the Envoy `ext_proc` request path for one call with the dispatch
/// intent written to the Receipt WAL.
///
/// It is `tatarus_envoy::process_ext_proc_request` with `intent` as its
/// dispatch-intent port, followed by the two things the port alone cannot
/// do: hand the durable intent out with the forward it belongs to, and close
/// it as `not_sent` when the request path stops the call after writing it.
///
/// Call it on a thread that may block (see [`WalIntentPort`]).
#[allow(clippy::too_many_arguments)]
pub fn process_request<P, D, T>(
    call: &Call<'_>,
    admitted: Admitted<'_>,
    inbound_header_names: &InboundHeaderNames,
    stream_settings: &StreamSettings,
    binding: &ExchangeBinding,
    ports: &mut D,
    mut intent: WalIntentPort,
    token_exchange: &mut T,
) -> RequestOutcome<P>
where
    P: AsRef<[u8]>,
    D: Ports<P> + RouteAudiencePort,
    T: TokenExchangePort,
{
    let outcome = process_ext_proc_request(
        call,
        admitted,
        inbound_header_names,
        stream_settings,
        binding,
        ports,
        &mut intent,
        token_exchange,
    );
    let open = intent.take_open();
    match (outcome, open) {
        (ExtProcRequestOutcome::Forward(forward), Some(open))
            if forward.operation() == open.operation() =>
        {
            RequestOutcome::Forward(Box::new(RecordedForward {
                forward,
                intent: open,
            }))
        }
        // The request path forwards only after the port recorded the intent
        // of the same operation, so this arm is not reached through
        // `process_ext_proc_request` as it is written. It is here so that a
        // change there fails closed: nothing is forwarded without its intent.
        (ExtProcRequestOutcome::Forward(forward), open) => {
            let closed = open.and_then(|open| intent.close_not_sent(open));
            let (_unsent, dispatched) = forward.dispatch();
            let refused = dispatched.not_sent();
            RequestOutcome::Stopped(Box::new(Stopped {
                outcome: ExtProcRequestOutcome::Deny {
                    response: EnvoyImmediateResponse::from_pep_refused(&refused),
                    refused,
                },
                intent_failure: intent.take_failure(),
                closed,
            }))
        }
        (outcome, open) => {
            let closed = open.and_then(|open| intent.close_not_sent(open));
            RequestOutcome::Stopped(Box::new(Stopped {
                outcome,
                intent_failure: intent.take_failure(),
                closed,
            }))
        }
    }
}
