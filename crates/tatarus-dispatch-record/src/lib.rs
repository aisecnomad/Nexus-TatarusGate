//! No record, no action, at the dispatch boundary.
//!
//! The specification requires that, for a high-impact call, a record of what
//! the gateway is about to do is durable before the call leaves it, and that
//! how the call ended is recorded afterwards (Roadmap, Phase 1: "the Receipt
//! WAL, which records a dispatch intent before a high-impact action is
//! dispatched and its outcome afterwards"). [`tatarus_pep`] decides *whether*
//! a call may be forwarded and hands the payload over only through
//! [`Forward::dispatch`](tatarus_pep::Forward::dispatch). [`tatarus_wal`]
//! signs statements and makes them durable on a quorum of replicas. This crate
//! joins the two so that an adapter cannot obtain the payload of a recorded
//! call before its intent is durable.
//!
//! # The path of a recorded call
//!
//! 1. [`DispatchRecorder::dispatch`] takes the [`Forward`](tatarus_pep::Forward)
//!    and the Engine's [`IntentFacts`]. It builds the
//!    [`DispatchIntent`](tatarus_wal::statement::DispatchIntent) from the
//!    forward itself (operation ID, high-impact flag) and from the digest of
//!    the exact payload that will be sent, signs it with the node's audit key
//!    and appends it to the WAL quorum.
//! 2. Only when a quorum acknowledged the intent does it return a
//!    [`Recorded`], which is the one way to reach the payload. If the intent
//!    cannot be signed, cannot be made durable inside the WAL deadline, or the
//!    facts are unusable, it returns a [`RecordRefused`]: the caller is told
//!    `503 record_unavailable` (or `evaluation_key_custody` when a high-impact
//!    intent would be signed by an evaluation key), the reservation is
//!    released and the operation is closed as not sent. The payload is dropped
//!    without being returned.
//! 3. After the send the adapter ends the call through [`OpenIntent`]:
//!    [`OpenIntent::not_sent`], [`OpenIntent::no_answer`] or
//!    [`OpenIntent::answered`] followed by [`AnsweredIntent::record`]. Each
//!    signs and appends the matching
//!    [`DispatchOutcome`](tatarus_wal::statement::DispatchOutcome) before it
//!    hands back the pep's result, and reports what became of that record in
//!    an [`OutcomeRecord`].
//!
//! # What the types guarantee
//!
//! - **Intent before payload.** [`Recorded`] has no public constructor; the
//!   only code that builds one runs after [`tatarus_wal::WalClient::append`]
//!   returned a quorum acknowledgement for the signed intent.
//! - **A WAL outage is never a forward.** Every failure on the way to a
//!   durable intent ends in [`RecordRefused`]. There is no branch that hands
//!   the payload back without an intent when the policy requires one.
//! - **The intent describes the call that is sent.** The operation ID and the
//!   verified request digest come from the [`Forward`](tatarus_pep::Forward).
//!   The destination and the Registry and policy versions must match the
//!   [`AuthorizedDispatch`](tatarus_pep::AuthorizedDispatch) the transport
//!   receives. Both recording policies require a durable intent for calls
//!   carrying a task grant or an approval.
//! - **An outcome closes the same intent, from the same node.** An
//!   [`OpenIntent`] carries the recorder that wrote its intent, so the
//!   outcome is signed by the same node key and names the same operation.
//!   Its time is never earlier than the intent's.
//! - **An unrecorded outcome is retryable byte for byte.** When an outcome was
//!   signed but did not reach a quorum, [`PendingOutcome`] keeps the signed
//!   record; [`DispatchRecorder::retry`] sends the same bytes again, which
//!   replicas hold once by digest.
//!
//! # A call recorded by its digest
//!
//! Some adapters cannot hand the forward over when the intent is due. On the
//! Envoy external-processing path the order is fixed by `tatarus_envoy`:
//! the intent is recorded, then the token is exchanged, and only then does
//! the adapter receive the payload. [`DispatchRecorder::record_by_digest`]
//! is for that path. It signs and appends the same
//! [`DispatchIntent`](tatarus_wal::statement::DispatchIntent), through the
//! same checks, and returns an [`IntentByDigest`] that records the outcome.
//!
//! It gives less than [`DispatchRecorder::dispatch`], and the difference is
//! stated here so nobody relies on what is not there:
//!
//! - **The recorder does not hold the payload**, so it cannot keep it back
//!   until the intent is durable. The adapter's own request path must refuse
//!   the call when this returns [`IntentRefused`].
//! - **The operation, the target and the digest are the caller's word**
//!   ([`CallByDigest`]). The recorder cannot recompute the digest.
//!
//! Prefer [`DispatchRecorder::dispatch`] wherever the adapter holds the
//! forward.
//!
//! # What this crate does not do
//!
//! It opens no socket of its own and reads no clock other than the one it is
//! given. It does not decide whether a call may be forwarded
//! ([`tatarus_pep`]), does not verify tokens, does not write the mint record
//! (the Token Service does) and does not reconcile the log
//! ([`tatarus_wal::reconcile()`]). An intent left without an outcome, because
//! the adapter dropped an [`OpenIntent`], the process stopped, or the outcome
//! could never be appended, is what
//! [`FindingKind::IntentWithoutOutcome`](tatarus_wal::FindingKind::IntentWithoutOutcome)
//! reports five minutes after the call's deadline.
//!
//! A future that is cancelled while the intent append is in flight has
//! already taken the payload out of the forward, so the pep tells the call's
//! [`OrphanSink`](tatarus_pep::OrphanSink) that the outcome is unknown and
//! holds the reservation. That is the conservative reading: the intent may be
//! durable on some replicas, and the payload was never released.

mod facts;
mod recorder;

pub use facts::{
    ConfigError, DEFAULT_MAX_CALL_WINDOW, IntentFacts, MAX_CALL_WINDOW_CEILING, RecordPolicy,
    RecorderConfig,
};
pub use recorder::{
    AnsweredIntent, BackendOutcome, BackendResult, CallByDigest, Closed, DispatchRecorder,
    IntentByDigest, IntentRefused, OpenIntent, OutcomeRecord, PairedRotationError, PendingOutcome,
    RecordRefused, Recorded, RetryError, UnrecordedCause,
};
