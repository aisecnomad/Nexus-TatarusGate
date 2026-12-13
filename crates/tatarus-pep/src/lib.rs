//! The enforcement hook of Nexus TatarusGate.
//!
//! The specification names two data planes, a thin agentgateway fork and
//! unmodified Envoy, and four enforcement modes. All of them have to make the
//! same decision about the same call. This crate is the part they share: the
//! order of the gates, what each answer means, and the one way a call can
//! come out as "forward".
//!
//! It opens no socket, verifies no signature and reads no clock. A data-plane
//! adapter does the I/O and reports each result; this crate decides what the
//! result means. It uses the shared revocation policy, and the only state it
//! keeps is process-wide: a random key chosen at first use and a counter,
//! which together make each [`CallTag`], and the number of calls
//! [`abandoned`].
//!
//! # The path of a call
//!
//! | Gate | Step | The adapter supplies | A refusal is |
//! |---|---|---|---|
//! | 1 | [`authenticate`] | who the transport proved the caller to be | 401 |
//! | 2 | [`Authenticated::token`] | the token verifier's answer | 401, or 503 |
//! | 2 | [`TokenChecked::revocation`] | the node's revocation copy and its freshness | 401, or 503 when stale |
//! | 3 | [`Verified::admit`] | limits and the budget reservation | 429, or 503 |
//! | 3 | [`Reserved::route_rules`] | the route's require rules | 403, or 503 |
//! | 4 to 7 | [`Admitted::engine`] | the Engine's reply, with the call's tag | the Engine's own |
//! | 7 | [`Cleared::revocation`] | the node's revocation copy as it is after the reply | 401, or 503 when stale |
//! | 7 | [`Forward::dispatch`], then [`Dispatched`] | whether the backend was reached and answered | 503 or 504 |
//! | 8 | [`Answered::record`] | the Engine's reply on the response | response withheld |
//!
//! [`decide`] runs the request side against a [`Ports`] implementation, for
//! adapters and tests that can call their dependencies synchronously. An
//! asynchronous adapter calls the steps itself, in the order the types force.
//!
//! # What the types guarantee
//!
//! 1. **The gates run in order.** Each step consumes the value the step
//!    before it returned. There is no other way to obtain an [`Admitted`]
//!    than to pass gates 1 to 3, no other way to obtain a [`Cleared`] than
//!    [`Admitted::engine`] receiving [`EngineAnswer::Allow`], and no other
//!    way to obtain a [`Forward`] than [`Cleared::revocation`]. A call is
//!    never forwarded on an allow alone: the node's revocation copy is read
//!    again after the Engine answered, and the step that asks for it cannot
//!    be skipped.
//! 2. **A failure is never a forward.** Every dependency answer arrives as a
//!    [`Port`], whose error side is a [`PortFailure`]. Each step maps every
//!    failure to a refusal. No step has a default branch that allows.
//! 3. **A refusal and an outage look different.** A decision that could not
//!    be computed is a deny. A dependency that is down or late is an outage,
//!    which the caller may retry. The two are never exchanged: see the table
//!    on [`PortFailure`].
//! 4. **An allow is an allow of this call.** The Engine's reply on the
//!    request and its reply on the response must each carry back the
//!    [`CallTag`] minted for the call, as an [`EchoedTag`], and the second
//!    must also name the call's operation. A reply about another call is
//!    refused. This holds as long as the adapter reads the echoed tag from
//!    the Engine's reply; the two tag types differ so that it cannot pass
//!    the call's own tag back by accident. The freshness ladder is applied
//!    a second time, at [`Cleared::revocation`], to the target the Engine
//!    resolved, in the staler of the state gate 2 saw and the state after
//!    the reply arrived. A target the
//!    adapter misread before the body was validated, or a copy that went
//!    stale while the Engine worked, cannot carry a call past a stale node.
//! 5. **This crate hands nothing over around a gate.** The payload leaves a
//!    [`Forward`] only as an immutable [`AuthorizedDispatch`] binding the
//!    verified bytes to the Engine's audience, operation and policy and
//!    Registry versions. [`Forward::dispatch`] pairs it with a [`Dispatched`]
//!    value that must say how the send went. A [`Delivery`] is created only
//!    by an explicit release at gate 8. Its digest can be read before that
//!    ([`Forward::payload_digest`]), because the dispatch intent and the
//!    operation-bound credential are keyed on it; the bytes cannot. The
//!    adapter itself built the payload from the Engine's reply and holds the
//!    backend's raw response, so it can still send or return either without
//!    this crate. What the types make hard is doing so by mistake.
//! 6. **Nothing reserved is forgotten silently.** Once gate 3 has reserved
//!    budget, every result says what to do with it: see [`Budget`]. Once
//!    the Engine has opened an operation, every ending that the Engine did
//!    not decide names it and how it ended: see [`Refused::operation`]. The
//!    adapter takes that debt from a result once, with
//!    [`Refused::take_debt`] or [`Paused::take_debt`], and a step given up
//!    on purpose returns it: see [`Admitted::abandon`]. A step, a forward,
//!    or a result whose debt was not taken, that is dropped as a cancelled
//!    future drops it, hands what it owed to the [`OrphanSink`] the adapter
//!    named: see [`Reserved::watched`] and [`Orphan`]. One dropped with no
//!    sink, or with a sink that could not take the debt, is counted by
//!    [`abandoned`]. A value passed to [`std::mem::forget`] escapes both,
//!    and so does a debt the adapter took and then lost. **Note:** the
//!    reservation the limiter creates is not tracked until
//!    [`Verified::admit`] receives it; its documentation says what the
//!    adapter must do about that.
//!
//! # Freshness policy for model routes
//!
//! Per [ledger decision V17](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7449374896),
//! the freshness ladder applies the Registry's action classes and effects
//! to model routes as it does to tools. Under the specification's ladder a
//! restricted or sustained-partition gateway permits internal reads and
//! additive internal writes only on already-live trees, and a contained
//! gateway permits only internal reads on those trees. See
//! [`Target::is_high_impact`] and [`Freshness::permits`].
//!
//! This crate is narrower than that ladder in one respect. It has no
//! partition mode, so once the heartbeat is stale it forwards no write of any
//! kind: a restricted, sustained-partition or contained gateway permits only
//! internal reads on already-live trees
//! ([`Freshness::permits_without_stale_writes`], ADR 0027 decision 5,
//! deviation D16). A node that cannot see a kill must not make an effect the
//! kill was meant to stop.
//! The Engine resolves the classes and effect of any enabled provider-hosted
//! tool as part of the target. See [`Allowed::target`].
//!
//! # Where the specification leaves a choice
//!
//! These readings are this crate's. Each is the narrower one unless it says
//! otherwise:
//!
//! - **The ladder's "on live trees".** It limits every entry of the
//!   restricted row as well as the contained row, so a node past its budget
//!   starts no new tree. The other reading, in which only additive writes
//!   need a live tree while restricted, keeps new conversations running for
//!   longer and is what the "every new tree" entry of the contained row
//!   suggests. See [`Freshness::permits`].
//! - **A live tree.** A tree is live to a node if it began before the last
//!   heartbeat the node verified. A token for a tree that began later
//!   verifies, and the stale copy still cannot say whether that tree should
//!   exist. See [`RevocationView::tree_predates_heartbeat`].
//! - **A node that has never verified a heartbeat.** The ladder has no row
//!   for it. Nothing runs: see [`Freshness::Unverified`].
//! - **No answer from a backend.** The 504 row speaks of a state-changing
//!   call. A call in a high-impact class that only reads gets
//!   `outcome_unknown` too, because the Token Service holds its mint open
//!   either way and a retry would meet that hold. This includes model routes
//!   in high-impact classes. Any other call gets `backend_unavailable`, which
//!   here also covers "sent, and no answer came" for a call that changes
//!   nothing. The reservation is held in every case. See
//!   [`Target::outcome_must_be_resolved`].
//! - **No usable reply from the Engine at gate 8.** The specification names
//!   only "response withheld". A call whose outcome must be resolved gets
//!   `outcome_unknown`, because the backend acted and nothing recorded it;
//!   see [`Answered::record`].
//! - **An allow the ladder refuses.** It is reported at the dispatch gate as
//!   `stale_freshness`, with nothing sent.
//! - **Which gate can give which reason.** A reason is accepted from the
//!   Engine at the gate that checks it and at any later gate, and a pause
//!   from gate 5 onward. Anything else is `policy_error`.
//! - **A retry delay from the Engine or from admission.** It is passed on up
//!   to five minutes. Admission may give one with each limit it refuses; a
//!   limiter that does not leaves the default of one second, which is wrong
//!   for a limit that lifts only when a delegation tree ends.
//!
//! # What this crate does not do
//!
//! It does not strip headers (`tatarus-net` does), verify tokens, hold the
//! revocation list, count limits, evaluate policy or write receipts. Those
//! live in their own crates and reach this one as answers. A wrong answer
//! from one of them is outside what the types here can catch; an absent,
//! late, or unusable answer is caught on every gate, Engine replies are
//! bound to the originating call via [`CallTag`]/[`EchoedTag`], and
//! [`TokenFacts::with_actor`] cross-checks verified workload tokens against
//! [`Caller::Workload`]. Adapters remain responsible for keying revocation
//! queries to the call's `(txn, subject, caller)` (`TG-AUD-081`).
//!
//! Three things are not modelled yet: a partner agent as a [`Caller`], the
//! staleness budgets of a pulling sidecar and of cooperative mode (only
//! [`Freshness::at_gateway`] exists), and a streamed response, which gate 8
//! releases in parts.

mod call;
mod freshness;
mod obligation;
mod pipeline;
mod ports;
mod verdict;

pub use call::{Call, CallTag, Caller, EchoedTag, PresentedToken, Target, TargetKind};
pub use freshness::Freshness;
pub use obligation::{Orphan, OrphanSink, abandoned};
pub use pipeline::{
    Admitted, Authenticated, Cleared, Reserved, Ruling, TokenChecked, Verified, authenticate,
    decide, decide_watched,
};
pub use ports::{
    AdmissionAnswer, Allowed, EngineAnswer, EngineReply, Pending, Port, PortFailure, Ports,
    Reservation, ResponseAnswer, ResponseReply, RevocationView, RouteRules, TokenAnswer,
    TokenFacts,
};
pub use verdict::{
    Answered, AuthorizedDispatch, Budget, Completion, Decider, Delivery, Dispatched, Forward,
    Paused, Refused, Verdict,
};
