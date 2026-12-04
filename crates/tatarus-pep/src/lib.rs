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
//! result means. It depends only on `tatarus-core`, and the only state it
//! keeps is two process-wide counters: the next [`CallTag`] and the number of
//! calls [`abandoned`].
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
//!    than to pass gates 1 to 3, and no other way to obtain a [`Forward`]
//!    than [`Admitted::engine`] receiving [`EngineAnswer::Allow`].
//! 2. **A failure is never a forward.** Every dependency answer arrives as a
//!    [`Port`], whose error side is a [`PortFailure`]. Each step maps every
//!    failure to a refusal. No step has a default branch that allows.
//! 3. **A refusal and an outage look different.** A decision that could not
//!    be computed is a deny. A dependency that is down or late is an outage,
//!    which the caller may retry. The two are never exchanged: see the table
//!    on [`PortFailure`].
//! 4. **An allow is an allow of this call.** The Engine's reply must carry
//!    the [`CallTag`] minted for the call, and its reply on a response must
//!    name the call's operation. A reply about another call is refused. The
//!    freshness ladder is applied a second time to the target the Engine
//!    resolved, so a target the adapter misread before the body was
//!    validated cannot carry a call past a stale node.
//! 5. **Nothing is sent or returned around a gate.** The payload leaves a
//!    [`Forward`] only through [`Forward::dispatch`], with a [`Dispatched`]
//!    value that must say how the send went. The response that reaches the
//!    caller is the one inside a [`Delivery`], which only an explicit release
//!    at gate 8 creates.
//! 6. **Nothing reserved is forgotten silently.** Once gate 3 has reserved
//!    budget, every result says what to do with it: see [`Budget`] and
//!    [`Paused::release`]. A step that is dropped instead of finished is
//!    counted by [`abandoned`].
//!
//! # Where the specification leaves a choice
//!
//! These readings are this crate's. Each is the narrower one unless it says
//! otherwise:
//!
//! - **A model route on the ladder.** The ladder lists model routes among
//!   what still runs in every state, and the action-class table puts
//!   external models in a high-impact class. Model routes run on a live
//!   tree; this is the wider reading, taken because the ladder row is the
//!   specific one. See [`Target::is_high_impact`].
//! - **The ladder's "on live trees".** It limits every entry of the
//!   restricted row as well as the contained row, so a node past its budget
//!   starts no new tree. The other reading, in which only additive writes
//!   need a live tree while restricted, keeps new conversations running for
//!   longer and is what the "every new tree" entry of the contained row
//!   suggests. See [`Freshness::permits`].
//! - **A node that has never verified a heartbeat.** The ladder has no row
//!   for it. Nothing runs: see [`Freshness::Unverified`].
//! - **No answer from a backend.** Only a call that can change state gets
//!   `outcome_unknown`, as the 504 row says. Any other call gets
//!   `backend_unavailable`. The reservation is held in both cases.
//! - **No usable reply from the Engine at gate 8.** The specification names
//!   only "response withheld". A state-changing call gets `outcome_unknown`,
//!   because the backend acted and nothing recorded it; see
//!   [`Answered::record`].
//! - **An allow the ladder refuses.** It is reported at the dispatch gate as
//!   `stale_freshness`, with nothing sent.
//!
//! # What this crate does not do
//!
//! It does not strip headers (`tatarus-net` does), verify tokens, hold the
//! revocation list, count limits, evaluate policy or write receipts. Those
//! live in their own crates and reach this one as answers. A wrong answer
//! from one of them is outside what the types here can catch; an absent,
//! late, unusable or misdirected one is not.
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

pub use call::{Call, CallTag, Caller, PresentedToken, Target, TargetKind};
pub use freshness::Freshness;
pub use obligation::abandoned;
pub use pipeline::{
    Admitted, Authenticated, Reserved, TokenChecked, Verified, authenticate, decide,
};
pub use ports::{
    AdmissionAnswer, Allowed, EngineAnswer, EngineReply, Pending, Port, PortFailure, Ports,
    Reservation, ResponseAnswer, ResponseReply, RevocationView, RouteRules, TokenAnswer,
    TokenFacts,
};
pub use verdict::{
    Answered, Budget, Completion, Decider, Delivery, Dispatched, Forward, Paused, Refused, Verdict,
};
