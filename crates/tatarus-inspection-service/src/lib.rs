//! The Engine's side of the fast-path service for Nexus TatarusGate.
//!
//! The fast path screens every request and every response before it reaches a
//! model, a tool or a memory store. Its scanners are in `tatarus-inspection`.
//! This crate is the other half: the contract between the Engine and a
//! service that runs those scanners, and the rules for what the Engine does
//! when the service does not answer.
//!
//! | Module | What it holds | Requirements |
//! |---|---|---|
//! | [`deadline`] | The 250 ms deadline of each direction and the boundary at which an answer is late | `DEP-133` |
//! | [`contract`] | The request and the reply, with the strict reading of a reply and its binding to the request and the pinned detector | `RMP-084` |
//! | [`breaker`] | The circuit breaker: opens at 50% failures over 10 seconds | `DEP-137` |
//! | [`miss`] | What a miss does to a call: the six classes that are always refused, the route setting, the tainted tree | `DEP-134`, `DEP-135`, `DEP-136` |
//! | [`client`] | One check from admission to verdict, with no I/O | `DEP-133`, `DEP-137` |
//! | [`sample`] | The sample of low-risk calls that goes to the deep path off the request path, chosen by a keyed function and held in a bounded queue | `INS-139` |
//! | [`measure`] | The miss measurement the sample produces, with its sample size and a 95% interval (the form `INS-196` asks of a rate) | `INS-139` |
//!
//! # What this crate is, and is not
//!
//! It is a library of types and rules with no I/O, no clock of its own, no
//! thread and no network. Nothing calls it yet: no service process exists,
//! and no transport carries these messages. It does not scan anything, it
//! does not run a model, and it does not write a receipt or a taint record.
//! It tells the caller what to write.
//!
//! The requirements above are met *as a library*. None of them is met as a
//! deployed behaviour, and none of the performance figures in the
//! specification (for instance the 100 ms path of the release gates) is
//! measured here.
//!
//! # Properties that hold by construction
//!
//! - **A miss is never a pass by itself.** A check that did not come back
//!   with a valid answer in time is a [`client::Verdict::Missed`], and the
//!   only thing the crate offers to resolve one is [`miss::decide_miss`],
//!   which refuses the six classes of call whatever the route says.
//! - **A late answer is not read.** At the deadline an answer is late.
//! - **A reply is input.** It is bounded, parsed strictly, bound to the
//!   request and the pinned detector, and can be used only as a
//!   [`contract::ValidatedReply`], whose action restricts and never grants.
//! - **A sample cannot change a call.** The types give a sampled audit no
//!   path to the call's outcome (see [`sample`]).
//!
//! # Where the specification is silent
//!
//! The crate takes a reading and says so. Each is a decision for the
//! maintainer, listed with the question that asks for it:
//!
//! - `DEP-Q17`: an open breaker is a miss, never a pass. A failure is a late
//!   answer, no answer, or an invalid reply. The breaker needs
//!   [`breaker::DEFAULT_MIN_CALLS`] calls in the window before it may open,
//!   and stays open for [`breaker::DEFAULT_COOL_DOWN`]. `pass_tainted` on a
//!   tree that is not known to be clean is refused.
//! - `INS-Q5`: the sample rate has no default. A [`sample::SampleRate`] must
//!   be given.
//!
//! # Residual risk
//!
//! The fast-path service is trusted to run the pinned detectors and to say
//! what they found. A compromised or mistaken service can say `Pass` about
//! content that deserved better. The contract bounds what a reply can do, and
//! the sample measures how often a pass was wrong, but neither stops a
//! wrong pass from being believed for a call that was not sampled.

pub mod breaker;
pub mod client;
pub mod contract;
pub mod deadline;
pub mod measure;
pub mod miss;
pub mod sample;
