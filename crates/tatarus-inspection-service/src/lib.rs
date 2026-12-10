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
//!   request and the pinned detector, checked against what the request
//!   carried (a scan of content with no window scanned is refused) and
//!   against itself (a pass at a blocking score is refused), and can be used
//!   only as a [`contract::ValidatedReply`], whose action restricts and never
//!   grants. Where a flag follows from fields the Engine already holds (the
//!   taint a finding implies, the uncertainty of a score in the pinned band)
//!   the Engine sets it itself, so a reply cannot leave it out.
//! - **A check is finished with the request it began with.**
//!   [`client::FastPathClient::finish`] compares the digest, so a verdict for
//!   one call cannot be applied to another.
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
//!   One breaker covers one endpoint: every tenant and every route that
//!   calls it shares its count (see "Known limits, open").
//! - `INS-Q5`: the sample rate has no default. A [`sample::SampleRate`] must
//!   be given.
//!
//! # What the caller must hand in
//!
//! - **One monotonic clock.** Every time passed to the breaker, the client
//!   and the sample queue is a [`std::time::Duration`] on the same monotonic
//!   clock from the same origin. A reading a little behind the latest is
//!   taken as the latest. A reading behind it by more than the breaker's
//!   window and cool-down (or the queue's age limit) is taken for a clock that
//!   was reset or one wrong reading: the breaker closes and forgets its
//!   counts, the queue brings its times back to the reading, and each counts
//!   the reset ([`client::FastPathClient::clock_resets`],
//!   [`sample::SampleQueue::clock_resets`]). A counter that grows is a bug in
//!   the caller's clock. The deadline of a check runs from `begin`, which is
//!   after the caller has built and serialised the request; that time is not
//!   in the 250 ms unless the caller begins the check first.
//! - **The caller's facts.** The route's setting, the destination tier and
//!   whether a tree is known to be clean are the caller's to state; this
//!   crate does not read them from anywhere.
//! - **The request that goes with a check.** [`client::FastPathClient::finish`]
//!   takes the request again and refuses a different one; it cannot tell a
//!   request built for a different caller that happens to hash the same.
//!
//! # Known limits, open
//!
//! Found in an independent review of this crate and not changed here, each
//! with what would change it:
//!
//! - **Scan cost is attacker-chosen.** The 4 MiB content cap is the scanner's
//!   memory bound, not a latency bound. Measured with the reference scanner
//!   in an unoptimised build, a 4 MiB input scans in 1.3 to 37.3 s depending
//!   on its characters (`U+FDFA` is the slowest), against a 250 ms deadline;
//!   no release build was timed. Anyone who controls screened content can
//!   therefore choose "late", and on a route set to `pass_tainted` a late
//!   check lets the content through uninspected (`DEP-136`'s design, written
//!   for rare faults). Needs a measured size cap, a work budget in the
//!   scanner, and a decision on whether such a route may take large content.
//! - **One breaker per endpoint.** Lateness caused by content is charged to
//!   the endpoint's breaker and so to every tenant, the first request after
//!   the cool-down is the probe, and a probe that is dropped costs two
//!   cool-downs. A canary request as the probe, a per-tenant failure budget
//!   and a separation of "the service is down" from "this content is slow"
//!   would close it (`DEP-Q17` names the scope and leaves it open).
//! - **The sample queue.** It has no byte budget (its memory is the item
//!   limit times the payload the caller queues), each `offer` and `take`
//!   walks every call out with a worker, and its duplicate suppression is
//!   not scoped to a tenant and remembers only a window of calls. The call
//!   digest it keys on is the caller's to define.
//! - **`Sampler::decide` takes a bare action.** A caller can hand it `Pass`
//!   for a call that was a miss and was let through, so the call is sampled
//!   and counted as a pass the fast path never made. Taking a
//!   [`contract::ValidatedReply`] would close that.
//! - **A request that cannot be built has no miss path.** Oversize content or
//!   a bad tenant is an `Err` from [`contract::ScreenRequest::from_input`];
//!   nothing in this crate turns it into a miss for [`miss::decide_miss`],
//!   and "never a pass" depends on the caller not reading the error as "no
//!   check needed".
//! - **A verdict is not a proof of origin.** [`contract::ScreenReply::from_result`]
//!   and `bind` are public, so code that links this crate can make a
//!   [`contract::ValidatedReply`] without a service. A crate split into a
//!   shared message crate, an Engine side and a service side would close it.
//! - **Observations about the scanner, not this crate.** The reference
//!   scanner hard-codes a score of 7,500 for an ambiguous watch-list hit
//!   whatever the pin says, and does not set the uncertainty flag for a
//!   personal-data or watch-list score in the band (the Engine derives it,
//!   see above). Spans in a finding are positions in a window and no window
//!   is named, so a span cannot be used to find the text: do not build
//!   redaction on it. A reply is not bound to the version of the compliance
//!   watch list, and the scanner builds every finding before the reply cuts
//!   the list to 256. The Engine cannot recompute the expected number of
//!   windows, because the window code is private to the scanner crate.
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
