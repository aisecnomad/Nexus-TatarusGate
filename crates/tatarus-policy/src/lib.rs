//! Policy evaluation for Nexus TatarusGate: the Cedar platform floor and team
//! policy, approval holds, and the rule that an error is a deny.
//!
//! High-impact actions are decided by deterministic rules, never by a model
//! (Architecture specification, "Authorization and policy"). The Engine, the
//! continuous-integration scenarios and the publish-time checker all link this
//! crate, so a property shown for one holds for the others.
//!
//! # How a decision is made
//!
//! 1. A bundle of Cedar text is turned into a [`PlatformFloor`] or a
//!    [`TeamPolicy`] by `load`, against a [`PolicySchema`]. Loading refuses a
//!    bundle that [`lint`] reports an error for: a permit in the floor, a
//!    policy without `@id`, an approval rule without its own
//!    `unless { context.approved_rules.contains(...) }` clause, any other read
//!    of `approved_rules`, and everything that strict validation rejects, such
//!    as a forbid that reads an optional argument without a guard. Two more
//!    checks look at what a condition is guaranteed to do: a forbid or an
//!    approval rule that cannot match when some of the attributes it tests
//!    with `has` are missing (`has x && read x`, which strict validation
//!    accepts) is refused, and so is a permit that is unscoped or whose conditions are
//!    all the constant true (`when { true }`). See [`FindingKind`] for what
//!    these checks do not decide.
//!    [`compile_rules`] turns JSON rules into Cedar text for the same loader.
//! 2. A [`PolicyStore`] holds the floor and one bundle per team, for the
//!    principals of one trust domain.
//! 3. [`evaluate`] takes the store and a [`DecisionInput`] and returns a
//!    [`Decision`]. It never fails: an error anywhere is a
//!    [`Decision::Deny`] with the reason `policy_error`. A principal whose
//!    trust domain is not the store's is denied before any policy is read.
//!
//! Only [`evaluate`] can create a [`Permit`]. A permit is proof that policy
//! allowed *the input that was evaluated*: it records the tool, the arg-zone
//! record, the taint, the bundle versions and the digest of that input's
//! canonical form, and [`Permit::covers`] says whether another input is the
//! same one, [`Permit::issued_under`] whether a store holds the same policy,
//! and [`Permit::authorizes`] both. A function that takes a `&Permit` and
//! forwards a request must call `authorizes` on the exact request it
//! forwards and the store in force; holding a permit proves nothing about a
//! request that it does not accept.
//!
//! # What this crate does not do
//!
//! It does not verify signatures on bundles, convert tool arguments to typed
//! values, generate a schema from tool definitions, call the external policy
//! advisor, run the relationship check, or verify an approval assertion. The
//! caller does those first and passes the results in as typed values; see
//! [`VerifiedApprovals`].

mod approval;
mod bundle;
mod decision;
mod evaluate;
mod guard;
mod input;
mod rules;
mod schema;
mod text;

pub use approval::*;
pub use bundle::*;
pub use decision::*;
pub use evaluate::*;
pub use input::*;
pub use rules::*;
pub use schema::*;
