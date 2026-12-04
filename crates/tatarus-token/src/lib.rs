//! The Token Service's exchange rules.
//!
//! Every delegation token after the first is minted by the Token Service, and
//! the Token Service mints one only if the exchange keeps every rule in the
//! specification's *Exchange rules* and *What spends a hop*. This crate is
//! those rules as one pure function, [`exchange`], over values the service
//! has already established: the parent token's claims, the caller as mutual
//! TLS or the agent's own proof identified it, the Registry's facts about the
//! target, the tree's record, its taint and the revocation list. It reads no
//! clock, key, file or network, so every decision is a function of its inputs.
//!
//! [`exchange`] gives back the child's claims together with the tree's record
//! with the call charged, never one without the other. The service writes the
//! record in the same transaction as its mint log and signs the token only
//! after that commits, so a token never exists for a call the tree's budget
//! does not show.
//!
//! A refusal is an [`ExchangeError`]. The variant stays in the mint log for an
//! operator. A caller is told only the [`Reason`](tatarus_core::Reason) from
//! the platform's fixed list, through a [`Refusal`](tatarus_core::Refusal), or
//! the OAuth error code: nothing about the rules or the tree.
//!
//! # Not in this crate yet
//!
//! Each of these fails closed until it is built.
//!
//! - **Signatures.** [`exchange`] takes the parent's claims and relies on the
//!   service to have verified the token they came from: its signature, `typ`
//!   `at+jwt`, the pinned algorithm and key. Nothing here signs a child.
//! - **Approvals at the mint.** No approval verifier exists yet, so a scope the
//!   Registry marks destructive is refused, and so is a mint toward an external
//!   sink for a tree that holds both untrusted content and sensitive data.
//!   Both refusals carry [`Reason::ApprovalRequired`](tatarus_core::Reason).
//!   The `approval` claim is never set.
//! - **Calls made with a token.** The call budget is charged once per mint. A
//!   token can serve more than one call in its sixty seconds; charging those
//!   is outside this crate.
//! - **Linked roots** (exchange rule 10), renewal without a live parent token,
//!   the root token the edge asks for, and the namespaces an enforcement point
//!   may exchange for.

mod binding;
mod claims;
mod error;
mod exchange;
mod scope;
mod tree;

pub use binding::Confirmation;
pub use claims::{ActorChain, DelegationClaims, MAX_ACTOR_DEPTH};
pub use error::ExchangeError;
pub use exchange::{
    ActorProof, CalleeKind, Caller, ExchangeContext, ExchangeRequest, Minted, Target, exchange,
};
pub use scope::{MAX_SCOPE_NAMES, Scope, ScopeError};
pub use tree::{MAX_TARGETS, TreeError, TreeRecord, TreeSpec};
