//! The session check and the expiry rule: the second and third signals that
//! end a user's delegation trees.
//!
//! The specification (*Session revocation from the IdP*): "The second is a
//! poll. Where the IdP offers token introspection (RFC 7662), the Token
//! Service checks every session that has a live tree every 60 seconds
//! (sessionCheckInterval, proposed). The third is expiry. Where the IdP offers
//! neither, or a session's checks fail or get no answer, a tree that a user
//! started is not renewed past the expiry of the last access token its
//! session presented at the edge." And: the gateway "never renews a tree
//! past the last proof that the session was alive." The first signal, the
//! pushed event, is `tatarus-idp-events`.
//!
//! These are the Token Service's rules, kept here as a library it calls: a
//! [`Session`] per identity-provider session, a [`SessionPolicy`] per
//! provider, and two ports for what needs the network or a key. Nothing here
//! reads a clock, holds a session's token, or signs with a key of its own.
//!
//! # The rules, as ADR 0024 fixes the points the specification leaves open
//!
//! * **Who is checked.** A session with at least one live tree, every
//!   interval (60 s by default, 15 s to 5 min). A session with no live tree
//!   is not polled.
//! * **What an answer proves.** An `active` answer that agrees with the
//!   session (its provider, its subject, this client, an `exp` still ahead)
//!   proves the session alive when it came. Trees may be renewed until one
//!   interval plus the check timeout later, when the next answer is due, or
//!   until the last edge token expires if that is later.
//! * **When the expiry rule takes over.** At the first check that fails, gets
//!   no answer, or is overdue: no count, no retry budget. A failed check is
//!   never proof of life (IDN-150), so an attacker who makes introspection
//!   time out buys only the expiry rule.
//! * **What `inactive` does.** It ends the session for good: every renewal
//!   and every new tree of it is refused, and its live trees are written to
//!   the revocation list as transaction entries, so that gateways stop them
//!   at once rather than when their tokens expire. Not a user entry: see
//!   [`TreeEnding`].
//! * **What the provider offers.** With neither push nor introspection,
//!   every session is under the expiry rule. With push only, no session is
//!   polled, and the expiry rule still applies: a lost push cannot renew a
//!   tree past the last access token the session presented at the edge.
//!   Introspection, when the provider offers it, is what renews past that
//!   token.
//!
//! The renewal bound is a [`Ceiling`]. The Token Service gives no token and
//! no txn record a life beyond it, and refuses with the [`Refusal`], which
//! names the failed check for the receipt (IDN-150).

mod assertion;
mod check;
mod introspection;
mod policy;
mod ports;
mod session;

pub use assertion::{AssertionError, MAX_ASSERTION_LIFETIME, client_assertion};
pub use check::{CheckReport, check_session, retry_ending};
pub use introspection::{
    Answer, CheckFailure, Expectation, ExpectationError, IntrospectionReply,
    JWT_BEARER_ASSERTION_TYPE, MAX_ANSWER_LEN, MAX_EXPECTATION_LEN, TokenTypeHint, judge,
    request_body,
};
pub use policy::{
    DEFAULT_CHECK_INTERVAL, DEFAULT_CHECK_TIMEOUT, MAX_CHECK_INTERVAL, MAX_CHECK_TIMEOUT,
    MIN_CHECK_INTERVAL, PolicyError, SessionPolicy, Signals,
};
pub use ports::{Introspector, NoAnswer, TreeEnding, TreeRevocationSink};
pub use session::{
    Basis, Ceiling, Effect, MAX_LIVE_TREES, Refusal, Session, SessionIdentity, SessionKey,
    SessionKeyError,
};
