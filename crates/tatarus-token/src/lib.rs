//! The Token Service's exchange rules.
//!
//! Every delegation token after the first is minted by the Token Service, and
//! the Token Service mints one only if the exchange keeps every rule in the
//! specification's *Exchange rules* and *What spends a hop*. This crate is
//! those rules as one pure function, [`exchange`], over values the service
//! has already established: the parent token as [`verify`] accepted it, the
//! caller as mutual TLS or the agent's own proof identified it, the
//! Registry's facts about the target, the tree's record, the parent's
//! lineage record, the tree's taint and the revocation list. It reads no
//! clock, key, file or network, so every decision is a function of its
//! inputs.
//!
//! [`exchange`] gives back the child's claims together with the tree's record
//! with the call charged and the child's lineage record, never one without
//! the others. The service writes both records in the same transaction as its
//! mint log and signs the token only after that commits, so a token never
//! exists for a call the tree's budget does not show.
//!
//! # Scope along a lineage
//!
//! A scope is compared only at one audience (exchange rule 12), and a child
//! never holds more than its parent (rule 9). A [`Lineage`] holds, for each
//! audience a token's lineage reached, the scope its nearest token held
//! there. A child is refused a scope wider than that, wherever in the lineage
//! the earlier token is, so a round trip through another audience gains
//! nothing. Sibling branches are not in each other's lineage and never narrow
//! each other.
//!
//! A refusal is an [`ExchangeError`]. The variant stays in the mint log for an
//! operator. A caller is told only the [`Reason`](tatarus_core::Reason) from
//! the platform's fixed list, through a [`Refusal`](tatarus_core::Refusal), or
//! the OAuth error code: nothing about the rules or the tree.
//!
//! # The token on the wire
//!
//! A delegation token is a JWT access token (RFC 9068, `typ` `at+jwt`) signed
//! with ES256. [`sign`] writes one with a replica's [`WorkingKey`] and
//! [`verify`] reads one, against keys pinned for the issuer ([`IssuerKeys`]);
//! both use the one JSON encoding of the claims in
//! [`DelegationClaims::to_json`] and [`DelegationClaims::from_json`]. Keeping
//! the writer and the readers in one crate is what stops them drifting apart.
//! A token that passed [`verify`] is a [`VerifiedToken`], which nothing else
//! can construct.
//!
//! A verifier pins the Token Service's working keys by the certificates the
//! issuer root gave them ([`IssuerKeys::certified`]) and accepts a token only
//! inside its key's certificate. A key that nothing certifies can still be
//! pinned, for the conformance corpus and tests, and the tokens it verifies
//! carry evaluation custody ([`VerifiedToken::custody`]).
//!
//! # Not in this crate yet
//!
//! These fail closed until they are built:
//!
//! - **RS256.** The specification lets the Token Service also sign with RS256
//!   for a backend that can verify nothing else. Only ES256 is built: [`sign`]
//!   refuses any other key and [`IssuerKeys`] pins no other.
//! - **Approvals at the mint.** No approval verifier exists yet, so a scope the
//!   Registry marks destructive is refused, and so is a mint toward an external
//!   sink for a tree that holds both untrusted content and sensitive data.
//!   Both refusals carry [`Reason::ApprovalRequired`](tatarus_core::Reason).
//!   The `approval` claim is never set.
//! - **Linked roots** (exchange rule 10), renewal without a live parent token,
//!   the root token the edge asks for, and the namespaces an enforcement point
//!   may exchange for. Nothing here mints any of them.
//! - **Typed grants** (exchange rule 12). Narrowing is checked on scope names:
//!   a child holds a whole name or none of it. A name cannot yet be narrowed
//!   to one tool, resource, action or constraint, so a child can be no
//!   narrower than a name, and never wider than its lineage held.
//! - **A token cut short to its key's certificate.** A mint whose token would
//!   outlive the signing key's certificate is refused by [`sign`] as a
//!   dependency failure, answered with 503, and is not given an earlier
//!   `exp`. A replica renews its key long before the certificate ends, so
//!   this happens only after renewal has failed for hours (specification,
//!   *When the key manager is unavailable*).
//!
//! These are left to another control until they are built here:
//!
//! - **Fetching and checking the certificates.** [`IssuerKeys::certified`]
//!   takes certificates the verifier has already checked against its pinned
//!   roots with [`tatarus_trust::verify_key_certificate`]. Fetching them from
//!   the Token Service, and pinning a replica's next key before the replica
//!   uses it, is the verifier's. So is getting the replica's own certificate
//!   from the key manager before [`WorkingKey::certified`].
//! - **Revoked keys and new roots.** An [`IssuerKeys`] never drops a key: a
//!   certified key's tokens stop verifying only when its certificate ends.
//!   When the revocation stream names a key's identifier, the verifier builds
//!   a new [`IssuerKeys`] without it. After an emergency re-key, which pushes a
//!   new issuer key set over the same stream, it builds one from certificates
//!   checked against the new roots (specification, *Key classes* and
//!   *Ceremony and break-glass*).
//! - **Refusing high-impact routes on evaluation custody.**
//!   [`VerifiedToken::custody`] gives the custody of the signing key's chain
//!   of trust. Refusing a high-impact route on evaluation custody is gate 2's
//!   and the router's.
//! - **Calls made with a token.** The call budget is charged once per mint. A
//!   token can serve more than one call in its sixty seconds; charging those
//!   is outside this crate.
//! - **The caller's own kind.** A tool server that is not registered as
//!   agentic reaches no agent and no model: the egress enforcement point
//!   refuses the route (specification, *What spends a hop*). [`Caller`] does
//!   not carry the caller's kind, so the mint does not refuse such an exchange
//!   as well. It will once the Registry adapter supplies the caller's entry.

mod binding;
mod claims;
mod error;
mod exchange;
mod lineage;
mod scope;
mod signed;
mod tree;
mod wire;

pub use binding::Confirmation;
pub use claims::{ActorChain, DelegationClaims, MAX_ACTOR_DEPTH};
pub use error::ExchangeError;
pub use exchange::{
    ActorProof, CalleeKind, Caller, ExchangeContext, ExchangeRequest, Minted, Target, exchange,
};
pub use lineage::{Lineage, LineageError, MAX_LINEAGE_AUDIENCES};
pub use scope::{MAX_SCOPE_NAMES, Scope, ScopeError};
pub use signed::{
    IssuerKeys, MAX_CLOCK_SKEW, MAX_PINNED_KEYS, MAX_TOKEN_LEN, PinError, SigningError, TOKEN_TYPE,
    TokenError, VerifiedToken, WorkingKey, sign, verify,
};
pub use tree::{MAX_TARGETS, TreeError, TreeRecord, TreeSpec};
pub use wire::ClaimsError;
