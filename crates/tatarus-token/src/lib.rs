//! The Token Service's exchange rules and its mint transaction.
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
//! the others. [`mint`] is the Token Service's transaction around it, through
//! the service's stores ([`MintPorts`]): it stores both records only if the
//! tree's record has not changed since the read and no record is kept under
//! the child's `jti`, records the mint in the mint log, and only then
//! releases the token. So a token never exists for a call the tree's budget
//! does not show, two exchanges never spend one call, and every token that
//! leaves is in the mint log.
//!
//! A high-impact call can also be under cumulative limits ([`Limit`]): a
//! ceiling on what one user, one agent, or every caller spends over a
//! sliding window. [`mint`] reserves the call against each of them in the
//! same commit, on the condition that none of the running totals it read has
//! changed, and refuses a call that would take one over its ceiling. No
//! approval lifts a ceiling.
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
//! # Offline attenuation for default-mode hops
//!
//! The Token Service mints every root token and serves every high-assurance
//! hop. For a default-mode hop the gateway that forwards the call may instead
//! append an attenuation block to the token it holds ([`attenuate()`], ADR
//! 0029): a block that names a subset of the parent's scope, exactly one
//! audience, one hop fewer, a smaller call slice, an expiry no later than
//! the parent's and a new key binding, signed with ES256 by the gateway's own
//! certified key and chained to its parent by `jti` and digest. A reader of
//! such a token runs [`verify_attenuated`], which verifies the root as
//! [`verify`] does and then every block against its parent, the gateways'
//! pinned keys ([`AttenuatorKeys`]), the Registry's allowed attenuators
//! ([`AllowedAttenuators`]), the revocation view ([`RevocationView`]) and a
//! seen-set that refuses a block presented twice ([`SeenBlocks`]). Wiring
//! these into the Token Service and the gateways is not built here.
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
//! - **Which limits a call is under, and its amount.** [`ToolLimit`] turns
//!   the Registry's limit on a tool into the running totals of the call's user
//!   and agent, and reads the amount from the canonical bytes of the request,
//!   with their digest. [`mint`] reserves it only against a durable dispatch
//!   intent for the same call and the same digest ([`Intent`]). Looking the
//!   tool's entry up in the Registry, and policy's own limits, are the Token
//!   Service's and are not built. Every limit a call is under sums the same
//!   amount, in the same minor units.
//! - **Intents for calls under no limit.** [`mint`] reads a dispatch intent
//!   only for a call under cumulative limits. It is not told whether another
//!   call is high-impact, so it does not yet refuse a high-impact call that
//!   is under no limit and has no intent. The intent's `backend` and `tool`
//!   are not compared: the tool is named in the bytes the digest covers, and
//!   [`ToolLimit`] reads the amount only from a call of its own tool; the
//!   backend's entry is the target's, whose resource URI is compared.
//! - **Running totals across clusters.** A store that is not the tenant's
//!   home for its totals, or has not rebuilt them from receipts, answers
//!   [`TotalsRead::NotServing`] and the call is answered with 503. Serving a
//!   share of a ceiling divided by `activeClusterCount`, and the rebuild
//!   itself, are not built.
//! - **The stores.** [`mint`] reaches the tree's record, the lineage records,
//!   the dispatch intents and the mint log through [`MintPorts`]. The
//!   database that holds the records, and the adapters that read intents from
//!   and write the mint log to the Receipt WAL, are the Token Service's. The
//!   WAL's replicas offer no read by operation yet. The revocation list and
//!   the tree's taint are read
//!   by the service before [`mint`], not in the same transaction as the
//!   tree's record, so a revocation that lands between that read and the
//!   commit takes effect at the next mint.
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

mod attenuate;
mod binding;
mod claims;
mod error;
mod exchange;
mod limits;
mod lineage;
mod mint;
mod scope;
mod signed;
mod spend;
mod tree;
mod wire;

pub use attenuate::{
    ATTENUATION_RECORD_SCHEMA, AllowedAttenuators, AttenuateError, Attenuated, AttenuatedToken,
    AttenuationContext, AttenuationError, AttenuationRecord, AttenuationRequest, AttenuationSigner,
    AttenuatorKeys, AudienceGrants, BLOCK_SEPARATOR, BLOCK_TYPE, BlockClaims, EffectiveClaims,
    Listing, MAX_ATTENUATED_LEN, MAX_ATTENUATOR_KEYS, MAX_BLOCKS, MemorySeenBlocks, Possession,
    PossessionCheck, Presentation, RevocationView, Seen, SeenBlocks, SeenUnavailable,
    VerifiedAttenuated, VerifiedBlock, attenuate, verify_attenuated,
};
pub use binding::Confirmation;
pub use claims::{ActorChain, DelegationClaims, MAX_ACTOR_DEPTH};
pub use error::ExchangeError;
pub use exchange::{
    ActorProof, CalleeKind, Caller, ExchangeContext, ExchangeRequest, Minted, Target, exchange,
};
pub use limits::{
    Counter, Holder, Limit, LimitError, LimitId, MAX_LIMIT_ID_LEN, MAX_LIMITS, Reservation, Spend,
    Standing, Total, TotalKey, TotalsRead,
};
pub use lineage::{Lineage, LineageError, MAX_LINEAGE_AUDIENCES};
pub use mint::{
    Commit, Committed, Intent, IntentField, Issued, MAX_ATTEMPTS, MintEntry, MintError, MintInputs,
    MintPorts, Reserve, Snapshot, Step, Stored, Unavailable, Version, mint,
};
pub use scope::{MAX_SCOPE_NAMES, Scope, ScopeError};
pub use signed::{
    IssuerKeys, MAX_CLOCK_SKEW, MAX_PINNED_KEYS, MAX_TOKEN_LEN, PinError, SigningError, TOKEN_TYPE,
    TokenError, VerifiedToken, WorkingKey, sign, verify,
};
pub use spend::{SpendError, ToolLimit};
pub use tree::{MAX_TARGETS, TreeCeiling, TreeError, TreeRecord, TreeSpec};
pub use wire::ClaimsError;
