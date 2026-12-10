//! Phase 1 Token Service, Minimal Signed Entry Catalog, and Resource Server Adapters
//! (`RMP-020`, `RMP-028..031`, `RMP-033`, `RMP-043`, `RMP-045`, `RMP-047`, `REV-012..023`).
//!
//! Composes directly over [`tatarus_token`] (Round 13 `V25` decision):
//! - **Single Token Profile & Transactional Mint Core ([`tatarus_token`]):** Canonical ES256
//!   `at+jwt` [`DelegationClaims`], [`WorkingKey`]/[`IssuerKeys`] certification pinning,
//!   [`tatarus_token::TreeRecord`] call/hop/window state, [`tatarus_token::Lineage`] scope
//!   narrowing, and [`tatarus_token::mint`] CAS transactions.
//! - **Minimal Signed Entry Catalog (`RMP-028`, `RMP-043`):** Two-reviewer DSSE stand-in catalog
//!   enforcing one-agent-per-identity admission and single-byte tamper rejection.
//! - **Mint & Renewal Revocation Set (`REV-012..023`, `RMP-033`, `V23`):** Synchronous checks of
//!   every [`RevocationSelector`] (tree, workload, pod, subject, backend, tool, tenant namespace
//!   and advisory label, plus the authenticated IdP [`RevocationSelector::SessionCutoff`]) against
//!   the edge initiator, the actor, the audience and every upstream actor in the token's chain.
//! - **Service & Forwarding-Gateway Egress Binding (`ADR 0006`, `RMP-031`):** Supports direct actor
//!   mTLS, endpoint-vouched gateway forwarding within the 15-minute renewal window, and
//!   request-bound SVID proof exchange via [`tatarus_exchange_proof`].
//! - **Tree State at the Mint ([`TreeStateLookup`]):** Every exchange and renewal reads the
//!   tree's authoritative taint record, its durable revocation standing and the callee's
//!   destructive and external-sink facts through a port the host configures, and gives them to
//!   the exchange rules as read. No lookup, or one that does not answer, mints nothing.
//! - **Self-Protection ([`RateLimits`]):** `TOKENS_PER_SECOND_PER_CALLER` and
//!   `DELEGATIONS_PER_HOUR_PER_ROOT` are enforced on every mint, exchange and renewal, on the
//!   process's monotonic clock, in tables of bounded size that refuse what they cannot count.
//!   Only an authenticated workload's share is spent (a root mint's user's, an exchange's peer
//!   or the actor an admitted gateway speaks for), and a tree's hour only by callers shown to
//!   be its token's to use, with a mint refused for an outage given its count back.
//! - **Durable State ([`TreeStore`], ADR 0017):** every tree, lineage record, dispatch intent,
//!   pod binding and reservation lives behind a store port. [`EphemeralStore`] keeps them in
//!   memory, for tests and evaluation, and is what [`TokenService::new`] builds;
//!   [`JournaledStore`] appends every transition to a checksummed, hash-chained `tatarus-wal`
//!   framed log before the mint is acknowledged (one append per mint) and rebuilds the indexes
//!   by replay at open, so a service resumed with [`TokenService::resume`] still exchanges and
//!   renews every live tree. A revocation that ends trees is part of that state once the host
//!   applies it ([`TokenService::apply_revocation`]).
//! - **Two-Step Working-Key Rotation:** the next key is certified and published
//!   ([`TokenService::prepare_next_working_key`]) before it signs
//!   ([`TokenService::activate_prepared_working_key`]); [`TokenService::rotation_due`] says when,
//!   and a superseded key stays verifiable for [`DEFAULT_SUPERSEDED_KEY_GRACE`] unless the
//!   service was built with another grace. Every activation and every early retirement is
//!   journaled by the key's thumbprint, and [`TokenService::resume`] takes only the key the
//!   journal last activated.

pub mod claims;
pub mod entry_file;
pub mod service;
pub mod store;

pub use claims::{
    AT_JWT_TYP, DelegationActorChain, DelegationClaims, MAX_COMPACT_TOKEN_BYTES,
    OAuthResourceServer, PeerBinding, ResourceVerifyError, SenderConfirmation, TokenScope,
    VerifiedAccessToken, pin_certified_issuer_keys, verify_token_cryptography_and_profile,
};
pub use entry_file::{
    CatalogError, MIN_ENTRY_REVIEWERS, MinimalAgentEntry, MinimalBackendEntry,
    MinimalEntryCatalogDoc, SignedEntryCatalog, sign_minimal_entry_catalog,
};
pub use service::{
    DEFAULT_SUPERSEDED_KEY_GRACE, ExchangeCaller, ExchangeRequest, ForwardedProof,
    HighAssuranceCostSample, IntentRegistration, MAX_INTENT_CALL_WINDOW, MAX_INTENTS_ON_RECORD,
    MAX_RATE_LIMIT_ENTRIES, MintError, MintedToken, RateLimits, RenewalRequest, RevocationSelector,
    RevocationSet, RootMintRequest, SUPERSEDED_KEY_GRACE, StoreSize, TokenService, TreeState,
    TreeStateLookup, TreeStateQuery, TreeStateUnavailable, TxnRecord, WorkingKeyMaterial,
    measure_assurance_cost,
};
pub use store::{
    EphemeralStore, Fault, JournalError, JournalReport, JournaledStore, StoreHealth, StoreState,
    StoreUnavailable, Transition, TreeStore,
};
pub use tatarus_token::{ActorChain, Confirmation, IssuerKeys, Scope, VerifiedToken, WorkingKey};
