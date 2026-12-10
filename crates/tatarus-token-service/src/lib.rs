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

pub mod claims;
pub mod entry_file;
pub mod intent_feed;
pub mod service;

pub use claims::{
    AT_JWT_TYP, DelegationActorChain, DelegationClaims, MAX_COMPACT_TOKEN_BYTES,
    OAuthResourceServer, PeerBinding, ResourceVerifyError, SenderConfirmation, TokenScope,
    VerifiedAccessToken, pin_certified_issuer_keys, verify_token_cryptography_and_profile,
};
pub use entry_file::{
    CatalogError, MAX_LIMIT_ARGUMENT_BYTES, MIN_ENTRY_REVIEWERS, MinimalAgentEntry,
    MinimalBackendEntry, MinimalEntryCatalogDoc, SignedEntryCatalog, sign_minimal_entry_catalog,
};
pub use intent_feed::{
    DEFAULT_PAGE_RECORDS, FeedError, FeedReport, FeedUnavailable, IntentFeed, MAX_PAGE_RECORDS,
    RecordSource,
};
pub use service::{
    ADVISORY_LABEL_MAX, ApprovedCall, ApprovedExchange, ApprovedExchangeError,
    ENDED_SESSION_RETENTION, EdgeSession, ExchangeCaller, ExchangeRequest, FederatedMint,
    FederatedRootMintRequest, ForwardedProof, HighAssuranceCostSample, IntentRegistration,
    MAX_INTENT_CALL_WINDOW, MAX_INTENTS_ON_RECORD, MintError, MintedToken, OutcomeRegistration,
    RenewalRequest, RevocationSelector, RevocationSet, RootMintRequest, SUPERSEDED_KEY_GRACE,
    SessionSweep, StoreSize, TokenService, TxnRecord, Withdrawn, measure_assurance_cost,
    valid_advisory_label,
};
pub use tatarus_approval::{ApprovalError, ExclusionContext, Redemption, Ticket};
pub use tatarus_federation::{
    AuthFlow, FederatedIdentity, FederationError, FederationRouter, ProviderKind,
};
pub use tatarus_idp_events::IssuerName;
pub use tatarus_idp_session::{
    Ceiling, Expectation, IntrospectionReply, Introspector, NoAnswer, Refusal as SessionRefusal,
    SessionKey, SessionPolicy, Signals, TreeEnding, TreeRevocationSink,
};
pub use tatarus_registry::CumulativeLimit;
pub use tatarus_token::{ActorChain, Confirmation, IssuerKeys, Scope, VerifiedToken, WorkingKey};
