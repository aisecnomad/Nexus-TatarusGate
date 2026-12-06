//! Phase 1 Token Service, Minimal Signed Entry Catalog, and OAuth 2.1 Resource Server
//! (`RMP-020`, `RMP-028..031`, `RMP-033`, `RMP-043`, `RMP-045`, `RMP-047`, `REV-012..023`).
//!
//! Every call inside Nexus TatarusGate carries cryptographic proof of who sent it (`act`, `pod_uid`,
//! and sender-constrained `cnf`), who originated the delegation tree (`sub`, pseudonymous
//! [`tatarus_core::UserHandle`] or scheduled [`tatarus_core::SpiffeId`]), which single backend may
//! accept it (`aud`), and how many agentic hops remain (`hops_left`).
//!
//! # Core Guarantees
//!
//! 1. **Key-Manager-Certified Working Keys (`RMP-031`):** Signing keys use
//!    [`tatarus_trust::WorkingKeyClass::TokenSigning`] certified by [`tatarus_crypto::RootKeyClass::Issuer`]
//!    and are verified via [`tatarus_crypto::jws::verify_compact_pinned`] (`DEL-012`, `RMP-020`).
//! 2. **Pod-Instance & Sender Binding (`RMP-029`, `RMP-030`):** Every token binds `pod_uid` and
//!    `cnf` (`x5t#S256` mTLS certificate thumbprint and optional `jkt` DPoP thumbprint). Presenting
//!    a token from a different pod replica of the same workload is refused.
//! 3. **Minimal Signed Entry Catalog & One-Agent-Per-Identity (`RMP-028`, `RMP-043`):** Signed DSSE
//!    stand-in catalog verified against [`tatarus_trust::TrustRoots`], rejecting any single-byte
//!    tampering and refusing duplicate workload identities at admission.
//! 4. **RFC 8693 Exchange, State Isolation, Hop Spending & 15-Minute Renewal (`RMP-031`, `RMP-045`):**
//!    Tracks `TxnRecord`s with [`tatarus_registry::StateIsolation`], spends hops strictly by target
//!    `agentic` kind, enforces the 15-minute renewal window (`RENEWAL_WINDOW`), enforces High-Assurance
//!    Mode (`high_assurance`), and blocks all seven revocation target classes (`REV-012..023`) plus
//!    authenticated IdP session cutoffs (`RMP-033`).

pub mod claims;
pub mod entry_file;
pub mod service;

pub use claims::{
    AT_JWT_TYP, DelegationClaims, MAX_COMPACT_TOKEN_BYTES, OAuthResourceServer, PeerBinding,
    ResourceVerifyError, SenderConfirmation, TokenHeader, VerifiedAccessToken,
};
pub use entry_file::{
    CatalogError, MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc,
    SignedEntryCatalog, sign_minimal_entry_catalog,
};
pub use service::{
    ExchangeCaller, ExchangeRequest, HighAssuranceCostSample, MintError, MintedToken,
    RenewalRequest, RevocationSelector, RevocationSet, RootMintRequest, TokenService, TxnRecord,
    measure_assurance_cost,
};
