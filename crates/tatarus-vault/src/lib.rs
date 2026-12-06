//! Credential vault adapters for Nexus TatarusGate.
//!
//! A vault stores encrypted credentials and releases them only when the
//! enforcement point presents a delegation context that satisfies the
//! credential's release policy. The credential value is never logged, never
//! placed in a receipt, never sent as a span attribute and never stored in a
//! token or policy document.
//!
//! # Trait
//!
//! The [`Vault`] trait is synchronous and has no `async_trait` dependency,
//! matching the [`tatarus_pep::Ports`] pattern. Each method takes an
//! immutable `&self`, so one vault instance can be shared behind an `Arc`.
//!
//! # Adapters
//!
//! | Adapter | Backend | Use |
//! |---|---|---|
//! | [`memory::InMemoryVault`] | In-process `HashMap` | Tests and local evaluation |
//!
//! Production adapters (HashiCorp Vault, AWS Secrets Manager) are planned
//! for Phase 4. The trait surface is designed so they can be added without
//! changing the enforcement pipeline.
//!
//! # Security properties
//!
//! * **Origin pinning**: every credential carries a list of canonical
//!   resource URIs from which it may be released. A request from any other
//!   origin is denied.
//! * **Trust-tier floor**: a credential may require a minimum trust tier.
//! * **Per-tree usage limits**: a credential may cap its releases within a
//!   single delegation tree, preventing run-away loops from draining a
//!   quota.
//! * **Approval binding**: a credential may require a human-approval ticket
//!   before release.
//! * **AAD binding**: the in-memory adapter seals credentials with
//!   AES-256-GCM, binding tenant, entry ID and credential kind into the
//!   associated data via [`tatarus_crypto::frame_fields`]. A sealed value
//!   from one tenant or one entry cannot be opened as another.

pub mod credential;
pub mod entry;
pub mod error;
pub mod memory;
pub mod policy;
pub mod request;

pub use credential::{CredentialKind, CredentialValue};
pub use entry::VaultEntryId;
pub use error::VaultError;
pub use policy::ReleasePolicy;
pub use request::{
    ReleaseRequest, ReleaseResponse, RevokeRequest, StoreRequest, StoreResponse,
};

/// A credential vault.
///
/// Implementations must be safe to share behind an `Arc`: every method takes
/// `&self`. An implementation that talks to an external service may block
/// the thread; callers on the enforcement hot path should use
/// `spawn_blocking` or a dedicated thread pool.
///
/// # Errors
///
/// Every method returns [`VaultError`]. A policy denial (`OriginMismatch`,
/// `TrustTierInsufficient`, `PolicyDenied`, `UsageLimitReached`) means the
/// request is permanently refused for this context. Only
/// [`VaultError::Unavailable`] should be retried.
pub trait Vault: Send + Sync {
    /// Seals and stores a credential under a new entry ID.
    ///
    /// The vault generates the [`VaultEntryId`]; the caller never chooses
    /// it. The credential value is sealed before it reaches persistent
    /// storage, using associated data that binds the tenant and the new
    /// entry ID.
    ///
    /// # Errors
    /// Returns [`VaultError::AlreadyExists`] if a race produced a
    /// duplicate entry ID (astronomically unlikely with random UUIDs),
    /// or [`VaultError::Unavailable`] on a backend failure.
    fn store(&self, request: StoreRequest) -> Result<StoreResponse, VaultError>;

    /// Evaluates the release policy and, if it passes, unseals and returns
    /// the credential value.
    ///
    /// The caller must present the delegation context (origin, trust tier,
    /// delegation-tree ID and optional approval ticket). Every check in the
    /// release policy runs before the credential is unsealed.
    ///
    /// # Errors
    /// Returns one of the policy-denial variants, [`VaultError::Sealed`]
    /// if the stored bytes are not authentic, or
    /// [`VaultError::Unavailable`] on a backend failure.
    fn release(&self, request: &ReleaseRequest) -> Result<ReleaseResponse, VaultError>;

    /// Marks a credential as revoked so that future release requests return
    /// [`VaultError::CredentialNotFound`].
    ///
    /// Revocation is irreversible within a vault instance. The sealed bytes
    /// are retained for audit but are never unsealed again.
    ///
    /// # Errors
    /// Returns [`VaultError::CredentialNotFound`] when the entry does not
    /// exist or is already revoked, or [`VaultError::Unavailable`] on a
    /// backend failure.
    fn revoke(&self, request: &RevokeRequest) -> Result<(), VaultError>;
}
