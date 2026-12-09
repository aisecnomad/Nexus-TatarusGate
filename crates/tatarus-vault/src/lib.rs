//! External vault adapters and short-lived egress credential broker for Nexus
//! TatarusGate (`vault`).
//!
//! Delivers the Phase 2 external vault adapter layer (`PRIN-133`, `ARCH-071`,
//! `ARCH-072`, `ARCH-176..179`, `DEP-120..122`, `RMP-058`):
//!
//! - [`credential`]: [`EgressCredential`] with `Zeroize` on drop, `Debug`
//!   redaction, CRLF header-injection defense, short-lived TTL enforcement,
//!   refresh-token rejection (`ARCH-177`), and defense-in-depth agent-response
//!   scrubbing (`PRIN-133`, `ARCH-072`).
//! - [`auth`]: path-traversal-safe [`VaultSecretRef`], [`CallerRole`] blocking
//!   direct agent reads, and the opaque [`ReleaseProof`] (`DelegationToken` or
//!   `CallHandle` per `ARCH-176`), sealed into a [`VerifiedReleaseProof`] from
//!   the [`ProofClaims`] a [`ReleaseProofVerifier`] states and accepted by the
//!   broker in no other form (CR-25).
//! - [`broker`]: [`VaultBroker`] enforcing the **250 ms** deadline (`DEP-120`),
//!   fail-closed HTTP `503` + `Retry-After` on tool-route outages (`DEP-121`),
//!   single **60-second** provider credential lease continuation for model
//!   routes only (`DEP-122`), and zero vault calls on uncredentialed routes
//!   (`ARCH-179`).

#![forbid(unsafe_code)]

pub mod auth;
pub mod broker;
pub mod credential;

pub use auth::{
    CallHandleClaims, CallHandleProof, CallerRole, DelegationTokenClaims, DelegationTokenProof,
    ExternalVaultKind, MAX_REF_LEN, ProofClaims, ReleaseProof, ReleaseProofVerifier,
    SecretRefError, VaultSecretRef, VerifiedReleaseProof, compute_call_approval_digest,
    encode_call_approval_transcript, is_valid_proof_id,
};
pub use broker::{
    ApprovalHasher, DEFAULT_VAULT_RETRY_AFTER_SECS, ExternalVaultPort, InMemoryExternalVault,
    MAX_MODEL_LEASES, MAX_SINGLE_USE_PROOF_LIFETIME, MAX_TRACKED_CALL_HANDLES,
    MAX_TRACKED_PER_TENANT, MODEL_ROUTE_OUTAGE_LEASE, RawVaultReply, ReleaseOutcome, RouteKind,
    StoredVaultSecret, VAULT_DEADLINE, VaultBroker, VaultDenyReason, VaultError, VaultOutage,
    VerifiedCredentialReleaseRequest,
};
pub use credential::{
    CredentialError, CredentialKind, DEFAULT_MAX_CREDENTIAL_TTL, EgressCredential,
    MAX_SHORT_LIVED_CREDENTIAL_TTL, MIN_CREDENTIAL_SECRET_LEN, MIN_SECRET_LEN,
};
