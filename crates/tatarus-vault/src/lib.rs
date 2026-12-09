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
//!   direct agent reads, and the proof of `ARCH-176` in two states: the
//!   [`ReleaseProof`] claims a [`ReleaseProofVerifier`] reports
//!   (`DelegationToken` or `CallHandle`), and the sealed
//!   [`VerifiedReleaseProof`] that only [`VerifiedReleaseProof::verify`] makes.
//! - [`broker`]: [`VaultBroker`] enforcing the **250 ms** deadline (`DEP-120`),
//!   fail-closed HTTP `503` + `Retry-After` on tool-route outages (`DEP-121`),
//!   single **60-second** provider credential lease continuation for model
//!   routes only (`DEP-122`), and zero vault calls on uncredentialed routes
//!   (`ARCH-179`).
//!
//! # A release is reachable only through verification (`EM-05`)
//!
//! [`VaultBroker::release_for_egress_verified`] is the one function that
//! releases a credential, and it takes a [`VerifiedReleaseProof`]. Code outside
//! this crate cannot build that type, and no function takes unsealed claims.
//! The crate links no cryptography, so the authentication itself is the
//! [`ReleaseProofVerifier`] port's: its documentation states what an
//! implementation is trusted for.

#![forbid(unsafe_code)]

pub mod auth;
pub mod broker;
pub mod credential;

pub use auth::{
    CallHandleProof, CallerRole, DelegationTokenProof, ExternalVaultKind, MAX_REF_LEN,
    ReleaseProof, ReleaseProofVerifier, SecretRefError, VaultSecretRef, VerifiedReleaseProof,
    compute_call_approval_digest, encode_call_approval_transcript, is_valid_proof_id,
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
