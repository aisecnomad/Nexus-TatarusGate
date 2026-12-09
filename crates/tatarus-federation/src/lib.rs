//! Phase 1 identity-provider and cloud STS federation adapters (`RMP-032`, `RMP-034`).
//!
//! Converts cryptographically verified external credentials from Microsoft Entra
//! ID (including Entra Agent ID & On-Behalf-Of), Okta / Ping, Keycloak, AWS STS,
//! and Google Cloud STS into a normalized, tenant-isolated [`FederatedIdentity`]
//! and [`ExchangeBootstrap`] ready for the Token Service's RFC 8693 exchange.
//!
//! # Security invariants
//! - **Zero ambient trust:** the caller selects a configured `(tenant, ProviderKind)`
//!   explicitly; keys are looked up strictly by pinned `(provider, kid)` and
//!   verified via [`tatarus_crypto::jws::verify_compact_pinned`] or
//!   [`tatarus_crypto::jws::verify_compact_rs256_pinned`], with explicit JWS `typ`
//!   and bounded `jti` replay enforcement.
//! - **Strict flow separation:** two-legged (app / agent / workload) tokens
//!   cannot be replayed as three-legged (delegated user) sessions, and every
//!   three-legged flow requires a non-empty user subject and session binding.
//! - **Tenant & audience isolation:** Entra `tid`/`azp`, Okta/Keycloak realm issuer,
//!   paired AWS `(account_id, role_name)` allowlists, and GCP project/pool binding
//!   (`principal://` and `principalSet://`) are checked fail-closed before
//!   returning an [`ExchangeBootstrap`].
//! - **One audience:** gate 2 checks a single audience. Every adapter accepts
//!   `aud` written as a string or as an array of one string when it is the
//!   configured audience, and refuses an empty array or an array of two or
//!   more members with [`FederationError::AudienceMismatch`], even when the
//!   configured audience is among them: such a token is also another
//!   resource's.

pub mod adapters;
pub mod types;

pub use adapters::{
    AwsStsAdapter, AwsStsConfig, EntraAdapter, EntraConfig, FederationRouter, GcpStsAdapter,
    GcpStsConfig, KeycloakAdapter, KeycloakConfig, OktaAdapter, OktaConfig,
};
pub use types::{
    AuthFlow, ExchangeBootstrap, FederatedIdentity, FederationError, MAX_CREDENTIAL_BYTES,
    MAX_FEDERATED_LIFETIME_SECS, MAX_REPLAY_ENTRIES, MAX_REPLAY_ENTRIES_PER_SUBJECT, PinnedKeySet,
    ProviderKind,
};
