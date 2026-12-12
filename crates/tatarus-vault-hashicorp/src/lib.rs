//! The external vault port of `tatarus-vault` over a real HashiCorp Vault or
//! OpenBao server (`RMP-058`, `ARCH-071`).
//!
//! [`HashiCorpVault`] implements [`tatarus_vault::ExternalVaultPort`], the
//! port the egress broker asks for a third-party credential when a tool call
//! needs one. For each call it:
//!
//! - looks the reference up in a closed table from the configuration, and
//!   asks nothing for a reference that is not there;
//! - reads the secret with `GET` over the mutual TLS client of
//!   `tatarus-net`, from a Vault listener that proves a configured SPIFFE
//!   ID, inside the broker's 250 ms deadline (`DEP-120`);
//! - releases only a value that Vault leased, from a mount whose type is
//!   the engine the configuration names, with the lease as its life, or
//!   what is left of the Vault token's life if that is shorter, so that a
//!   stored secret, which does not expire, is never released as a
//!   short-lived one (`ARCH-177`).
//!
//! It logs in with Vault's TLS certificate auth method and the workload's
//! own SVID: the configuration holds no Vault token, role ID or secret ID.
//!
//! What the broker does with the reply (the checks of `ARCH-177`, the clamp
//! to the authorising proof, the 503 on an outage and the model route's
//! lease) is not repeated here. Nothing in the workspace starts this adapter
//! yet: see the known limits.
//!
//! # Example
//!
//! ```no_run
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! use tatarus_core::{SpiffeId, SystemClock};
//! use tatarus_net::{Address, Client, Destination, ExpectedServer, IdentitySource};
//! use tatarus_vault::CredentialKind;
//! use tatarus_vault_hashicorp::{CertLogin, HashiCorpConfig, HashiCorpVault, SecretSpec};
//!
//! # fn run(identity: Arc<IdentitySource>) -> Result<(), Box<dyn std::error::Error>> {
//! let config = HashiCorpConfig {
//!     server: Destination {
//!         address: Address::from("127.0.0.1:8200".parse::<std::net::SocketAddr>()?),
//!         expected: ExpectedServer::Exact(SpiffeId::parse(
//!             "spiffe://prod.example/ns/vault/sa/vault",
//!         )?),
//!     },
//!     login: CertLogin::cert("tatarus-gateway"),
//!     secrets: vec![SecretSpec {
//!         tenant_id: "acme".to_owned(),
//!         reference: "billing/api-key".to_owned(),
//!         vault_path: "database/creds/billing".to_owned(),
//!         engine: "database".to_owned(),
//!         field: "password".to_owned(),
//!         header_name: "x-api-key".to_owned(),
//!         header_prefix: String::new(),
//!         kind: CredentialKind::ShortLivedApiKey,
//!     }],
//! };
//! let mut vault = HashiCorpVault::start(config, Client::new(identity), Arc::new(SystemClock))?;
//! vault.probe(Duration::from_secs(5))?;
//! // Hand `vault` to `VaultBroker::release_for_egress` as the port.
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

// Reuse the loopback Vault fixture for worker interleavings.
#[cfg(test)]
extern crate self as tatarus_vault_hashicorp;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;

mod config;
mod reply;
mod vault;

pub use config::{
    CertLogin, ConfigError, HashiCorpConfig, MAX_ENGINE_LEN, MAX_FIELD_LEN, MAX_LOGIN_NAME_LEN,
    MAX_VAULT_PATH_LEN, SecretSpec,
};
pub use vault::{HashiCorpError, HashiCorpVault, MAX_PROBE_TIMEOUT};
