//! Three-zone PostgreSQL topology, encryption-from-day-zero enforcement, and
//! Valkey security-vs-volatile instance separation (`RMP-041`, `RMP-042`,
//! `DEP-063`, `DEP-073`, `DEP-077`, `DEP-087`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Minimum distinct availability zones required for PostgreSQL (`RMP-041`).
pub const MIN_POSTGRES_ZONES: usize = 3;

/// Encryption posture of a single backing data store (`RMP-042`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreEncryptionConfig {
    /// Logical store name (e.g., `"postgres-token-db"`, `"valkey-security"`).
    pub store_name: String,
    /// Storage endpoint URI or host:port.
    pub endpoint: String,
    /// Whether storage encryption at rest is enabled (`RMP-042` requires `true`).
    pub encryption_at_rest: bool,
    /// Whether TLS 1.3 in-transit encryption is enabled (`RMP-042` requires `true`).
    pub tls_in_transit: bool,
}

/// Complete Phase 1 state-store deployment configuration validated before startup
/// (`RMP-041`, `RMP-042`, `DEP-063`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreDeploymentConfig {
    /// PostgreSQL primary + standby store config.
    pub postgres: StoreEncryptionConfig,
    /// Distinct availability zones hosting PostgreSQL instances (`>= 3`, `RMP-041`).
    pub postgres_zones: Vec<String>,
    /// Valkey security instance (taint flags, budget counters, read leases; `DEP-047`).
    pub valkey_security: StoreEncryptionConfig,
    /// Valkey volatile instance (rate counters, replay caches, leases; `DEP-089`).
    pub valkey_volatile: StoreEncryptionConfig,
    /// Object-lock store for receipts and checkpoints (`DEP-059`).
    pub object_lock_receipts: StoreEncryptionConfig,
}

/// Errors returned when validating a [`StoreDeploymentConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TopologyError {
    /// A store reported encryption at rest or in transit disabled (`RMP-042`).
    #[error(
        "store `{store}` has encryption disabled; every store must be encrypted from day 0 (RMP-042)"
    )]
    UnencryptedStore {
        /// Name of the non-compliant store.
        store: String,
    },
    /// PostgreSQL is deployed in fewer than 3 distinct availability zones (`RMP-041`).
    #[error("PostgreSQL must span at least 3 distinct zones, found {found} (RMP-041)")]
    InsufficientPostgresZones {
        /// Number of distinct zones configured.
        found: usize,
    },
    /// Valkey security state and volatile caches share the same instance (`DEP-063`).
    #[error("Valkey security instance and volatile cache instance must be separate (DEP-063)")]
    SharedValkeyInstance,
    /// Endpoint string is empty.
    #[error("store `{store}` endpoint is empty")]
    EmptyEndpoint {
        /// Name of the store with missing endpoint.
        store: String,
    },
}

impl StoreDeploymentConfig {
    /// Validates every Phase 1 deployment security invariant fail-closed
    /// (`RMP-041`, `RMP-042`, `DEP-063`).
    ///
    /// # Errors
    /// Returns [`TopologyError`] if ANY store lacks encryption at rest or TLS
    /// in transit, PostgreSQL spans fewer than 3 distinct zones, or Valkey
    /// security and volatile instances share an endpoint.
    pub fn validate(&self) -> Result<(), TopologyError> {
        for cfg in [
            &self.postgres,
            &self.valkey_security,
            &self.valkey_volatile,
            &self.object_lock_receipts,
        ] {
            if cfg.endpoint.trim().is_empty() {
                return Err(TopologyError::EmptyEndpoint {
                    store: cfg.store_name.clone(),
                });
            }
            if !cfg.encryption_at_rest || !cfg.tls_in_transit {
                return Err(TopologyError::UnencryptedStore {
                    store: cfg.store_name.clone(),
                });
            }
        }

        let distinct_zones: BTreeSet<String> = self
            .postgres_zones
            .iter()
            .map(|z| z.trim().to_ascii_lowercase())
            .filter(|z| !z.is_empty())
            .collect();
        if distinct_zones.len() < MIN_POSTGRES_ZONES {
            return Err(TopologyError::InsufficientPostgresZones {
                found: distinct_zones.len(),
            });
        }

        if self
            .valkey_security
            .endpoint
            .trim()
            .eq_ignore_ascii_case(self.valkey_volatile.endpoint.trim())
        {
            return Err(TopologyError::SharedValkeyInstance);
        }

        Ok(())
    }
}
