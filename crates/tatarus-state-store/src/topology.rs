//! Three-zone PostgreSQL topology, encryption-from-day-zero enforcement, and
//! Valkey security-vs-volatile instance separation (`RMP-041`, `RMP-042`,
//! `DEP-063`, `DEP-073`, `DEP-077`, `DEP-087`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Minimum distinct availability zones required for PostgreSQL (`RMP-041`).
pub const MIN_POSTGRES_ZONES: usize = 3;

/// Longest zone name accepted, in bytes: one DNS label (`CCA-024`).
pub const MAX_ZONE_NAME_LEN: usize = 63;

/// The one spelling of an availability-zone name that every layer of the state
/// store counts distinctness by (`CCA-024`).
///
/// Surrounding white space is dropped and ASCII letters are lowercased, so
/// `"AZ-1"`, `"az-1"` and `"az-1 "` are the same zone and never pass as three
/// failure domains. What remains must be a DNS label: 1 to
/// [`MAX_ZONE_NAME_LEN`] ASCII letters, digits or hyphens, not starting or
/// ending with a hyphen. Anything else, including any character outside ASCII,
/// is refused as `None` rather than folded, so two names that differ only in a
/// look-alike character are never silently merged or silently kept apart.
#[must_use]
pub fn normalize_zone_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ZONE_NAME_LEN
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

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
    /// A PostgreSQL zone name is not a DNS label after trimming and ASCII
    /// lowercasing: empty, over 63 bytes, a leading or trailing hyphen, or a
    /// character outside ASCII letters, digits and hyphens (`CCA-024`).
    #[error("PostgreSQL zone name {zone:?} is not a DNS label (CCA-024)")]
    InvalidPostgresZoneName {
        /// The offending name as supplied.
        zone: String,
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
    /// Valkey endpoint URL or host:port specification is malformed (`AG-AUD-062`).
    #[error("store `{store}` has an invalid Valkey endpoint")]
    InvalidEndpoint {
        /// Name of the store with invalid endpoint.
        store: String,
    },
}

fn canonical_valkey_host_port(endpoint: &str) -> Option<(String, u16)> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }

    let without_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "redis" | "rediss" | "valkey" | "valkeys"
        ) {
            return None;
        }
        rest
    } else {
        trimmed
    };

    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (raw_ip, rest) = after_open.split_once(']')?;
        let port = if rest.is_empty() {
            6379
        } else {
            let port_str = rest.strip_prefix(':')?;
            let parsed: u16 = port_str.parse().ok()?;
            if parsed == 0 {
                return None;
            }
            parsed
        };
        let ipv6: std::net::Ipv6Addr = raw_ip.trim().parse().ok()?;
        (ipv6.to_string(), port)
    } else if let Some((raw_host, port_str)) = authority.rsplit_once(':') {
        if raw_host.contains(':') {
            return None;
        }
        let parsed: u16 = port_str.parse().ok()?;
        if parsed == 0 {
            return None;
        }
        let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.contains([':', '[', ']']) {
            return None;
        }
        (host, parsed)
    } else {
        let host = authority.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.contains([':', '[', ']']) {
            return None;
        }
        (host, 6379)
    };

    Some((host, port))
}

impl StoreDeploymentConfig {
    /// Validates every Phase 1 deployment security invariant fail-closed
    /// (`RMP-041`, `RMP-042`, `DEP-063`, `AG-AUD-062`).
    ///
    /// # Errors
    /// Returns [`TopologyError`] if ANY store lacks encryption at rest or TLS
    /// in transit, PostgreSQL spans fewer than 3 distinct zones, a Valkey
    /// endpoint is malformed, or Valkey security and volatile instances resolve
    /// to the same `(host, port)`.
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

        let mut distinct_zones = BTreeSet::new();
        for zone in &self.postgres_zones {
            let Some(normalized) = normalize_zone_name(zone) else {
                return Err(TopologyError::InvalidPostgresZoneName { zone: zone.clone() });
            };
            distinct_zones.insert(normalized);
        }
        if distinct_zones.len() < MIN_POSTGRES_ZONES {
            return Err(TopologyError::InsufficientPostgresZones {
                found: distinct_zones.len(),
            });
        }

        let sec_ep =
            canonical_valkey_host_port(&self.valkey_security.endpoint).ok_or_else(|| {
                TopologyError::InvalidEndpoint {
                    store: self.valkey_security.store_name.clone(),
                }
            })?;
        let vol_ep =
            canonical_valkey_host_port(&self.valkey_volatile.endpoint).ok_or_else(|| {
                TopologyError::InvalidEndpoint {
                    store: self.valkey_volatile.store_name.clone(),
                }
            })?;
        if sec_ep == vol_ep {
            return Err(TopologyError::SharedValkeyInstance);
        }

        Ok(())
    }
}
