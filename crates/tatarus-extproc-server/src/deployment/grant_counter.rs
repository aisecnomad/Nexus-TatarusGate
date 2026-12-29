//! Shared PostgreSQL transactional counter for [`tatarus_engine::GrantCounter`].
//!
//! Multi-host deployments cannot rely on a single-host `flock` journal file to
//! enforce `GrantBound::MaxMinorUnits` clauses across replicas. This adapter
//! delegates every debit to `tatarus_proof.debit_grant` over mTLS 1.3 with
//! `synchronous_commit=remote_apply`, failing closed on timeout, overflow,
//! duplicate operation, exceeded ceiling, or uncertain commit.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tatarus_core::{Clock, OperationId, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_engine::{GrantCounter, GrantDebit};
use tatarus_net::IdentitySource;
use tatarus_postgres_replay::{GrantDebitItem, PostgresReplay};
use tokio::runtime::Handle;

use crate::files::read_private;

const MAX_CONFIG_BYTES: u64 = 16 * 1024;
const OPERATION_DOMAIN: &[u8] = b"tatarus.grant-debit.op.v1\0";
/// Maximum duration we wait for a single synchronous-replication grant debit
/// beyond the caller's `now` before the database treats the commit as expired.
const DEBIT_EXPIRY_WINDOW: Duration = Duration::from_secs(5);

/// Private JSON configuration for a shared PostgreSQL task-grant counter.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresGrantCounterConfig {
    /// Primary PostgreSQL `host:port` socket address.
    pub address: SocketAddr,
    /// Exact SPIFFE ID expected on the PostgreSQL server certificate.
    pub identity: SpiffeId,
    /// Target database containing the `tatarus_proof` schema.
    pub database: String,
    /// Least-privilege writer role granted `EXECUTE` on `tatarus_proof.debit_grant`.
    pub writer: String,
}

impl PostgresGrantCounterConfig {
    /// Read and validate a private owner-only JSON configuration file.
    ///
    /// # Errors
    /// Returns an error if the file is unreadable, world/group accessible,
    /// malformed JSON, or names an empty database or writer role.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_private(path, MAX_CONFIG_BYTES).map_err(|err| err.to_string())?;
        let config: Self = serde_json::from_slice(&bytes).map_err(|err| err.to_string())?;
        if config.database.trim().is_empty() || config.writer.trim().is_empty() {
            return Err("postgres grant counter requires non-empty database and writer".to_owned());
        }
        Ok(config)
    }
}

/// Multi-host transactional [`GrantCounter`] backed by [`PostgresReplay`].
pub struct PostgresGrantCounter {
    store: Arc<PostgresReplay>,
    handle: Handle,
    clock: Arc<dyn Clock>,
}

impl PostgresGrantCounter {
    /// Connect to the PostgreSQL primary over mTLS 1.3 and verify least-privilege
    /// `tatarus_proof.debit_grant` grants before admitting any traffic.
    ///
    /// # Errors
    /// Fails closed when mTLS authentication, server SPIFFE pinning, role
    /// privilege checks, or `tatarus_proof.debit_grant` preparation fails.
    pub async fn connect(
        config: &PostgresGrantCounterConfig,
        identity: Arc<IdentitySource>,
        handle: Handle,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        let replay = PostgresReplay::connect(
            identity,
            config.identity.clone(),
            config.address,
            &config.database,
            &config.writer,
        )
        .await
        .map_err(|_| "failed to connect to PostgreSQL grant counter primary".to_owned())?;
        let store = replay
            .with_grant_counter()
            .await
            .map_err(|_| "PostgreSQL role lacks least-privilege grant counter grants".to_owned())?;
        Ok(Self {
            store: Arc::new(store),
            handle,
            clock,
        })
    }
}

fn operation_key(operation: &OperationId) -> Sha256Digest {
    let mut input = Vec::with_capacity(OPERATION_DOMAIN.len().saturating_add(operation.as_str().len()));
    input.extend_from_slice(OPERATION_DOMAIN);
    input.extend_from_slice(operation.as_str().as_bytes());
    sha256(&input)
}

fn convert_charges(charges: &[GrantDebit]) -> Option<Vec<GrantDebitItem>> {
    let mut items = Vec::with_capacity(charges.len());
    for charge in charges {
        let clause = u32::try_from(charge.clause).ok()?;
        items.push(GrantDebitItem {
            clause,
            amount: charge.amount,
            max: charge.max,
            window_ms: charge.window_ms,
        });
    }
    Some(items)
}

impl GrantCounter for PostgresGrantCounter {
    fn debit(
        &self,
        grant: Sha256Digest,
        operation: &OperationId,
        charges: &[GrantDebit],
        now: UnixMillis,
    ) -> bool {
        let Some(items) = convert_charges(charges) else {
            return false;
        };
        let op_key = operation_key(operation);
        let deadline = self.clock.now().max(now).plus(DEBIT_EXPIRY_WINDOW);
        let store = Arc::clone(&self.store);
        let result = if Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| {
                self.handle
                    .block_on(store.debit_grant(grant, op_key, &items, deadline))
            })
        } else {
            self.handle
                .block_on(store.debit_grant(grant, op_key, &items, deadline))
        };
        result.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_key_is_deterministic_and_distinct() {
        let a = OperationId::from_random([1u8; 16]);
        let b = OperationId::from_random([2u8; 16]);
        assert_eq!(operation_key(&a), operation_key(&a));
        assert_ne!(operation_key(&a), operation_key(&b));
    }

    #[test]
    fn convert_charges_rejects_clause_overflow() {
        let ok = convert_charges(&[GrantDebit {
            clause: 3,
            amount: 100,
            max: 500,
            window_ms: 60_000,
        }])
        .unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].clause, 3);
        assert_eq!(ok[0].amount, 100);

        #[cfg(target_pointer_width = "64")]
        {
            let overflow = convert_charges(&[GrantDebit {
                clause: usize::MAX,
                amount: 1,
                max: 1,
                window_ms: 1,
            }]);
            assert!(overflow.is_none());
        }
    }

    #[test]
    fn config_rejects_empty_database_or_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pg.json");
        std::fs::write(
            &path,
            r#"{"address":"127.0.0.1:5432","identity":"spiffe://tatarus.example/ns/db/sa/pg","database":" ","writer":"w"}"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(PostgresGrantCounterConfig::load(&path).is_err());
    }
}
