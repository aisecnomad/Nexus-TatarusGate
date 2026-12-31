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
use std::time::{Duration, Instant};

use serde::Deserialize;
use tatarus_core::limits::deadline::POSTGRES;
use tatarus_core::{Clock, OperationId, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_engine::{GrantCounter, GrantDebit};
use tatarus_net::IdentitySource;
use tatarus_postgres_replay::{GrantDebitError, GrantDebitItem, PostgresReplay};
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::Mutex;

use crate::files::read_private;

const MAX_CONFIG_BYTES: u64 = 16 * 1024;
const OPERATION_DOMAIN: &[u8] = b"tatarus.grant-debit.op.v1\0";
/// Additional wall-clock expiry check. The session's shorter monotonic
/// PostgreSQL deadline still bounds the wait for a durable response.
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
    /// malformed JSON, targets an unspecified/multicast IP or port zero, or
    /// names an invalid PostgreSQL database or writer role identifier.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_private(path, MAX_CONFIG_BYTES).map_err(|err| err.to_string())?;
        let config: Self = serde_json::from_slice(&bytes).map_err(|err| err.to_string())?;
        config.validate()?;
        Ok(config)
    }

    /// Validate routing address and identifier syntax before connecting.
    ///
    /// # Errors
    /// Refuses zero ports, unspecified/multicast IPs, or empty/malformed
    /// database and writer role names.
    pub fn validate(&self) -> Result<(), String> {
        if self.address.port() == 0
            || self.address.ip().is_unspecified()
            || self.address.ip().is_multicast()
        {
            return Err(
                "grant counter postgres config requires a concrete address and port".to_owned(),
            );
        }
        for name in [&self.database, &self.writer] {
            if !(1..=63).contains(&name.len())
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            {
                return Err("invalid grant counter postgres database or writer name".to_owned());
            }
        }
        Ok(())
    }

    async fn open(&self, source: &Arc<IdentitySource>) -> Result<PostgresReplay, GrantDebitError> {
        PostgresReplay::connect_grant_counter(
            Arc::clone(source),
            self.identity.clone(),
            self.address,
            &self.database,
            &self.writer,
        )
        .await
        .map_err(|_| GrantDebitError::Unavailable)
    }
}

/// Multi-host transactional [`GrantCounter`] backed by [`PostgresReplay`].
pub struct PostgresGrantCounter {
    slot: Mutex<Option<PostgresReplay>>,
    config: PostgresGrantCounterConfig,
    source: Arc<IdentitySource>,
    handle: Handle,
    clock: Arc<dyn Clock>,
}

impl PostgresGrantCounter {
    /// Connect to the PostgreSQL primary over mTLS 1.3 and verify least-privilege
    /// `tatarus_proof.debit_grant` grants before admitting any traffic.
    ///
    /// # Errors
    /// Fails closed when configuration validation, mTLS authentication, server
    /// SPIFFE pinning, role privilege checks, or `tatarus_proof.debit_grant`
    /// preparation fails.
    pub async fn connect(
        config: &PostgresGrantCounterConfig,
        identity: Arc<IdentitySource>,
        handle: Handle,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        config.validate()?;
        if !matches!(handle.runtime_flavor(), RuntimeFlavor::MultiThread) {
            return Err("synchronous grant accounting needs a multi-thread runtime".to_owned());
        }
        let store = config.open(&identity).await.map_err(|_| {
            "could not authenticate a dedicated PostgreSQL grant counter writer".to_owned()
        })?;
        Ok(Self {
            slot: Mutex::new(Some(store)),
            config: config.clone(),
            source: identity,
            handle,
            clock,
        })
    }
}

// One deadline covers queueing, fresh authentication and at most one transaction.
// Taking the session out of the slot also retires it on cancellation. Only a
// subsequent request can reconnect after an uncertain commit or identity change.
async fn debit_once<S>(
    slot: &Mutex<Option<S>>,
    reconnect: impl Future<Output = Result<S, GrantDebitError>>,
    debit: impl AsyncFnOnce(&S) -> Result<(), GrantDebitError>,
) -> Result<(), GrantDebitError> {
    let started = Instant::now();
    tokio::time::timeout(POSTGRES, async {
        let mut slot = slot.lock().await;
        // A ready future can win a timeout poll after a scheduler stall.
        // Late waiters must never retire another request's healthy session.
        if started.elapsed() >= POSTGRES {
            return Err(GrantDebitError::Unavailable);
        }
        let session = match slot.take() {
            Some(session) => session,
            None => reconnect.await?,
        };
        if started.elapsed() >= POSTGRES {
            return Err(GrantDebitError::Unavailable);
        }
        let result = debit(&session).await;
        if started.elapsed() >= POSTGRES {
            return Err(GrantDebitError::Unavailable);
        }
        if result != Err(GrantDebitError::Unavailable) {
            *slot = Some(session);
        }
        result
    })
    .await
    .map_err(|_| GrantDebitError::Unavailable)?
}

fn operation_key(operation: &OperationId) -> Sha256Digest {
    let mut input = Vec::with_capacity(
        OPERATION_DOMAIN
            .len()
            .saturating_add(operation.as_str().len()),
    );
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
        let decision = debit_once(&self.slot, self.config.open(&self.source), async |store| {
            store.debit_grant(grant, op_key, &items, deadline).await
        });
        let result = if let Ok(current) = Handle::try_current() {
            if !matches!(current.runtime_flavor(), RuntimeFlavor::MultiThread) {
                // block_in_place would panic and poison the shared engine lock.
                return false;
            }
            tokio::task::block_in_place(|| self.handle.block_on(decision))
        } else {
            self.handle.block_on(decision)
        };
        result.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unavailable_debit_is_never_retried_and_next_request_requires_fresh_authentication() {
        let slot = Mutex::new(Some(1_u8));
        let mut attempts = Vec::new();
        let uncertain = debit_once(
            &slot,
            async { panic!("do not reconnect to retry this operation") },
            async |session| {
                attempts.push(*session);
                Err(GrantDebitError::Unavailable)
            },
        )
        .await;
        assert_eq!(uncertain, Err(GrantDebitError::Unavailable));
        assert_eq!(attempts, [1]);
        assert!(slot.lock().await.is_none());

        let rejected = debit_once(
            &slot,
            async { Err(GrantDebitError::Unavailable) },
            async |_| panic!("cannot debit without authenticated writer"),
        )
        .await;
        assert_eq!(rejected, Err(GrantDebitError::Unavailable));
        assert!(slot.lock().await.is_none());

        let next = debit_once(&slot, async { Ok(2) }, async |session| {
            attempts.push(*session);
            Ok(())
        })
        .await;
        assert_eq!(next, Ok(()));
        assert_eq!(attempts, [1, 2]);
        assert_eq!(*slot.lock().await, Some(2));
    }

    #[tokio::test]
    async fn definitive_refusals_preserve_the_authenticated_session() {
        let slot = Mutex::new(Some(1_u8));
        for error in [GrantDebitError::Duplicate, GrantDebitError::OverLimit] {
            let decision = debit_once(
                &slot,
                async { panic!("unexpected reconnect") },
                async |_| Err(error),
            )
            .await;
            assert_eq!(decision, Err(error));
            assert_eq!(*slot.lock().await, Some(1));
        }
    }

    #[tokio::test]
    async fn expired_waiter_cannot_take_the_session() {
        let slot = Mutex::new(Some(1_u8));
        let holder = slot.lock().await;
        let decision = debit_once(
            &slot,
            async { panic!("waiter must not open a second connection") },
            async |_| panic!("waiter cannot debit through an occupied connection"),
        )
        .await;
        assert_eq!(decision, Err(GrantDebitError::Unavailable));
        assert_eq!(*holder, Some(1));
    }

    #[tokio::test]
    async fn timed_out_or_cancelled_debit_retires_the_session() {
        let slot = Mutex::new(Some(1_u8));
        let mut attempts = Vec::new();
        let timed_out = debit_once(
            &slot,
            async { panic!("unexpected reconnect") },
            async |session| {
                attempts.push(*session);
                std::future::pending().await
            },
        )
        .await;
        assert_eq!(timed_out, Err(GrantDebitError::Unavailable));
        assert_eq!(attempts, [1]);
        assert!(slot.lock().await.is_none());

        tokio::select! {
            biased;
            _ = debit_once(&slot, async { Ok(2) }, async |session| {
                attempts.push(*session);
                std::future::pending().await
            }) => panic!("unexpected decision"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(attempts, [1, 2]);
        assert!(slot.lock().await.is_none());
    }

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
    fn config_rejects_unspecified_zero_port_multicast_and_bad_identifiers() {
        let dir = tempfile::tempdir().unwrap();
        let write_cfg = |name: &str, body: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            path
        };

        let valid = write_cfg(
            "valid.json",
            r#"{"address":"127.0.0.1:5432","identity":"spiffe://tatarus.example/ns/db/sa/pg","database":"tatarus_proof","writer":"grant_writer-1"}"#,
        );
        let parsed = PostgresGrantCounterConfig::load(&valid).unwrap();
        assert_eq!(parsed.database, "tatarus_proof");
        assert_eq!(parsed.writer, "grant_writer-1");

        let oversized = "a".repeat(64);
        let oversized_json = format!(
            r#"{{"address":"127.0.0.1:5432","identity":"spiffe://tatarus.example/ns/db/sa/pg","database":"{oversized}","writer":"grant_writer"}}"#
        );
        for (name, body) in [
            (
                "space-db.json",
                r#"{"address":"127.0.0.1:5432","identity":"spiffe://tatarus.example/ns/db/sa/pg","database":" ","writer":"w"}"#,
            ),
            (
                "zero-port.json",
                r#"{"address":"127.0.0.1:0","identity":"spiffe://tatarus.example/ns/db/sa/pg","database":"db","writer":"w"}"#,
            ),
            (
                "unspecified-v4.json",
                r#"{"address":"0.0.0.0:5432","identity":"spiffe://tatarus.example/ns/db/sa/pg","database":"db","writer":"w"}"#,
            ),
            (
                "unspecified-v6.json",
                r#"{"address":"[::]:5432","identity":"spiffe://tatarus.example/ns/db/sa/pg","database":"db","writer":"w"}"#,
            ),
            (
                "multicast.json",
                r#"{"address":"224.0.0.1:5432","identity":"spiffe://tatarus.example/ns/db/sa/pg","database":"db","writer":"w"}"#,
            ),
            (
                "bad-writer.json",
                r#"{"address":"127.0.0.1:5432","identity":"spiffe://tatarus.example/ns/db/sa/pg","database":"db","writer":"w;DROP TABLE x"}"#,
            ),
            ("oversized-db.json", oversized_json.as_str()),
        ] {
            let path = write_cfg(name, body);
            assert!(
                PostgresGrantCounterConfig::load(&path).is_err(),
                "{name} must be rejected"
            );
        }
    }

    #[test]
    fn config_validate_rejects_invalid_addresses_and_identifiers() {
        let identity = SpiffeId::parse("spiffe://tatarus.example/ns/db/sa/pg").unwrap();
        let make = |addr: &str, database: &str, writer: &str| PostgresGrantCounterConfig {
            address: addr.parse().unwrap(),
            identity: identity.clone(),
            database: database.to_owned(),
            writer: writer.to_owned(),
        };

        assert!(
            make("127.0.0.1:5432", "tatarus_proof", "grant_writer-1")
                .validate()
                .is_ok()
        );

        for bad_addr in [
            "127.0.0.1:0",
            "0.0.0.0:5432",
            "[::]:5432",
            "224.0.0.1:5432",
            "[ff02::1]:5432",
        ] {
            assert!(
                make(bad_addr, "tatarus_proof", "grant_writer")
                    .validate()
                    .is_err(),
                "expected address {bad_addr} to be rejected"
            );
        }

        let too_long = "a".repeat(64);
        for bad_ident in ["", " ", "db;drop", "role name", "a.b", too_long.as_str()] {
            assert!(
                make("127.0.0.1:5432", bad_ident, "grant_writer")
                    .validate()
                    .is_err(),
                "expected database {bad_ident:?} to be rejected"
            );
            assert!(
                make("127.0.0.1:5432", "tatarus_proof", bad_ident)
                    .validate()
                    .is_err(),
                "expected writer {bad_ident:?} to be rejected"
            );
        }
    }
}
