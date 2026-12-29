//! Shared WebAuthn authenticator signature-counter authority (`APR-023`).
//!
//! Single-process in-memory counters lose state across process restarts and do
//! not protect multi-replica deployments against cloned-authenticator replay.
//! [`PostgresAuthenticatorCounter`] delegates monotonic `signCount` enforcement
//! to `tatarus_proof.advance_authenticator_counter` over mTLS 1.3 with
//! `synchronous_commit=remote_apply`, failing closed on timeout, uncertain
//! commit, or rollback.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tatarus_core::limits::deadline::POSTGRES;
use tatarus_core::{Clock, SpiffeId};
use tatarus_crypto::b64url_decode_strict;
use tatarus_net::IdentitySource;
use tatarus_postgres_replay::{AuthenticatorCounterError, PostgresReplay};
use tatarus_registry::CredentialId;
use tokio::sync::Mutex;

use crate::desk::BoxFuture;

/// Additional wall-clock expiry check. The shorter monotonic `POSTGRES`
/// deadline still bounds the wait for a durable synchronous-standby response.
const ADVANCE_EXPIRY_WINDOW: Duration = Duration::from_secs(5);

/// Outcome of advancing a shared WebAuthn authenticator signature counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CounterError {
    /// A nonzero signature counter failed to advance strictly past the durably
    /// recorded value (cloned authenticator or replay).
    #[error("authenticator signature counter did not advance")]
    Rollback,
    /// The counter authority could not confirm a durable update within budget.
    #[error("authenticator counter authority is unavailable")]
    Unavailable,
}

/// Shared authority that atomically verifies and advances WebAuthn `signCount`
/// values across restarts and replicas.
pub trait AuthenticatorCounterStore: Send + Sync {
    /// Verify that `next_count` strictly advances the durably stored counter
    /// for `(rp_id, credential_id)` (allowing `0 -> 0` per WebAuthn Level 3)
    /// and persist `next_count` before returning `Ok(())`.
    fn advance<'a>(
        &'a self,
        rp_id: &'a str,
        credential_id: &'a CredentialId,
        next_count: u32,
    ) -> BoxFuture<'a, Result<(), CounterError>>;
}

/// Pinned PostgreSQL server identity and least-privilege writer configuration
/// for shared WebAuthn authenticator counters.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresAuthenticatorCounterConfig {
    /// Primary PostgreSQL `host:port` socket address.
    pub address: SocketAddr,
    /// Exact SPIFFE ID expected on the PostgreSQL server certificate.
    pub identity: SpiffeId,
    /// Target database containing the `tatarus_proof` schema.
    pub database: String,
    /// Dedicated writer role granted `EXECUTE` solely on
    /// `tatarus_proof.advance_authenticator_counter`.
    pub writer: String,
}

impl PostgresAuthenticatorCounterConfig {
    /// Parse and validate configuration bytes read from a private owner-only file.
    ///
    /// # Errors
    /// Refuses malformed JSON, unknown fields, unspecified/multicast addresses,
    /// zero ports, or invalid PostgreSQL identifier names.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, String> {
        let config: Self = serde_json::from_slice(bytes).map_err(|err| err.to_string())?;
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
                "authenticator counter postgres config requires a concrete address and port"
                    .to_owned(),
            );
        }
        for name in [&self.database, &self.writer] {
            if !(1..=63).contains(&name.len())
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            {
                return Err(
                    "invalid authenticator counter postgres database or writer name".to_owned(),
                );
            }
        }
        Ok(())
    }

    async fn open(&self, source: &Arc<IdentitySource>) -> Result<PostgresReplay, CounterError> {
        PostgresReplay::connect_authenticator_counter(
            Arc::clone(source),
            self.identity.clone(),
            self.address,
            &self.database,
            &self.writer,
        )
        .await
        .map_err(|_| CounterError::Unavailable)
    }
}

/// Multi-host durable [`AuthenticatorCounterStore`] backed by [`PostgresReplay`].
pub struct PostgresAuthenticatorCounter {
    slot: Mutex<Option<PostgresReplay>>,
    config: PostgresAuthenticatorCounterConfig,
    source: Arc<IdentitySource>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for PostgresAuthenticatorCounter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresAuthenticatorCounter")
            .field("address", &self.config.address)
            .field("identity", &self.config.identity)
            .finish_non_exhaustive()
    }
}

impl PostgresAuthenticatorCounter {
    /// Connect to the PostgreSQL primary over mTLS 1.3 and verify exclusive
    /// `tatarus_proof.advance_authenticator_counter` writer privileges before
    /// admitting any ceremony traffic.
    ///
    /// # Errors
    /// Fails closed when configuration validation, mTLS authentication, server
    /// SPIFFE pinning, exclusive role privilege checks, or statement
    /// preparation fails.
    pub async fn connect(
        config: &PostgresAuthenticatorCounterConfig,
        identity: Arc<IdentitySource>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        config.validate()?;
        let store = config.open(&identity).await.map_err(|_| {
            "could not authenticate a dedicated PostgreSQL authenticator counter writer".to_owned()
        })?;
        Ok(Self {
            slot: Mutex::new(Some(store)),
            config: config.clone(),
            source: identity,
            clock,
        })
    }
}

// One deadline covers queueing, fresh authentication and at most one
// transaction. Taking the session out of the slot also retires it on
// cancellation or uncertain commit; only a subsequent request may reconnect.
async fn advance_once_within<S>(
    slot: &Mutex<Option<S>>,
    budget: Duration,
    reconnect: impl Future<Output = Result<S, CounterError>>,
    advance: impl AsyncFnOnce(&S) -> Result<(), CounterError>,
) -> Result<(), CounterError> {
    let started = Instant::now();
    tokio::time::timeout(budget, async {
        let mut slot = slot.lock().await;
        // A ready future can win a timeout poll after a scheduler stall.
        // Late waiters must never retire another request's healthy session.
        if started.elapsed() >= budget {
            return Err(CounterError::Unavailable);
        }
        let session = match slot.take() {
            Some(session) => session,
            None => reconnect.await?,
        };
        if started.elapsed() >= budget {
            return Err(CounterError::Unavailable);
        }
        let result = advance(&session).await;
        if started.elapsed() >= budget {
            return Err(CounterError::Unavailable);
        }
        if result != Err(CounterError::Unavailable) {
            *slot = Some(session);
        }
        result
    })
    .await
    .map_err(|_| CounterError::Unavailable)?
}

async fn advance_once<S>(
    slot: &Mutex<Option<S>>,
    reconnect: impl Future<Output = Result<S, CounterError>>,
    advance: impl AsyncFnOnce(&S) -> Result<(), CounterError>,
) -> Result<(), CounterError> {
    advance_once_within(slot, POSTGRES, reconnect, advance).await
}

fn map_error(error: AuthenticatorCounterError) -> CounterError {
    match error {
        AuthenticatorCounterError::Rollback => CounterError::Rollback,
        AuthenticatorCounterError::Unavailable => CounterError::Unavailable,
    }
}

fn counter_key(credential_id: &CredentialId) -> Result<Vec<u8>, CounterError> {
    // Match the bytea key used by WebAuthn clients. A 1023-byte credential
    // becomes 1364 characters in the Registry's base64url transport form.
    b64url_decode_strict(credential_id.as_str()).map_err(|_| CounterError::Unavailable)
}

impl AuthenticatorCounterStore for PostgresAuthenticatorCounter {
    fn advance<'a>(
        &'a self,
        rp_id: &'a str,
        credential_id: &'a CredentialId,
        next_count: u32,
    ) -> BoxFuture<'a, Result<(), CounterError>> {
        Box::pin(async move {
            let cred_bytes = counter_key(credential_id)?;
            let deadline = self.clock.now().plus(ADVANCE_EXPIRY_WINDOW);
            advance_once(
                &self.slot,
                Box::pin(self.config.open(&self.source)),
                async |store| {
                    store
                        .advance_authenticator_counter(rp_id, &cred_bytes, next_count, deadline)
                        .await
                        .map_err(map_error)
                },
            )
            .await
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn postgres_keys_use_the_raw_webauthn_credential_at_both_length_limits() {
        for length in [16, 1023] {
            let raw = vec![0xff; length];
            let id = CredentialId::parse(&tatarus_crypto::b64url_encode(&raw)).unwrap();
            assert_eq!(counter_key(&id).unwrap(), raw);
        }
    }

    #[tokio::test]
    async fn unavailable_advance_is_never_retried_and_next_request_reauthenticates() {
        let slot = Mutex::new(Some(1_u8));
        let mut attempts = Vec::new();
        let uncertain = advance_once(
            &slot,
            async { panic!("do not reconnect to retry an uncertain counter advance") },
            async |session| {
                attempts.push(*session);
                Err(CounterError::Unavailable)
            },
        )
        .await;
        assert_eq!(uncertain, Err(CounterError::Unavailable));
        assert_eq!(attempts, [1]);
        assert!(slot.lock().await.is_none());

        let rejected = advance_once(
            &slot,
            async { Err(CounterError::Unavailable) },
            async |_| panic!("cannot advance without an authenticated writer"),
        )
        .await;
        assert_eq!(rejected, Err(CounterError::Unavailable));
        assert!(slot.lock().await.is_none());

        let next = advance_once(&slot, async { Ok(2) }, async |session| {
            attempts.push(*session);
            Ok(())
        })
        .await;
        assert_eq!(next, Ok(()));
        assert_eq!(attempts, [1, 2]);
        assert_eq!(*slot.lock().await, Some(2));
    }

    #[tokio::test]
    async fn rollback_preserves_the_authenticated_session() {
        let slot = Mutex::new(Some(1_u8));
        let decision = advance_once(
            &slot,
            async { panic!("unexpected reconnect on definitive rollback") },
            async |_| Err(CounterError::Rollback),
        )
        .await;
        assert_eq!(decision, Err(CounterError::Rollback));
        assert_eq!(*slot.lock().await, Some(1));
    }

    #[tokio::test]
    async fn cancelled_in_flight_advance_retires_the_session() {
        let slot = Arc::new(Mutex::new(Some(1_u8)));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let task = {
            let slot = Arc::clone(&slot);
            tokio::spawn(async move {
                advance_once(
                    &slot,
                    async { panic!("unexpected reconnect") },
                    async |_| {
                        entered_tx.send(()).unwrap();
                        std::future::pending::<Result<(), CounterError>>().await
                    },
                )
                .await
            })
        };
        entered_rx.await.unwrap();
        task.abort();
        assert!(task.await.is_err());
        assert!(slot.lock().await.is_none());
    }

    #[tokio::test]
    async fn timeout_while_waiting_on_slot_preserves_existing_session() {
        let slot = Arc::new(Mutex::new(Some(1_u8)));
        let held = slot.lock().await;
        let waiter = {
            let slot = Arc::clone(&slot);
            tokio::spawn(async move {
                advance_once_within(
                    &slot,
                    Duration::from_millis(20),
                    async { panic!("unexpected reconnect") },
                    async |_| panic!("late waiter must not use session"),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(held);
        assert_eq!(waiter.await.unwrap(), Err(CounterError::Unavailable));
        assert_eq!(*slot.lock().await, Some(1));
    }

    #[test]
    fn config_rejects_unspecified_zero_port_and_bad_identifiers() {
        let valid = br#"{
            "address": "127.0.0.1:5432",
            "identity": "spiffe://prod.example/ns/db/sa/postgres",
            "database": "tatarus_proof",
            "writer": "counter_writer"
        }"#;
        assert!(PostgresAuthenticatorCounterConfig::from_json_bytes(valid).is_ok());

        for bad in [
            r#"{"address":"0.0.0.0:5432","identity":"spiffe://prod.example/ns/db/sa/postgres","database":"db","writer":"w"}"#,
            r#"{"address":"127.0.0.1:0","identity":"spiffe://prod.example/ns/db/sa/postgres","database":"db","writer":"w"}"#,
            r#"{"address":"224.0.0.1:5432","identity":"spiffe://prod.example/ns/db/sa/postgres","database":"db","writer":"w"}"#,
            r#"{"address":"127.0.0.1:5432","identity":"spiffe://prod.example/ns/db/sa/postgres","database":"bad;name","writer":"w"}"#,
            r#"{"address":"127.0.0.1:5432","identity":"spiffe://prod.example/ns/db/sa/postgres","database":"db","writer":""}"#,
            r#"{"address":"127.0.0.1:5432","identity":"spiffe://prod.example/ns/db/sa/postgres","database":"db","writer":"w","extra":true}"#,
        ] {
            assert!(
                PostgresAuthenticatorCounterConfig::from_json_bytes(bad.as_bytes()).is_err(),
                "expected config rejection for {bad}"
            );
        }
    }
}
