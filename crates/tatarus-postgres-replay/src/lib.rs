//! Atomic nonce admission for the Token Service against a PostgreSQL 17+
//! primary. The caller supplies its SPIFFE identity source and the database's
//! expected SPIFFE ID. All database traffic uses direct, authenticated TLS 1.3.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tatarus_core::limits::deadline::POSTGRES;
use tatarus_core::{Jti, SpiffeId, UnixMillis};
use tatarus_exchange_proof::{AsyncReplayStore, ReplayError};
use tatarus_net::{ExpectedServer, IdentitySource, PeerIdentity, WorkloadIdentity, client_config};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};
use tokio_postgres::{AsyncMessage, Client, Config, NoTls, Statement, config::SslMode};

/// Server-side session options (`CCA-007`).
///
/// `statement_timeout` is intentionally set far above the 50 ms client
/// [`POSTGRES`] deadline (`5000ms`) so PostgreSQL never cancels a
/// `synchronous_commit=remote_apply` wait on its own timer and returns a
/// locally-committed `COMMIT` OK accompanied only by a WARNING notice.
const SESSION_OPTIONS: &str =
    "-c search_path=pg_catalog -c statement_timeout=5000ms -c synchronous_commit=remote_apply";

const CONSUME: &str = "SELECT CASE WHEN current_setting('synchronous_standby_names') <> ''
    AND current_setting('synchronous_commit') = 'remote_apply'
    THEN tatarus_proof.consume($1::text, $2::text::uuid, $3::bigint) END";

// The server confirms the authenticated TLS session, a writable primary, and
// separation of writer/collector roles before this connection can admit work.
const WRITER: &str = "SELECT ssl AND version = 'TLSv1.3' AND client_dn IS NOT NULL
    AND NOT pg_catalog.pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'
    AND current_setting('synchronous_standby_names') <> ''
    AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
    AND has_function_privilege(current_user, 'tatarus_proof.consume(text,uuid,bigint)', 'EXECUTE')
    AND NOT has_function_privilege(current_user, 'tatarus_proof.collect(bigint)', 'EXECUTE')
    AND NOT has_schema_privilege(current_user, 'tatarus_proof', 'CREATE')
    AND NOT has_table_privilege(current_user, 'tatarus_proof.nonce', 'DELETE,TRUNCATE,TRIGGER')
    AND NOT has_table_privilege(current_user, 'tatarus_proof.collection', 'DELETE,TRUNCATE,TRIGGER')
    AND NOT has_any_column_privilege(current_user, 'tatarus_proof.nonce', 'SELECT,INSERT,UPDATE,REFERENCES')
    AND NOT has_any_column_privilege(current_user, 'tatarus_proof.collection', 'SELECT,INSERT,UPDATE,REFERENCES')
    FROM pg_catalog.pg_stat_ssl JOIN pg_catalog.pg_roles r ON r.rolname = current_user
    WHERE pid = pg_catalog.pg_backend_pid()";

/// Returns `true` when a PostgreSQL `NoticeResponse` indicates that a
/// synchronous-replication wait was cancelled or degraded (`CCA-007`), meaning
/// the transaction may have committed locally without standby durability.
fn is_sync_rep_wait_cancelled_notice(message: &str, detail: Option<&str>) -> bool {
    let msg = message.to_ascii_lowercase();
    let det = detail.unwrap_or("").to_ascii_lowercase();
    msg.contains("synchronous replication")
        || msg.contains("canceling wait")
        || det.contains("might not have been replicated")
        || det.contains("synchronous replication")
}

/// One authenticated, reusable database session. Calls on a session serialize
/// complete transactions; waiting for a busy session counts against the
/// primary's deadline. Independent sessions coordinate through PostgreSQL.
pub struct PostgresReplay {
    session: Mutex<Option<Session>>,
    statement: Statement,
    source: Arc<IdentitySource>,
    identity: Arc<WorkloadIdentity>,
    peer: PeerIdentity,
    connected_at: UnixMillis,
}

struct Session {
    client: Client,
    driver: JoinHandle<()>,
    sync_rep_compromised: Arc<AtomicBool>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl PostgresReplay {
    /// Connects to a provisioned database writer through the exact server SVID.
    /// PostgreSQL must require a client certificate and map its authenticated
    /// subject to the dedicated writer role. The address is routing data.
    ///
    /// # Errors
    /// Refuses expired identities, a different server, an unencrypted or
    /// incompatible session, a privileged role, an unavailable migration, or
    /// an expired primary database deadline.
    pub async fn connect(
        source: Arc<IdentitySource>,
        server: SpiffeId,
        address: SocketAddr,
        database: &str,
        user: &str,
    ) -> Result<Self, ReplayError> {
        let open = async {
            let connected_at = source.clock().now();
            let identity = source.current();
            let tls = client_config(source.clone(), ExpectedServer::Exact(server))
                .map_err(|_| ReplayError::Unavailable)?;
            let tcp = TcpStream::connect(address)
                .await
                .map_err(|_| ReplayError::Unavailable)?;
            tcp.set_nodelay(true)
                .map_err(|_| ReplayError::Unavailable)?;
            let (encrypted, peer) = tls
                .connect_with_alpn(tcp, b"postgresql")
                .await
                .map_err(|_| ReplayError::Unavailable)?;
            // PostgreSQL direct TLS (17+) has already completed. The driver
            // receives only this encrypted stream and cannot open a socket or
            // attempt plaintext fallback. No database password is supplied.
            let mut config = Config::new();
            config
                .user(user)
                .dbname(database)
                .ssl_mode(SslMode::Disable)
                .options(SESSION_OPTIONS);
            let (client, mut connection) = config
                .connect_raw(encrypted, NoTls)
                .await
                .map_err(|_| ReplayError::Unavailable)?;
            let sync_rep_compromised = Arc::new(AtomicBool::new(false));
            let notice_flag = Arc::clone(&sync_rep_compromised);
            let driver = tokio::spawn(async move {
                // Capture async NoticeResponse warnings so a server-cancelled
                // synchronous-replication wait can NEVER be mistaken for
                // quorum-durable COMMIT (`CCA-007`).
                while let Some(msg) = poll_fn(|cx| connection.poll_message(cx)).await {
                    match msg {
                        Ok(AsyncMessage::Notice(notice)) => {
                            if is_sync_rep_wait_cancelled_notice(notice.message(), notice.detail())
                            {
                                notice_flag.store(true, Ordering::SeqCst);
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            });
            let session = Session {
                client,
                driver,
                sync_rep_compromised,
            };
            let allowed: bool = session
                .client
                .query_one(WRITER, &[])
                .await
                .and_then(|row| row.try_get(0))
                .map_err(|_| ReplayError::Unavailable)?;
            if !allowed {
                return Err(ReplayError::Unavailable);
            }
            let statement = session
                .client
                .prepare(CONSUME)
                .await
                .map_err(|_| ReplayError::Unavailable)?;
            let store = Self {
                session: Mutex::new(Some(session)),
                statement,
                source,
                identity,
                peer,
                connected_at,
            };
            store.valid_session()?;
            Ok(store)
        };
        timeout(POSTGRES, open)
            .await
            .map_err(|_| ReplayError::Unavailable)?
    }

    fn valid_session(&self) -> Result<UnixMillis, ReplayError> {
        let now = self.source.clock().now();
        if !self.source.is_presentable_generation(&self.identity)
            || now < self.connected_at
            || now < self.identity.not_before()
            || now >= self.identity.not_after()
            || now < self.peer.not_before()
            || now >= self.peer.not_after()
        {
            return Err(ReplayError::Unavailable);
        }
        Ok(now)
    }
}

impl AsyncReplayStore for PostgresReplay {
    async fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        let started = Instant::now();
        let admission = async {
            let mut slot = self.session.lock().await;
            let before = self.valid_session()?;
            if before >= expires_at {
                return Err(ReplayError::Unavailable);
            }
            // While a transaction is running the slot is empty. Cancellation,
            // timeout or ambiguous commit drops the driver and retires the
            // connection. A cancelled waiter has never taken the session.
            let mut session = slot.take().ok_or(ReplayError::Unavailable)?;
            if session.sync_rep_compromised.load(Ordering::SeqCst) {
                return Err(ReplayError::Unavailable);
            }
            let txn = session
                .client
                .transaction()
                .await
                .map_err(|_| ReplayError::Unavailable)?;
            let accepted: bool = txn
                .query_one(
                    &self.statement,
                    &[&actor.as_str(), &nonce.as_str(), &expires_at.as_millis()],
                )
                .await
                .and_then(|row| row.try_get(0))
                .map_err(|_| ReplayError::Unavailable)?;
            // A successful SELECT may arrive before the WAL is durable. Only
            // an acknowledged COMMIT with no sync-rep cancellation warning and
            // elapsed time still inside `POSTGRES` can admit the exchange (`CCA-007`).
            txn.commit().await.map_err(|_| ReplayError::Unavailable)?;
            // Yield once so any NoticeResponse queued right ahead of ReadyForQuery
            // in the driver task is processed before inspecting the flag.
            tokio::task::yield_now().await;
            if session.sync_rep_compromised.load(Ordering::SeqCst) || started.elapsed() > POSTGRES {
                return Err(ReplayError::Unavailable);
            }
            let after = self.valid_session()?;
            if after < before || after >= expires_at {
                return Err(ReplayError::Unavailable);
            }
            *slot = Some(session);
            if accepted {
                Ok(())
            } else {
                Err(ReplayError::AlreadyUsed)
            }
        };
        timeout(POSTGRES, admission)
            .await
            .map_err(|_| ReplayError::Unavailable)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_options_avoid_matching_50ms_client_deadline_race() {
        assert!(!SESSION_OPTIONS.contains("statement_timeout=50ms"));
        assert!(SESSION_OPTIONS.contains("synchronous_commit=remote_apply"));
        assert!(SESSION_OPTIONS.contains("search_path=pg_catalog"));
    }

    #[test]
    fn sync_rep_wait_cancellation_notices_are_detected() {
        assert!(is_sync_rep_wait_cancelled_notice(
            "canceling wait for synchronous replication due to user request",
            Some(
                "The transaction has already committed locally, but might not have been replicated to the standby."
            )
        ));
        assert!(is_sync_rep_wait_cancelled_notice(
            "WARNING: canceling wait for synchronous replication",
            None
        ));
        assert!(is_sync_rep_wait_cancelled_notice(
            "commit warning",
            Some("might not have been replicated")
        ));
        assert!(!is_sync_rep_wait_cancelled_notice(
            "relation already exists, skipping",
            None
        ));
    }
}
