//! Atomic nonce admission for the Token Service against a PostgreSQL 17+
//! primary. The caller supplies its SPIFFE identity source and the database's
//! expected SPIFFE ID. All database traffic uses direct, authenticated TLS 1.3.

use std::net::SocketAddr;
use std::sync::Arc;

use tatarus_core::limits::deadline::POSTGRES;
use tatarus_core::{Jti, SpiffeId, UnixMillis};
use tatarus_exchange_proof::{AsyncReplayStore, ReplayError};
use tatarus_net::{ExpectedServer, IdentitySource, PeerIdentity, WorkloadIdentity, client_config};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_postgres::{Client, Config, NoTls, Statement, config::SslMode};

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
                .options("-c search_path=pg_catalog -c statement_timeout=50ms -c synchronous_commit=remote_apply");
            let (client, connection) = config
                .connect_raw(encrypted, NoTls)
                .await
                .map_err(|_| ReplayError::Unavailable)?;
            let driver = tokio::spawn(async move {
                // Driver errors also close the client and fail every waiter.
                let _closed = connection.await;
            });
            let session = Session { client, driver };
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
            // an acknowledged COMMIT can admit the exchange.
            txn.commit().await.map_err(|_| ReplayError::Unavailable)?;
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
