//! Atomic nonce admission for the Token Service against a PostgreSQL 17+
//! primary. The caller supplies its SPIFFE identity source and the database's
//! expected SPIFFE ID. All database traffic uses direct, authenticated TLS 1.3.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tatarus_core::limits::deadline::POSTGRES;
use tatarus_core::{Jti, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_exchange_proof::{AsyncReplayStore, ReplayError};
use tatarus_net::{ExpectedServer, IdentitySource, PeerIdentity, WorkloadIdentity, client_config};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_postgres::types::{FromSqlOwned, ToSql, Type};
use tokio_postgres::{AsyncMessage, Client, Config, NoTls, Statement, config::SslMode};

const CONSUME: &str = "SELECT CASE WHEN current_setting('synchronous_standby_names') <> ''
    AND current_setting('synchronous_commit') = 'remote_apply'
    THEN tatarus_proof.consume($1::text, $2::text::uuid, $3::bigint) END";

const RESERVE_MINT: &str = "SELECT tatarus_proof.reserve_mint(
    $1::bytea,$2::bytea,$3::bytea,$4::bytea,$5::text::numeric,$6::text::numeric,$7::bigint,$8::bigint)";
const MINT_WRITER: &str = "SELECT has_function_privilege(current_user,
    'tatarus_proof.reserve_mint(bytea,bytea,bytea,bytea,numeric,numeric,bigint,bigint)', 'EXECUTE')
    AND NOT has_table_privilege(current_user, 'tatarus_proof.limited_mint','DELETE,TRUNCATE,TRIGGER')
    AND NOT has_any_column_privilege(current_user, 'tatarus_proof.limited_mint','SELECT,INSERT,UPDATE,REFERENCES')
    AND current_setting('transaction_isolation') = 'read committed'";

/// Why a cumulative mint could not be reserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MintReservationError {
    /// The operation or signed token already has a reservation.
    Duplicate,
    /// This amount would exceed the user or agent ceiling.
    OverLimit,
    /// The writer could not establish a timely, durable decision.
    Unavailable,
}

impl From<ReplayError> for MintReservationError {
    fn from(error: ReplayError) -> Self {
        match error {
            ReplayError::AlreadyUsed => Self::Duplicate,
            ReplayError::Unavailable => Self::Unavailable,
        }
    }
}

/// Authority derived from a verified operation, the catalog and the signed
/// token. The database sees no credential, principal or request bytes.
pub struct LimitedMint {
    /// Domain-separated operation identity.
    pub operation: Sha256Digest,
    /// Digest of the exact signed token that would be released.
    pub mint: Sha256Digest,
    /// Tenant, tool and verified user.
    pub user: Sha256Digest,
    /// Tenant, tool and calling agent entry.
    pub agent: Sha256Digest,
    /// Minor units extracted from the bound canonical request.
    pub amount: u64,
    /// Signed maximum for each of the two counters.
    pub ceiling: u64,
    /// Signed rolling window.
    pub window: Duration,
    /// Never accept a commit at or beyond token expiry.
    pub expires_at: UnixMillis,
}

const FEDERATED: &str = "SELECT tatarus_proof.consume_federated($1::bytea, $2::bigint)";
const FEDERATED_WRITER: &str = "SELECT has_function_privilege(
    current_user, 'tatarus_proof.consume_federated(bytea,bigint)', 'EXECUTE')";

/// Maximum number of cumulative clauses accepted in one atomic grant debit.
pub const MAX_GRANT_DEBIT_CLAUSES: usize = 64;

const DEBIT_GRANT: &str = "SELECT tatarus_proof.debit_grant(
    $1::bytea,$2::bytea,$3::integer[],$4::text[]::numeric[],$5::text[]::numeric[],$6::bigint[])";
const GRANT_WRITER: &str = "SELECT has_function_privilege(current_user,
    'tatarus_proof.debit_grant(bytea,bytea,integer[],numeric[],numeric[],bigint[])', 'EXECUTE')
    AND NOT has_table_privilege(current_user, 'tatarus_proof.grant_debit','DELETE,TRUNCATE,TRIGGER')
    AND NOT has_any_column_privilege(current_user, 'tatarus_proof.grant_debit','SELECT,INSERT,UPDATE,REFERENCES')
    AND current_setting('transaction_isolation') = 'read committed'";

const ADVANCE_COUNTER: &str = "SELECT tatarus_proof.advance_authenticator_counter(
    $1::text,$2::bytea,$3::bigint)";
const COUNTER_WRITER: &str = "SELECT has_function_privilege(current_user,
    'tatarus_proof.advance_authenticator_counter(text,bytea,bigint)', 'EXECUTE')
    AND NOT has_table_privilege(current_user, 'tatarus_proof.authenticator_counter','DELETE,TRUNCATE,TRIGGER')
    AND NOT has_any_column_privilege(current_user, 'tatarus_proof.authenticator_counter','SELECT,INSERT,UPDATE,REFERENCES')
    AND current_setting('transaction_isolation') = 'read committed'";

/// One cumulative clause debit checked and persisted atomically inside
/// `tatarus_proof.debit_grant`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrantDebitItem {
    /// Zero-based index into the signed grant's clause array.
    pub clause: u32,
    /// Amount charged by this operation in minor units.
    pub amount: u64,
    /// Signed cumulative ceiling for this clause over `window_ms`.
    pub max: u64,
    /// Positive width of the rolling window in milliseconds.
    pub window_ms: u64,
}

/// Why an atomic multi-host grant debit was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantDebitError {
    /// The operation already debited this grant.
    Duplicate,
    /// At least one clause would exceed its signed cumulative ceiling.
    OverLimit,
    /// The database writer could not establish a timely, durable decision.
    Unavailable,
}

impl From<ReplayError> for GrantDebitError {
    fn from(error: ReplayError) -> Self {
        match error {
            ReplayError::AlreadyUsed => Self::Duplicate,
            ReplayError::Unavailable => Self::Unavailable,
        }
    }
}

/// Why a shared WebAuthn authenticator signature counter update was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticatorCounterError {
    /// Presented counter did not strictly advance beyond the stored nonzero value.
    Rollback,
    /// The database writer could not establish a timely, durable decision.
    Unavailable,
}

impl From<ReplayError> for AuthenticatorCounterError {
    fn from(_: ReplayError) -> Self {
        Self::Unavailable
    }
}

/// The session's server-side `statement_timeout`. It is only a backstop for a
/// stuck statement (a lock wait, say) and must stay well above the client
/// deadline, so the client always abandons first. It does not bound the
/// commit-time synchronous-replication wait: PostgreSQL disables it before the
/// commit, and that wait lasts until a standby acknowledges or the backend is
/// cancelled or terminated.
const STATEMENT_TIMEOUT: Duration = Duration::from_millis(500);

const _: () = assert!(
    STATEMENT_TIMEOUT.as_millis() >= POSTGRES.as_millis().saturating_mul(4),
    "the server statement timeout must leave a wide margin above the client deadline"
);

/// Startup options for every session. `client_min_messages=warning` keeps the
/// server sending the warning that ends a cancelled synchronous-replication
/// wait: a server, database or role setting of `error` would otherwise remove
/// it, and the local-only COMMIT behind it would look acknowledged. Startup
/// options override those settings, and the connect-time check confirms it.
fn session_options() -> String {
    format!(
        "-c search_path=pg_catalog -c statement_timeout={}ms -c synchronous_commit=remote_apply \
         -c client_min_messages=warning",
        STATEMENT_TIMEOUT.as_millis()
    )
}

// The server confirms the authenticated TLS session, a writable primary, and
// separation of writer/collector roles before this connection can admit work.
const WRITER: &str = "SELECT ssl AND version = 'TLSv1.3' AND client_dn IS NOT NULL
    AND NOT pg_catalog.pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'
    AND current_setting('synchronous_standby_names') <> ''
    AND current_setting('client_min_messages') = 'warning'
    AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
    AND current_setting('fsync') = 'on'
    AND current_setting('synchronous_commit') = 'remote_apply'
    AND has_schema_privilege(current_user, 'tatarus_proof', 'USAGE')
    AND has_function_privilege(current_user, 'tatarus_proof.consume(text,uuid,bigint)', 'EXECUTE') = $1::bool
    AND COALESCE(has_function_privilege(current_user,
        to_regprocedure('tatarus_proof.debit_grant(bytea,bytea,integer[],numeric[],numeric[],bigint[])'),
        'EXECUTE'), false) = $2::bool
    AND COALESCE(has_function_privilege(current_user,
        to_regprocedure('tatarus_proof.advance_authenticator_counter(text,bytea,bigint)'),
        'EXECUTE'), false) = $3::bool
    AND ($1::bool OR NOT COALESCE(has_function_privilege(current_user,
        to_regprocedure('tatarus_proof.consume_federated(bytea,bigint)'),
        'EXECUTE'), false))
    AND ($1::bool OR NOT COALESCE(has_function_privilege(current_user,
        to_regprocedure('tatarus_proof.reserve_mint(bytea,bytea,bytea,bytea,numeric,numeric,bigint,bigint)'),
        'EXECUTE'), false))
    AND NOT has_function_privilege(current_user, 'tatarus_proof.collect(bigint)', 'EXECUTE')
    AND NOT has_schema_privilege(current_user, 'tatarus_proof', 'CREATE')
    AND NOT has_table_privilege(current_user, 'tatarus_proof.nonce', 'DELETE,TRUNCATE,TRIGGER')
    AND NOT has_table_privilege(current_user, 'tatarus_proof.collection', 'DELETE,TRUNCATE,TRIGGER')
    AND NOT has_any_column_privilege(current_user, 'tatarus_proof.nonce', 'SELECT,INSERT,UPDATE,REFERENCES')
    AND NOT has_any_column_privilege(current_user, 'tatarus_proof.collection', 'SELECT,INSERT,UPDATE,REFERENCES')
    AND NOT COALESCE(has_table_privilege(current_user, to_regclass('tatarus_proof.limited_mint'), 'DELETE,TRUNCATE,TRIGGER'), false)
    AND NOT COALESCE(has_any_column_privilege(current_user, to_regclass('tatarus_proof.limited_mint'), 'SELECT,INSERT,UPDATE,REFERENCES'), false)
    AND NOT COALESCE(has_table_privilege(current_user, to_regclass('tatarus_proof.grant_debit'), 'DELETE,TRUNCATE,TRIGGER'), false)
    AND NOT COALESCE(has_any_column_privilege(current_user, to_regclass('tatarus_proof.grant_debit'), 'SELECT,INSERT,UPDATE,REFERENCES'), false)
    AND NOT COALESCE(has_table_privilege(current_user, to_regclass('tatarus_proof.authenticator_counter'), 'DELETE,TRUNCATE,TRIGGER'), false)
    AND NOT COALESCE(has_any_column_privilege(current_user, to_regclass('tatarus_proof.authenticator_counter'), 'SELECT,INSERT,UPDATE,REFERENCES'), false)
    FROM pg_catalog.pg_stat_ssl JOIN pg_catalog.pg_roles r ON r.rolname = current_user
    WHERE pid = pg_catalog.pg_backend_pid()";

// Counter writers must not be able to consume proof nonces. Do not
// prepare another role's statement even when both migrations are installed.
#[derive(Clone, Copy)]
enum WriterPurpose {
    Replay,
    GrantCounter,
    AuthenticatorCounter,
}

/// One authenticated, reusable database session. Calls on a session serialize
/// complete transactions; waiting for a busy session counts against the
/// primary's deadline. Independent sessions coordinate through PostgreSQL.
pub struct PostgresReplay {
    session: Mutex<Option<Session>>,
    consume: Option<Statement>,
    federated: Option<Statement>,
    cumulative: Option<Statement>,
    grant_debit: Option<Statement>,
    authenticator_counter: Option<Statement>,
    source: Arc<IdentitySource>,
    identity: Arc<WorkloadIdentity>,
    peer: PeerIdentity,
    connected_at: UnixMillis,
}

struct Session {
    client: Client,
    driver: JoinHandle<()>,
    // Set by the driver when the server sends any notice. A cancelled
    // synchronous-replication wait is only a warning beside a successful COMMIT.
    notice: Arc<AtomicBool>,
}

impl Session {
    async fn open<S>(config: &Config, stream: S) -> Result<Self, ReplayError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (client, connection) = config
            .connect_raw(stream, NoTls)
            .await
            .map_err(|_| ReplayError::Unavailable)?;
        let notice = Arc::new(AtomicBool::new(false));
        let seen = notice.clone();
        let driver = tokio::spawn(async move {
            let mut connection = connection;
            // Driver errors also close the client and fail every waiter.
            while let Some(Ok(message)) = poll_fn(|cx| connection.poll_message(cx)).await {
                if let AsyncMessage::Notice(_) = message {
                    seen.store(true, Ordering::SeqCst);
                }
            }
        });
        Ok(Self {
            client,
            driver,
            notice,
        })
    }

    /// Return the database decision only after an acknowledged commit.
    async fn admit<T: FromSqlOwned>(
        &mut self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<T, ReplayError> {
        // The session is idle, so no earlier notice can still be in flight.
        self.notice.store(false, Ordering::SeqCst);
        let txn = self
            .client
            .transaction()
            .await
            .map_err(|_| ReplayError::Unavailable)?;
        let decision: T = txn
            .query_one(statement, values)
            .await
            .and_then(|row| row.try_get(0))
            .map_err(|_| ReplayError::Unavailable)?;
        // A successful SELECT may arrive before the WAL is durable. Only
        // an acknowledged COMMIT can admit the exchange.
        txn.commit().await.map_err(|_| ReplayError::Unavailable)?;
        // PostgreSQL ends a sync-rep wait it cancels (query cancel, backend
        // termination, shutdown) with a warning and a successful COMMIT that
        // exists only on the primary. The notice precedes that COMMIT result
        // on the wire, so any notice means the standbys may lack the nonce.
        if self.notice.load(Ordering::SeqCst) {
            return Err(ReplayError::Unavailable);
        }
        Ok(decision)
    }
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
        Self::connect_for(
            source,
            server,
            address,
            database,
            user,
            WriterPurpose::Replay,
        )
        .await
    }

    /// Connect as the dedicated processor writer. This role needs schema USAGE
    /// and EXECUTE on debit_grant, never permission to consume proof nonces.
    ///
    /// # Errors
    /// As for [`Self::connect`], including any missing counter privilege.
    pub async fn connect_grant_counter(
        source: Arc<IdentitySource>,
        server: SpiffeId,
        address: SocketAddr,
        database: &str,
        user: &str,
    ) -> Result<Self, ReplayError> {
        Self::connect_for(
            source,
            server,
            address,
            database,
            user,
            WriterPurpose::GrantCounter,
        )
        .await
    }

    /// Connect as the dedicated approval counter writer without nonce access.
    ///
    /// # Errors
    /// As for [`Self::connect`], including any missing counter privilege.
    pub async fn connect_authenticator_counter(
        source: Arc<IdentitySource>,
        server: SpiffeId,
        address: SocketAddr,
        database: &str,
        user: &str,
    ) -> Result<Self, ReplayError> {
        Self::connect_for(
            source,
            server,
            address,
            database,
            user,
            WriterPurpose::AuthenticatorCounter,
        )
        .await
    }

    async fn connect_for(
        source: Arc<IdentitySource>,
        server: SpiffeId,
        address: SocketAddr,
        database: &str,
        user: &str,
        purpose: WriterPurpose,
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
                .options(session_options());
            let session = Session::open(&config, encrypted).await?;
            // Run each one-shot privilege check in a single round trip.
            // Only the admission statements need a reusable prepared handle.
            let allowed: bool = session
                .client
                .query_typed_one(
                    WRITER,
                    &[
                        (&matches!(purpose, WriterPurpose::Replay), Type::BOOL),
                        (&matches!(purpose, WriterPurpose::GrantCounter), Type::BOOL),
                        (
                            &matches!(purpose, WriterPurpose::AuthenticatorCounter),
                            Type::BOOL,
                        ),
                    ],
                )
                .await
                .and_then(|row| row.try_get(0))
                .map_err(|_| ReplayError::Unavailable)?;
            if !allowed {
                return Err(ReplayError::Unavailable);
            }
            let consume = if matches!(purpose, WriterPurpose::Replay) {
                Some(
                    session
                        .client
                        .prepare(CONSUME)
                        .await
                        .map_err(|_| ReplayError::Unavailable)?,
                )
            } else {
                None
            };
            let mut store = Self {
                session: Mutex::new(Some(session)),
                consume,
                federated: None,
                cumulative: None,
                grant_debit: None,
                authenticator_counter: None,
                source,
                identity,
                peer,
                connected_at,
            };
            match purpose {
                WriterPurpose::Replay => {}
                WriterPurpose::GrantCounter => {
                    store.grant_debit =
                        Some(store.prepare_counter(GRANT_WRITER, DEBIT_GRANT).await?);
                }
                WriterPurpose::AuthenticatorCounter => {
                    store.authenticator_counter = Some(
                        store
                            .prepare_counter(COUNTER_WRITER, ADVANCE_COUNTER)
                            .await?,
                    );
                }
            }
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

/// True when the local clock rolled backwards or the database missed its
/// monotonic transaction deadline, making the session untrusted for reuse.
fn session_untrusted(before: UnixMillis, after: UnixMillis, elapsed: Duration) -> bool {
    after < before || elapsed >= POSTGRES
}

/// True when a completed transaction must not admit the nonce: the clock
/// moved backwards, the proof expired, or the primary's database deadline has
/// elapsed. `elapsed` is measured on a monotonic clock since admission began.
#[cfg(test)]
fn must_refuse(
    before: UnixMillis,
    after: UnixMillis,
    expires_at: UnixMillis,
    elapsed: Duration,
) -> bool {
    session_untrusted(before, after, elapsed) || after >= expires_at
}

/// Only a timely decision on a monotonic clock returns the session to its slot.
/// When the database answered within [`POSTGRES`] and the clock did not roll
/// back, a caller whose own proof expired in flight (`after >= expires_at`) is
/// refused without tearing down the healthy shared database connection.
fn conclude<T>(
    slot: &mut Option<Session>,
    session: Session,
    decision: T,
    times: (UnixMillis, UnixMillis, UnixMillis),
    elapsed: Duration,
) -> Result<T, ReplayError> {
    let (before, after, expires_at) = times;
    if session_untrusted(before, after, elapsed) {
        return Err(ReplayError::Unavailable);
    }
    *slot = Some(session);
    if after >= expires_at {
        return Err(ReplayError::Unavailable);
    }
    Ok(decision)
}

fn replay_result(accepted: bool) -> Result<(), ReplayError> {
    if accepted {
        Ok(())
    } else {
        Err(ReplayError::AlreadyUsed)
    }
}

impl AsyncReplayStore for PostgresReplay {
    async fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        self.reserve(
            self.consume.as_ref().ok_or(ReplayError::Unavailable)?,
            &[&actor.as_str(), &nonce.as_str(), &expires_at.as_millis()],
            expires_at,
        )
        .await
        .and_then(replay_result)
    }
}

impl PostgresReplay {
    /// Require the additional migration and writer grant before serving
    /// signed federation routes. Proof-only installations remain compatible.
    ///
    /// # Errors
    /// Fails closed on missing privileges, unavailable storage or timeout.
    pub async fn with_federation(mut self) -> Result<Self, ReplayError> {
        self.federated = Some(self.prepare_writer(FEDERATED_WRITER, FEDERATED).await?);
        Ok(self)
    }

    /// Check the additional migration and least-privilege grant for a
    /// catalog with high-impact cumulative limits before serving traffic.
    ///
    /// # Errors
    /// Refuses unavailable storage, unsupported isolation, or incorrect grants.
    pub async fn with_cumulative_limits(mut self) -> Result<Self, ReplayError> {
        let statement = self.prepare_writer(MINT_WRITER, RESERVE_MINT).await?;
        if !matches!(statement.columns(), [column] if column.type_() == &Type::TEXT) {
            return Err(ReplayError::Unavailable);
        }
        self.cumulative = Some(statement);
        Ok(self)
    }

    async fn prepare_counter(
        &mut self,
        privileges: &str,
        query: &str,
    ) -> Result<Statement, ReplayError> {
        let statement = self.prepare_writer(privileges, query).await?;
        if !matches!(statement.columns(), [column] if column.type_() == &Type::TEXT) {
            return Err(ReplayError::Unavailable);
        }
        Ok(statement)
    }

    async fn prepare_writer(
        &mut self,
        privileges: &str,
        query: &str,
    ) -> Result<Statement, ReplayError> {
        let prepare = async {
            let session = self
                .session
                .get_mut()
                .as_ref()
                .ok_or(ReplayError::Unavailable)?;
            let allowed: bool = session
                .client
                .query_typed_one(privileges, &[])
                .await
                .and_then(|row| row.try_get(0))
                .map_err(|_| ReplayError::Unavailable)?;
            if !allowed {
                return Err(ReplayError::Unavailable);
            }
            session
                .client
                .prepare(query)
                .await
                .map_err(|_| ReplayError::Unavailable)
        };
        let statement = timeout(POSTGRES, prepare)
            .await
            .map_err(|_| ReplayError::Unavailable)??;
        self.valid_session()?;
        Ok(statement)
    }

    /// Commit one limited mint and both reservations atomically. The database
    /// timestamps the row under both locks. Decimal parameters preserve u64.
    ///
    /// # Errors
    /// [`MintReservationError`] distinguishes a duplicate from an exhausted
    /// limit. An unconfigured writer, expired token or uncertain commit is unavailable.
    pub async fn reserve_mint(&self, request: &LimitedMint) -> Result<(), MintReservationError> {
        let statement = self.cumulative.as_ref().ok_or(ReplayError::Unavailable)?;
        let window =
            i64::try_from(request.window.as_millis()).map_err(|_| ReplayError::Unavailable)?;
        if window <= 0 || !request.window.subsec_nanos().is_multiple_of(1_000_000) {
            return Err(MintReservationError::Unavailable);
        }
        let decision: String = self
            .reserve(
                statement,
                &[
                    &request.operation.as_bytes().as_slice(),
                    &request.mint.as_bytes().as_slice(),
                    &request.user.as_bytes().as_slice(),
                    &request.agent.as_bytes().as_slice(),
                    &request.amount.to_string(),
                    &request.ceiling.to_string(),
                    &window,
                    &request.expires_at.as_millis(),
                ],
                request.expires_at,
            )
            .await?;
        match decision.as_str() {
            "reserved" => Ok(()),
            "duplicate" => Err(MintReservationError::Duplicate),
            "over_limit" => Err(MintReservationError::OverLimit),
            _ => Err(MintReservationError::Unavailable),
        }
    }

    /// Spend a verified provider token's replay key through its full expiry.
    ///
    /// # Errors
    /// A duplicate is [`ReplayError::AlreadyUsed`]. Missing configuration,
    /// expiry or uncertain commit is [`ReplayError::Unavailable`].
    pub async fn consume_federated(
        &self,
        key: &Sha256Digest,
        expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        let statement = self.federated.as_ref().ok_or(ReplayError::Unavailable)?;
        self.reserve(
            statement,
            &[&key.as_bytes().as_slice(), &expires_at.as_millis()],
            expires_at,
        )
        .await
        .and_then(replay_result)
    }

    /// Atomically check and persist every cumulative clause debit for a signed
    /// task grant under synchronous replication (`remote_apply`).
    ///
    /// # Errors
    /// Distinguishes duplicate operations and exceeded ceilings from
    /// unavailable/uncertain database commits.
    pub async fn debit_grant(
        &self,
        grant: Sha256Digest,
        operation_key: Sha256Digest,
        charges: &[GrantDebitItem],
        deadline: UnixMillis,
    ) -> Result<(), GrantDebitError> {
        let statement = self.grant_debit.as_ref().ok_or(ReplayError::Unavailable)?;
        let (clauses, amounts, caps, windows) = encode_grant_debits(charges)?;
        let decision: String = self
            .reserve(
                statement,
                &[
                    &grant.as_bytes().as_slice(),
                    &operation_key.as_bytes().as_slice(),
                    &clauses,
                    &amounts,
                    &caps,
                    &windows,
                ],
                deadline,
            )
            .await?;
        parse_grant_debit_decision(&decision)
    }

    /// Atomically verify and advance a WebAuthn authenticator signature counter
    /// across replicas under synchronous replication (`remote_apply`).
    ///
    /// # Errors
    /// Returns [`AuthenticatorCounterError::Rollback`] when a nonzero counter
    /// fails to advance strictly, or [`AuthenticatorCounterError::Unavailable`]
    /// on missing configuration, invalid inputs, timeout, or uncertain commit.
    pub async fn advance_authenticator_counter(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        next_count: u32,
        deadline: UnixMillis,
    ) -> Result<(), AuthenticatorCounterError> {
        let statement = self
            .authenticator_counter
            .as_ref()
            .ok_or(ReplayError::Unavailable)?;
        validate_authenticator_counter_args(rp_id, credential_id)?;
        let count = i64::from(next_count);
        let decision: String = self
            .reserve(statement, &[&rp_id, &credential_id, &count], deadline)
            .await?;
        parse_authenticator_decision(&decision)
    }

    async fn reserve<T: FromSqlOwned>(
        &self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
        expires_at: UnixMillis,
    ) -> Result<T, ReplayError> {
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
            let decision = session.admit(statement, values).await?;
            let after = self.valid_session()?;
            // The timeout below polls this future before its timer, so a
            // COMMIT result that was queued while the task stalled would win.
            conclude(
                &mut slot,
                session,
                decision,
                (before, after, expires_at),
                started.elapsed(),
            )
        };
        timeout(POSTGRES, admission)
            .await
            .map_err(|_| ReplayError::Unavailable)?
    }
}

type EncodedGrantDebits = (Vec<i32>, Vec<String>, Vec<String>, Vec<i64>);

fn encode_grant_debits(charges: &[GrantDebitItem]) -> Result<EncodedGrantDebits, GrantDebitError> {
    if charges.is_empty() || charges.len() > MAX_GRANT_DEBIT_CLAUSES {
        return Err(GrantDebitError::Unavailable);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut clauses = Vec::with_capacity(charges.len());
    let mut amounts = Vec::with_capacity(charges.len());
    let mut caps = Vec::with_capacity(charges.len());
    let mut windows = Vec::with_capacity(charges.len());
    for item in charges {
        if !seen.insert(item.clause) {
            return Err(GrantDebitError::Unavailable);
        }
        let clause = i32::try_from(item.clause).map_err(|_| GrantDebitError::Unavailable)?;
        let window = i64::try_from(item.window_ms).map_err(|_| GrantDebitError::Unavailable)?;
        if window <= 0 {
            return Err(GrantDebitError::Unavailable);
        }
        clauses.push(clause);
        amounts.push(item.amount.to_string());
        caps.push(item.max.to_string());
        windows.push(window);
    }
    Ok((clauses, amounts, caps, windows))
}

fn parse_grant_debit_decision(decision: &str) -> Result<(), GrantDebitError> {
    match decision {
        "debited" => Ok(()),
        "duplicate" => Err(GrantDebitError::Duplicate),
        "over_limit" => Err(GrantDebitError::OverLimit),
        _ => Err(GrantDebitError::Unavailable),
    }
}

fn validate_authenticator_counter_args(
    rp_id: &str,
    credential_id: &[u8],
) -> Result<(), AuthenticatorCounterError> {
    if rp_id.is_empty()
        || rp_id.len() > 253
        || credential_id.is_empty()
        || credential_id.len() > 1024
    {
        return Err(AuthenticatorCounterError::Unavailable);
    }
    Ok(())
}

fn parse_authenticator_decision(decision: &str) -> Result<(), AuthenticatorCounterError> {
    match decision {
        "advanced" => Ok(()),
        "rollback" => Err(AuthenticatorCounterError::Rollback),
        _ => Err(AuthenticatorCounterError::Unavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const CANCELLED_WAIT: &[u8] = b"SWARNING\0VWARNING\0C01000\0Mcanceling wait for synchronous replication due to user request\0\0";

    fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(
            &u32::try_from(body.len().saturating_add(4))
                .unwrap()
                .to_be_bytes(),
        );
        out.extend_from_slice(body);
        out
    }

    /// A scripted PostgreSQL backend: it answers the startup, one prepare and
    /// one START TRANSACTION / SELECT / COMMIT transaction, and panics on any
    /// other simple query so that a change in what the driver sends is seen.
    /// With `notice` set it reports the cancelled synchronous-replication wait
    /// warning with the COMMIT result only, and still returns COMMIT success, as
    /// PostgreSQL does after a local commit.
    async fn backend(mut sock: TcpStream, notice: bool) {
        let mut startup =
            vec![0; usize::try_from(sock.read_u32().await.unwrap().saturating_sub(4)).unwrap()];
        sock.read_exact(&mut startup).await.unwrap();
        let mut out = frame(b'R', &0_u32.to_be_bytes());
        out.extend(frame(b'Z', b"I"));
        sock.write_all(&out).await.unwrap();
        let (mut executing, mut in_txn) = (false, false);
        while let Ok(tag) = sock.read_u8().await {
            let mut body =
                vec![0; usize::try_from(sock.read_u32().await.unwrap().saturating_sub(4)).unwrap()];
            sock.read_exact(&mut body).await.unwrap();
            let mut out = Vec::new();
            match tag {
                b'B' => executing = true,
                // tokio-postgres opens a transaction with START TRANSACTION.
                b'Q' if body.starts_with(b"START TRANSACTION") || body.starts_with(b"BEGIN") => {
                    in_txn = true;
                    out.extend(frame(b'C', b"BEGIN\0"));
                    out.extend(frame(b'Z', b"T"));
                }
                b'Q' if body.starts_with(b"COMMIT") => {
                    in_txn = false;
                    if notice {
                        out.extend(frame(b'N', CANCELLED_WAIT));
                    }
                    out.extend(frame(b'C', b"COMMIT\0"));
                    out.extend(frame(b'Z', b"I"));
                }
                b'S' if executing => {
                    out.extend(frame(b'2', b""));
                    out.extend(frame(b'D', &[0, 1, 0, 0, 0, 1, 1]));
                    out.extend(frame(b'C', b"SELECT 1\0"));
                    out.extend(frame(b'Z', b"T"));
                }
                b'S' => {
                    out.extend(frame(b'1', b""));
                    out.extend(frame(b't', &[0, 3, 0, 0, 0, 25, 0, 0, 0, 25, 0, 0, 0, 20]));
                    out.extend(frame(
                        b'T',
                        b"\0\x01c\0\0\0\0\0\0\0\0\0\0\x10\0\x01\xff\xff\xff\xff\0\0",
                    ));
                    out.extend(frame(b'Z', if in_txn { b"T" } else { b"I" }));
                }
                b'Q' => panic!("unexpected query {:?}", String::from_utf8_lossy(&body)),
                b'X' => return,
                _ => {}
            }
            sock.write_all(&out).await.unwrap();
        }
    }

    async fn scripted_session(notice: bool) -> (Session, Statement) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { backend(listener.accept().await.unwrap().0, notice).await });
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut config = Config::new();
        config
            .user("writer")
            .dbname("proof")
            .ssl_mode(SslMode::Disable);
        let session = Session::open(&config, stream).await.unwrap();
        let statement = session.client.prepare(CONSUME).await.unwrap();
        (session, statement)
    }

    async fn admit(notice: bool) -> Result<bool, ReplayError> {
        let (mut session, statement) = scripted_session(notice).await;
        let actor = SpiffeId::parse("spiffe://replay.test/ns/finance/sa/agent").unwrap();
        let nonce = Jti::parse("04269bf0-f985-4ee3-9c77-1c031bcde669").unwrap();
        session
            .admit(&statement, &[&actor.as_str(), &nonce.as_str(), &60_000_i64])
            .await
    }

    /// The decision `consume` ends with: a COMMIT result that only arrives once
    /// the client deadline has passed is refused and the session retired, and
    /// an accepted one returns the session to the slot.
    #[tokio::test]
    async fn conclude_retires_the_session_when_the_deadline_has_passed() {
        let times = (
            UnixMillis::from_secs(10),
            UnixMillis::from_secs(10),
            UnixMillis::from_secs(60),
        );
        let fast = POSTGRES.saturating_sub(Duration::from_millis(1));

        let (session, _) = scripted_session(false).await;
        let mut slot = None;
        assert_eq!(
            conclude(&mut slot, session, true, times, POSTGRES),
            Err(ReplayError::Unavailable)
        );
        assert!(slot.is_none(), "a late COMMIT must retire the session");

        let (session, _) = scripted_session(false).await;
        assert_eq!(
            conclude(&mut slot, session, true, times, fast).and_then(replay_result),
            Ok(())
        );
        assert!(slot.is_some());

        let (session, _) = scripted_session(false).await;
        let mut slot = None;
        assert_eq!(
            conclude(&mut slot, session, false, times, fast).and_then(replay_result),
            Err(ReplayError::AlreadyUsed)
        );
        assert!(slot.is_some(), "a replay verdict keeps the session");

        let (session, _) = scripted_session(false).await;
        let mut slot = None;
        let rolled_back = (times.1, times.0.minus(Duration::from_secs(1)), times.2);
        assert_eq!(
            conclude(&mut slot, session, true, rolled_back, fast),
            Err(ReplayError::Unavailable)
        );
        assert!(slot.is_none());

        // Near-expiry proof (`before < expires_at <= after`) completed within
        // `POSTGRES` on a monotonic clock: the proof is refused, AND the
        // healthy TLS session is preserved in `slot` against caller DoS.
        let (session, _) = scripted_session(false).await;
        let mut slot = None;
        let expired_in_flight = (
            UnixMillis::from_secs(59),
            UnixMillis::from_secs(60),
            UnixMillis::from_secs(60),
        );
        assert_eq!(
            conclude(&mut slot, session, true, expired_in_flight, fast),
            Err(ReplayError::Unavailable)
        );
        assert!(
            slot.is_some(),
            "a caller proof expiring in flight must not tear down a healthy DB session"
        );
    }

    #[test]
    fn server_timeout_is_a_backstop_above_the_client_deadline() {
        let options = session_options();
        assert!(options.contains("statement_timeout=500ms"), "{options}");
        assert!(
            options.contains("synchronous_commit=remote_apply"),
            "{options}"
        );
        assert!(options.contains("client_min_messages=warning"), "{options}");
        assert!(WRITER.contains("current_setting('client_min_messages') = 'warning'"));
        assert!(STATEMENT_TIMEOUT >= POSTGRES * 4);
    }

    #[test]
    fn a_commit_that_returns_at_the_deadline_is_refused() {
        let (before, now, expires) = (
            UnixMillis::from_secs(10),
            UnixMillis::from_secs(10),
            UnixMillis::from_secs(60),
        );
        let fast = POSTGRES.saturating_sub(Duration::from_millis(1));
        assert!(!must_refuse(before, now, expires, fast));
        assert!(must_refuse(before, now, expires, POSTGRES));
        assert!(must_refuse(before, now, expires, POSTGRES * 2));
    }

    #[test]
    fn a_commit_after_expiry_or_clock_rollback_is_refused() {
        let (early, late, expires) = (
            UnixMillis::from_secs(10),
            UnixMillis::from_secs(20),
            UnixMillis::from_secs(60),
        );
        let fast = Duration::ZERO;
        assert!(must_refuse(late, early, expires, fast));
        assert!(must_refuse(early, expires, expires, fast));
        assert!(!must_refuse(early, late, expires, fast));
    }

    #[tokio::test]
    async fn acknowledged_commit_admits() {
        assert_eq!(admit(false).await, Ok(true));
    }

    /// The warning arrives with the COMMIT result only, so this fails if the
    /// notice flag is read before COMMIT.
    #[tokio::test]
    async fn commit_after_cancelled_replication_wait_is_unavailable() {
        assert_eq!(admit(true).await, Err(ReplayError::Unavailable));
    }

    #[test]
    fn grant_debit_encoding_rejects_empty_duplicate_overflow_and_zero_window() {
        assert_eq!(encode_grant_debits(&[]), Err(GrantDebitError::Unavailable));
        let valid = GrantDebitItem {
            clause: 0,
            amount: 500,
            max: 1_000,
            window_ms: 60_000,
        };
        assert_eq!(
            encode_grant_debits(&[valid, valid]),
            Err(GrantDebitError::Unavailable)
        );
        assert_eq!(
            encode_grant_debits(&[GrantDebitItem {
                window_ms: 0,
                ..valid
            }]),
            Err(GrantDebitError::Unavailable)
        );
        assert_eq!(
            encode_grant_debits(&[GrantDebitItem {
                clause: u32::MAX,
                ..valid
            }]),
            Err(GrantDebitError::Unavailable)
        );
        let too_many: Vec<GrantDebitItem> = (0..=u32::try_from(MAX_GRANT_DEBIT_CLAUSES).unwrap())
            .map(|clause| GrantDebitItem { clause, ..valid })
            .collect();
        assert_eq!(
            encode_grant_debits(&too_many),
            Err(GrantDebitError::Unavailable)
        );

        let (clauses, amounts, caps, windows) = encode_grant_debits(&[
            valid,
            GrantDebitItem {
                clause: 2,
                amount: u64::MAX,
                max: u64::MAX,
                window_ms: 86_400_000,
            },
        ])
        .unwrap();
        assert_eq!(clauses, vec![0, 2]);
        assert_eq!(amounts, vec!["500", "18446744073709551615"]);
        assert_eq!(caps, vec!["1000", "18446744073709551615"]);
        assert_eq!(windows, vec![60_000, 86_400_000]);
    }

    #[test]
    fn grant_and_authenticator_decisions_and_writer_checks_fail_closed() {
        assert_eq!(parse_grant_debit_decision("debited"), Ok(()));
        assert_eq!(
            parse_grant_debit_decision("duplicate"),
            Err(GrantDebitError::Duplicate)
        );
        assert_eq!(
            parse_grant_debit_decision("over_limit"),
            Err(GrantDebitError::OverLimit)
        );
        assert_eq!(
            parse_grant_debit_decision("unexpected"),
            Err(GrantDebitError::Unavailable)
        );

        assert_eq!(parse_authenticator_decision("advanced"), Ok(()));
        assert_eq!(
            parse_authenticator_decision("rollback"),
            Err(AuthenticatorCounterError::Rollback)
        );
        assert_eq!(
            parse_authenticator_decision(""),
            Err(AuthenticatorCounterError::Unavailable)
        );

        assert_eq!(
            validate_authenticator_counter_args("", b"cred"),
            Err(AuthenticatorCounterError::Unavailable)
        );
        assert_eq!(
            validate_authenticator_counter_args("approvals.example", &[]),
            Err(AuthenticatorCounterError::Unavailable)
        );
        assert_eq!(
            validate_authenticator_counter_args("approvals.example", &[0u8; 1025]),
            Err(AuthenticatorCounterError::Unavailable)
        );
        assert_eq!(
            validate_authenticator_counter_args("approvals.example", b"cred-1"),
            Ok(())
        );

        assert!(GRANT_WRITER.contains("tatarus_proof.debit_grant"));
        assert!(GRANT_WRITER.contains("NOT has_table_privilege"));
        assert!(GRANT_WRITER.contains("read committed"));
        assert!(COUNTER_WRITER.contains("tatarus_proof.advance_authenticator_counter"));
        assert!(COUNTER_WRITER.contains("NOT has_table_privilege"));
        assert!(COUNTER_WRITER.contains("read committed"));
    }
}
