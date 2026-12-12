use std::collections::VecDeque;
use std::time::Duration;

use tatarus_core::{Namespace, ScopeName, SpiffeId, UnixMillis};
use tokio::time::timeout;
use tokio_postgres::{Client, GenericClient, Row, Transaction};

use super::{Discovery, HOLD_LIFETIME, Hold, Mode, Response, Snapshot, VerifiedReport, fresh};
use crate::EvidenceError;

/// Schema for controller-owned scanner scopes and discovery holds. Apply this
/// migration as a separate database role. A scanner never connects to this DB.
pub const POSTGRES_SCHEMA: &str = concat!(
    include_str!("../../sql/discovery.sql"),
    include_str!("../../sql/discovery-complete-generation.sql")
);
/// Upgrade existing scope records without treating historical replay timestamps
/// as proof of a complete scan. Apply before deploying updated readers and writers.
pub const POSTGRES_PROMOTION_MIGRATION: &str =
    include_str!("../../sql/discovery-complete-generation.sql");

const DEADLINE: Duration = Duration::from_millis(250);
// Six disjoint ten-minute windows at most three automatic holds per window.
const MAX_ACTIVE_HOLDS: usize = 18;

/// A configured scope refused the operation, or its durable state was unavailable.
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    /// The report is outside this scope, its time window or its replay window.
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    /// The ledger could not establish durable state. A write may have committed
    /// before acknowledgement was lost. Read the durable hold list to resolve it.
    #[error("discovery ledger unavailable")]
    Unavailable,
}

/// A response returned after its replay watermark and holds were committed.
pub struct AppliedReport {
    /// Mode pinned in the controller's scope configuration.
    pub mode: Mode,
    /// Decisions derived from this report.
    pub response: Response,
    /// Current durable promotion freeze, including earlier incomplete scans.
    pub promotions_frozen: bool,
}

/// PostgreSQL-backed scope ledger. Connections must be established by the
/// controller against the expected database identity over pinned mTLS.
pub struct PostgresLedger {
    client: Client,
}

/// Current discovery policy for an exact tenant, scope, generation and workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionState {
    /// An independently attested, unexpired automatic hold is present.
    pub held: bool,
    /// A recently accepted complete scan supports promotion in this scope.
    pub promotions_open: bool,
}

/// Read-only connection used by admission and dispatch. A separately privileged
/// scanner ingress retains exclusive access to ledger writes.
pub struct PostgresAdmission {
    client: Client,
}

impl PostgresAdmission {
    /// Takes a connection established by the controller over pinned database mTLS.
    ///
    /// # Errors
    /// Refuses privileged, plaintext, replica, writable or wrong-database sessions.
    pub async fn attach(client: Client, database: &str) -> Result<Self, LedgerError> {
        const CHECK: &str = "SELECT current_database() = $1::text
            AND NOT pg_catalog.pg_is_in_recovery()
            AND current_setting('default_transaction_read_only') = 'on'
            AND current_setting('default_transaction_isolation') = 'read committed'
            AND ssl AND version = 'TLSv1.3' AND client_dn IS NOT NULL
            AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
            AND NOT has_schema_privilege(current_user, 'tatarus_discovery', 'CREATE')
            AND has_table_privilege(current_user, 'tatarus_discovery.scope', 'SELECT')
            AND has_table_privilege(current_user, 'tatarus_discovery.hold', 'SELECT')
            AND NOT has_table_privilege(current_user, 'tatarus_discovery.scope', 'DELETE,TRUNCATE,TRIGGER')
            AND NOT has_table_privilege(current_user, 'tatarus_discovery.hold', 'DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_discovery.scope', 'INSERT,UPDATE')
            AND NOT has_any_column_privilege(current_user, 'tatarus_discovery.hold', 'INSERT,UPDATE')
            FROM pg_catalog.pg_stat_ssl JOIN pg_catalog.pg_roles ON rolname = current_user
            WHERE pid = pg_catalog.pg_backend_pid()";
        let row = timeout(DEADLINE, client.query_one(CHECK, &[&database]))
            .await
            .map_err(|_| LedgerError::Unavailable)?
            .map_err(|_| LedgerError::Unavailable)?;
        if !get::<bool>(&row, 0)? {
            return Err(LedgerError::Unavailable);
        }
        Ok(Self { client })
    }

    /// Read the live hold for the authenticated caller immediately before
    /// dispatch. A false result only clears this restriction. The caller still
    /// requires ordinary policy, grant and credential checks.
    ///
    /// # Errors
    /// Deny dispatch on any error, including identity expiry while awaiting
    /// the database, a clock rollback, or missing authoritative state.
    pub async fn hold_for_peer(
        &self,
        tenant: &Namespace,
        scope: &ScopeName,
        generation: u64,
        peer: &tatarus_net::PeerIdentity,
        clock: &impl tatarus_core::Clock,
    ) -> Result<bool, LedgerError> {
        let now = clock.now();
        if now < peer.not_before() || now >= peer.not_after() {
            return Err(EvidenceError::Scope.into());
        }
        let state = self
            .state(tenant, scope, generation, peer.spiffe_id(), now)
            .await?;
        let after = clock.now();
        if after < now || after >= peer.not_after() {
            return Err(EvidenceError::Scope.into());
        }
        Ok(state.held)
    }

    /// Looks up a hold and the promotion freeze in the same database snapshot.
    /// An incomplete scan freezes Registry promotion and never creates a hold.
    ///
    /// # Errors
    /// Refuses a missing or changed scope, replica, clock rollback or malformed hold.
    pub async fn state(
        &self,
        tenant: &Namespace,
        scope: &ScopeName,
        generation: u64,
        identity: &SpiffeId,
        now: UnixMillis,
    ) -> Result<AdmissionState, LedgerError> {
        if identity.namespace().as_ref() != Some(tenant) {
            return Err(EvidenceError::Scope.into());
        }
        const QUERY: &str = "SELECT state.last_seen, state.frozen, held.issued_at, held.expires_at,
                state.mode = 'enforce' AND COALESCE(state.complete_generation = state.generation, false), state.scanner
            FROM tatarus_discovery.scope state LEFT JOIN LATERAL (
                SELECT h.issued_at, h.expires_at
                FROM tatarus_discovery.hold h
                WHERE h.tenant = state.tenant AND h.scope = state.scope
                  AND h.identity = $5 AND h.expires_at > $4
                ORDER BY h.expires_at DESC LIMIT 1
            ) held ON true
            WHERE state.tenant = $1 AND state.scope = $2 AND state.generation = $3
              AND NOT pg_catalog.pg_is_in_recovery()
              AND current_setting('transaction_read_only') = 'on'
              AND current_setting('transaction_isolation') = 'read committed'";
        let generation = i64::try_from(generation).map_err(|_| EvidenceError::Scope)?;
        let rows = timeout(
            DEADLINE,
            self.client.query(
                QUERY,
                &[
                    &tenant.as_str(),
                    &scope.as_str(),
                    &generation,
                    &now.as_millis(),
                    &identity.as_str(),
                ],
            ),
        )
        .await
        .map_err(|_| LedgerError::Unavailable)?
        .map_err(|_| LedgerError::Unavailable)?;
        let [row] = rows.as_slice() else {
            return Err(LedgerError::Unavailable);
        };
        let scanner =
            SpiffeId::parse(get::<&str>(row, 5)?).map_err(|_| LedgerError::Unavailable)?;
        if scanner.namespace().as_ref() != Some(tenant)
            || identity.trust_domain() != scanner.trust_domain()
        {
            return Err(EvidenceError::Scope.into());
        }
        let last_seen = get::<Option<i64>>(row, 0)?.map(UnixMillis);
        let frozen = get::<bool>(row, 1)?;
        if last_seen.is_some_and(|seen| seen > now) {
            return Err(EvidenceError::Scope.into());
        }
        let issued = get::<Option<i64>>(row, 2)?.map(UnixMillis);
        let expires = get::<Option<i64>>(row, 3)?.map(UnixMillis);
        let held = match (issued, expires) {
            (None, None) => false,
            (Some(issued), Some(expires))
                if last_seen.is_some_and(|seen| issued <= seen)
                    && issued <= now
                    && expires == issued.plus(HOLD_LIFETIME) =>
            {
                true
            }
            (None | Some(_), None | Some(_)) => return Err(LedgerError::Unavailable),
        };
        Ok(AdmissionState {
            held,
            promotions_open: last_seen.is_some_and(|seen| fresh(seen, now))
                && get::<bool>(row, 4)?
                && !frozen,
        })
    }
}

impl PostgresLedger {
    /// Takes ownership of the controller's authenticated writer connection.
    /// The connection must be scoped to the dedicated governance database.
    ///
    /// # Errors
    /// Refuses a plaintext or unauthenticated session, an unexpected database,
    /// a read-only primary or a session configured to acknowledge asynchronously.
    pub async fn attach(client: Client, database: &str) -> Result<Self, LedgerError> {
        const CHECK: &str = "SELECT current_database() = $1::text
            AND NOT pg_catalog.pg_is_in_recovery()
            AND current_setting('transaction_read_only') = 'off'
            AND current_setting('fsync') = 'on'
            AND current_setting('synchronous_commit') IN ('on', 'remote_apply')
            AND ssl AND version = 'TLSv1.3' AND client_dn IS NOT NULL
            AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
            AND NOT has_schema_privilege(current_user, 'tatarus_discovery', 'CREATE')
            AND NOT has_table_privilege(current_user, 'tatarus_discovery.scope', 'INSERT,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_table_privilege(current_user, 'tatarus_discovery.hold', 'DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_discovery.hold', 'UPDATE')
            AND has_column_privilege(current_user, 'tatarus_discovery.scope', 'complete_generation', 'UPDATE')
            AND NOT has_column_privilege(current_user, 'tatarus_discovery.scope', 'scanner', 'UPDATE')
            AND NOT has_column_privilege(current_user, 'tatarus_discovery.scope', 'mode', 'UPDATE')
            AND NOT has_column_privilege(current_user, 'tatarus_discovery.scope', 'generation', 'UPDATE')
            AND NOT has_column_privilege(current_user, 'tatarus_discovery.scope', 'backend_count', 'UPDATE')
            AND NOT has_column_privilege(current_user, 'tatarus_discovery.scope', 'tenant', 'UPDATE')
            AND NOT has_column_privilege(current_user, 'tatarus_discovery.scope', 'scope', 'UPDATE')
            FROM pg_catalog.pg_stat_ssl JOIN pg_catalog.pg_roles ON rolname = current_user
            WHERE pid = pg_catalog.pg_backend_pid()";
        let state = timeout(DEADLINE, client.query_one(CHECK, &[&database]))
            .await
            .map_err(|_| LedgerError::Unavailable)?
            .map_err(|_| LedgerError::Unavailable)?;
        if !get::<bool>(&state, 0)? {
            return Err(LedgerError::Unavailable);
        }
        Ok(Self { client })
    }

    /// Accepts a signed scanner document from its live, authenticated mTLS
    /// peer and applies it against an independent controller snapshot.
    ///
    /// # Errors
    /// A stale or unpinned peer, invalid signature, incompatible snapshot,
    /// replay or unavailable database refuses the report.
    pub async fn ingest(
        &mut self,
        peer: &tatarus_net::PeerIdentity,
        signed_report: &[u8],
        pin: &super::ScannerPin,
        snapshot: &Snapshot<'_>,
        now: UnixMillis,
    ) -> Result<AppliedReport, LedgerError> {
        if peer.is_expired_at(now) {
            return Err(EvidenceError::Scope.into());
        }
        let report = super::verify(signed_report, peer.spiffe_id(), pin, now)?;
        self.record(report, snapshot, now).await
    }

    /// Commits the decision and quota state together. The locked scope row
    /// serializes independent workers and prevents a simultaneous inventory
    /// update from changing the generation used for the decision. The current
    /// writer durability setting is checked and pinned through commit.
    ///
    /// # Errors
    /// Refuses an unconfigured or changed scope, stale evidence, malformed
    /// persisted state or a failed transaction.
    pub async fn record(
        &mut self,
        report: VerifiedReport,
        view: &Snapshot<'_>,
        now: UnixMillis,
    ) -> Result<AppliedReport, LedgerError> {
        let work = async {
            let tx = self
                .client
                .transaction()
                .await
                .map_err(|_| LedgerError::Unavailable)?;
            let applied = write_report(&tx, report, view, now).await?;
            tx.commit().await.map_err(|_| LedgerError::Unavailable)?;
            Ok(applied)
        };
        timeout(DEADLINE, work)
            .await
            .map_err(|_| LedgerError::Unavailable)?
    }

    /// Reads unexpired holds for enforcement or after an ambiguous commit.
    ///
    /// # Errors
    /// Refuses a read-only or asynchronous writer, an unknown scope, invalid
    /// persisted state or clock rollback.
    pub async fn active_holds(
        &self,
        tenant: &Namespace,
        scope: &ScopeName,
        now: UnixMillis,
    ) -> Result<Vec<Hold>, LedgerError> {
        let holds = timeout(DEADLINE, read_holds(&self.client, tenant, scope, now))
            .await
            .map_err(|_| LedgerError::Unavailable)??;
        Ok(holds
            .into_iter()
            .map(|(issued, identity)| Hold {
                identity,
                expires_at: issued.plus(HOLD_LIFETIME),
            })
            .collect())
    }
}

async fn write_report(
    tx: &Transaction<'_>,
    report: VerifiedReport,
    view: &Snapshot<'_>,
    now: UnixMillis,
) -> Result<AppliedReport, LedgerError> {
    const STATE: &str =
        "SELECT scanner, mode, generation, backend_count, last_sequence, last_seen, frozen
        FROM tatarus_discovery.scope WHERE tenant = $1 AND scope = $2 FOR UPDATE";
    let tenant = view.tenant.as_str();
    let scope = view.scope.as_str();
    let row = tx
        .query_opt(STATE, &[&tenant, &scope])
        .await
        .map_err(|_| LedgerError::Unavailable)?
        .ok_or(EvidenceError::Scope)?;
    let scanner = get::<String>(&row, 0)?;
    let mode = match get::<String>(&row, 1)?.as_str() {
        "audit" => Mode::Audit,
        "enforce" => Mode::Enforce,
        _ => return Err(LedgerError::Unavailable),
    };
    let generation = u64::try_from(get::<i64>(&row, 2)?).map_err(|_| LedgerError::Unavailable)?;
    let backend_count =
        usize::try_from(get::<i64>(&row, 3)?).map_err(|_| LedgerError::Unavailable)?;
    if scanner != report.scanner.as_str()
        || generation != view.generation
        || backend_count != view.backend_count
    {
        return Err(EvidenceError::Scope.into());
    }
    let mut state = Discovery {
        scanner: report.scanner.clone(),
        scope: view.scope.clone(),
        last_sequence: u64::try_from(get::<i64>(&row, 4)?).map_err(|_| LedgerError::Unavailable)?,
        last_time: get::<Option<i64>>(&row, 5)?.map(UnixMillis),
        issued: read_holds(tx, view.tenant, view.scope, now).await?,
    };
    // Only the latest accepted scan can authorize promotion. A setup error,
    // stale mesh or wrong inventory must not inherit a prior clean result.
    let complete = mode == Mode::Enforce
        && matches!(report.report.exit_code, 0 | 2)
        && report.report.inventory_generation == generation
        && fresh(view.mesh_sampled_at, now);
    let complete_generation = if complete {
        Some(i64::try_from(generation).map_err(|_| EvidenceError::Scope)?)
    } else {
        None
    };
    let response = state.apply(report, view, mode, now)?;
    let sequence = i64::try_from(state.last_sequence).map_err(|_| EvidenceError::Format)?;
    let promotions_frozen =
        get::<bool>(&row, 6)? || (mode == Mode::Enforce && response.freeze_promotions);
    for hold in &response.holds {
        tx.execute("INSERT INTO tatarus_discovery.hold (tenant, scope, sequence, identity, issued_at, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6)", &[&tenant, &scope, &sequence, &hold.identity.as_str(), &now.as_millis(), &hold.expires_at.as_millis()])
            .await.map_err(|_| LedgerError::Unavailable)?;
    }
    tx.execute(
        "UPDATE tatarus_discovery.scope SET last_sequence = $3, last_seen = $4, frozen = $5,
            complete_generation = $6
        WHERE tenant = $1 AND scope = $2",
        &[
            &tenant,
            &scope,
            &sequence,
            &now.as_millis(),
            &promotions_frozen,
            &complete_generation,
        ],
    )
    .await
    .map_err(|_| LedgerError::Unavailable)?;
    Ok(AppliedReport {
        mode,
        response,
        promotions_frozen,
    })
}

async fn read_holds(
    db: &impl GenericClient,
    tenant: &Namespace,
    scope: &ScopeName,
    now: UnixMillis,
) -> Result<VecDeque<(UnixMillis, SpiffeId)>, LedgerError> {
    // A reload can change a connected writer. Pin its current commit level for
    // this transaction, including the eventual COMMIT of a signed report. Keep
    // scope, watermark and holds in one snapshot even when no holds exist.
    const READ: &str = "WITH writer AS MATERIALIZED (
        SELECT NOT pg_catalog.pg_is_in_recovery()
           AND pg_catalog.current_setting('transaction_read_only') = 'off'
           AND pg_catalog.set_config('synchronous_commit',
                pg_catalog.current_setting('synchronous_commit'), true) IN ('on', 'remote_apply')
           AS durable)
        SELECT h.identity, h.issued_at, h.expires_at, s.scanner, s.last_seen, writer.durable
        FROM tatarus_discovery.scope AS s CROSS JOIN writer
        LEFT JOIN tatarus_discovery.hold AS h
          ON h.tenant = s.tenant AND h.scope = s.scope AND h.expires_at > $3
        WHERE s.tenant = $1 AND s.scope = $2
        ORDER BY h.issued_at, h.identity LIMIT 19";
    let rows = db
        .query(READ, &[&tenant.as_str(), &scope.as_str(), &now.as_millis()])
        .await
        .map_err(|_| LedgerError::Unavailable)?;
    let state = rows.first().ok_or(EvidenceError::Scope)?;
    if !get::<bool>(state, 5)? || rows.len() > MAX_ACTIVE_HOLDS {
        return Err(LedgerError::Unavailable);
    }
    let scanner = SpiffeId::parse(get::<&str>(state, 3)?).map_err(|_| LedgerError::Unavailable)?;
    if scanner.namespace().as_ref() != Some(tenant) {
        return Err(LedgerError::Unavailable);
    }
    if get::<Option<i64>>(state, 4)?.is_some_and(|time| now < UnixMillis(time)) {
        return Err(EvidenceError::Scope.into());
    }
    if get::<Option<&str>>(state, 0)?.is_none() {
        return Ok(VecDeque::new());
    }
    rows.iter()
        .map(|row| {
            let identity =
                SpiffeId::parse(&get::<String>(row, 0)?).map_err(|_| LedgerError::Unavailable)?;
            let issued = UnixMillis(get::<i64>(row, 1)?);
            let expires = UnixMillis(get::<i64>(row, 2)?);
            if identity.namespace().as_ref() != Some(tenant)
                || identity.trust_domain() != scanner.trust_domain()
                || issued > now
                || expires <= now
                || expires != issued.plus(HOLD_LIFETIME)
            {
                return Err(LedgerError::Unavailable);
            }
            Ok((issued, identity))
        })
        .collect()
}

fn get<'a, T: tokio_postgres::types::FromSql<'a>>(
    row: &'a Row,
    index: usize,
) -> Result<T, LedgerError> {
    row.try_get(index).map_err(|_| LedgerError::Unavailable)
}
