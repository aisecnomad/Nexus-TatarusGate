use std::collections::VecDeque;
use std::time::Duration;

use tatarus_core::{Namespace, ScopeName, SpiffeId, UnixMillis};
use tokio::time::timeout;
use tokio_postgres::{Client, GenericClient, Row, Transaction};

use super::{Discovery, HOLD_LIFETIME, Hold, Mode, Response, Snapshot, VerifiedReport};
use crate::EvidenceError;

/// Schema for controller-owned scanner scopes and discovery holds. Apply this
/// migration as a separate database role. A scanner never connects to this DB.
pub const POSTGRES_SCHEMA: &str = include_str!("../../sql/discovery.sql");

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
        "UPDATE tatarus_discovery.scope SET last_sequence = $3, last_seen = $4, frozen = $5
        WHERE tenant = $1 AND scope = $2",
        &[
            &tenant,
            &scope,
            &sequence,
            &now.as_millis(),
            &promotions_frozen,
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
