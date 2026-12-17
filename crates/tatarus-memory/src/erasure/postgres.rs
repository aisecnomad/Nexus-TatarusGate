pub(super) mod custody;

use std::time::Duration;

use tatarus_core::{BackendName, Sha256Digest};
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_postgres::{Client, Transaction};

use super::{Attempt, Journal, Plan, Preparation, Presence, Provider, Selector, Target};
use crate::postgres::{entry_address, partition_address, tombstone_blocks};
use crate::{EntryKey, ErasureCheck, Unavailable};

const DEADLINE: Duration = Duration::from_millis(250);

/// Durable erasure journal and provider for one configured native memory store.
/// Individually enrolled compliance reviewers use `tatarus_memory.set_legal_hold`, which takes
/// the same subject lock as provider deletion and journal completion.
pub struct PostgresErasure {
    db: Mutex<Client>,
    native_store: BackendName,
}

impl PostgresErasure {
    /// Takes ownership of a dedicated erasure-role session. The connector must
    /// establish TLS to the pinned server identity before handing it over.
    ///
    /// # Errors
    /// Refuses a privileged or weakly configured database session, including
    /// one allowed to create, modify or clear its own legal holds.
    pub async fn attach(
        client: Client,
        database: &str,
        native_store: BackendName,
    ) -> Result<Self, Unavailable> {
        const CHECK: &str = "SELECT current_database() = $1::text
            AND NOT pg_catalog.pg_is_in_recovery()
            AND current_setting('transaction_read_only') = 'off'
            AND current_setting('default_transaction_isolation') = 'read committed'
            AND current_setting('fsync') = 'on'
            AND current_setting('synchronous_commit') IN ('on', 'remote_apply')
            AND ssl AND version = 'TLSv1.3' AND client_dn IS NOT NULL
            AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
            AND NOT has_schema_privilege(current_user, 'tatarus_memory', 'CREATE')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.legal_hold', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.legal_hold', 'INSERT,UPDATE')
            AND to_regprocedure('tatarus_memory.set_legal_hold(text,text,boolean)') IS NULL
            AND NOT has_function_privilege(current_user, 'tatarus_memory.set_legal_hold(text,text,uuid,boolean)', 'EXECUTE')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.hold_reviewer', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.hold_reviewer', 'INSERT,UPDATE')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.hold_receipt', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.hold_receipt', 'INSERT,UPDATE')
            AND has_table_privilege(current_user, 'tatarus_memory.tombstone', 'SELECT')
            AND has_table_privilege(current_user, 'tatarus_memory.derived', 'SELECT')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.derived', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.derived', 'INSERT,UPDATE')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.tombstone', 'UPDATE,DELETE,TRUNCATE')
            FROM pg_catalog.pg_stat_ssl JOIN pg_catalog.pg_roles ON rolname = current_user
            WHERE pid = pg_catalog.pg_backend_pid()";
        let row = timeout(DEADLINE, client.query_one(CHECK, &[&database]))
            .await
            .map_err(|_| Unavailable)?
            .map_err(|_| Unavailable)?;
        if !row.try_get::<_, bool>(0).map_err(|_| Unavailable)? {
            return Err(Unavailable);
        }
        Ok(Self {
            db: Mutex::new(client),
            native_store,
        })
    }
}

impl Journal for PostgresErasure {
    async fn prepare(&self, plan: &Plan, digest: Sha256Digest) -> Result<Preparation, Unavailable> {
        let work = async {
            if plan
                .targets()
                .iter()
                .any(|target| target.partition.store != self.native_store)
                || plan.digest().map_err(|_| Unavailable)? != digest
            {
                return Err(Unavailable);
            }
            let mut db = self.db.lock().await;
            let tx = db.transaction().await.map_err(|_| Unavailable)?;
            subject_lock(&tx, plan).await?;
            let state = prepare(&tx, plan, digest).await?;
            tx.commit().await.map_err(|_| Unavailable)?;
            Ok(state)
        };
        timeout(DEADLINE, work).await.map_err(|_| Unavailable)?
    }

    async fn may_attempt(
        &self,
        plan: &Plan,
        target: &Target,
        digest: Sha256Digest,
    ) -> Result<Preparation, Unavailable> {
        let work = async {
            if !plan.targets().contains(target) || plan.digest().map_err(|_| Unavailable)? != digest
            {
                return Err(Unavailable);
            }
            let mut db = self.db.lock().await;
            let tx = db.transaction().await.map_err(|_| Unavailable)?;
            subject_lock(&tx, plan).await?;
            let state = status(&tx, plan, digest).await?.ok_or(Unavailable)?;
            tx.commit().await.map_err(|_| Unavailable)?;
            Ok(state)
        };
        timeout(DEADLINE, work).await.map_err(|_| Unavailable)?
    }

    async fn complete(&self, plan: &Plan, digest: Sha256Digest) -> Result<(), Unavailable> {
        let work = async {
            if plan.digest().map_err(|_| Unavailable)? != digest {
                return Err(Unavailable);
            }
            let mut db = self.db.lock().await;
            let tx = db.transaction().await.map_err(|_| Unavailable)?;
            subject_lock(&tx, plan).await?;
            match status(&tx, plan, digest).await? {
                Some(Preparation::Complete) => {}
                Some(Preparation::Ready) => {
                    for target in plan.targets() {
                        if target.partition.store != self.native_store
                            || records_present(&tx, &Selection::new(target)?).await?
                        {
                            return Err(Unavailable);
                        }
                    }
                    let count = tx.execute("UPDATE tatarus_memory.erasure SET completed = true WHERE tenant = $1 AND operation = $2",
                        &[&plan.tenant().as_str(), &plan.id().as_str()]).await.map_err(|_| Unavailable)?;
                    if count != 1 {
                        return Err(Unavailable);
                    }
                }
                Some(Preparation::LegalHold) | None => return Err(Unavailable),
            }
            tx.commit().await.map_err(|_| Unavailable)
        };
        timeout(DEADLINE, work).await.map_err(|_| Unavailable)?
    }

    async fn blocks(
        &self,
        entry: &EntryKey,
        derived_from: &[EntryKey],
    ) -> Result<bool, Unavailable> {
        self.tombstoned(entry, derived_from).await
    }
}

impl PostgresErasure {
    async fn tombstoned(
        &self,
        entry: &EntryKey,
        derived_from: &[EntryKey],
    ) -> Result<bool, Unavailable> {
        if entry.partition.store != self.native_store
            || derived_from
                .iter()
                .any(|origin| origin.partition.store != self.native_store)
        {
            // This journal cannot speak for another store's tombstones.
            return Err(Unavailable);
        }
        let mut keys = Vec::with_capacity(derived_from.len().saturating_add(1));
        keys.push(entry.clone());
        keys.extend(derived_from.iter().cloned());
        let work = async {
            let db = self.db.lock().await;
            tombstone_blocks(&db, &keys).await
        };
        timeout(DEADLINE, work).await.map_err(|_| Unavailable)?
    }
}

impl ErasureCheck for PostgresErasure {
    async fn blocks(
        &self,
        entry: &EntryKey,
        derived_from: &[EntryKey],
    ) -> Result<bool, Unavailable> {
        self.tombstoned(entry, derived_from).await
    }
}

impl Provider for PostgresErasure {
    async fn delete(&self, attempt: &Attempt<'_>) -> Result<(), Unavailable> {
        let work = async {
            if attempt.target().partition.store != self.native_store {
                return Err(Unavailable);
            }
            let mut db = self.db.lock().await;
            let tx = db.transaction().await.map_err(|_| Unavailable)?;
            subject_lock(&tx, attempt.plan()).await?;
            match status(&tx, attempt.plan(), attempt.digest()).await? {
                Some(Preparation::Ready) => {
                    delete_records(&tx, &Selection::new(attempt.target())?).await?;
                }
                Some(Preparation::Complete) => {}
                Some(Preparation::LegalHold) | None => return Err(Unavailable),
            }
            tx.commit().await.map_err(|_| Unavailable)
        };
        timeout(DEADLINE, work).await.map_err(|_| Unavailable)?
    }

    async fn read_back(&self, attempt: &Attempt<'_>) -> Result<Presence, Unavailable> {
        let work = async {
            if attempt.target().partition.store != self.native_store {
                return Err(Unavailable);
            }
            let mut db = self.db.lock().await;
            let tx = db.transaction().await.map_err(|_| Unavailable)?;
            let selection = Selection::new(attempt.target())?;
            let present = records_present(&tx, &selection).await?;
            tx.commit().await.map_err(|_| Unavailable)?;
            Ok(if present {
                Presence::Present
            } else {
                Presence::Absent
            })
        };
        timeout(DEADLINE, work).await.map_err(|_| Unavailable)?
    }
}

async fn prepare(
    tx: &Transaction<'_>,
    plan: &Plan,
    digest: Sha256Digest,
) -> Result<Preparation, Unavailable> {
    if let Some(state) = status(tx, plan, digest).await? {
        return Ok(state);
    }
    if legally_held(tx, plan).await? {
        return Ok(Preparation::LegalHold);
    }
    let tenant = plan.tenant().as_str();
    let operation = plan.id().as_str();
    let digest_bytes: &[u8] = digest.as_bytes();
    let inserted = tx
        .execute(
            "INSERT INTO tatarus_memory.erasure (tenant, operation, subject, digest, retain_until)
        VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant, operation) DO NOTHING",
            &[
                &tenant,
                &operation,
                &plan.subject().as_str(),
                &digest_bytes,
                &plan.retain_until().as_millis(),
            ],
        )
        .await
        .map_err(|_| Unavailable)?;
    if inserted == 0 {
        return status(tx, plan, digest).await?.ok_or(Unavailable);
    }
    for selection in Selection::in_lock_order(plan)? {
        let partition = selection.partition.as_slice();
        tx.query_one("SELECT tatarus_memory.lock_partition($1)", &[&partition])
            .await
            .map_err(|_| Unavailable)?;
        tx.execute("INSERT INTO tatarus_memory.tombstone (tenant, operation, partition_address, entry_address)
            SELECT $1, $2, $3, items.address FROM pg_catalog.unnest($4::bytea[]) AS items(address)",
            &[&tenant, &operation, &partition, &selection.addresses]).await.map_err(|_| Unavailable)?;
    }
    Ok(Preparation::Ready)
}

async fn subject_lock(tx: &Transaction<'_>, plan: &Plan) -> Result<(), Unavailable> {
    tx.query_one(
        "SELECT tatarus_memory.lock_subject($1, $2)",
        &[&plan.tenant().as_str(), &plan.subject().as_str()],
    )
    .await
    .map_err(|_| Unavailable)?;
    Ok(())
}

async fn legally_held(tx: &Transaction<'_>, plan: &Plan) -> Result<bool, Unavailable> {
    let row = tx.query_one("SELECT EXISTS (SELECT FROM tatarus_memory.legal_hold WHERE tenant = $1 AND subject = $2 AND active)",
        &[&plan.tenant().as_str(), &plan.subject().as_str()]).await.map_err(|_| Unavailable)?;
    row.try_get(0).map_err(|_| Unavailable)
}

async fn records_present(tx: &Transaction<'_>, selection: &Selection) -> Result<bool, Unavailable> {
    let row = tx
        .query_one(
            "SELECT EXISTS (SELECT FROM tatarus_memory.entry AS e
        WHERE e.ciphertext IS NOT NULL AND (
            (e.partition_address = $1 AND ($2 OR e.address = ANY($3::bytea[])))
            OR (e.promoted_from_partition = $1 AND ($2 OR e.promoted_from_entry = ANY($3::bytea[])))
            OR EXISTS (SELECT FROM tatarus_memory.derived AS d
                WHERE d.address = e.address AND d.partition_address = e.partition_address AND d.origin_partition = $1
                  AND ($2 OR d.origin_address = ANY($3::bytea[])))))",
            &[
                &selection.partition.as_slice(),
                &selection.all,
                &selection.addresses,
            ],
        )
        .await
        .map_err(|_| Unavailable)?;
    row.try_get(0).map_err(|_| Unavailable)
}

async fn status(
    tx: &Transaction<'_>,
    plan: &Plan,
    digest: Sha256Digest,
) -> Result<Option<Preparation>, Unavailable> {
    let row = tx.query_opt("SELECT subject, digest, completed FROM tatarus_memory.erasure WHERE tenant = $1 AND operation = $2",
        &[&plan.tenant().as_str(), &plan.id().as_str()]).await.map_err(|_| Unavailable)?;
    let Some(row) = row else { return Ok(None) };
    let subject: &str = row.try_get(0).map_err(|_| Unavailable)?;
    let stored: &[u8] = row.try_get(1).map_err(|_| Unavailable)?;
    if subject != plan.subject().as_str() || stored != digest.as_bytes() {
        return Err(Unavailable);
    }
    if row.try_get::<_, bool>(2).map_err(|_| Unavailable)? {
        return Ok(Some(Preparation::Complete));
    }
    Ok(Some(if legally_held(tx, plan).await? {
        Preparation::LegalHold
    } else {
        Preparation::Ready
    }))
}

struct Selection {
    partition: [u8; 32],
    all: bool,
    addresses: Vec<Vec<u8>>,
}

impl Selection {
    // The signed plan is ordered by Partition fields. Both lineage writers
    // acquire locks in PostgreSQL bytea order on the hashed partition address.
    fn in_lock_order(plan: &Plan) -> Result<Vec<Self>, Unavailable> {
        let mut selections = plan
            .targets()
            .iter()
            .map(Self::new)
            .collect::<Result<Vec<_>, _>>()?;
        selections.sort_unstable_by_key(|selection| selection.partition);
        Ok(selections)
    }

    fn new(target: &Target) -> Result<Self, Unavailable> {
        let partition = *partition_address(&target.partition)?.as_bytes();
        let (all, addresses) = match &target.selector {
            Selector::PersonalPartition => (true, vec![Vec::new()]),
            Selector::Writes(ids) => {
                let addresses = ids
                    .iter()
                    .map(|id| {
                        let key = EntryKey {
                            partition: target.partition.clone(),
                            id: id.clone(),
                        };
                        Ok(entry_address(&key)?.as_bytes().to_vec())
                    })
                    .collect::<Result<Vec<_>, Unavailable>>()?;
                (false, addresses)
            }
        };
        Ok(Self {
            partition,
            all,
            addresses,
        })
    }
}

async fn delete_records(tx: &Transaction<'_>, selection: &Selection) -> Result<(), Unavailable> {
    tx.execute("UPDATE tatarus_memory.entry AS e SET ciphertext = NULL
                        WHERE e.ciphertext IS NOT NULL AND (
                            (e.partition_address = $1 AND ($2 OR e.address = ANY($3::bytea[])))
                            OR (e.promoted_from_partition = $1 AND ($2 OR e.promoted_from_entry = ANY($3::bytea[])))
                            OR EXISTS (SELECT FROM tatarus_memory.derived AS d
                                WHERE d.address = e.address AND d.partition_address = e.partition_address AND d.origin_partition = $1
                                  AND ($2 OR d.origin_address = ANY($3::bytea[]))))",
                        &[&selection.partition.as_slice(), &selection.all, &selection.addresses])
                        .await.map_err(|_| Unavailable)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{Owner, Partition, PartitionTrust};
    use tatarus_core::{Namespace, OperationId, UnixMillis, UserHandle};

    #[test]
    fn erasure_locks_follow_lineage_address_order_without_reordering_the_plan() {
        let owner = UserHandle::from_bytes([4; 8]);
        let tenant = Namespace::parse("finance").unwrap();
        let targets = [PartitionTrust::Curated, PartitionTrust::Scratchpad].map(|trust| Target {
            partition: Partition {
                tenant: tenant.clone(),
                domain: BackendName::parse("internal").unwrap(),
                store: BackendName::parse("notes").unwrap(),
                owner: Owner::Personal(owner.clone()),
                trust,
            },
            selector: Selector::PersonalPartition,
            backups_expire_at: UnixMillis::from_secs(120),
        });
        let plan = Plan::new(
            OperationId::from_random([7; 16]),
            tenant,
            owner,
            targets.into(),
        )
        .unwrap();
        let digest = plan.digest().unwrap();
        let mut addresses: Vec<_> = plan
            .targets()
            .iter()
            .map(|t| *partition_address(&t.partition).unwrap().as_bytes())
            .collect();
        assert!(!addresses.is_sorted(), "fixture must reverse lock order");
        addresses.sort_unstable();
        let selections = Selection::in_lock_order(&plan).unwrap();
        assert!(selections.iter().map(|s| s.partition).eq(addresses));
        assert_eq!(plan.digest().unwrap(), digest);
    }
}
