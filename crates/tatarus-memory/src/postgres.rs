use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{DataZone, KeyId, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::{aead::SealingKey, sha256};
use tatarus_net::{ExpectedServer, IdentitySource, PeerIdentity, WorkloadIdentity, client_config};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_postgres::{Client, Config, NoTls, Row, config::SslMode};
use zeroize::Zeroizing;

use crate::guard::provenance_current;
use crate::{
    EntryKey, ErasureCheck, Insert, MAX_ENTRY_BYTES, Partition, PartitionTrust, PromotionCommit,
    Provenance, Record, Store, Unavailable, lineage_valid,
};

/// Migration for the dedicated memory database. Apply it as the migration
/// owner, then grant a separate service role `USAGE` on the schema and `SELECT`
/// on the entry, tombstone and derived tables and `EXECUTE` on
/// `tatarus_memory.put` and `tatarus_memory.put_with_lineage`.
/// Grant `EXECUTE` on `tatarus_memory.promote_with_lineage` to the authorized promotion service.
/// A separate erasure role may replace a record's
/// ciphertext with NULL to retain its tombstone.
pub const POSTGRES_SCHEMA: &str = concat!(
    include_str!("../sql/memory.sql"),
    include_str!("../sql/erasure.sql"),
    include_str!("../sql/promotion.sql"),
    include_str!("../sql/holds.sql"),
    include_str!("../sql/derived.sql")
);

const MAX_SEALED_BYTES: usize = 212_992;
const DEADLINE: Duration = Duration::from_millis(250);
const AAD_PREFIX: &[u8] = b"tatarusgate/memory-record/v1\0";

/// Reads the entry at `$1` in partition `$2` unless a tombstone covers it.
/// One NOT EXISTS for each way a tombstone covers the entry: its own
/// address, its promotion source, its origins. OR-ed inside a single
/// subquery they leave no index condition on tombstone, and every read
/// would scan all tombstones of the store, against a 250 ms deadline.
pub(crate) const READ_ENTRY: &str = "SELECT e.key_id, e.ciphertext, e.promoted_from_partition, e.promoted_from_entry,
        (SELECT coalesce(array_agg(d.origin_partition ORDER BY d.origin_partition, d.origin_address), '{}')
         FROM tatarus_memory.derived AS d WHERE d.address = e.address AND d.partition_address = e.partition_address),
        (SELECT coalesce(array_agg(d.origin_address ORDER BY d.origin_partition, d.origin_address), '{}')
         FROM tatarus_memory.derived AS d WHERE d.address = e.address AND d.partition_address = e.partition_address)
 FROM tatarus_memory.entry AS e WHERE e.address = $1 AND e.partition_address = $2
 AND NOT EXISTS (SELECT FROM tatarus_memory.tombstone AS t
     WHERE t.partition_address = $2 AND t.entry_address IN ($1, '\\x'::bytea))
 AND NOT EXISTS (SELECT FROM tatarus_memory.tombstone AS t
     WHERE t.partition_address = e.promoted_from_partition
       AND t.entry_address IN (e.promoted_from_entry, '\\x'::bytea))
 AND NOT EXISTS (SELECT FROM tatarus_memory.derived AS d
     JOIN tatarus_memory.tombstone AS t
       ON t.partition_address = d.origin_partition
      AND t.entry_address IN (d.origin_address, '\\x'::bytea)
     WHERE d.address = e.address AND d.partition_address = e.partition_address)";

/// Tenant, zone and domain scoped encryption keys from the trusted key manager.
pub trait MemoryKeys: Sync {
    /// Current data key and its version for a new record.
    fn active(
        &self,
        partition: &Partition,
        zone: DataZone,
    ) -> Result<(KeyId, &SealingKey), Unavailable>;

    /// Exact version used to seal a record, in the same tenant, zone and domain.
    /// A revoked or destroyed key must be absent even after a database restore.
    fn by_id(
        &self,
        partition: &Partition,
        zone: DataZone,
        id: &KeyId,
    ) -> Result<&SealingKey, Unavailable>;
}

/// Encrypted, immutable records in a separate PostgreSQL database.
///
/// Crate-private on purpose: the raw store applies no scope, screening or
/// taint checks, so it must never be reachable except through
/// [`crate::GuardedMemory`], which owns it and exposes only guard operations.
pub(crate) struct PostgresStore<K> {
    client: Client,
    driver: JoinHandle<()>,
    source: Arc<IdentitySource>,
    local: Arc<WorkloadIdentity>,
    peer: PeerIdentity,
    connected_at: UnixMillis,
    keys: K,
}

impl<K: MemoryKeys> PostgresStore<K> {
    /// Connects directly to the pinned PostgreSQL 17+ server identity over
    /// TLS 1.3 with client authentication and the `postgresql` ALPN. The
    /// server must map the client certificate to the dedicated writer role.
    ///
    /// # Errors
    /// Refuses an unavailable database, a read-only connection or any session
    /// that does not meet the expected transport, durability and role checks.
    pub(crate) async fn connect(
        source: Arc<IdentitySource>,
        server: SpiffeId,
        address: SocketAddr,
        database: &str,
        role: &str,
        keys: K,
    ) -> Result<Self, Unavailable> {
        const CHECK: &str = "SELECT current_database() = $1::text
            AND NOT pg_catalog.pg_is_in_recovery()
            AND current_setting('transaction_read_only') = 'off'
            AND current_setting('default_transaction_isolation') = 'read committed'
            AND current_setting('fsync') = 'on'
            AND current_setting('synchronous_commit') = 'on'
            AND ssl AND version = 'TLSv1.3' AND client_dn IS NOT NULL
            AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
            AND has_schema_privilege(current_user, 'tatarus_memory', 'USAGE')
            AND NOT has_schema_privilege(current_user, 'tatarus_memory', 'CREATE')
            AND has_table_privilege(current_user, 'tatarus_memory.entry', 'SELECT')
            AND has_table_privilege(current_user, 'tatarus_memory.tombstone', 'SELECT')
            AND has_table_privilege(current_user, 'tatarus_memory.derived', 'SELECT')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.derived', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.derived', 'INSERT,UPDATE')
            AND has_function_privilege(current_user, 'tatarus_memory.put(bytea,bytea,text,bytea)', 'EXECUTE')
            AND has_function_privilege(current_user, 'tatarus_memory.put_with_lineage(bytea,bytea,text,bytea,bytea[],bytea[])', 'EXECUTE')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.entry', 'INSERT,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.tombstone', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.tombstone', 'INSERT,UPDATE')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.legal_hold', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.legal_hold', 'INSERT,UPDATE')
            AND to_regprocedure('tatarus_memory.set_legal_hold(text,text,boolean)') IS NULL
            AND NOT has_function_privilege(current_user, 'tatarus_memory.set_legal_hold(text,text,uuid,boolean)', 'EXECUTE')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.hold_reviewer', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.hold_reviewer', 'INSERT,UPDATE')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.hold_receipt', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.hold_receipt', 'INSERT,UPDATE')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.entry', 'UPDATE,REFERENCES')
            FROM pg_catalog.pg_stat_ssl JOIN pg_catalog.pg_roles ON rolname = current_user
            WHERE pid = pg_catalog.pg_backend_pid()";
        if database.is_empty() || role.is_empty() {
            return Err(Unavailable);
        }
        let open = async {
            let connected_at = source.clock().now();
            let local = source.current();
            let tls = client_config(source.clone(), ExpectedServer::Exact(server))
                .map_err(|_| Unavailable)?;
            let socket = TcpStream::connect(address).await.map_err(|_| Unavailable)?;
            socket.set_nodelay(true).map_err(|_| Unavailable)?;
            let (stream, peer) = tls
                .connect_with_alpn(socket, b"postgresql")
                .await
                .map_err(|_| Unavailable)?;
            let mut config = Config::new();
            config
                .user(role)
                .dbname(database)
                .ssl_mode(SslMode::Disable)
                .options(
                    "-c search_path=pg_catalog -c statement_timeout=500ms -c synchronous_commit=on",
                );
            let (client, connection) = config
                .connect_raw(stream, NoTls)
                .await
                .map_err(|_| Unavailable)?;
            let driver = tokio::spawn(async move {
                let _result = connection.await;
            });
            let store = Self {
                client,
                driver,
                source,
                local,
                peer,
                connected_at,
                keys,
            };
            let row = store
                .client
                .query_one(CHECK, &[&database])
                .await
                .map_err(|_| Unavailable)?;
            if !row.try_get::<_, bool>(0).map_err(|_| Unavailable)? {
                return Err(Unavailable);
            }
            store.session_time()?;
            Ok(store)
        };
        timeout(DEADLINE, open).await.map_err(|_| Unavailable)?
    }

    fn session_time(&self) -> Result<UnixMillis, Unavailable> {
        let now = self.source.clock().now();
        if self.driver.is_finished()
            || !self.source.is_presentable_generation(&self.local)
            || now < self.connected_at
            || now < self.local.not_before()
            || now >= self.local.not_after()
            || now < self.peer.not_before()
            || now >= self.peer.not_after()
        {
            return Err(Unavailable);
        }
        Ok(now)
    }
}

impl<K> Drop for PostgresStore<K> {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl<K: MemoryKeys> PostgresStore<K> {
    async fn get_row(
        &self,
        digest: &Sha256Digest,
        partition: &Sha256Digest,
    ) -> Result<Option<Row>, Unavailable> {
        let digest_bytes: &[u8] = digest.as_bytes();
        let partition_bytes: &[u8] = partition.as_bytes();
        database_call(
            self.client
                .query_opt(READ_ENTRY, &[&digest_bytes, &partition_bytes]),
        )
        .await
    }

    fn open_row(
        &self,
        key: &EntryKey,
        digest: &Sha256Digest,
        row: &Row,
        now: UnixMillis,
    ) -> Result<Option<Record>, Unavailable> {
        let Some(ciphertext) = row
            .try_get::<_, Option<&[u8]>>(1)
            .map_err(|_| Unavailable)?
        else {
            return Ok(None);
        };
        let Ok(version) = KeyId::parse(row.try_get::<_, &str>(0).map_err(|_| Unavailable)?) else {
            return Ok(None);
        };
        let zone = partition_zone(&key.partition);
        let protector = self.keys.by_id(&key.partition, zone, &version)?;
        let Some(record) = open_record(protector, &version, key, digest, ciphertext) else {
            return Ok(None);
        };
        // Defence in depth, with the guard's own predicate: an expired,
        // not-yet-valid or overlong-scratchpad record is indistinguishable
        // from an absent or tombstoned one, even on this raw path.
        if !provenance_current(&record.provenance, now) {
            return Ok(None);
        }
        let lineage_partition: Option<&[u8]> = row.try_get(2).map_err(|_| Unavailable)?;
        let lineage_entry: Option<&[u8]> = row.try_get(3).map_err(|_| Unavailable)?;
        if let Some(promotion) = &record.provenance.promotion {
            let original_partition = partition_address(&promotion.source.partition)?;
            let original_address = entry_address(&promotion.source)?;
            if lineage_partition != Some(original_partition.as_bytes().as_slice())
                || lineage_entry != Some(original_address.as_bytes().as_slice())
            {
                return Ok(None);
            }
        } else if lineage_partition.is_some() || lineage_entry.is_some() {
            return Ok(None);
        }
        // The sealed lineage and the derived table must agree exactly:
        // either copy alone could otherwise be edited to drop an origin
        // an erasure plan covers. Records sealed before lineage existed
        // have neither copy and rely on the tombstone checks above.
        let origin_partitions: Vec<Vec<u8>> = row.try_get(4).map_err(|_| Unavailable)?;
        let origin_entries: Vec<Vec<u8>> = row.try_get(5).map_err(|_| Unavailable)?;
        let mut recorded: Vec<(Vec<u8>, Vec<u8>)> =
            origin_partitions.into_iter().zip(origin_entries).collect();
        recorded.sort();
        let mut sealed: Vec<(Vec<u8>, Vec<u8>)> = record
            .provenance
            .derived_from
            .iter()
            .map(|origin| {
                Ok((
                    partition_address(&origin.partition)?.as_bytes().to_vec(),
                    entry_address(origin)?.as_bytes().to_vec(),
                ))
            })
            .collect::<Result<_, Unavailable>>()?;
        sealed.sort();
        if recorded != sealed {
            return Ok(None);
        }
        Ok(Some(record))
    }

    async fn insertion_result(
        &self,
        key: &EntryKey,
        written: Row,
        before: UnixMillis,
    ) -> Result<Insert, Unavailable> {
        if self.session_time()? < before {
            return Err(Unavailable);
        }
        match written.try_get::<_, i32>(0).map_err(|_| Unavailable)? {
            1 => return Ok(Insert::Written),
            0 => {}
            _ => return Err(Unavailable),
        }
        let stored = self.get(key).await?.ok_or(Unavailable)?;
        Ok(Insert::Existing(Box::new(stored.provenance)))
    }
}

impl<K: MemoryKeys> Store for PostgresStore<K> {
    async fn get(&self, key: &EntryKey) -> Result<Option<Record>, Unavailable> {
        let before = self.session_time()?;
        let digest = entry_address(key)?;
        let partition = partition_address(&key.partition)?;
        let row = self.get_row(&digest, &partition).await?;
        let now = self.session_time()?;
        if now < before {
            return Err(Unavailable);
        }
        row.as_ref()
            .map_or(Ok(None), |row| self.open_row(key, &digest, row, now))
    }

    async fn insert(&self, record: &Record) -> Result<Insert, Unavailable> {
        let before = self.session_time()?;
        let partition = &record.provenance.key.partition;
        if record.provenance.promotion.is_some()
            || (partition.trust == PartitionTrust::Curated
                && matches!(partition.owner, crate::Owner::Team(_)))
        {
            return Err(Unavailable);
        }
        // Never persist a record that is already expired, not yet valid or
        // overlong for its partition: it would be hidden on every read yet
        // still occupy (and block) its key.
        if !provenance_current(&record.provenance, before) {
            return Err(Unavailable);
        }
        let key = &record.provenance.key;
        let digest = entry_address(key)?;
        let partition = partition_address(&key.partition)?;
        let zone = partition_zone(&key.partition);
        let (version, protector) = self.keys.active(&key.partition, zone)?;
        let sealed = seal_record(protector, &version, &digest, record)?;
        let digest_bytes: &[u8] = digest.as_bytes();
        let partition_bytes: &[u8] = partition.as_bytes();
        let (origin_partitions, origin_entries) = lineage_addresses(record)?;
        let written = if origin_entries.is_empty() {
            database_call(self.client.query_one(
                "SELECT tatarus_memory.put($1, $2, $3, $4)",
                &[&digest_bytes, &partition_bytes, &version.as_str(), &sealed],
            ))
            .await?
        } else {
            database_call(self.client.query_one(
                "SELECT tatarus_memory.put_with_lineage($1, $2, $3, $4, $5, $6)",
                &[
                    &digest_bytes,
                    &partition_bytes,
                    &version.as_str(),
                    &sealed,
                    &origin_partitions,
                    &origin_entries,
                ],
            ))
            .await?
        };
        self.insertion_result(key, written, before).await
    }

    async fn promote(&self, commit: PromotionCommit<'_>) -> Result<Insert, Unavailable> {
        let before = self.session_time()?;
        let source = commit.source();
        let destination = commit.destination();
        destination
            .provenance
            .promotion
            .as_ref()
            .ok_or(Unavailable)?;
        let source_address = entry_address(&source.key)?;
        let source_partition = partition_address(&source.key.partition)?;
        let row = self
            .get_row(&source_address, &source_partition)
            .await?
            .ok_or(Unavailable)?;
        let previous = self
            .open_row(&source.key, &source_address, &row, self.session_time()?)?
            .ok_or(Unavailable)?;
        if previous.provenance != *source || previous.text != destination.text {
            return Err(Unavailable);
        }
        let source_key: &str = row.try_get(0).map_err(|_| Unavailable)?;
        let source_ciphertext: &[u8] = row.try_get(1).map_err(|_| Unavailable)?;
        let key = &destination.provenance.key;
        let address = entry_address(key)?;
        let partition = partition_address(&key.partition)?;
        let zone = partition_zone(&key.partition);
        let (version, protector) = self.keys.active(&key.partition, zone)?;
        let sealed = seal_record(protector, &version, &address, destination)?;
        // The subject lock protects the writer's erasure boundary, not
        // the independent person who reviewed a team entry.
        let subject = match &key.partition.owner {
            crate::Owner::Personal(owner) => owner.as_str(),
            crate::Owner::Team(_) => source.writer.as_str(),
        };
        let (origin_partitions, origin_entries) = lineage_addresses(destination)?;
        let written = database_call(self.client.query_one(
            "SELECT tatarus_memory.promote_with_lineage($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
            &[
                &key.partition.tenant.as_str(),
                &subject,
                &source_partition.as_bytes().as_slice(),
                &source_address.as_bytes().as_slice(),
                &source_key,
                &source_ciphertext,
                &partition.as_bytes().as_slice(),
                &address.as_bytes().as_slice(),
                &version.as_str(),
                &sealed,
                &commit.valid_until().as_millis(),
                &origin_partitions,
                &origin_entries,
            ],
        ))
        .await?;
        self.insertion_result(key, written, before).await
    }
}

#[derive(Serialize)]
struct EntryToSeal<'a> {
    provenance: &'a Provenance,
    text: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenedEntry {
    provenance: Provenance,
    text: String,
}

type LineageAddresses = (Vec<Vec<u8>>, Vec<Vec<u8>>);

fn lineage_addresses(record: &Record) -> Result<LineageAddresses, Unavailable> {
    if !lineage_valid(&record.provenance.key, &record.provenance.derived_from) {
        return Err(Unavailable);
    }
    let mut partitions = Vec::with_capacity(record.provenance.derived_from.len());
    let mut entries = Vec::with_capacity(record.provenance.derived_from.len());
    for origin in &record.provenance.derived_from {
        partitions.push(partition_address(&origin.partition)?.as_bytes().to_vec());
        entries.push(entry_address(origin)?.as_bytes().to_vec());
    }
    Ok((partitions, entries))
}

/// Whether any of `keys` is covered by a committed tombstone, answered
/// from the journal's own table with no cache: a tombstone committed by
/// erasure preparation blocks the next read, and any database failure is
/// an error the guard turns into a refusal, never a release.
pub(crate) async fn tombstone_blocks(
    client: &Client,
    keys: &[EntryKey],
) -> Result<bool, Unavailable> {
    let mut partitions = Vec::with_capacity(keys.len());
    let mut entries = Vec::with_capacity(keys.len());
    for key in keys {
        partitions.push(partition_address(&key.partition)?.as_bytes().to_vec());
        entries.push(entry_address(key)?.as_bytes().to_vec());
    }
    let row = database_call(client.query_one(
        "SELECT EXISTS (SELECT FROM unnest($1::bytea[], $2::bytea[]) AS k(partition_address, entry_address)
             JOIN tatarus_memory.tombstone AS t
               ON t.partition_address = k.partition_address
              AND t.entry_address IN (k.entry_address, '\\x'::bytea))",
        &[&partitions, &entries],
    ))
    .await?;
    row.try_get(0).map_err(|_| Unavailable)
}

impl<K: MemoryKeys> ErasureCheck for PostgresStore<K> {
    async fn blocks(
        &self,
        entry: &EntryKey,
        derived_from: &[EntryKey],
    ) -> Result<bool, Unavailable> {
        self.session_time()?;
        let mut keys = Vec::with_capacity(derived_from.len().saturating_add(1));
        keys.push(entry.clone());
        keys.extend(derived_from.iter().cloned());
        tombstone_blocks(&self.client, &keys).await
    }
}

pub(crate) fn entry_address(key: &EntryKey) -> Result<Sha256Digest, Unavailable> {
    let encoded = canonical_bytes_of(key).map_err(|_| Unavailable)?;
    Ok(sha256(&encoded))
}

pub(crate) fn partition_address(key: &Partition) -> Result<Sha256Digest, Unavailable> {
    let encoded = canonical_bytes_of(key).map_err(|_| Unavailable)?;
    Ok(sha256(&encoded))
}

fn partition_zone(partition: &Partition) -> DataZone {
    match partition.trust {
        PartitionTrust::Curated => DataZone::Zone2,
        PartitionTrust::Scratchpad => DataZone::Zone3,
    }
}

fn aad(version: &KeyId, address: &Sha256Digest) -> Vec<u8> {
    [AAD_PREFIX, address.as_bytes(), version.as_str().as_bytes()].concat()
}

fn seal_record(
    protector: &SealingKey,
    version: &KeyId,
    address: &Sha256Digest,
    record: &Record,
) -> Result<Vec<u8>, Unavailable> {
    if record.text.len() > MAX_ENTRY_BYTES
        || record.provenance.zone != partition_zone(&record.provenance.key.partition)
        || !lineage_valid(&record.provenance.key, &record.provenance.derived_from)
    {
        return Err(Unavailable);
    }
    let wire = EntryToSeal {
        provenance: &record.provenance,
        text: record.text.as_str(),
    };
    let payload = Zeroizing::new(serde_json::to_vec(&wire).map_err(|_| Unavailable)?);
    let ciphertext = protector
        .seal(&aad(version, address), &payload)
        .map_err(|_| Unavailable)?;
    if ciphertext.len() > MAX_SEALED_BYTES {
        return Err(Unavailable);
    }
    Ok(ciphertext)
}

fn open_record(
    protector: &SealingKey,
    version: &KeyId,
    key: &EntryKey,
    address: &Sha256Digest,
    ciphertext: &[u8],
) -> Option<Record> {
    if ciphertext.len() > MAX_SEALED_BYTES {
        return None;
    }
    let plaintext = protector.open(&aad(version, address), ciphertext).ok()?;
    let opened: OpenedEntry = serde_json::from_slice(&plaintext).ok()?;
    let text = Zeroizing::new(opened.text);
    if &opened.provenance.key != key
        || !lineage_valid(key, &opened.provenance.derived_from)
        || opened.provenance.zone != partition_zone(&key.partition)
        || text.len() > MAX_ENTRY_BYTES
        || opened.provenance.digest != sha256(text.as_bytes())
    {
        return None;
    }
    Some(Record {
        provenance: opened.provenance,
        text,
    })
}

async fn database_call<T>(
    query: impl Future<Output = Result<T, tokio_postgres::Error>>,
) -> Result<T, Unavailable> {
    timeout(DEADLINE, query)
        .await
        .map_err(|_| Unavailable)?
        .map_err(|_| Unavailable)
}
