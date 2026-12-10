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
use tokio_postgres::{Client, Config, NoTls, config::SslMode};
use zeroize::Zeroizing;

use crate::{
    EntryKey, Insert, MAX_ENTRY_BYTES, Partition, PartitionTrust, Provenance, Record, Store,
    Unavailable,
};

/// Migration for the dedicated memory database. Apply it as the migration
/// owner, then grant a separate service role `USAGE` on the schema and `SELECT`
/// on the entry and tombstone tables and `EXECUTE` on `tatarus_memory.put`.
/// A separate erasure role may replace a record's
/// ciphertext with NULL to retain its tombstone.
pub const POSTGRES_SCHEMA: &str = concat!(
    include_str!("../sql/memory.sql"),
    include_str!("../sql/erasure.sql")
);

const MAX_SEALED_BYTES: usize = 212_992;
const DEADLINE: Duration = Duration::from_millis(250);
const AAD_PREFIX: &[u8] = b"tatarusgate/memory-record/v1\0";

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
pub struct PostgresStore<K> {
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
    pub async fn connect(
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
            AND has_function_privilege(current_user, 'tatarus_memory.put(bytea,bytea,text,bytea)', 'EXECUTE')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.entry', 'INSERT,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.tombstone', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.tombstone', 'INSERT,UPDATE')
            AND NOT has_table_privilege(current_user, 'tatarus_memory.legal_hold', 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
            AND NOT has_any_column_privilege(current_user, 'tatarus_memory.legal_hold', 'INSERT,UPDATE')
            AND NOT has_function_privilege(current_user, 'tatarus_memory.set_legal_hold(text,text,boolean)', 'EXECUTE')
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

impl<K: MemoryKeys> Store for PostgresStore<K> {
    async fn get(&self, key: &EntryKey) -> Result<Option<Record>, Unavailable> {
        let before = self.session_time()?;
        let digest = entry_address(key)?;
        let partition = partition_address(&key.partition)?;
        let digest_bytes: &[u8] = digest.as_bytes();
        let partition_bytes: &[u8] = partition.as_bytes();
        let record = database_call(self.client.query_opt(
            "SELECT key_id, ciphertext FROM tatarus_memory.entry WHERE address = $1 AND partition_address = $2
             AND NOT EXISTS (SELECT FROM tatarus_memory.tombstone WHERE partition_address = $2 AND entry_address IN ($1, '\\x'::bytea))",
            &[&digest_bytes, &partition_bytes],
        ))
        .await?;
        if self.session_time()? < before {
            return Err(Unavailable);
        }
        let Some(row) = record else { return Ok(None) };
        let Some(ciphertext) = row
            .try_get::<_, Option<&[u8]>>(1)
            .map_err(|_| Unavailable)?
        else {
            return Ok(None);
        };
        let version = KeyId::parse(row.try_get::<_, &str>(0).map_err(|_| Unavailable)?)
            .map_err(|_| Unavailable)?;
        let zone = partition_zone(&key.partition);
        let protector = self.keys.by_id(&key.partition, zone, &version)?;
        open_record(protector, &version, key, &digest, ciphertext).map(Some)
    }

    async fn insert(&self, record: &Record) -> Result<Insert, Unavailable> {
        let before = self.session_time()?;
        let key = &record.provenance.key;
        let digest = entry_address(key)?;
        let partition = partition_address(&key.partition)?;
        let zone = partition_zone(&key.partition);
        let (version, protector) = self.keys.active(&key.partition, zone)?;
        let sealed = seal_record(protector, &version, &digest, record)?;
        let digest_bytes: &[u8] = digest.as_bytes();
        let partition_bytes: &[u8] = partition.as_bytes();
        let written = database_call(self.client.query_one(
            "SELECT tatarus_memory.put($1, $2, $3, $4)",
            &[&digest_bytes, &partition_bytes, &version.as_str(), &sealed],
        ))
        .await?;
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
) -> Result<Record, Unavailable> {
    if ciphertext.len() > MAX_SEALED_BYTES {
        return Err(Unavailable);
    }
    let plaintext = protector
        .open(&aad(version, address), ciphertext)
        .map_err(|_| Unavailable)?;
    let opened: OpenedEntry = serde_json::from_slice(&plaintext).map_err(|_| Unavailable)?;
    let text = Zeroizing::new(opened.text);
    if &opened.provenance.key != key
        || opened.provenance.zone != partition_zone(&key.partition)
        || text.len() > MAX_ENTRY_BYTES
        || opened.provenance.digest != sha256(text.as_bytes())
    {
        return Err(Unavailable);
    }
    Ok(Record {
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
