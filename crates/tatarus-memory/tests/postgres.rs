//! PostgreSQL acceptance test with disposable TLS identities and a dedicated database.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

#[path = "../../../tests/support/postgres.rs"]
mod fixture;

use fixture::{DATABASE, Database, WRITER};

use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{
    BackendName, Clock, DataZone, KeyId, Namespace, OperationId, SpiffeId, Subject, SystemClock,
    ToolName, TrustDomain, Txn, UserHandle,
};
use tatarus_crypto::{Secret, aead::SealingKey, sha256};
use tatarus_devpki::DevCa;
use tatarus_memory::{
    EntryKey, Insert, MemoryKeys, Owner, POSTGRES_SCHEMA, Partition, PartitionTrust, PostgresStore,
    Provenance, Record, Source, Store, Unavailable,
};
use tatarus_net::{IdentitySource, WorkloadIdentity};
use zeroize::Zeroizing;

struct Keys {
    id: KeyId,
    key: SealingKey,
}

impl Keys {
    fn new() -> Self {
        Self {
            id: KeyId::parse("test-data-v1").unwrap(),
            key: SealingKey::new(&Secret::new(&[4; 32])).unwrap(),
        }
    }
}

impl MemoryKeys for Keys {
    fn active(&self, _: &Partition, _: DataZone) -> Result<(KeyId, &SealingKey), Unavailable> {
        Ok((self.id.clone(), &self.key))
    }

    fn by_id(&self, _: &Partition, _: DataZone, id: &KeyId) -> Result<&SealingKey, Unavailable> {
        if id == &self.id {
            Ok(&self.key)
        } else {
            Err(Unavailable)
        }
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl and psql on PATH"]
async fn tls_store_persists_encrypted_records_and_preserves_tombstones() {
    let now = SystemClock.now();
    let domain = TrustDomain::parse("memory.test").unwrap();
    let server_ca = DevCa::generate(&domain).unwrap();
    let client_ca = DevCa::generate(&domain).unwrap();
    let server = SpiffeId::parse("spiffe://memory.test/ns/trust/sa/memory-db").unwrap();
    let client = SpiffeId::parse("spiffe://memory.test/ns/trust/sa/memory-writer").unwrap();
    let ttl = Duration::from_secs(300);
    let server_cert = server_ca.issue_workload(&server, None, ttl, now).unwrap();
    let client_cert = client_ca.issue_workload(&client, None, ttl, now).unwrap();
    let db = Database::start(&server_cert, &server_ca, &client_ca);
    db.sql(DATABASE, POSTGRES_SCHEMA);
    db.sql(DATABASE, "GRANT USAGE ON SCHEMA tatarus_memory TO tatarus_writer; GRANT SELECT, INSERT ON tatarus_memory.entry TO tatarus_writer");
    let identity = WorkloadIdentity::from_pem(
        client_cert.cert_chain_pem().as_bytes(),
        client_cert.private_key_pem().as_bytes(),
        server_ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    let source = IdentitySource::fixed(identity, Arc::new(SystemClock));
    assert!(
        PostgresStore::connect(
            source.clone(),
            client.clone(),
            db.address,
            DATABASE,
            WRITER,
            Keys::new()
        )
        .await
        .is_err()
    );
    assert!(
        PostgresStore::connect(
            source.clone(),
            server.clone(),
            db.address,
            DATABASE,
            "elevated",
            Keys::new()
        )
        .await
        .is_err()
    );
    let writer = PostgresStore::connect(
        source.clone(),
        server.clone(),
        db.address,
        DATABASE,
        WRITER,
        Keys::new(),
    )
    .await
    .unwrap();
    let another = PostgresStore::connect(source, server, db.address, DATABASE, WRITER, Keys::new())
        .await
        .unwrap();

    let owner = UserHandle::from_bytes([5; 8]);
    let key = EntryKey {
        partition: Partition {
            tenant: Namespace::parse("finance").unwrap(),
            domain: BackendName::parse("internal").unwrap(),
            store: BackendName::parse("notes").unwrap(),
            owner: Owner::Personal(owner.clone()),
            trust: PartitionTrust::Curated,
        },
        id: OperationId::from_random([1; 16]),
    };
    let bytes = "a note held only as ciphertext";
    let record = Record {
        provenance: Provenance {
            key: key.clone(),
            writer: Subject::User(owner),
            actor: client,
            tree: Txn::from_random([2; 16]),
            source: Source {
                tool: ToolName::parse("remember").unwrap(),
                model: None,
                zone: DataZone::Zone2,
                agent_output: false,
            },
            written_at: now,
            expires_at: now.plus(ttl),
            zone: DataZone::Zone2,
            digest: sha256(bytes.as_bytes()),
        },
        text: Zeroizing::new(bytes.to_owned()),
    };
    let (first, second) = tokio::join!(writer.insert(&record), another.insert(&record));
    assert!(matches!(
        (first.unwrap(), second.unwrap()),
        (Insert::Written, Insert::Existing(_)) | (Insert::Existing(_), Insert::Written)
    ));
    assert!(
        !db.sql(
            DATABASE,
            "SELECT encode(ciphertext, 'escape') FROM tatarus_memory.entry"
        )
        .contains(bytes)
    );
    assert_eq!(
        another.get(&key).await.unwrap().unwrap().text.as_str(),
        bytes
    );

    db.sql(
        DATABASE,
        "UPDATE tatarus_memory.entry SET ciphertext = NULL",
    );
    assert!(writer.get(&key).await.unwrap().is_none());
    assert!(another.insert(&record).await.is_err());
    assert_eq!(
        db.sql(
            DATABASE,
            "SELECT count(*) FROM tatarus_memory.entry WHERE ciphertext IS NULL"
        )
        .trim(),
        "1"
    );
}
