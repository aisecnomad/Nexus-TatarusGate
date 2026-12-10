//! PostgreSQL acceptance test with disposable TLS identities and a dedicated database.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

#[path = "../../../tests/support/postgres.rs"]
mod fixture;

use fixture::{DATABASE, Database, WRITER};

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, Clock, DataZone, KeyId, Namespace, OperationId, SpiffeId, Subject, SystemClock,
    TaintFlags, TaintView, ToolName, TrustDomain, Txn, UserHandle,
};
use tatarus_crypto::{Secret, aead::SealingKey, sha256};
use tatarus_devpki::DevCa;
use tatarus_inspection::{DetectorPin, SpotlightingSeed};
use tatarus_memory::erasure::{
    Authorize, Journal, Outcome, Plan, PostgresErasure, Preparation, Selector, Target, erase,
};
use tatarus_memory::{
    Action, Enforcement, EntryKey, Guard, GuardConfig, Insert, MemoryKeys, Owner, POSTGRES_SCHEMA,
    Partition, PartitionTrust, PostgresStore, Provenance, Record, Session, Source, Store,
    Unavailable,
};
use tatarus_net::{ExpectedServer, IdentitySource, WorkloadIdentity, client_config};
use tokio::net::TcpStream;
use tokio_postgres::{Config, NoTls, config::SslMode};
use zeroize::Zeroizing;

struct Keys {
    id: KeyId,
    key: SealingKey,
}

struct TestPolicy;

impl Enforcement for TestPolicy {
    fn permits(&self, _: &Session<'_>, _: &EntryKey, _: Action) -> Result<bool, Unavailable> {
        Ok(true)
    }

    async fn raise_taint(&self, _: &Txn, _: TaintFlags) -> Result<(), Unavailable> {
        Ok(())
    }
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

struct Approved;

impl Authorize for Approved {
    fn permits(&self, _: &Plan) -> Result<bool, Unavailable> {
        Ok(true)
    }
}

async fn erasure_session(
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    db: &Database,
) -> PostgresErasure {
    db.sql(DATABASE, "CREATE ROLE tatarus_eraser LOGIN;
        GRANT USAGE ON SCHEMA tatarus_memory TO tatarus_eraser;
        GRANT SELECT ON tatarus_memory.entry, tatarus_memory.erasure, tatarus_memory.legal_hold TO tatarus_eraser;
        GRANT UPDATE (ciphertext) ON tatarus_memory.entry TO tatarus_eraser;
        GRANT INSERT, UPDATE (completed) ON tatarus_memory.erasure TO tatarus_eraser;
        GRANT INSERT ON tatarus_memory.tombstone TO tatarus_eraser;
        GRANT EXECUTE ON FUNCTION tatarus_memory.lock_subject(text, text), tatarus_memory.lock_partition(bytea) TO tatarus_eraser");
    let client = client_config(source.clone(), ExpectedServer::Exact(server.clone())).unwrap();
    let socket = TcpStream::connect(db.address).await.unwrap();
    let (stream, _) = client
        .connect_with_alpn(socket, b"postgresql")
        .await
        .unwrap();
    let (client, connection) = Config::new()
        .dbname(DATABASE)
        .user("tatarus_eraser")
        .ssl_mode(SslMode::Disable)
        .connect_raw(stream, NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _result = connection.await;
    });
    PostgresErasure::attach(client, DATABASE, BackendName::parse("notes").unwrap())
        .await
        .unwrap()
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
    db.sql(
        DATABASE,
        "GRANT USAGE ON SCHEMA tatarus_memory TO tatarus_writer;
        GRANT SELECT ON tatarus_memory.entry, tatarus_memory.tombstone TO tatarus_writer;
        GRANT EXECUTE ON FUNCTION tatarus_memory.put(bytea, bytea, text, bytea) TO tatarus_writer",
    );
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
    let another = PostgresStore::connect(
        source.clone(),
        server.clone(),
        db.address,
        DATABASE,
        WRITER,
        Keys::new(),
    )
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
    let mut record = Record {
        provenance: Provenance {
            key: key.clone(),
            writer: Subject::User(owner.clone()),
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

    let intact_key = EntryKey {
        id: OperationId::from_random([6; 16]),
        ..key.clone()
    };
    let intact_record = Record {
        provenance: Provenance {
            key: intact_key.clone(),
            ..record.provenance.clone()
        },
        text: record.text.clone(),
    };
    assert!(matches!(
        writer.insert(&intact_record).await.unwrap(),
        Insert::Written
    ));
    let corrupted_address = sha256(&canonical_bytes_of(&key).unwrap()).to_hex();
    db.sql(DATABASE, &format!(
        "UPDATE tatarus_memory.entry SET ciphertext = set_byte(ciphertext, 0, get_byte(ciphertext, 0) # 1)
         WHERE address = decode('{corrupted_address}','hex')"
    ));
    let detector = DetectorPin::new("detectors", "1", "norm-v1", 5_000, 8_000).unwrap();
    let guard = Guard::new(
        &writer,
        &TestPolicy,
        &SystemClock,
        GuardConfig {
            detector: &detector,
            policy_digest: sha256(b"test policy"),
            curated_lifetime: ttl,
            compliance_list: None,
        },
    );
    let groups = BTreeSet::new();
    let spotlight = SpotlightingSeed::from_secret(&Secret::new(&[8; 32]));
    let session = Session {
        tenant: &key.partition.tenant,
        domain: &key.partition.domain,
        subject: &record.provenance.writer,
        groups: &groups,
        actor: &record.provenance.actor,
        tree: &record.provenance.tree,
        taint: TaintView::Known(TaintFlags::CLEAN),
        sensitive_route: false,
        sensitive_memory_enabled: false,
        automatic_read: false,
        spotlight: &spotlight,
        turn: 0,
    };
    let intact = guard
        .read_search(&session, &[key.clone(), intact_key.clone()])
        .await
        .unwrap();
    assert_eq!(intact.entries.len(), 1);
    let retained = intact.entries.first().unwrap();
    assert_eq!(retained.key, intact_key);
    assert_eq!(retained.text.as_str(), bytes);
    assert!(another.insert(&record).await.is_err());

    db.sql(DATABASE, &format!(
        "UPDATE tatarus_memory.entry SET key_id = 'missing-version' WHERE address = decode('{corrupted_address}','hex')"
    ));
    assert!(matches!(
        guard
            .read_search(&session, std::slice::from_ref(&key))
            .await,
        Err(tatarus_memory::Error::Unavailable(_))
    ));

    db.sql(DATABASE, &format!(
        "UPDATE tatarus_memory.entry SET ciphertext = NULL WHERE address = decode('{corrupted_address}','hex')"
    ));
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

    let eraser = erasure_session(&source, &server, &db).await;
    record.provenance.key.id = OperationId::from_random([9; 16]);
    assert!(matches!(writer.insert(&record).await, Ok(Insert::Written)));
    let plan = Plan::new(
        OperationId::from_random([11; 16]),
        key.partition.tenant.clone(),
        owner.clone(),
        vec![Target {
            partition: key.partition,
            selector: Selector::PersonalPartition,
            backups_expire_at: now.plus(ttl),
        }],
    )
    .unwrap();
    db.sql(
        DATABASE,
        &format!(
            "SELECT tatarus_memory.set_legal_hold('finance', '{}', true)",
            owner.as_str()
        ),
    );
    assert_eq!(
        erase(&plan, &Approved, &eraser, &eraser).await,
        Ok(Outcome::LegalHold)
    );
    assert!(writer.get(&record.provenance.key).await.unwrap().is_some());

    db.sql(
        DATABASE,
        &format!(
            "SELECT tatarus_memory.set_legal_hold('finance', '{}', false)",
            owner.as_str()
        ),
    );
    assert_eq!(
        eraser.prepare(&plan, plan.digest().unwrap()).await,
        Ok(Preparation::Ready)
    );
    assert!(
        eraser
            .complete(&plan, plan.digest().unwrap())
            .await
            .is_err()
    );
    assert!(writer.get(&record.provenance.key).await.unwrap().is_none());
    assert!(writer.get(&intact_key).await.unwrap().is_none());
    db.sql(
        DATABASE,
        &format!(
            "SELECT tatarus_memory.set_legal_hold('finance', '{}', true)",
            owner.as_str()
        ),
    );
    assert_eq!(
        erase(&plan, &Approved, &eraser, &eraser).await,
        Ok(Outcome::LegalHold)
    );
    assert_eq!(
        db.sql(
            DATABASE,
            "SELECT count(*) FROM tatarus_memory.entry WHERE ciphertext IS NOT NULL"
        )
        .trim(),
        "2",
        "the late legal hold must preserve both intact ciphertexts"
    );
    db.sql(
        DATABASE,
        &format!(
            "SELECT tatarus_memory.set_legal_hold('finance', '{}', false)",
            owner.as_str()
        ),
    );
    assert_eq!(
        erase(&plan, &Approved, &eraser, &eraser).await,
        Ok(Outcome::Complete)
    );
    assert_eq!(
        db.sql(
            DATABASE,
            "SELECT count(*) FROM tatarus_memory.entry WHERE ciphertext IS NOT NULL"
        )
        .trim(),
        "0"
    );
    record.provenance.key.id = OperationId::from_random([10; 16]);
    assert!(writer.insert(&record).await.is_err());
}
