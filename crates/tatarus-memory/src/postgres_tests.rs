//! PostgreSQL acceptance test with disposable TLS identities and a dedicated database.

#[path = "../../tatarus-approval/tests/common/mod.rs"]
mod approval_fixture;
#[path = "postgres_tests/erasure.rs"]
mod custody;
#[path = "../../../tests/support/postgres.rs"]
mod fixture;
#[path = "postgres_tests/holds.rs"]
mod holds;
#[path = "postgres_tests/upgrade.rs"]
mod upgrade;

use approval_fixture::{TestWorld, build_es256_assertion, self_hold};
use fixture::{DATABASE, Database, WRITER};

use std::collections::BTreeSet;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use crate::erasure::{
    Authorize, Journal, Outcome, Plan, PostgresErasure, Preparation, Selector, Target, erase,
};
use crate::postgres::PostgresStore;
use crate::{
    Action, Enforcement, EntryKey, ErasureCheck, Error, Guard, GuardConfig, GuardedMemory,
    GuardedMemoryConfig, Insert, MemoryConnection, MemoryKeys, MemoryPath, MemoryRoute, Owner,
    Partition, PartitionTrust, PersonalPromotion, PromotionBinding, Provenance, Record, Session,
    Source, Store, Unavailable,
};
use tatarus_approval::{
    ApprovalSubject, AssertionError, AssertionResponse, Ceremony, CodeMode, ExclusionContext,
    SINGLE_APPROVER_TTL, Ticket, TicketProgress, VerifiedAssertion, verify_assertion,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    ActionClass, ActionClasses, BackendName, Clock, DataZone, Effect, KeyId, ManualClock,
    Namespace, OperationId, PersonId, SpiffeId, Subject, SystemClock, TaintFlags, TaintView,
    ToolName, TrustDomain, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::{Secret, SigningKey, aead::SealingKey, sha256};
use tatarus_devpki::DevCa;
use tatarus_inspection::{DetectorPin, SpotlightingSeed};
use tatarus_net::{ExpectedServer, IdentitySource, WorkloadIdentity, client_config};
use tokio::net::TcpStream;
use tokio_postgres::{Config, NoTls, config::SslMode};
use zeroize::Zeroizing;

struct Keys {
    id: KeyId,
    key: SealingKey,
}

#[derive(Default)]
struct TestPolicy(AtomicUsize);

impl Enforcement for TestPolicy {
    async fn current_taint(&self, _: &Session<'_>) -> Result<TaintView, Unavailable> {
        Ok(TaintView::Known(TaintFlags {
            untrusted_content: self.0.load(Ordering::Relaxed) != 0,
            sensitive_data: false,
        }))
    }

    fn permits(&self, _: &Session<'_>, _: &EntryKey, _: Action) -> Result<bool, Unavailable> {
        Ok(true)
    }

    async fn raise_taint(&self, _: &Txn, _: TaintFlags) -> Result<(), Unavailable> {
        self.0.fetch_add(1, Ordering::Relaxed);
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
        GRANT SELECT ON tatarus_memory.entry, tatarus_memory.erasure, tatarus_memory.legal_hold, tatarus_memory.derived TO tatarus_eraser;
        GRANT UPDATE (ciphertext) ON tatarus_memory.entry TO tatarus_eraser;
        GRANT INSERT, UPDATE (completed) ON tatarus_memory.erasure TO tatarus_eraser;
        GRANT SELECT, INSERT ON tatarus_memory.tombstone TO tatarus_eraser;
        GRANT EXECUTE ON FUNCTION tatarus_memory.lock_subject(text, text), tatarus_memory.lock_partition(bytea) TO tatarus_eraser");
    for privilege in ["DELETE", "UPDATE (origin_address)"] {
        db.sql(
            DATABASE,
            &format!("GRANT {privilege} ON tatarus_memory.derived TO tatarus_eraser"),
        );
        assert!(
            try_connect_eraser(source, server, db).await.is_err(),
            "eraser accepted with {privilege} on derived lineage"
        );
        db.sql(
            DATABASE,
            &format!("REVOKE {privilege} ON tatarus_memory.derived FROM tatarus_eraser"),
        );
    }
    connect_eraser(source, server, db).await
}

async fn connect_eraser(
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    db: &Database,
) -> PostgresErasure {
    try_connect_eraser(source, server, db).await.unwrap()
}

async fn try_connect_eraser(
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    db: &Database,
) -> Result<PostgresErasure, Unavailable> {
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
    PostgresErasure::attach(client, DATABASE, BackendName::parse("notes").unwrap()).await
}

/// Every scan of `tombstone` in the read query must have an index
/// condition on the partition address. With sequential scans disabled the
/// planner takes an index wherever one applies, so a scan left without a
/// condition (a sequential scan or a full index scan) means each read
/// would pass over every tombstone of the store.
fn reads_reach_tombstones_through_the_index(db: &Database) {
    let plan = db.sql(
        DATABASE,
        &format!(
            "SET enable_seqscan = off; SET plan_cache_mode = force_generic_plan;
             PREPARE read_entry(bytea, bytea) AS {};
             EXPLAIN (COSTS OFF, FORMAT JSON) EXECUTE read_entry('\\x'::bytea, '\\x'::bytea)",
            crate::postgres::READ_ENTRY
        ),
    );
    let plan: serde_json::Value = serde_json::from_str(&plan).unwrap();
    let text = |node: &serde_json::Value, key: &str| -> Option<String> {
        node.get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let mut scans = Vec::new();
    let mut pending: Vec<&serde_json::Value> = plan.pointer("/0/Plan").into_iter().collect();
    while let Some(node) = pending.pop() {
        if text(node, "Relation Name").as_deref() == Some("tombstone") {
            let indexed = ["Index Cond", "Recheck Cond"].into_iter().any(|key| {
                text(node, key).is_some_and(|condition| condition.contains("partition_address"))
            });
            assert!(indexed, "a read scans tombstone without the index: {node}");
            scans.push(node);
        }
        pending.extend(
            node.get("Plans")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten(),
        );
    }
    assert_eq!(scans.len(), 3, "{plan}");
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
    db.sql(DATABASE, include_str!("../sql/memory.sql"));
    db.sql(DATABASE, include_str!("../sql/erasure.sql"));
    holds::migrate_and_check(&db);
    db.sql(DATABASE, include_str!("../sql/promotion.sql"));
    db.sql(DATABASE, include_str!("../sql/derived.sql"));
    db.sql(
        DATABASE,
        "GRANT USAGE ON SCHEMA tatarus_memory TO tatarus_writer;
        GRANT SELECT ON tatarus_memory.entry, tatarus_memory.tombstone, tatarus_memory.derived TO tatarus_writer;
        GRANT EXECUTE ON FUNCTION tatarus_memory.put(bytea, bytea, text, bytea),
            tatarus_memory.put_with_lineage(bytea, bytea, text, bytea, bytea[], bytea[]) TO tatarus_writer",
    );
    upgrade::upgrade_section_rehardens_earlier_functions(&db);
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
    db.sql(
        DATABASE,
        "GRANT UPDATE(person) ON tatarus_memory.hold_reviewer TO tatarus_writer",
    );
    assert!(
        PostgresStore::connect(
            source.clone(),
            server.clone(),
            db.address,
            DATABASE,
            WRITER,
            Keys::new(),
        )
        .await
        .is_err()
    );
    db.sql(
        DATABASE,
        "REVOKE UPDATE(person) ON tatarus_memory.hold_reviewer FROM tatarus_writer",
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
            promotion: None,
            derived_from: Vec::new(),
        },
        text: Zeroizing::new(bytes.to_owned()),
    };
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
    assert_eq!(
        writer
            .get(&intact_key)
            .await
            .unwrap()
            .unwrap()
            .text
            .as_str(),
        bytes
    );
    assert_eq!(
        db.sql(
            DATABASE,
            "SELECT has_function_privilege('tatarus_writer',
        'tatarus_memory.promote(text,text,bytea,bytea,text,bytea,bytea,bytea,text,bytea,bigint)',
        'EXECUTE')"
        )
        .trim(),
        "f"
    );
    db.sql(
        DATABASE,
        "GRANT EXECUTE ON FUNCTION
        tatarus_memory.promote(text, text, bytea, bytea, text, bytea, bytea, bytea, text, bytea, bigint),
        tatarus_memory.promote_with_lineage(text, text, bytea, bytea, text, bytea, bytea, bytea, text, bytea, bigint, bytea[], bytea[])
        TO tatarus_writer",
    );
    db.sql(DATABASE, include_str!("postgres_tests/lineage.sql"));
    db.sql(DATABASE, include_str!("postgres_tests/shadowed_type.sql"));
    db.sql(
        DATABASE,
        include_str!("postgres_tests/tombstoned_lineage.sql"),
    );
    reads_reach_tombstones_through_the_index(&db);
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

    // Expiry is enforced on the raw store path too, with the guard's own
    // predicate: at expires_at == now the record is already hidden, and a
    // not-yet-valid or overlong-scratchpad record is never persisted.
    let manual = Arc::new(ManualClock::new(SystemClock.now()));
    let manual_identity = WorkloadIdentity::from_pem(
        client_cert.cert_chain_pem().as_bytes(),
        client_cert.private_key_pem().as_bytes(),
        server_ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    let manual_source = IdentitySource::fixed(manual_identity, manual.clone());
    let timed = PostgresStore::connect(
        manual_source,
        server.clone(),
        db.address,
        DATABASE,
        WRITER,
        Keys::new(),
    )
    .await
    .unwrap();
    let expiring_key = EntryKey {
        id: OperationId::from_random([7; 16]),
        ..key.clone()
    };
    let mut expiring = Record {
        provenance: Provenance {
            key: expiring_key.clone(),
            written_at: manual.now(),
            expires_at: manual.now().plus(Duration::from_secs(2)),
            ..record.provenance.clone()
        },
        text: record.text.clone(),
    };
    assert!(matches!(
        timed.insert(&expiring).await.unwrap(),
        Insert::Written
    ));
    assert!(timed.get(&expiring_key).await.unwrap().is_some());
    manual.set(expiring.provenance.expires_at);
    assert!(
        timed.get(&expiring_key).await.unwrap().is_none(),
        "expires_at == now must be indistinguishable from absent"
    );
    assert!(timed.insert(&expiring).await.is_err());
    expiring.provenance.key.id = OperationId::from_random([8; 16]);
    expiring.provenance.written_at = manual.now().plus(Duration::from_secs(60));
    expiring.provenance.expires_at = manual.now().plus(Duration::from_secs(120));
    assert!(timed.insert(&expiring).await.is_err(), "not yet valid");
    assert!(timed.get(&expiring.provenance.key).await.unwrap().is_none());
    expiring.provenance.key.id = OperationId::from_random([9; 16]);
    expiring.provenance.key.partition.trust = PartitionTrust::Scratchpad;
    expiring.provenance.zone = DataZone::Zone3;
    expiring.provenance.written_at = manual.now();
    expiring.provenance.expires_at = manual.now().plus(Duration::from_secs(8 * 86_400));
    assert!(
        timed.insert(&expiring).await.is_err(),
        "overlong scratchpad"
    );
    assert!(timed.get(&expiring.provenance.key).await.unwrap().is_none());
    drop(timed);

    // The public facade owns the store and exposes only guard operations:
    // a scoped write/read round-trips, another subject is refused.
    let facade = GuardedMemory::connect(
        MemoryConnection {
            source: source.clone(),
            server: server.clone(),
            address: db.address,
            database: DATABASE,
            role: WRITER,
        },
        Keys::new(),
        TestPolicy::default(),
        Arc::new(SystemClock),
        GuardedMemoryConfig {
            detector: DetectorPin::new("detectors", "1", "norm-v1", 5_000, 8_000).unwrap(),
            policy_digest: sha256(b"test policy"),
            curated_lifetime: ttl,
            compliance_list: None,
        },
    )
    .await
    .unwrap();
    let facade_key = EntryKey {
        id: OperationId::from_random([10; 16]),
        ..key.clone()
    };
    let facade_groups = BTreeSet::new();
    let facade_spotlight = SpotlightingSeed::from_secret(&Secret::new(&[8; 32]));
    let facade_actor = SpiffeId::parse("spiffe://memory.test/ns/finance/sa/agent").unwrap();
    let facade_tree = Txn::from_random([11; 16]);
    let facade_session = Session {
        tenant: &facade_key.partition.tenant,
        route: MemoryRoute {
            mode: tatarus_core::EnforcementMode::Gateway,
            path: MemoryPath::Remote,
            store: &facade_key.partition.store,
        },
        domain: &facade_key.partition.domain,
        subject: &record.provenance.writer,
        groups: &facade_groups,
        actor: &facade_actor,
        tree: &facade_tree,
        taint: TaintView::Known(TaintFlags::CLEAN),
        sensitive_route: false,
        sensitive_memory_enabled: false,
        automatic_read: false,
        spotlight: &facade_spotlight,
        turn: 1,
    };
    facade
        .write(
            &facade_session,
            facade_key.clone(),
            Source {
                tool: ToolName::parse("remember").unwrap(),
                model: None,
                zone: DataZone::Zone2,
                agent_output: false,
            },
            bytes,
        )
        .await
        .unwrap();
    assert_eq!(
        facade
            .read(&facade_session, &facade_key)
            .await
            .unwrap()
            .text
            .as_str(),
        bytes
    );
    let stranger = Subject::User(UserHandle::from_bytes([12; 8]));
    let stranger_session = Session {
        subject: &stranger,
        ..facade_session
    };
    assert!(matches!(
        facade.read(&stranger_session, &facade_key).await,
        Err(Error::Hidden)
    ));
    drop(facade);

    let corrupted_address = sha256(&canonical_bytes_of(&key).unwrap()).to_hex();
    db.sql(DATABASE, &format!(
        "UPDATE tatarus_memory.entry SET ciphertext = set_byte(ciphertext, 0, get_byte(ciphertext, 0) # 1)
         WHERE address = decode('{corrupted_address}','hex')"
    ));
    let detector = DetectorPin::new("detectors", "1", "norm-v1", 5_000, 8_000).unwrap();
    let policy = TestPolicy::default();
    let guard = Guard::new(
        &writer,
        &policy,
        &writer,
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
        route: MemoryRoute {
            mode: tatarus_core::EnforcementMode::Gateway,
            path: MemoryPath::Remote,
            store: &key.partition.store,
        },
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
        Err(crate::Error::Unavailable(_))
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
    holds::place(&db, &owner, 1);
    holds::place(&db, &owner, 2);
    holds::request_lift(&db, &owner, 1);
    holds::complete_lift(&db, &owner, 1);
    holds::request_lift(&db, &owner, 2);
    assert_eq!(
        erase(&plan, &Approved, &eraser, &eraser).await,
        Ok(Outcome::LegalHold)
    );
    assert!(writer.get(&record.provenance.key).await.unwrap().is_some());
    assert!(writer.get(&intact_key).await.unwrap().is_some());

    holds::complete_lift(&db, &owner, 2);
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
    // A caller cannot finalize the recorded plan by checking a smaller,
    // empty selection while carrying the original digest.
    let substitute = Plan::new(
        plan.id().clone(),
        plan.tenant().clone(),
        plan.subject().clone(),
        vec![Target {
            partition: record.provenance.key.partition.clone(),
            selector: Selector::Writes(BTreeSet::from([OperationId::from_random([12; 16])])),
            backups_expire_at: plan.retain_until(),
        }],
    )
    .unwrap();
    assert!(
        eraser
            .complete(&substitute, plan.digest().unwrap())
            .await
            .is_err(),
        "a different selector must never finalize the journal"
    );
    assert!(writer.get(&record.provenance.key).await.unwrap().is_none());
    assert!(writer.get(&intact_key).await.unwrap().is_none());
    holds::place(&db, &owner, 3);
    holds::request_lift(&db, &owner, 3);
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
        "4",
        "the late legal hold must preserve the intact, expiry, facade and later write ciphertexts"
    );
    holds::complete_lift(&db, &owner, 3);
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
    // A fresh ID distinguishes partition erasure from a duplicate-key refusal.
    record.provenance.key.id = OperationId::from_random([13; 16]);
    assert!(writer.insert(&record).await.is_err());

    // Derived lineage: erasing an origin hides and deletes its derived
    // copy in the same store, the journal answers the guard's check from
    // committed tombstones, and a new write derived from the tombstoned
    // origin is refused by the database function itself.
    let derived_owner = UserHandle::from_bytes([21; 8]);
    let mut origin_key = record.provenance.key.clone();
    origin_key.partition.owner = Owner::Personal(derived_owner.clone());
    origin_key.id = OperationId::from_random([22; 16]);
    let mut derived_key = origin_key.clone();
    derived_key.id = OperationId::from_random([23; 16]);
    let origin_record = Record {
        provenance: Provenance {
            key: origin_key.clone(),
            writer: Subject::User(derived_owner.clone()),
            written_at: SystemClock.now(),
            expires_at: SystemClock.now().plus(ttl),
            derived_from: Vec::new(),
            ..record.provenance.clone()
        },
        text: record.text.clone(),
    };
    let derived_record = Record {
        provenance: Provenance {
            key: derived_key.clone(),
            derived_from: vec![origin_key.clone()],
            ..origin_record.provenance.clone()
        },
        text: record.text.clone(),
    };
    assert!(matches!(
        writer.insert(&origin_record).await.unwrap(),
        Insert::Written
    ));
    assert!(matches!(
        writer.insert(&derived_record).await.unwrap(),
        Insert::Written
    ));
    assert!(writer.get(&derived_key).await.unwrap().is_some());
    assert!(
        !writer
            .blocks(&derived_key, &derived_record.provenance.derived_from)
            .await
            .unwrap()
    );
    let derived_plan = Plan::new(
        OperationId::from_random([24; 16]),
        origin_key.partition.tenant.clone(),
        derived_owner,
        vec![Target {
            partition: origin_key.partition.clone(),
            selector: Selector::Writes(BTreeSet::from([origin_key.id.clone()])),
            backups_expire_at: SystemClock.now().plus(ttl),
        }],
    )
    .unwrap();
    assert_eq!(
        erase(&derived_plan, &Approved, &eraser, &eraser).await,
        Ok(Outcome::Complete)
    );
    assert!(writer.get(&origin_key).await.unwrap().is_none());
    assert!(
        writer.get(&derived_key).await.unwrap().is_none(),
        "derived copy must be hidden once its origin is erased"
    );
    assert!(
        writer
            .blocks(&derived_key, &derived_record.provenance.derived_from)
            .await
            .unwrap()
    );
    assert!(
        Journal::blocks(
            &eraser,
            &derived_key,
            &derived_record.provenance.derived_from
        )
        .await
        .unwrap()
    );
    let mut resurrect_key = derived_key.clone();
    resurrect_key.id = OperationId::from_random([25; 16]);
    let resurrect = Record {
        provenance: Provenance {
            key: resurrect_key,
            ..derived_record.provenance.clone()
        },
        text: record.text.clone(),
    };
    assert!(writer.insert(&resurrect).await.is_err());

    assert_eq!(
        db.sql(
            DATABASE,
            "SELECT has_function_privilege('tatarus_eraser',
        'tatarus_memory.promote(text,text,bytea,bytea,text,bytea,bytea,bytea,text,bytea,bigint)',
        'EXECUTE')"
        )
        .trim(),
        "f"
    );
    // Separate connection and schema. Only the fixture issuer opens a tree.
    db.sql(DATABASE, tatarus_state_store::live_taint::SCHEMA);
    db.sql(
        DATABASE,
        "INSERT INTO tatarus_taint.binding VALUES ('tatarus_writer','finance');
        GRANT USAGE ON SCHEMA tatarus_taint TO tatarus_writer;
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA tatarus_taint TO tatarus_writer",
    );
    let authority = tatarus_state_store::live_taint::Authority::connect(
        source.clone(),
        server.clone(),
        db.address,
        DATABASE,
        WRITER,
    )
    .await
    .unwrap();
    Box::pin(check_personal_promotion(&writer, &eraser, &db, &authority)).await;
    for proposal in [
        Proposal::Member,
        Proposal::Scheduled,
        Proposal::Reviewer,
        Proposal::ActorOwner,
        Proposal::ServiceOwner,
    ] {
        Box::pin(check_team_promotion(&writer, &authority, proposal)).await;
    }
    Box::pin(custody::exercise(
        &db, &source, &server, &writer, record, eraser,
    ))
    .await;
}

fn promotion_assertion(
    world: &TestWorld,
    ticket: &mut Ticket,
    key: &SigningKey,
    now: UnixMillis,
) -> Result<VerifiedAssertion, AssertionError> {
    reviewer_assertion(world, ticket, key, now, "person:requester")
}

fn reviewer_assertion(
    world: &TestWorld,
    ticket: &mut Ticket,
    key: &SigningKey,
    now: UnixMillis,
    reviewer: &str,
) -> Result<VerifiedAssertion, AssertionError> {
    let rule = tatarus_core::RuleId::parse("finance::memory-promotion").unwrap();
    let (challenge_id, _) = ticket.issue_challenge(&rule, now).unwrap();
    let person = world
        .registry
        .approver_by_person(&PersonId::parse(reviewer).unwrap())
        .unwrap();
    let credential = person.credentials.first().unwrap();
    let signed = build_es256_assertion(&world.rp, key, &challenge_id, ticket.h(), 0x05, 1);
    verify_assertion(
        &world.rp,
        person,
        credential,
        0,
        &Ceremony {
            challenge_id,
            h: ticket.h(),
            rule_id: &rule,
        },
        &AssertionResponse {
            credential_id: credential.credential_id.as_str(),
            authenticator_data: &signed.auth_data,
            client_data_json: &signed.client_data_json,
            signature: &signed.signature_der,
        },
    )
}

fn approve_promotion(
    world: &TestWorld,
    ticket: &mut Ticket,
    exclusions: &ExclusionContext,
    now: UnixMillis,
) {
    let verified = promotion_assertion(world, ticket, &world.keys.requester, now).unwrap();
    assert_eq!(
        ticket
            .record_assertion(
                verified,
                None,
                None,
                &world.registry,
                exclusions,
                now.plus(Duration::from_secs(5))
            )
            .unwrap(),
        TicketProgress::AllRulesApproved
    );
}

fn promotion_request<'a>(
    world: &'a TestWorld,
    ticket: &'a mut Ticket,
    source: &'a EntryKey,
    destination: &'a EntryKey,
    subject: &'a ApprovalSubject,
    exclusions: &'a ExclusionContext,
) -> PersonalPromotion<'a> {
    PersonalPromotion {
        source,
        destination,
        subject,
        ticket,
        registry: &world.registry,
        exclusions,
    }
}

// Simulate the loss of the database lease while the memory store is
// responding, after successful decryption but before the guard releases text.
struct LostLease<'a>(&'a PostgresStore<Keys>, &'a Database);

impl Store for LostLease<'_> {
    async fn get(&self, key: &EntryKey) -> Result<Option<Record>, Unavailable> {
        let record = self.0.get(key).await?;
        assert!(record.is_some());
        assert_eq!(
            self.1
                .sql(
                    DATABASE,
                    "WITH lost AS (DELETE FROM tatarus_taint.lease RETURNING 1)
            SELECT count(*) FROM lost"
                )
                .trim(),
            "1"
        );
        Ok(record)
    }

    async fn insert(&self, _: &Record) -> Result<Insert, Unavailable> {
        Err(Unavailable)
    }
}

async fn check_personal_promotion(
    writer: &PostgresStore<Keys>,
    eraser: &PostgresErasure,
    db: &Database,
    authority: &tatarus_state_store::live_taint::Authority,
) {
    use tatarus_core::EnforcementMode::{
        BoundarySidecar, CooperativeSidecar, Gateway, Middleware, ToolHook,
    };
    use tatarus_state_store::live_taint::{CALL_DEADLINE, Exposure};
    let world = TestWorld::new();
    let tenant = Namespace::parse("finance").unwrap();
    let domain = BackendName::parse("internal").unwrap();
    let store = BackendName::parse("notes").unwrap();
    let scratch = Partition {
        tenant: tenant.clone(),
        domain: domain.clone(),
        store: store.clone(),
        owner: Owner::Personal(world.requester_user.clone()),
        trust: PartitionTrust::Scratchpad,
    };
    let source = EntryKey {
        partition: scratch.clone(),
        id: OperationId::from_random([41; 16]),
    };
    let another_source = EntryKey {
        id: OperationId::from_random([42; 16]),
        ..source.clone()
    };
    let destination = EntryKey {
        partition: Partition {
            trust: PartitionTrust::Curated,
            ..scratch.clone()
        },
        id: OperationId::from_random([43; 16]),
    };
    let unrelated = EntryKey {
        id: OperationId::from_random([44; 16]),
        ..destination.clone()
    };
    let now = SystemClock.now();
    let ttl = Duration::from_secs(300);
    let owner_subject = Subject::User(world.requester_user.clone());
    let attacker = Subject::User(world.alice_user.clone());
    let actor = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap();
    let tree = Txn::from_random([45; 16]);
    let groups = BTreeSet::new();
    let spotlight = SpotlightingSeed::from_secret(&Secret::new(&[2; 32]));
    let clean = Session {
        tenant: &tenant,
        route: MemoryRoute {
            mode: tatarus_core::EnforcementMode::Gateway,
            path: MemoryPath::Remote,
            store: &store,
        },
        domain: &domain,
        subject: &owner_subject,
        groups: &groups,
        actor: &actor,
        tree: &tree,
        taint: TaintView::Known(TaintFlags::CLEAN),
        sensitive_route: false,
        sensitive_memory_enabled: false,
        automatic_read: false,
        spotlight: &spotlight,
        turn: 0,
    };
    let tainted = Session {
        taint: TaintView::Known(TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        }),
        ..clean
    };
    let detector = DetectorPin::new("detectors", "1", "norm-v1", 5_000, 8_000).unwrap();
    let scope = authority
        .open(tenant.clone(), tree.clone(), now.plus(ttl))
        .await
        .unwrap();
    let allow_notes = |_: &Session<'_>, key: &EntryKey, _: Action| Ok(key.partition.store == store);
    let policy = crate::LiveEnforcement::new(authority, scope.clone(), &allow_notes);
    let guard = Guard::new(
        writer,
        &policy,
        writer,
        &SystemClock,
        GuardConfig {
            detector: &detector,
            policy_digest: sha256(b"promotion policy"),
            curated_lifetime: ttl,
            compliance_list: None,
        },
    );
    let browser_output = Source {
        tool: ToolName::parse("lookup").unwrap(),
        model: None,
        zone: DataZone::Zone3,
        agent_output: true,
    };
    let text = "Quarterly maintenance begins next Tuesday.";
    // Same subject, tree, Registry store and payload. A cooperative check
    // cannot be the last step before a remote write, read or promotion.
    let with_mode = |mode| Session {
        route: MemoryRoute {
            mode,
            ..tainted.route
        },
        ..tainted
    };
    let lower = [Middleware, ToolHook, CooperativeSidecar];
    for mode in lower {
        assert!(matches!(
            guard
                .write(
                    &with_mode(mode),
                    source.clone(),
                    browser_output.clone(),
                    text
                )
                .await,
            Err(Error::Denied)
        ));
        assert!(writer.get(&source).await.unwrap().is_none());
    }
    for (mode, key) in [(Gateway, &source), (BoundarySidecar, &another_source)] {
        guard
            .write(&with_mode(mode), key.clone(), browser_output.clone(), text)
            .await
            .unwrap();
        assert_eq!(writer.get(key).await.unwrap().unwrap().text.as_str(), text);
    }
    for mode in lower {
        assert!(matches!(
            guard.read(&with_mode(mode), &source).await,
            Err(Error::Hidden)
        ));
    }
    let direct = Source {
        zone: DataZone::Zone2,
        agent_output: false,
        ..browser_output
    };
    assert!(matches!(
        guard
            .write(&tainted, unrelated.clone(), direct.clone(), text)
            .await,
        Err(Error::Denied)
    ));
    let other_tree = Txn::from_random([48; 16]);
    let displaced = Session {
        tree: &other_tree,
        ..clean
    };
    assert!(matches!(
        guard.read(&displaced, &source).await,
        Err(Error::Hidden)
    ));
    assert!(matches!(
        guard
            .write(&displaced, unrelated.clone(), direct.clone(), text)
            .await,
        Err(Error::Denied)
    ));
    assert!(writer.get(&unrelated).await.unwrap().is_none());
    let pending = authority
        .begin_read(&scope, CALL_DEADLINE, &Exposure::default())
        .await
        .unwrap();
    assert!(matches!(
        guard
            .write(&clean, unrelated.clone(), direct.clone(), text)
            .await,
        Err(Error::Denied)
    ));
    assert!(writer.get(&unrelated).await.unwrap().is_none());
    // A timeout withholds the write but must retain confirmed pending revisions.
    assert!(policy.checkpoint().minimum >= pending.scope().minimum);
    authority
        .finish(pending, &Exposure::default())
        .await
        .unwrap();
    guard
        .write(&clean, unrelated.clone(), direct.clone(), text)
        .await
        .unwrap();
    assert_eq!(
        guard.read(&clean, &source).await.unwrap().zone,
        DataZone::Zone3
    );
    assert!(matches!(
        authority.sink_view(&scope).await,
        TaintView::Known(TaintFlags {
            untrusted_content: true,
            ..
        })
    ));
    assert!(policy.checkpoint().minimum > scope.minimum);
    assert!(matches!(
        guard.write(&clean, destination.clone(), direct, text).await,
        Err(Error::Denied)
    ));
    assert!(writer.get(&destination).await.unwrap().is_none());
    let stale_scope = tatarus_state_store::live_taint::Scope {
        minimum: i64::MAX,
        ..scope.clone()
    };
    let stale = crate::LiveEnforcement::new(authority, stale_scope, &allow_notes);
    let fenced = Guard::new(
        writer,
        &stale,
        writer,
        &SystemClock,
        GuardConfig {
            detector: &detector,
            policy_digest: sha256(b"promotion policy"),
            curated_lifetime: ttl,
            compliance_list: None,
        },
    );
    assert!(matches!(
        fenced.read(&clean, &unrelated).await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(
        fenced
            .read_search(&clean, std::slice::from_ref(&source))
            .await,
        Err(Error::Unavailable(_))
    ));

    let source_record = writer.get(&source).await.unwrap().unwrap();
    let binding = PromotionBinding::for_record(&source_record, &destination).unwrap();
    let exclusions = ExclusionContext::default();
    let mut spec = world.default_spec(vec![self_hold(
        "finance::memory-promotion",
        CodeMode::Compare,
    )]);
    spec.created_at = now.minus(Duration::from_secs(5));
    spec.effect = Effect::Additive;
    spec.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    spec.subject.backend = store.clone();
    spec.subject.tool = ToolName::parse("memory.promote").unwrap();
    spec.subject.arguments = binding.arguments;
    spec.subject.preview = binding.preview;
    spec.subject.actor_chain = vec![actor.clone()];
    spec.subject.txn = tree.clone();
    spec.subject.expires_at = spec.created_at.plus(SINGLE_APPROVER_TTL);
    let subject = spec.subject.clone();
    let mut ticket = Ticket::register(spec.clone(), &world.registry, &exclusions).unwrap();
    assert!(
        promotion_assertion(
            &world,
            &mut ticket,
            &world.keys.alice_primary,
            spec.created_at
        )
        .is_err()
    );
    assert!(matches!(
        guard
            .promote_personal(
                &tainted,
                promotion_request(
                    &world,
                    &mut ticket,
                    &source,
                    &destination,
                    &subject,
                    &exclusions
                )
            )
            .await,
        Err(Error::Denied)
    ));
    assert!(writer.get(&destination).await.unwrap().is_none());

    approve_promotion(
        &world,
        &mut ticket,
        &exclusions,
        now.minus(Duration::from_secs(5)),
    );
    let foreign_tenant = Namespace::parse("research").unwrap();
    let wrong_user = Session {
        subject: &attacker,
        ..tainted
    };
    let wrong_tenant = Session {
        tenant: &foreign_tenant,
        ..tainted
    };
    let unavailable_taint = Session {
        taint: TaintView::Unknown,
        ..tainted
    };
    let demoted = with_mode(CooperativeSidecar);
    for session in [&wrong_user, &wrong_tenant, &unavailable_taint, &demoted] {
        assert!(matches!(
            guard
                .promote_personal(
                    session,
                    promotion_request(
                        &world,
                        &mut ticket,
                        &source,
                        &destination,
                        &subject,
                        &exclusions
                    )
                )
                .await,
            Err(Error::Denied)
        ));
    }
    assert!(writer.get(&destination).await.unwrap().is_none());
    let other_destination = EntryKey {
        id: OperationId::from_random([46; 16]),
        ..destination.clone()
    };
    for (source, destination) in [
        (&another_source, &destination),
        (&source, &other_destination),
    ] {
        assert!(matches!(
            guard
                .promote_personal(
                    &tainted,
                    promotion_request(
                        &world,
                        &mut ticket,
                        source,
                        destination,
                        &subject,
                        &exclusions
                    )
                )
                .await,
            Err(Error::Denied)
        ));
        assert!(writer.get(destination).await.unwrap().is_none());
    }

    let changed_text = "Quarterly maintenance begins next Wednesday.";
    let changed_revision = Record {
        provenance: Provenance {
            expires_at: source_record
                .provenance
                .expires_at
                .minus(Duration::from_secs(1)),
            ..source_record.provenance.clone()
        },
        text: source_record.text.clone(),
    };
    let changed_bytes = Record {
        provenance: Provenance {
            digest: sha256(changed_text.as_bytes()),
            ..source_record.provenance
        },
        text: Zeroizing::new(changed_text.to_owned()),
    };
    let revision_binding = PromotionBinding::for_record(&changed_revision, &destination).unwrap();
    let content_binding = PromotionBinding::for_record(&changed_bytes, &destination).unwrap();
    let mut wrong_action = subject.clone();
    wrong_action.tool = ToolName::parse("memory.preview").unwrap();
    let inputs = [
        (
            50,
            ApprovalSubject {
                arguments: revision_binding.arguments,
                ..subject.clone()
            },
        ),
        (
            51,
            ApprovalSubject {
                arguments: content_binding.arguments,
                preview: content_binding.preview,
                ..subject.clone()
            },
        ),
        (52, wrong_action),
    ];
    for (id, altered) in inputs {
        let mut modified = spec.clone();
        modified.ticket_id = tatarus_core::TicketId::from_random([id; 16]);
        modified.subject = altered.clone();
        let mut other = Ticket::register(modified, &world.registry, &exclusions).unwrap();
        approve_promotion(&world, &mut other, &exclusions, spec.created_at);
        let result = guard
            .promote_personal(
                &tainted,
                promotion_request(
                    &world,
                    &mut other,
                    &source,
                    &destination,
                    &altered,
                    &exclusions,
                ),
            )
            .await;
        assert!(matches!(result, Err(Error::Denied)));
        assert!(writer.get(&destination).await.unwrap().is_none());
    }

    let mut revoked_spec = spec.clone();
    revoked_spec.ticket_id = tatarus_core::TicketId::from_random([53; 16]);
    let mut revoked = Ticket::register(revoked_spec, &world.registry, &exclusions).unwrap();
    approve_promotion(&world, &mut revoked, &exclusions, spec.created_at);
    let lost_standing = ExclusionContext {
        live_revoked_people: BTreeSet::from([PersonId::parse("person:requester").unwrap()]),
        ..ExclusionContext::default()
    };
    let result = guard
        .promote_personal(
            &tainted,
            promotion_request(
                &world,
                &mut revoked,
                &source,
                &destination,
                &subject,
                &lost_standing,
            ),
        )
        .await;
    assert!(matches!(result, Err(Error::Denied)));
    assert!(writer.get(&destination).await.unwrap().is_none());

    spec.ticket_id = tatarus_core::TicketId::from_random([49; 16]);
    spec.created_at = now
        .minus(SINGLE_APPROVER_TTL)
        .minus(Duration::from_secs(20));
    spec.subject.expires_at = spec.created_at.plus(SINGLE_APPROVER_TTL);
    let stale_subject = spec.subject.clone();
    let stale_issued = spec.created_at;
    let mut stale = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    approve_promotion(&world, &mut stale, &exclusions, stale_issued);
    assert!(matches!(
        guard
            .promote_personal(
                &tainted,
                promotion_request(
                    &world,
                    &mut stale,
                    &source,
                    &destination,
                    &stale_subject,
                    &exclusions
                )
            )
            .await,
        Err(Error::Denied)
    ));
    assert!(writer.get(&destination).await.unwrap().is_none());

    let promoted = guard
        .promote_personal(
            &tainted,
            promotion_request(
                &world,
                &mut ticket,
                &source,
                &destination,
                &subject,
                &exclusions,
            ),
        )
        .await
        .unwrap();
    assert_eq!(promoted.zone, DataZone::Zone2);
    let stored = writer.get(&destination).await.unwrap().unwrap();
    let lineage = stored.provenance.promotion.unwrap();
    assert_eq!(lineage.source, source);
    assert_eq!(&lineage.approval_digest, ticket.h());
    assert_eq!(lineage.approver, world.requester_user);
    let read = guard.read(&clean, &destination).await.unwrap();
    assert_eq!(read.zone, DataZone::Zone2);
    assert_eq!(read.text.as_str(), text);
    assert!(matches!(
        authority.sink_view(&scope).await,
        TaintView::Known(TaintFlags {
            untrusted_content: true,
            ..
        })
    ));
    assert!(policy.checkpoint().minimum > scope.minimum);
    let pristine = authority
        .open(tenant.clone(), other_tree, now.plus(ttl))
        .await
        .unwrap();
    let fresh = crate::LiveEnforcement::new(authority, pristine.clone(), &allow_notes);
    let reader = Guard::new(
        writer,
        &fresh,
        writer,
        &SystemClock,
        GuardConfig {
            detector: &detector,
            policy_digest: sha256(b"promotion policy"),
            curated_lifetime: ttl,
            compliance_list: None,
        },
    );
    assert_eq!(
        reader
            .read(
                &Session {
                    tree: &pristine.tree,
                    ..clean
                },
                &destination
            )
            .await
            .unwrap()
            .zone,
        DataZone::Zone2
    );
    assert_eq!(
        authority.sink_view(&pristine).await,
        TaintView::Known(TaintFlags::CLEAN)
    );
    let interrupted_store = LostLease(writer, db);
    let interrupted = Guard::new(
        &interrupted_store,
        &fresh,
        writer,
        &SystemClock,
        GuardConfig {
            detector: &detector,
            policy_digest: sha256(b"promotion policy"),
            curated_lifetime: ttl,
            compliance_list: None,
        },
    );
    let fresh_session = Session {
        tree: &pristine.tree,
        ..clean
    };
    assert!(matches!(
        interrupted.read(&fresh_session, &destination).await,
        Err(Error::Unavailable(_))
    ));
    let mut restricted = Exposure::default();
    restricted
        .labels
        .insert(tatarus_state_store::live_taint::Label::Compartment(
            domain.clone(),
        ));
    authority.raise(&pristine, &restricted).await.unwrap();
    assert_eq!(
        fresh.current_taint(&fresh_session).await.unwrap(),
        TaintView::Unknown
    );
    let blocked = EntryKey {
        id: OperationId::from_random([57; 16]),
        ..source.clone()
    };
    assert!(matches!(
        reader
            .write(
                &fresh_session,
                blocked.clone(),
                stored.provenance.source.clone(),
                text
            )
            .await,
        Err(Error::Denied)
    ));
    assert!(writer.get(&blocked).await.unwrap().is_none());
    let retry = guard
        .promote_personal(
            &tainted,
            promotion_request(
                &world,
                &mut ticket,
                &source,
                &destination,
                &subject,
                &exclusions,
            ),
        )
        .await
        .unwrap();
    assert_eq!(retry.expires_at, promoted.expires_at);

    let plan = Plan::new(
        OperationId::from_random([47; 16]),
        tenant.clone(),
        world.requester_user.clone(),
        vec![Target {
            partition: scratch,
            selector: Selector::Writes(BTreeSet::from([source.id.clone()])),
            backups_expire_at: now.plus(ttl),
        }],
    )
    .unwrap();
    let plan_digest = plan.digest().unwrap();
    assert_eq!(
        eraser.prepare(&plan, plan_digest).await,
        Ok(Preparation::Ready)
    );
    assert!(matches!(
        guard.read(&clean, &destination).await,
        Err(Error::Hidden)
    ));
    assert!(matches!(
        guard
            .promote_personal(
                &tainted,
                promotion_request(
                    &world,
                    &mut ticket,
                    &source,
                    &destination,
                    &subject,
                    &exclusions
                )
            )
            .await,
        Err(Error::Hidden)
    ));
    assert!(eraser.complete(&plan, plan_digest).await.is_err());
    assert_eq!(
        erase(&plan, &Approved, eraser, eraser).await,
        Ok(Outcome::Complete)
    );
    assert_eq!(
        db.sql(
            DATABASE,
            "SELECT count(*) FROM tatarus_memory.entry
            WHERE promoted_from_entry IS NOT NULL AND ciphertext IS NOT NULL"
        )
        .trim(),
        "0"
    );
    assert!(writer.get(&source).await.unwrap().is_none());
    assert!(writer.get(&destination).await.unwrap().is_none());
    assert!(writer.get(&another_source).await.unwrap().is_some());
    assert!(writer.get(&unrelated).await.unwrap().is_some());
}

#[derive(Clone, Copy)]
enum Proposal {
    Member,
    Scheduled,
    Reviewer,
    ActorOwner,
    ServiceOwner,
}

async fn check_team_promotion(
    writer: &PostgresStore<Keys>,
    authority: &tatarus_state_store::live_taint::Authority,
    proposal: Proposal,
) {
    use crate::LiveEnforcement;
    use approval_fixture::group_hold;
    use tatarus_approval::ApproverCount;
    use tatarus_core::GroupName;
    use tatarus_registry::RotaSchedule;

    let mut world = TestWorld::new();
    let alice = PersonId::parse("person:alice").unwrap();
    let worker = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/linked-worker").unwrap();
    world.registry = world.registry_with(|file| {
        for agent in &mut file.agents {
            if agent.spiffe_id == worker {
                agent.owner = alice.clone();
            }
        }
        for rota in &mut file.rotas {
            if rota.name.as_str() == "finance-oncall" {
                rota.schedule = RotaSchedule::AlwaysOn(vec![alice.clone()]);
            }
        }
    });
    let now = SystemClock.now();
    let ttl = Duration::from_secs(300);
    let tenant = Namespace::parse("finance").unwrap();
    let domain = BackendName::parse("internal").unwrap();
    let group = GroupName::parse("finance-approvers").unwrap();
    let actor = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap();
    let fixture_id = |kind| {
        let mut id = [kind; 16];
        id[0] = proposal as u8;
        id
    };
    let tree = Txn::from_random(fixture_id(71));
    let scope = authority
        .open(tenant.clone(), tree.clone(), now.plus(ttl))
        .await
        .unwrap();
    let policy = LiveEnforcement::new(authority, scope, &|_, key, _| {
        Ok(key.partition.store.as_str() == "notes")
    });
    let detector = DetectorPin::new("detectors", "1", "norm-v1", 5000, 8000).unwrap();
    let guard = Guard::new(
        writer,
        &policy,
        writer,
        &SystemClock,
        GuardConfig {
            detector: &detector,
            policy_digest: sha256(b"team promotion"),
            curated_lifetime: ttl,
            compliance_list: None,
        },
    );
    let store = BackendName::parse("notes").unwrap();
    let session = Session {
        tenant: &tenant,
        route: MemoryRoute {
            mode: tatarus_core::EnforcementMode::BoundarySidecar,
            path: MemoryPath::Remote,
            store: &store,
        },
        domain: &domain,
        subject: &Subject::User(world.requester_user.clone()),
        actor: &actor,
        tree: &tree,
        groups: &BTreeSet::from([group.clone()]),
        taint: TaintView::Known(TaintFlags::CLEAN),
        sensitive_route: false,
        sensitive_memory_enabled: false,
        automatic_read: false,
        spotlight: &SpotlightingSeed::from_secret(&Secret::new(&[2; 32])),
        turn: 0,
    };
    let source = EntryKey {
        id: OperationId::from_random(fixture_id(72)),
        partition: Partition {
            tenant: tenant.clone(),
            domain: domain.clone(),
            store: store.clone(),
            owner: Owner::Team(group),
            trust: PartitionTrust::Scratchpad,
        },
    };
    let destination = EntryKey {
        id: OperationId::from_random(fixture_id(73)),
        partition: Partition {
            trust: PartitionTrust::Curated,
            ..source.partition.clone()
        },
    };
    let text = "Quarterly maintenance begins next Tuesday.";
    let author = match proposal {
        Proposal::Member | Proposal::ActorOwner => session.subject.clone(),
        Proposal::Scheduled => Subject::Service(actor.clone()),
        Proposal::ServiceOwner => Subject::Service(worker.clone()),
        Proposal::Reviewer => Subject::User(world.alice_user.clone()),
    };
    let proposer = Session {
        subject: &author,
        actor: if matches!(proposal, Proposal::ActorOwner) {
            &worker
        } else {
            &actor
        },
        ..session
    };
    guard
        .write(
            &proposer,
            source.clone(),
            Source {
                tool: ToolName::parse("lookup").unwrap(),
                model: None,
                zone: DataZone::Zone3,
                agent_output: true,
            },
            text,
        )
        .await
        .unwrap();
    let mut original = writer.get(&source).await.unwrap().unwrap();
    let binding = PromotionBinding::for_record(&original, &destination).unwrap();
    original.provenance.key = destination.clone();
    original.provenance.zone = DataZone::Zone2;
    original.provenance.source.zone = DataZone::Zone2;
    assert!(
        writer.insert(&original).await.is_err(),
        "unreviewed team entry persisted"
    );
    assert!(writer.get(&destination).await.unwrap().is_none());

    let exclusions = ExclusionContext::default();
    let rule = "finance::memory-promotion";
    let mut spec = world.default_spec(vec![group_hold(
        rule,
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    )]);
    spec.created_at = now.minus(Duration::from_secs(5));
    spec.effect = Effect::Additive;
    spec.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    spec.subject.backend = destination.partition.store.clone();
    spec.subject.tool = ToolName::parse("memory.promote").unwrap();
    spec.subject.arguments = binding.arguments;
    spec.subject.preview = binding.preview;
    spec.subject.actor_chain = vec![actor.clone()];
    spec.subject.txn = tree.clone();
    spec.subject.expires_at = spec.created_at.plus(SINGLE_APPROVER_TTL);
    let subject = spec.subject.clone();
    let mut wrong_rule = spec.clone();
    wrong_rule.ticket_id = tatarus_core::TicketId::from_random(fixture_id(77));
    wrong_rule.holds = vec![self_hold(rule, CodeMode::Compare)];
    let mut personal = Ticket::register(wrong_rule, &world.registry, &exclusions).unwrap();
    approve_promotion(&world, &mut personal, &exclusions, spec.created_at);
    assert!(matches!(
        guard
            .promote_team(
                &session,
                promotion_request(
                    &world,
                    &mut personal,
                    &source,
                    &destination,
                    &subject,
                    &exclusions
                )
            )
            .await,
        Err(Error::Denied)
    ));

    let mut ticket = Ticket::register(spec.clone(), &world.registry, &exclusions).unwrap();
    assert!(matches!(
        guard
            .promote_team(
                &session,
                promotion_request(
                    &world,
                    &mut ticket,
                    &source,
                    &destination,
                    &subject,
                    &exclusions
                )
            )
            .await,
        Err(Error::Denied)
    ));
    assert!(writer.get(&destination).await.unwrap().is_none());
    let assertion = reviewer_assertion(
        &world,
        &mut ticket,
        &world.keys.alice_primary,
        spec.created_at,
        "person:alice",
    )
    .unwrap();
    assert_eq!(
        ticket
            .record_assertion(assertion, None, None, &world.registry, &exclusions, now)
            .unwrap(),
        TicketProgress::AllRulesApproved
    );
    let outsider = Session {
        groups: &BTreeSet::new(),
        ..session
    };
    assert!(matches!(
        guard
            .promote_team(
                &outsider,
                promotion_request(
                    &world,
                    &mut ticket,
                    &source,
                    &destination,
                    &subject,
                    &exclusions
                )
            )
            .await,
        Err(Error::Denied)
    ));
    let other = EntryKey {
        id: OperationId::from_random(fixture_id(74)),
        ..destination.clone()
    };
    assert!(matches!(
        guard
            .promote_team(
                &session,
                promotion_request(&world, &mut ticket, &source, &other, &subject, &exclusions)
            )
            .await,
        Err(Error::Denied)
    ));
    assert!(writer.get(&other).await.unwrap().is_none());
    assert!(writer.get(&destination).await.unwrap().is_none());
    if matches!(
        proposal,
        Proposal::Reviewer | Proposal::ActorOwner | Proposal::ServiceOwner
    ) {
        assert!(matches!(
            guard
                .promote_team(
                    &session,
                    promotion_request(
                        &world,
                        &mut ticket,
                        &source,
                        &destination,
                        &subject,
                        &exclusions
                    ),
                )
                .await,
            Err(Error::Denied)
        ));
        assert!(writer.get(&destination).await.unwrap().is_none());
        return;
    }
    let promoted = guard
        .promote_team(
            &session,
            promotion_request(
                &world,
                &mut ticket,
                &source,
                &destination,
                &subject,
                &exclusions,
            ),
        )
        .await
        .unwrap();
    assert_eq!(promoted.zone, DataZone::Zone2);
    let stored = writer.get(&destination).await.unwrap().unwrap();
    let receipt = stored.provenance.promotion.unwrap();
    assert_eq!(receipt.source, source);
    assert_eq!(receipt.approver, world.alice_user);
    assert_eq!(&receipt.approval_digest, ticket.h());
    assert_eq!(&receipt.ticket, ticket.ticket_id());
    assert!(matches!(
        guard.read(&outsider, &destination).await,
        Err(Error::Hidden)
    ));
    assert_eq!(
        guard
            .read(&session, &destination)
            .await
            .unwrap()
            .text
            .as_str(),
        text
    );
    let retry = guard
        .promote_team(
            &session,
            promotion_request(
                &world,
                &mut ticket,
                &source,
                &destination,
                &subject,
                &exclusions,
            ),
        )
        .await
        .unwrap();
    assert_eq!(retry.expires_at, promoted.expires_at);
    let revoked = ExclusionContext {
        live_revoked_people: BTreeSet::from([alice]),
        ..ExclusionContext::default()
    };
    assert!(matches!(
        guard
            .promote_team(
                &session,
                promotion_request(
                    &world,
                    &mut ticket,
                    &source,
                    &destination,
                    &subject,
                    &revoked
                )
            )
            .await,
        Err(Error::Denied)
    ));
}
