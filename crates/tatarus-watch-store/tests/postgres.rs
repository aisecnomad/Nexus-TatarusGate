//! Control-room lifecycle through real mTLS and PostgreSQL.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

#[path = "../../../tests/support/postgres.rs"]
mod fixture;

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fixture::{DATABASE, Database, WRITER};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    Clock, KeyId, ManualClock, Namespace, OperationId, PersonId, ScopeName, SpiffeId, SystemClock,
    TrustDomain, UnixMillis,
};
use tatarus_crypto::{
    HmacKey, Secret, SignatureAlgorithm, Signer, SigningKey, aead::SealingKey, dsse, sha256,
};
use tatarus_devpki::DevCa;
use tatarus_inspection::{MAX_NORMALIZE_BYTES, SurveillanceError, WatchList};
use tatarus_net::{
    ExpectedServer, IdentitySource, PeerIdentity, ServerTlsPolicy, WorkloadIdentity, client_config,
    server_config,
};
use tatarus_watch_store::retirement::{Grant, RETIRE_TYPE, Receipt, RetirementCustody, Worker};
use tatarus_watch_store::{
    Approver, Custody, IndexedAlert, POSTGRES_SCHEMA, Period, PeriodKeys, Reader, Recorder,
    SEARCH_TYPE, Schedule, SearchGrant, WatchError,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_postgres::{Config, NoTls, config::SslMode};

#[path = "postgres/review.rs"]
mod review;

const TTL: Duration = Duration::from_secs(180);

#[derive(Clone)]
struct TestKeys {
    periods: Arc<Mutex<BTreeMap<KeyId, Arc<PeriodKeys>>>>,
    period_calls: Arc<AtomicUsize>,
    audit: Arc<SealingKey>,
}

impl Custody for TestKeys {
    async fn period(
        &self,
        tenant: &Namespace,
        jurisdiction: &Namespace,
        key: &KeyId,
    ) -> Result<Option<Arc<PeriodKeys>>, WatchError> {
        assert_eq!(tenant.as_str(), "finance");
        assert_eq!(jurisdiction.as_str(), "gb");
        self.period_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.periods.lock().unwrap().get(key).cloned())
    }

    async fn audit(&self) -> Result<(KeyId, Arc<SealingKey>), WatchError> {
        Ok((KeyId::parse("audit-fixture").unwrap(), self.audit.clone()))
    }
}

impl RetirementCustody for TestKeys {
    async fn retire(&self, grant: &Grant, signed: &[u8]) -> Result<Receipt, WatchError> {
        self.periods.lock().unwrap().remove(&grant.period.key);
        Ok(Receipt {
            request: sha256(signed),
            attestation: sha256(b"fixture retirement"),
        })
    }
}

fn domain() -> TrustDomain {
    TrustDomain::parse("watch.test").unwrap()
}

fn id(label: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://watch.test/ns/control/sa/{label}")).unwrap()
}

fn tenant() -> Namespace {
    Namespace::parse("finance").unwrap()
}

fn jurisdiction() -> Namespace {
    Namespace::parse("gb").unwrap()
}

fn m_tls(ca: &DevCa, identity: &SpiffeId, now: UnixMillis) -> Arc<IdentitySource> {
    let cert = ca.issue_workload(identity, None, TTL, now).unwrap();
    IdentitySource::fixed(
        WorkloadIdentity::from_pem(
            cert.cert_chain_pem().as_bytes(),
            cert.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap(),
        Arc::new(SystemClock),
    )
}

async fn authenticate(ca: &DevCa, device: &SpiffeId, now: UnixMillis) -> PeerIdentity {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server_id = id("watch");
    let server = server_config(
        m_tls(ca, &server_id, now),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([domain()]),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let client = client_config(m_tls(ca, device, now), ExpectedServer::Exact(server_id)).unwrap();
    let (client, server) = tokio::join!(
        async {
            client
                .connect(TcpStream::connect(address).await.unwrap())
                .await
                .unwrap()
        },
        async {
            server
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap()
        }
    );
    drop(client);
    server.1
}

async fn connection(source: Arc<IdentitySource>, database: &Database) -> tokio_postgres::Client {
    connection_as(source, database, WRITER).await
}

async fn connection_as(
    source: Arc<IdentitySource>,
    database: &Database,
    role: &str,
) -> tokio_postgres::Client {
    let config = client_config(source, ExpectedServer::Exact(id("postgres"))).unwrap();
    let (stream, _) = config
        .connect_with_alpn(
            TcpStream::connect(database.address).await.unwrap(),
            b"postgresql",
        )
        .await
        .unwrap();
    let (client, connection) = Config::new()
        .dbname(DATABASE)
        .user(role)
        .ssl_mode(SslMode::Disable)
        .connect_raw(stream, NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _result = connection.await;
    });
    client
}

fn approve(
    reader: &SpiffeId,
    subject: tatarus_core::Sha256Digest,
    id: u8,
    now: UnixMillis,
    signers: &[&dyn Signer],
) -> Vec<u8> {
    let payload = canonical_bytes_of(&SearchGrant {
        operation: OperationId::from_random([id; 16]),
        reader: reader.clone(),
        tenant: tenant(),
        jurisdiction: jurisdiction(),
        subject,
        period: None,
        issued_at: now,
        expires_at: now.plus(Duration::from_secs(110)),
    })
    .unwrap();
    canonical_bytes_of(&dsse::sign(SEARCH_TYPE, &payload, signers).unwrap()).unwrap()
}

struct Delivery<'a> {
    receiver: &'a PeerIdentity,
    message: Option<(Vec<u8>, String)>,
}

impl<'a> Delivery<'a> {
    fn new(receiver: &'a PeerIdentity) -> Self {
        Self {
            receiver,
            message: None,
        }
    }
}

impl tatarus_watch_store::intake::CopyDestination for Delivery<'_> {
    fn peer(&self) -> &PeerIdentity {
        self.receiver
    }

    fn send(&mut self, signed: &[u8], text: &str) -> Result<(), WatchError> {
        self.message = Some((signed.to_owned(), text.to_owned()));
        Ok(())
    }
}

async fn exercise_copy_route(
    ca: &DevCa,
    database: &Database,
    [writer, other_writer]: [Recorder<TestKeys>; 2],
    period_calls: &AtomicUsize,
    mut watcher: WatchList,
    now: UnixMillis,
    subject: tatarus_core::Sha256Digest,
) {
    use tatarus_inspection::{
        DataClass, DomainMatrix, IsolationTier, ProcessingDomain, ProviderClass, RetentionPolicy,
    };
    use tatarus_watch_store::intake::{COPY_TYPE, CopyGrant, CopyRoute, Intake};

    let clock = ManualClock::new(now);
    let sender = authenticate(ca, &id("collector"), now).await;
    let receiver = authenticate(ca, &id("room"), now).await;
    let authority = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let foreign = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let domain = ProcessingDomain {
        id: "room-gb".into(),
        jurisdiction: "gb".into(),
        isolation_tier: IsolationTier::Confidential,
        provider_class: ProviderClass::SelfHosted,
        retention_policy: RetentionPolicy::ZeroRetention,
    };
    let route = || CopyRoute {
        tenant: tenant(),
        sender: id("collector"),
        receiver: id("room"),
        domain: domain.clone(),
        authority: authority.public_key(),
    };
    // One watched account and 64 different public issuers span two writes.
    let mut large = String::from("cedar-account");
    for i in 0..64 {
        let issuer = format!("issuer{i:02}");
        assert!(watcher.add(sha256(issuer.as_bytes()), &issuer));
        large.push(' ');
        large.push_str(&issuer);
    }
    let bulk_subject = sha256(b"large copy subject");
    let bulk_id = sha256(b"large copy");
    let alerts = watcher
        .match_copy(&clock, bulk_id, &large)
        .unwrap()
        .into_iter()
        .map(|alert| IndexedAlert {
            subject: bulk_subject,
            alert,
        })
        .collect::<Vec<_>>();
    assert_eq!(alerts.len(), 65);
    // The raw recorder remains bounded even for an authenticated collector.
    assert!(matches!(
        writer.record(&sender, &clock, &alerts).await,
        Err(WatchError::Evidence)
    ));

    assert!(matches!(
        Intake::new(
            &id("other-room"),
            route(),
            other_writer,
            WatchList::new(now, TTL)
        ),
        Err(WatchError::Denied)
    ));
    let intake = Intake::new(&id("room"), route(), writer, watcher).unwrap();
    let mut matrix = DomainMatrix::new();
    matrix.register_domain(domain.clone());
    assert!(matrix.allow(DataClass::Internal, &domain.id));
    let restricted = matrix.clone();
    assert!(matrix.allow(DataClass::Mnpi, &domain.id));
    let text = "Case about cedar-account.";
    let grant = CopyGrant {
        tenant: tenant(),
        sender: id("collector"),
        receiver: id("room"),
        domain: domain.clone(),
        classes: BTreeSet::from([DataClass::Internal, DataClass::Mnpi]),
        copy_id: sha256(b"later copy"),
        subject,
        content: sha256(text.as_bytes()),
        issued_at: now,
        expires_at: now.plus(Duration::from_secs(20)),
    };
    let sign = |g: &CopyGrant, key: &SigningKey| {
        canonical_bytes_of(&dsse::sign(COPY_TYPE, &canonical_bytes_of(g).unwrap(), &[key]).unwrap())
            .unwrap()
    };
    let valid = sign(&grant, &authority);
    let mut other = grant.clone();
    other.tenant = Namespace::parse("another").unwrap();
    let mut missing = grant.clone();
    missing.classes.clear();
    let mut changed = grant.clone();
    changed.domain.jurisdiction = "other".into();
    let mut wrong_receiver = grant.clone();
    wrong_receiver.receiver = id("other-room");
    let mut future = grant.clone();
    future.issued_at = now.plus(Duration::from_secs(1));
    let mut long = grant.clone();
    long.expires_at = now.plus(Duration::from_secs(301));
    let wrong_purpose = canonical_bytes_of(
        &dsse::sign(
            SEARCH_TYPE,
            &canonical_bytes_of(&grant).unwrap(),
            &[&authority],
        )
        .unwrap(),
    )
    .unwrap();
    let mut changed_policy = matrix.clone();
    changed_policy.register_domain(ProcessingDomain {
        jurisdiction: "other".into(),
        ..domain.clone()
    });
    for class in &grant.classes {
        assert!(changed_policy.allow(class.clone(), &domain.id));
    }
    let mut delivery = Delivery::new(&receiver);
    // Keep the grant current while only the authenticated destination expires.
    let expires = receiver.not_after();
    let across_expiry = CopyGrant {
        issued_at: expires.minus(Duration::from_secs(1)),
        expires_at: expires.plus(Duration::from_secs(1)),
        ..grant.clone()
    };
    let proof = sign(&across_expiry, &authority);
    let near_expiry = ManualClock::new(across_expiry.issued_at);
    route()
        .forward(
            &mut delivery,
            &near_expiry,
            (&matrix, &grant.classes),
            &proof,
            text,
        )
        .unwrap();
    assert!(delivery.message.take().is_some());
    near_expiry.set(expires.plus(Duration::from_millis(1)));
    assert!(matches!(
        route().forward(
            &mut delivery,
            &near_expiry,
            (&matrix, &grant.classes),
            &proof,
            text
        ),
        Err(WatchError::Denied)
    ));
    assert!(delivery.message.is_none());
    for (policy, signed, content) in [
        (&restricted, valid.clone(), text),
        (&changed_policy, valid.clone(), text),
        (&matrix, sign(&wrong_receiver, &authority), text),
        (&matrix, sign(&future, &authority), text),
        (&matrix, sign(&long, &authority), text),
        (&matrix, wrong_purpose, text),
        (&matrix, sign(&other, &authority), text),
        (&matrix, sign(&missing, &authority), text),
        (&matrix, sign(&changed, &authority), text),
        (&matrix, sign(&grant, &foreign), text),
        (&matrix, valid.clone(), "Altered cedar-account."),
    ] {
        assert!(matches!(
            route().forward(
                &mut delivery,
                &clock,
                (policy, &grant.classes),
                &signed,
                content
            ),
            Err(WatchError::Denied)
        ));
        assert!(matches!(
            intake
                .consume(&sender, &clock, policy, &signed, content)
                .await,
            Err(WatchError::Denied)
        ));
    }
    assert!(delivery.message.is_none());
    assert!(
        route()
            .forward(
                &mut Delivery::new(&sender),
                &clock,
                (&matrix, &grant.classes),
                &valid,
                text
            )
            .is_err()
    );
    let extra = BTreeSet::from([DataClass::Secret]);
    assert!(
        route()
            .forward(&mut delivery, &clock, (&matrix, &extra), &valid, text)
            .is_err()
    );
    assert!(
        intake
            .consume(&receiver, &clock, &matrix, &valid, text)
            .await
            .is_err()
    );
    let count = || {
        database
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.event")
            .trim()
            .to_owned()
    };
    assert_eq!(count(), "1");
    route()
        .forward(
            &mut delivery,
            &clock,
            (&matrix, &grant.classes),
            &valid,
            text,
        )
        .unwrap();
    let (proof, copy) = delivery.message.take().unwrap();
    // A policy change after delivery still prevents a match from being stored.
    assert!(
        intake
            .consume(&sender, &clock, &restricted, &proof, &copy)
            .await
            .is_err()
    );
    assert_eq!(count(), "1");
    // The fifth clock sample is after the insert, immediately before commit.
    #[derive(Debug)]
    struct Expires {
        samples: std::sync::atomic::AtomicUsize,
        valid: UnixMillis,
        expired: UnixMillis,
    }
    impl Clock for Expires {
        fn now(&self) -> UnixMillis {
            if self
                .samples
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                < 4
            {
                self.valid
            } else {
                self.expired
            }
        }
    }
    let expiring = Expires {
        samples: 0.into(),
        valid: now,
        expired: grant.expires_at,
    };
    assert!(matches!(
        intake
            .consume(&sender, &expiring, &matrix, &proof, &copy)
            .await,
        Err(WatchError::Denied)
    ));
    assert_eq!(count(), "1");
    // A transient clock rollback between authorization and storage must
    // not move the copy into a retention period before the grant began.
    #[derive(Debug)]
    struct Rollback(std::sync::atomic::AtomicUsize, UnixMillis);
    impl Clock for Rollback {
        fn now(&self) -> UnixMillis {
            if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 2 {
                self.1.minus(Duration::from_secs(2))
            } else {
                self.1
            }
        }
    }
    let rollback = Rollback(0.into(), now);
    let result = intake
        .consume(&sender, &rollback, &matrix, &proof, &copy)
        .await;
    assert_eq!(
        count(),
        "1",
        "committed a record with a pre-grant timestamp"
    );
    assert!(matches!(result, Err(WatchError::Denied)));
    let (first, retry) = tokio::join!(
        intake.consume(&sender, &clock, &matrix, &proof, &copy),
        intake.consume(&sender, &clock, &matrix, &proof, &copy)
    );
    first.unwrap();
    retry.unwrap();
    assert_eq!(count(), "2");
    let mut clean = grant.clone();
    clean.content = sha256(b"routine meeting");
    clean.copy_id = sha256(b"no-match");
    intake
        .consume(
            &sender,
            &clock,
            &matrix,
            &sign(&clean, &authority),
            "routine meeting",
        )
        .await
        .unwrap();
    assert_eq!(count(), "2");
    let empty = BTreeSet::new();
    assert!(matches!(
        route().forward(&mut delivery, &clock, (&matrix, &empty), &valid, text),
        Err(WatchError::Denied)
    ));
    let bulk = CopyGrant {
        classes: BTreeSet::from([DataClass::Public]),
        copy_id: bulk_id,
        subject: bulk_subject,
        content: sha256(large.as_bytes()),
        ..grant.clone()
    };
    let signed = sign(&bulk, &authority);
    assert!(matches!(
        route().forward(&mut delivery, &clock, (&matrix, &empty), &signed, &large),
        Err(WatchError::Denied)
    ));
    assert!(delivery.message.is_none());
    assert!(matrix.allow(DataClass::Public, &domain.id));
    route()
        .forward(&mut delivery, &clock, (&matrix, &empty), &signed, &large)
        .unwrap();
    let (proof, bulk_text) = delivery.message.take().unwrap();
    // Expiry after writing the second chunk rolls back both chunks.
    period_calls.store(0, Ordering::Relaxed);
    let expires = Expires {
        samples: 0.into(),
        valid: now,
        expired: bulk.expires_at,
    };
    assert!(matches!(
        intake
            .consume(&sender, &expires, &matrix, &proof, &bulk_text)
            .await,
        Err(WatchError::Denied)
    ));
    assert_eq!(count(), "2");
    assert_eq!(period_calls.swap(0, Ordering::Relaxed), 1);
    let (delivery, retry) = tokio::join!(
        intake.consume(&sender, &clock, &matrix, &proof, &bulk_text),
        intake.consume(&sender, &clock, &matrix, &proof, &bulk_text)
    );
    delivery.unwrap();
    retry.unwrap();
    // All 65 matches share a period. Each delivery, including retries, must
    // resolve it exactly once across both SQL writes.
    assert_eq!(period_calls.load(Ordering::Relaxed), 2);
    assert_eq!(count(), "67");
    clock.set(grant.expires_at);
    assert!(matches!(
        intake.consume(&sender, &clock, &matrix, &valid, text).await,
        Err(WatchError::Denied)
    ));
}

// The operator account exists only inside these disposable fixtures. Transfer
// a logical backup between clusters, never any of the custody material.
fn postgres_tool(program: &str, database: &Database) -> Command {
    let mut command = Command::new(program);
    command
        .env("PGPASSFILE", database.root.path().join("pgpass"))
        .env("PGSSLROOTCERT", database.root.path().join("server-ca.pem"))
        .env("PGSSLMODE", "verify-ca")
        .args([
            "-w",
            "-h",
            "127.0.0.1",
            "-p",
            &database.address.port().to_string(),
            "-U",
            "postgres",
            "-d",
            DATABASE,
        ]);
    command
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl, psql, pg_dump and pg_restore on PATH"]
async fn watch_store_requires_two_people_audits_reads_and_fences_expiry() {
    Box::pin(review::exercise()).await;
    let now = SystemClock.now();
    let ca = DevCa::generate(&domain()).unwrap();
    let postgres = ca.issue_workload(&id("postgres"), None, TTL, now).unwrap();
    let database = Database::start(&postgres, &ca, &ca);
    database.sql(DATABASE, POSTGRES_SCHEMA);
    database.sql(
        DATABASE,
        "GRANT USAGE ON SCHEMA tatarus_watch TO tatarus_writer;
        GRANT INSERT ON tatarus_watch.event TO tatarus_writer;",
    );
    let db_peer = m_tls(&ca, &id("watch-database"), now);
    let collector_id = id("collector");
    let analyst_id = id("analyst");
    let collector = authenticate(&ca, &collector_id, now).await;
    let analyst = authenticate(&ca, &analyst_id, now).await;

    let first = KeyId::parse("period-one").unwrap();
    let second = KeyId::parse("period-two").unwrap();
    let periods = vec![
        Period {
            id: ScopeName::parse("one").unwrap(),
            key: first.clone(),
            starts_at: now.minus(Duration::from_secs(60)),
            ends_at: now.plus(Duration::from_secs(1)),
            destroy_at: now.plus(Duration::from_secs(50)),
        },
        Period {
            id: ScopeName::parse("two").unwrap(),
            key: second.clone(),
            starts_at: now.plus(Duration::from_secs(1)),
            ends_at: now.plus(Duration::from_secs(80)),
            destroy_at: now.plus(Duration::from_secs(120)),
        },
    ];
    let schedule = || Schedule::new(tenant(), jurisdiction(), periods.clone()).unwrap();
    let material = |enc, mac| {
        Arc::new(PeriodKeys {
            sealing: SealingKey::new(&Secret::new(&[enc; 32])).unwrap(),
            index: HmacKey::from_secret(&Secret::new(&[mac; 32])),
        })
    };
    let keys = TestKeys {
        period_calls: Arc::default(),
        periods: Arc::new(Mutex::new(BTreeMap::from([
            (first.clone(), material(1, 2)),
            (second, material(3, 4)),
        ]))),
        audit: Arc::new(SealingKey::new(&Secret::new(&[5; 32])).unwrap()),
    };
    let writer = Recorder::attach(
        connection(db_peer.clone(), &database).await,
        DATABASE,
        schedule(),
        collector_id,
        keys.clone(),
    )
    .await
    .unwrap();

    let clock = ManualClock::new(now);
    let mut watcher = WatchList::new(now, TTL);
    let rule = sha256(b"opaque watch entry");
    assert!(watcher.add(rule, "cedar-account"));
    let oversized = "x".repeat(MAX_NORMALIZE_BYTES + 1);
    assert!(!watcher.add(rule, &oversized));
    assert!(matches!(
        watcher.match_copy(&clock, sha256(b"oversized"), &oversized),
        Err(SurveillanceError::CopyTooLarge)
    ));
    let subject = sha256(b"fixture subject one");
    let unrelated = sha256(b"fixture subject two");
    let events = |copy, subject| {
        watcher
            .match_copy(&clock, sha256(copy), "Case about cedar-account.")
            .unwrap()
            .into_iter()
            .map(|alert| IndexedAlert { subject, alert })
            .collect::<Vec<_>>()
    };
    // The certified connection was established at a valid time. If the
    // recorder clock goes back before notBefore, the peer is not valid.
    let newer = authenticate(&ca, &id("collector"), now.plus(Duration::from_secs(30))).await;
    clock.set(newer.not_before().minus(Duration::from_millis(1)));
    let premature = events(b"premature copy", subject);
    let result = writer.record(&newer, &clock, &premature).await;
    assert_eq!(
        database
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.event")
            .trim(),
        "0"
    );
    assert!(matches!(result, Err(WatchError::Denied)));
    clock.set(now);
    let early = events(b"early copy", subject);
    assert!(matches!(
        writer.record(&analyst, &clock, &early).await,
        Err(WatchError::Denied)
    ));
    writer.record(&collector, &clock, &early).await.unwrap();
    clock.set(now.plus(Duration::from_secs(2)));
    writer.record(&collector, &clock, &early).await.unwrap();
    let route_writer = async || {
        Recorder::attach(
            connection(db_peer.clone(), &database).await,
            DATABASE,
            schedule(),
            id("collector"),
            keys.clone(),
        )
        .await
        .unwrap()
    };
    let mut matching = WatchList::new(now, TTL);
    assert!(matching.add(rule, "cedar-account"));
    exercise_copy_route(
        &ca,
        &database,
        [route_writer().await, route_writer().await],
        &keys.period_calls,
        matching,
        clock.now(),
        subject,
    )
    .await;
    writer
        .record(&collector, &clock, &events(b"later copy", subject))
        .await
        .unwrap();
    writer
        .record(&collector, &clock, &events(b"other copy", unrelated))
        .await
        .unwrap();
    drop(writer);
    assert_eq!(
        database
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.event")
            .trim(),
        "68"
    );
    assert!(
        !database
            .sql(
                DATABASE,
                "SELECT encode(sealed,'escape') FROM tatarus_watch.event"
            )
            .contains(subject.to_hex().as_str())
    );

    // Reconnect the disposable fixture with the search-only privileges.
    database.sql(
        DATABASE,
        "REVOKE INSERT ON tatarus_watch.event FROM tatarus_writer;
        GRANT SELECT ON tatarus_watch.event TO tatarus_writer;
        GRANT INSERT ON tatarus_watch.access_ledger TO tatarus_writer;",
    );
    let a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let a_second = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let enrollment = |person, signer: &SigningKey| Approver {
        person: PersonId::parse(person).unwrap(),
        key: signer.public_key(),
    };
    let roster = || {
        vec![
            enrollment("person:alice", &a),
            enrollment("person:alice", &a_second),
            enrollment("person:bob", &b),
        ]
    };
    let reader = Reader::attach(
        connection(db_peer.clone(), &database).await,
        DATABASE,
        schedule(),
        roster(),
        keys.clone(),
    )
    .await
    .unwrap();
    let one_person = approve(&analyst_id, subject, 1, now, &[&a, &a_second]);
    assert!(matches!(
        reader.search(&analyst, &clock, &one_person).await,
        Err(WatchError::Denied)
    ));
    let proof = approve(&analyst_id, subject, 2, now, &[&a, &b]);
    assert!(matches!(
        reader.search(&collector, &clock, &proof).await,
        Err(WatchError::Denied)
    ));
    assert_eq!(
        database
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.access_ledger")
            .trim(),
        "0"
    );
    let results = reader.search(&analyst, &clock, &proof).await.unwrap();
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|event| event.subject == subject));
    assert!(matches!(
        reader.search(&analyst, &clock, &proof).await,
        Err(WatchError::Denied)
    ));
    assert_eq!(
        database
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.access_ledger")
            .trim(),
        "1"
    );

    let archive = database.root.path().join("watch.dump");
    fixture::run(
        postgres_tool("pg_dump", &database)
            .args(["--schema=tatarus_watch", "--format=custom", "--file"])
            .arg(&archive),
    );
    let used = proof;
    clock.set(now.plus(Duration::from_secs(51)));
    let plan = schedule();
    assert_eq!(
        plan.due_for_destruction(clock.now())
            .next()
            .map(|period| &period.key),
        Some(&first)
    );
    let operator = id("retirement");
    let peer = authenticate(&ca, &operator, now).await;
    let retire = Worker::new(schedule(), operator.clone(), roster(), keys.clone()).unwrap();
    let grant = Grant {
        operation: OperationId::from_random([41; 16]),
        operator,
        tenant: tenant(),
        jurisdiction: jurisdiction(),
        period: periods.first().unwrap().clone(),
        issued_at: clock.now(),
        expires_at: clock.now().plus(Duration::from_secs(60)),
    };
    let authorize = |scope: &Grant, people: &[&dyn Signer]| {
        let bytes = canonical_bytes_of(scope).unwrap();
        canonical_bytes_of(&dsse::sign(RETIRE_TYPE, &bytes, people).unwrap()).unwrap()
    };
    let both = authorize(&grant, &[&a, &b]);
    let single = authorize(&grant, &[&a, &a_second]);
    let mut other = grant.clone();
    other.jurisdiction = Namespace::parse("de").unwrap();
    let mut wrong = grant.clone();
    wrong.period.key = KeyId::parse("period-two").unwrap();
    for refused in [
        single,
        authorize(&other, &[&a, &b]),
        authorize(&wrong, &[&a, &b]),
        used.clone(),
    ] {
        assert!(matches!(
            retire.retire(&peer, &clock, &refused).await,
            Err(WatchError::Denied)
        ));
    }
    assert!(matches!(
        retire.retire(&analyst, &clock, &both).await,
        Err(WatchError::Denied)
    ));
    assert_eq!(keys.periods.lock().unwrap().len(), 2);
    let receipt = retire.retire(&peer, &clock, &both).await.unwrap();
    assert!(receipt == retire.retire(&peer, &clock, &both).await.unwrap());
    assert!(!keys.periods.lock().unwrap().contains_key(&first));
    assert_eq!(keys.periods.lock().unwrap().len(), 1);
    let proof = approve(&analyst_id, subject, 3, now, &[&a, &b]);
    let results = reader.search(&analyst, &clock, &proof).await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(
        results.first().unwrap().alert.copy_id,
        sha256(b"later copy")
    );
    assert_eq!(
        database
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.event")
            .trim(),
        "68"
    );
    assert_eq!(
        database
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.access_ledger")
            .trim(),
        "2"
    );

    // Restore the pre-expiry ciphertext and the committed search audit to
    // a new cluster. Only the independent, current key source is available.
    let restored = Database::start(&postgres, &ca, &ca);
    fixture::run(
        postgres_tool("pg_restore", &restored)
            .args(["--exit-on-error", "--single-transaction"])
            .arg(&archive),
    );
    assert_eq!(
        restored
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.event")
            .trim(),
        "68"
    );
    let recovered = Reader::attach(
        connection(db_peer, &restored).await,
        DATABASE,
        schedule(),
        roster(),
        keys,
    )
    .await
    .unwrap();
    assert!(matches!(
        recovered.search(&analyst, &clock, &used).await,
        Err(WatchError::Denied)
    ));
    let new_grant = approve(&analyst_id, subject, 4, now, &[&a, &b]);
    // Even a stale clock cannot reopen a period missing its custody key.
    let stale = ManualClock::new(now.plus(Duration::from_secs(2)));
    assert!(matches!(
        recovered.search(&analyst, &stale, &new_grant).await,
        Err(WatchError::Unavailable)
    ));
    assert_eq!(
        restored
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.access_ledger")
            .trim(),
        "1"
    );
    let visible = recovered
        .search(&analyst, &clock, &new_grant)
        .await
        .unwrap();
    assert_eq!(visible.len(), 1);
    assert_eq!(
        visible.first().unwrap().alert.copy_id,
        sha256(b"later copy")
    );
    assert_eq!(
        restored
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.access_ledger")
            .trim(),
        "2"
    );
    let bulk_subject = sha256(b"large copy subject");
    let proof = approve(&analyst_id, bulk_subject, 5, now, &[&a, &b]);
    let bulk = recovered.search(&analyst, &clock, &proof).await.unwrap();
    assert_eq!(bulk.len(), 65);
    assert!(
        bulk.iter()
            .all(|event| event.subject == bulk_subject
                && event.alert.copy_id == sha256(b"large copy"))
    );
    let entries: BTreeSet<_> = bulk.iter().map(|event| event.alert.entry_id).collect();
    assert_eq!(entries.len(), 65);
    assert!(entries.contains(&rule));
}

// Uses the local mTLS peer and in-memory custody. No database is required.
#[tokio::test]
async fn retirement_respects_both_time_boundaries_and_returns_the_original_receipt() {
    let now = SystemClock.now();
    let clock = ManualClock::new(now);
    let ca = DevCa::generate(&domain()).unwrap();
    let operator = id("retirement");
    let peer = authenticate(&ca, &operator, now).await;
    let period = Period {
        id: ScopeName::parse("one").unwrap(),
        key: KeyId::parse("period-one").unwrap(),
        starts_at: now.minus(Duration::from_secs(60)),
        ends_at: now,
        destroy_at: now.plus(Duration::from_secs(10)),
    };
    let schedule = Schedule::new(tenant(), jurisdiction(), vec![period.clone()]).unwrap();
    let material = Arc::new(PeriodKeys {
        sealing: SealingKey::new(&Secret::new(&[1; 32])).unwrap(),
        index: HmacKey::from_secret(&Secret::new(&[2; 32])),
    });
    let periods = BTreeMap::from([(period.key.clone(), material)]);
    let keys = TestKeys {
        period_calls: Arc::default(),
        periods: Arc::new(Mutex::new(periods)),
        audit: Arc::new(SealingKey::new(&Secret::new(&[5; 32])).unwrap()),
    };
    let a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let roster = vec![
        Approver {
            person: PersonId::parse("person:alice").unwrap(),
            key: a.public_key(),
        },
        Approver {
            person: PersonId::parse("person:bob").unwrap(),
            key: b.public_key(),
        },
    ];
    let worker = Worker::new(schedule, operator.clone(), roster, keys.clone()).unwrap();
    let grant = Grant {
        operation: OperationId::from_random([42; 16]),
        operator,
        tenant: tenant(),
        jurisdiction: jurisdiction(),
        issued_at: period.destroy_at,
        expires_at: period.destroy_at.plus(Duration::from_secs(60)),
        period,
    };
    let payload = canonical_bytes_of(&grant).unwrap();
    let envelope = dsse::sign(RETIRE_TYPE, &payload, &[&a, &b]).unwrap();
    let signed = canonical_bytes_of(&envelope).unwrap();

    clock.set(grant.issued_at.minus(Duration::from_millis(1)));
    assert!(matches!(
        worker.retire(&peer, &clock, &signed).await,
        Err(WatchError::Denied)
    ));
    assert_eq!(keys.periods.lock().unwrap().len(), 1);
    assert_eq!(keys.period_calls.load(Ordering::Relaxed), 0);

    clock.set(grant.issued_at);
    let receipt = worker.retire(&peer, &clock, &signed).await.unwrap();
    assert_eq!(receipt.request, sha256(&signed));
    assert!(keys.periods.lock().unwrap().is_empty());
    assert!(receipt == worker.retire(&peer, &clock, &signed).await.unwrap());
    assert_eq!(keys.period_calls.load(Ordering::Relaxed), 2);

    clock.set(grant.expires_at);
    assert!(matches!(
        worker.retire(&peer, &clock, &signed).await,
        Err(WatchError::Denied)
    ));
    assert_eq!(keys.period_calls.load(Ordering::Relaxed), 2);
}
