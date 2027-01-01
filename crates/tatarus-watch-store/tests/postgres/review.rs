//! Run in the same mandatory PostgreSQL acceptance lane as the restore test.
use super::*;
use tatarus_inspection::{
    DataClass, DomainMatrix, IsolationTier, ProcessingDomain, ProviderClass, RetentionPolicy,
};
use tatarus_watch_store::intake::{COPY_TYPE, CopyGrant, CopyRoute, Intake};
use tatarus_watch_store::review::{AccessReview, MIGRATION, REVIEW_TYPE, ReviewPins};

// Drive an independent session at the matching timestamp, after the short
// precheck but before the recording transaction. NOWAIT catches a review lock
// held across the scan without relying on CPU speed or scheduler timing.
struct AtMatch<'a> {
    database: &'a Database,
    sql: &'static str,
    calls: AtomicUsize,
}

impl std::fmt::Debug for AtMatch<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AtMatch")
    }
}

impl Clock for AtMatch<'_> {
    fn now(&self) -> UnixMillis {
        if self.calls.fetch_add(1, Ordering::Relaxed) == 2 {
            self.database.sql(DATABASE, self.sql);
        }
        SystemClock.now()
    }
}

// Hold the same row lock that an active collector holds. Wait for PostgreSQL
// to confirm the registrar is blocked before waiting out the signed deadline.
async fn release_after_expiry(
    lock: tokio_postgres::Transaction<'_>,
    registrar_pid: i32,
    expires_at: UnixMillis,
) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let blocked: bool = lock
                .query_one(
                    "SELECT pg_backend_pid() = ANY(pg_blocking_pids($1))",
                    &[&registrar_pid],
                )
                .await
                .unwrap()
                .get(0);
            if blocked {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    lock.query_one(
        "SELECT pg_sleep_until(to_timestamp($1::bigint / 1000.0))",
        &[&expires_at.as_millis()],
    )
    .await
    .unwrap();
    lock.commit().await.unwrap();
}

pub(super) async fn exercise() {
    let now = SystemClock.now();
    let ca = DevCa::generate(&domain()).unwrap();
    let postgres = ca.issue_workload(&id("postgres"), None, TTL, now).unwrap();
    let database = Database::start(&postgres, &ca, &ca);
    database.sql(DATABASE, POSTGRES_SCHEMA);
    database.sql(
        DATABASE,
        "ALTER ROLE elevated NOSUPERUSER;
         CREATE ROLE tatarus_eraser LOGIN;
         GRANT USAGE ON SCHEMA tatarus_watch TO tatarus_writer, elevated, tatarus_eraser;
         GRANT INSERT ON tatarus_watch.event TO tatarus_writer;
         GRANT SELECT ON tatarus_watch.event TO elevated;
         GRANT INSERT ON tatarus_watch.access_ledger TO elevated;",
    );
    let db_peer = m_tls(&ca, &id("watch-database"), now);
    let collector = authenticate(&ca, &id("collector"), now).await;
    let analyst = authenticate(&ca, &id("analyst"), now).await;
    let period = Period {
        id: ScopeName::parse("one").unwrap(),
        key: KeyId::parse("period-one").unwrap(),
        starts_at: now.minus(Duration::from_secs(60)),
        ends_at: now.plus(Duration::from_secs(80)),
        destroy_at: now.plus(Duration::from_secs(120)),
    };
    let schedule = || Schedule::new(tenant(), jurisdiction(), vec![period.clone()]).unwrap();
    let keys = TestKeys {
        period_calls: Arc::default(),
        periods: Arc::new(Mutex::new(BTreeMap::from([(
            period.key.clone(),
            Arc::new(PeriodKeys {
                sealing: SealingKey::new(&Secret::new(&[1; 32])).unwrap(),
                index: HmacKey::from_secret(&Secret::new(&[2; 32])),
            }),
        )]))),
        audit: Arc::new(SealingKey::new(&Secret::new(&[5; 32])).unwrap()),
    };
    let legacy = Recorder::attach(
        connection(db_peer.clone(), &database).await,
        DATABASE,
        schedule(),
        id("collector"),
        keys.clone(),
    )
    .await
    .unwrap();
    database.sql(
        DATABASE,
        "CREATE ROLE watch_owner NOLOGIN;
        GRANT CREATE, USAGE ON SCHEMA tatarus_watch TO watch_owner;
        ALTER TABLE tatarus_watch.event OWNER TO watch_owner;
        ALTER TABLE tatarus_watch.access_ledger OWNER TO watch_owner;",
    );
    database.sql(DATABASE, &format!("SET ROLE watch_owner; {MIGRATION}"));
    database.sql(DATABASE, include_str!("exact-logins.sql"));
    database.sql(DATABASE, "GRANT EXECUTE ON FUNCTION tatarus_watch.publish_review(text,text,bigint,bytea,text,text,bigint,bigint) TO tatarus_eraser;
        GRANT EXECUTE ON FUNCTION tatarus_watch.review_allows(text,text,boolean,bytea) TO tatarus_writer, elevated;");
    let registrar = connection_as(db_peer.clone(), &database, "tatarus_eraser").await;
    let mut direct = connection(db_peer.clone(), &database).await;
    let a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let enrollment = |person, signer: &SigningKey| Approver {
        person: PersonId::parse(person).unwrap(),
        key: signer.public_key(),
    };
    let mut pins = ReviewPins {
        deployment: ScopeName::parse("primary").unwrap(),
        owner: PersonId::parse("person:owner").unwrap(),
        minimum_generation: 1,
        compliance: enrollment("person:alice", &a),
        audit: enrollment("person:bob", &b),
    };
    let receiver = authenticate(&ca, &id("room"), now).await;
    let authority = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let domain = ProcessingDomain {
        id: "private-room".into(),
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
    let roster = || vec![enrollment("person:alice", &a), enrollment("person:bob", &b)];
    let mut review = AccessReview {
        deployment: pins.deployment.clone(),
        owner: pins.owner.clone(),
        tenant: tenant(),
        jurisdiction: jurisdiction(),
        generation: 1,
        collector: WRITER.into(),
        reader: "elevated".into(),
        obligation: sha256(b"legal"),
        notice: sha256(b"notice"),
        assessment: sha256(b"assessment"),
        schedule: schedule().commitment().unwrap(),
        copy_route: route().commitment().unwrap(),
        search_roster: tatarus_watch_store::review::roster_commitment(&roster()).unwrap(),
        documented_at: now.minus(Duration::from_secs(5)),
        reviewed_at: now,
        expires_at: now.plus(Duration::from_secs(100)),
    };
    let sign = |plan: &AccessReview, signers: &[&dyn Signer]| {
        canonical_bytes_of(
            &dsse::sign(REVIEW_TYPE, &canonical_bytes_of(plan).unwrap(), signers).unwrap(),
        )
        .unwrap()
    };
    let original = sign(&review, &[&a, &b]);
    let bind = |pins: &ReviewPins, bytes: &[u8]| schedule().with_review(pins, bytes, &SystemClock);
    assert!(matches!(
        bind(&pins, &sign(&review, &[&a])),
        Err(WatchError::Denied)
    ));
    pins.audit.person = pins.compliance.person.clone();
    assert!(matches!(bind(&pins, &original), Err(WatchError::Denied)));
    pins.audit.person = PersonId::parse("person:bob").unwrap();
    pins.minimum_generation = 2;
    assert!(matches!(bind(&pins, &original), Err(WatchError::Denied)));
    pins.minimum_generation = 1;
    for invalid in [
        AccessReview {
            tenant: Namespace::parse("other").unwrap(),
            ..review.clone()
        },
        AccessReview {
            notice: tatarus_core::Sha256Digest::from_bytes([0; 32]),
            ..review.clone()
        },
        AccessReview {
            schedule: sha256(b"another plan"),
            ..review.clone()
        },
        AccessReview {
            documented_at: now,
            ..review.clone()
        },
    ] {
        assert!(matches!(
            bind(&pins, &sign(&invalid, &[&a, &b])),
            Err(WatchError::Denied)
        ));
    }
    let verified = || bind(&pins, &original).unwrap();
    assert!(
        Recorder::attach(
            connection(db_peer.clone(), &database).await,
            DATABASE,
            verified(),
            id("collector"),
            keys.clone()
        )
        .await
        .is_err()
    );
    assert!(verified().publish_review(&direct).await.is_err());
    for _ in 0..2 {
        verified().publish_review(&registrar).await.unwrap();
    }
    // A collector's refused reader check must not hold the review row
    // hostage. The same review can be republished before this transaction ends.
    let refused = direct.transaction().await.unwrap();
    let allowed: bool = refused
        .query_one(
            "SELECT tatarus_watch.review_allows('finance','gb',false,$1)",
            &[&sha256(&original).as_bytes().as_slice()],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!allowed);
    verified().publish_review(&registrar).await.unwrap();
    refused.rollback().await.unwrap();
    let lock = direct.transaction().await.unwrap();
    let allowed: bool = lock
        .query_one(
            "SELECT tatarus_watch.review_allows('finance','gb',true,$1)",
            &[&sha256(&original).as_bytes().as_slice()],
        )
        .await
        .unwrap()
        .get(0);
    assert!(allowed);
    let pid = registrar
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let replacement = AccessReview {
        generation: 2,
        expires_at: SystemClock.now().plus(Duration::from_millis(500)),
        ..review.clone()
    };
    let candidate = bind(&pins, &sign(&replacement, &[&a, &b])).unwrap();
    let (result, ()) = tokio::join!(
        candidate.publish_review(&registrar),
        release_after_expiry(lock, pid, replacement.expires_at),
    );
    assert!(
        result.is_err(),
        "published a review that expired while waiting"
    );
    assert_eq!(
        database
            .sql(
                DATABASE,
                "SELECT generation, (SELECT count(*) FROM tatarus_watch.review_history)
                 FROM tatarus_watch.current_review",
            )
            .trim(),
        "1|1"
    );
    let mut watcher = WatchList::new(now, TTL);
    assert!(watcher.add(sha256(b"rule"), "cedar-account"));
    let subject = sha256(b"subject");
    let events = |copy| {
        watcher
            .match_copy(&SystemClock, sha256(copy), "Subject cedar-account")
            .unwrap()
            .into_iter()
            .map(|alert| IndexedAlert { subject, alert })
            .collect::<Vec<_>>()
    };
    let first = events(b"first");
    assert!(matches!(
        legacy.record(&collector, &SystemClock, &first).await,
        Err(WatchError::Denied)
    ));
    assert!(
        Recorder::attach(
            connection(db_peer.clone(), &database).await,
            DATABASE,
            schedule(),
            id("collector"),
            keys.clone()
        )
        .await
        .is_err()
    );
    let writer = Recorder::attach(
        connection(db_peer.clone(), &database).await,
        DATABASE,
        verified(),
        id("collector"),
        keys.clone(),
    )
    .await
    .unwrap();
    // A collector with a current review must still present a copy authorization.
    assert!(matches!(
        writer.record(&collector, &SystemClock, &first).await,
        Err(WatchError::Denied)
    ));
    let alternate = Recorder::attach(
        connection(db_peer.clone(), &database).await,
        DATABASE,
        verified(),
        id("collector"),
        keys.clone(),
    )
    .await
    .unwrap();
    let wrong = CopyRoute {
        authority: a.public_key(),
        ..route()
    };
    assert!(matches!(
        Intake::new(&id("room"), wrong, alternate, WatchList::new(now, TTL)),
        Err(WatchError::Denied)
    ));
    // A large list and copy with exactly one match.
    for i in 0_u32..128 {
        assert!(watcher.add(sha256(&i.to_be_bytes()), &format!("other-account-{i}")));
    }
    let intake = Intake::new(&id("room"), route(), writer, watcher).unwrap();
    let mut matrix = DomainMatrix::new();
    matrix.register_domain(domain.clone());
    assert!(matrix.allow(DataClass::Mnpi, &domain.id));
    let text = &format!("{}Subject cedar-account", "market ".repeat(16_384));
    let copy = |name: &[u8]| {
        let copy_grant = CopyGrant {
            tenant: tenant(),
            sender: id("collector"),
            receiver: id("room"),
            domain: domain.clone(),
            classes: BTreeSet::from([DataClass::Mnpi]),
            copy_id: sha256(name),
            subject,
            content: sha256(text.as_bytes()),
            issued_at: now,
            expires_at: now.plus(Duration::from_secs(60)),
        };
        let signed = canonical_bytes_of(
            &dsse::sign(
                COPY_TYPE,
                &canonical_bytes_of(&copy_grant).unwrap(),
                &[&authority],
            )
            .unwrap(),
        )
        .unwrap();
        let mut delivery = Delivery::new(&receiver);
        route()
            .forward(
                &mut delivery,
                &SystemClock,
                (&matrix, &copy_grant.classes),
                &signed,
                text,
            )
            .unwrap();
        delivery.message.unwrap()
    };
    let (proof, body) = copy(b"first");
    assert!(matches!(
        intake
            .consume(&collector, &SystemClock, &matrix, &proof, "altered")
            .await,
        Err(WatchError::Denied)
    ));
    assert_eq!(
        database
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.event")
            .trim(),
        "0"
    );
    // Simulate a scan exceeding the two-second database budget. Another
    // session can take the review row exclusively and the hit still commits.
    let slow = AtMatch {
        database: &database,
        sql: "SELECT generation FROM tatarus_watch.current_review FOR UPDATE NOWAIT;
              SELECT pg_sleep(2.1)",
        calls: 0.into(),
    };
    intake
        .consume(&collector, &slow, &matrix, &proof, &body)
        .await
        .unwrap();
    assert_eq!(slow.calls.load(Ordering::Relaxed), 5);
    let mut changed = roster();
    changed.first_mut().unwrap().person = PersonId::parse("person:other").unwrap();
    assert!(matches!(
        Reader::attach(
            connection_as(db_peer.clone(), &database, "elevated").await,
            DATABASE,
            verified(),
            changed,
            keys.clone()
        )
        .await,
        Err(WatchError::Denied)
    ));
    let reader = Reader::attach(
        connection_as(db_peer.clone(), &database, "elevated").await,
        DATABASE,
        verified(),
        roster(),
        keys.clone(),
    )
    .await
    .unwrap();
    let grant = |op| approve(&id("analyst"), subject, op, now, &[&a, &b]);
    assert_eq!(
        reader
            .search(&analyst, &SystemClock, &grant(10))
            .await
            .unwrap()
            .len(),
        1
    );
    let insert = "INSERT INTO tatarus_watch.event VALUES ($1,'gb',decode(repeat('00',32),'hex'),'one',decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'))";
    assert_eq!(
        direct
            .execute(insert, &[&"other"])
            .await
            .unwrap_err()
            .code(),
        Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
    );
    // Simulate a pre-migration collector binary using its existing login.
    assert!(direct.execute(insert, &[&"finance"]).await.is_err());
    // A signed plan may specify a longer lifetime, but the database
    // independently cuts it off at the start of the next UTC quarter.
    review.expires_at = now.plus(Duration::from_secs(366 * 86_400));
    review.generation = 2;
    let next = sign(&review, &[&a, &b]);
    bind(&pins, &next)
        .unwrap()
        .publish_review(&registrar)
        .await
        .unwrap();
    assert_eq!(
        database
            .sql(
                DATABASE,
                "SET timezone = 'UTC';
             SELECT expires_at = date_trunc('quarter', reviewed_at) + interval '3 months'
                FROM tatarus_watch.current_review"
            )
            .trim(),
        "t"
    );
    assert!(verified().publish_review(&registrar).await.is_err());
    let (proof, body) = copy(b"second");
    assert!(matches!(
        intake
            .consume(&collector, &SystemClock, &matrix, &proof, &body)
            .await,
        Err(WatchError::Denied)
    ));
    assert!(matches!(
        reader.search(&analyst, &SystemClock, &grant(11)).await,
        Err(WatchError::Denied)
    ));
    let current = Recorder::attach(
        connection(db_peer.clone(), &database).await,
        DATABASE,
        bind(&pins, &next).unwrap(),
        id("collector"),
        keys.clone(),
    )
    .await
    .unwrap();
    let mut live = WatchList::new(now, TTL);
    assert!(live.add(sha256(b"rule"), "cedar-account"));
    let racing = Intake::new(&id("room"), route(), current, live).unwrap();
    let current = Recorder::attach(
        connection(db_peer.clone(), &database).await,
        DATABASE,
        bind(&pins, &next).unwrap(),
        id("collector"),
        keys.clone(),
    )
    .await
    .unwrap();
    // Expiry during the scan must be noticed before custody or insertion.
    let expire = AtMatch {
        database: &database,
        sql: "SELECT generation FROM tatarus_watch.current_review FOR UPDATE NOWAIT;
              UPDATE tatarus_watch.current_review
                 SET reviewed_at = clock_timestamp() - interval '3 days',
                     expires_at = clock_timestamp() - interval '1 day'",
        calls: 0.into(),
    };
    let calls = keys.period_calls.load(Ordering::Relaxed);
    assert!(matches!(
        racing
            .consume(&collector, &expire, &matrix, &proof, &body)
            .await,
        Err(WatchError::Denied)
    ));
    assert_eq!(expire.calls.load(Ordering::Relaxed), 3);
    assert_eq!(keys.period_calls.load(Ordering::Relaxed), calls);
    // A stale list would report Unavailable if consulted. Once the
    // review expires, intake must refuse before matching even a valid copy.
    let stale = WatchList::new(now.minus(TTL), Duration::from_secs(1));
    let current = Intake::new(&id("room"), route(), current, stale).unwrap();
    assert!(matches!(
        current
            .consume(&collector, &SystemClock, &matrix, &proof, &body)
            .await,
        Err(WatchError::Denied)
    ));
    assert!(direct.execute(insert, &[&"finance"]).await.is_err());
    assert!(
        connection_as(db_peer, &database, "elevated")
            .await
            .query("SELECT * FROM tatarus_watch.event", &[])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        database
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.event")
            .trim(),
        "1"
    );
    assert_eq!(
        database
            .sql(DATABASE, "SELECT count(*) FROM tatarus_watch.access_ledger")
            .trim(),
        "1"
    );
    assert_eq!(
        database
            .sql(
                DATABASE,
                "SELECT count(*) FROM tatarus_watch.review_history"
            )
            .trim(),
        "2"
    );
}

// Verify the signed configuration before any connection to PostgreSQL.
#[test]
fn a_review_covers_the_exact_schedule_and_expires_at_its_deadline() {
    use tatarus_watch_store::review::roster_commitment;

    let now = UnixMillis::from_secs(1_000);
    let clock = ManualClock::new(now);
    let first = Period {
        id: ScopeName::parse("one").unwrap(),
        key: KeyId::parse("period-one").unwrap(),
        starts_at: now.minus(Duration::from_secs(60)),
        ends_at: now,
        destroy_at: now.plus(Duration::from_secs(120)),
    };
    let second = Period {
        id: ScopeName::parse("two").unwrap(),
        key: KeyId::parse("period-two").unwrap(),
        starts_at: now,
        ends_at: now.plus(Duration::from_secs(60)),
        destroy_at: now.plus(Duration::from_secs(180)),
    };
    let schedule = |periods| Schedule::new(tenant(), jurisdiction(), periods).unwrap();
    let ordered = schedule(vec![first.clone(), second.clone()]);
    let reversed = || schedule(vec![second.clone(), first.clone()]);
    let commitment = ordered.commitment().unwrap();
    assert_eq!(commitment, reversed().commitment().unwrap());

    let a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut roster = [
        Approver {
            person: PersonId::parse("person:alice").unwrap(),
            key: a.public_key(),
        },
        Approver {
            person: PersonId::parse("person:bob").unwrap(),
            key: b.public_key(),
        },
    ];
    let search_roster = roster_commitment(&roster).unwrap();
    roster.reverse();
    assert_eq!(search_roster, roster_commitment(&roster).unwrap());
    let [audit, compliance] = roster;
    let pins = ReviewPins {
        deployment: ScopeName::parse("primary").unwrap(),
        owner: PersonId::parse("person:owner").unwrap(),
        minimum_generation: 1,
        compliance,
        audit,
    };
    let review = AccessReview {
        deployment: pins.deployment.clone(),
        owner: pins.owner.clone(),
        tenant: tenant(),
        jurisdiction: jurisdiction(),
        generation: 1,
        collector: WRITER.into(),
        reader: "elevated".into(),
        obligation: sha256(b"legal"),
        notice: sha256(b"notice"),
        assessment: sha256(b"assessment"),
        schedule: commitment,
        copy_route: sha256(b"reviewed route"),
        search_roster,
        documented_at: now.minus(Duration::from_secs(5)),
        reviewed_at: now,
        expires_at: now.plus(Duration::from_secs(100)),
    };
    let payload = canonical_bytes_of(&review).unwrap();
    let envelope = dsse::sign(REVIEW_TYPE, &payload, &[&a, &b]).unwrap();
    let signed = canonical_bytes_of(&envelope).unwrap();
    assert!(ordered.with_review(&pins, &signed, &clock).is_ok());

    let mut revised = second.clone();
    revised.destroy_at = revised.destroy_at.plus(Duration::from_secs(1));
    let changed = schedule(vec![first.clone(), revised]);
    assert!(matches!(
        changed.with_review(&pins, &signed, &clock),
        Err(WatchError::Denied)
    ));
    clock.set(review.expires_at.minus(Duration::from_millis(1)));
    assert!(reversed().with_review(&pins, &signed, &clock).is_ok());
    clock.set(review.expires_at);
    assert!(matches!(
        reversed().with_review(&pins, &signed, &clock),
        Err(WatchError::Denied)
    ));
}

#[tokio::test]
async fn copy_delivery_uses_the_original_bytes_and_ends_at_grant_expiry() {
    let now = SystemClock.now();
    let clock = ManualClock::new(now);
    let ca = DevCa::generate(&domain()).unwrap();
    let receiver = authenticate(&ca, &id("room"), now).await;
    let authority = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let domain = ProcessingDomain {
        id: "private-room".into(),
        jurisdiction: "gb".into(),
        isolation_tier: IsolationTier::Confidential,
        provider_class: ProviderClass::SelfHosted,
        retention_policy: RetentionPolicy::ZeroRetention,
    };
    let mut matrix = DomainMatrix::new();
    matrix.register_domain(domain.clone());
    assert!(matrix.allow(DataClass::Internal, &domain.id));
    let route = CopyRoute {
        tenant: tenant(),
        sender: id("collector"),
        receiver: id("room"),
        domain: domain.clone(),
        authority: authority.public_key(),
    };
    let text = "Review note\r\nSecond line.";
    let grant = CopyGrant {
        tenant: tenant(),
        sender: id("collector"),
        receiver: id("room"),
        domain,
        classes: BTreeSet::from([DataClass::Internal]),
        copy_id: sha256(b"copy"),
        subject: sha256(b"subject"),
        content: sha256(text.as_bytes()),
        issued_at: now,
        expires_at: now.plus(Duration::from_secs(20)),
    };
    let payload = canonical_bytes_of(&grant).unwrap();
    let envelope = dsse::sign(COPY_TYPE, &payload, &[&authority]).unwrap();
    let proof = canonical_bytes_of(&envelope).unwrap();
    let policy = (&matrix, &grant.classes);
    let mut out = Delivery::new(&receiver);
    let sent = route.forward(&mut out, &clock, policy, &proof, text);
    assert_eq!(sent, Ok(()));
    let (signed, delivered) = out.message.take().unwrap();
    assert_eq!(delivered, text);
    assert_eq!(signed, proof);

    clock.set(grant.expires_at);
    let expired = route.forward(&mut out, &clock, policy, &proof, text);
    assert_eq!(expired, Err(WatchError::Denied));
    assert!(out.message.is_none());
}
