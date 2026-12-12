//! Recorded input uses the live primary before the converter and after scanning.
use std::collections::BTreeSet;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tatarus_core::{BackendName, Clock, SystemClock, TaintFlags, TaintView, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_inspection::{
    ComplianceList, Conversion, ConversionRequest, ConversionUnavailable, ConversionWorker,
    DataClass, DetectorPin, DomainMatrix, ExtractedMedia, IsolationTier, MediaFormat,
    MediaInspector, ProcessingDomain, ProviderClass, RetentionPolicy,
};
use tatarus_state_store::live_taint::{
    Exposure, Label,
    media::{Recording, RecordingRoute, Refusal, Stage},
};
use zeroize::Zeroizing;

use super::{Authority, WRITER, World, open, sensitive};

const INPUT: &[u8] = b"RIFF\0\0\0\0WAVE";

fn upload() -> Recording {
    Recording {
        format: MediaFormat::Wav,
        bytes: Zeroizing::new(INPUT.to_vec()),
    }
}

struct Policy {
    detector: DetectorPin,
    classes: BTreeSet<DataClass>,
    matrix: DomainMatrix,
    list: ComplianceList,
}

impl Policy {
    fn new() -> Self {
        let mut matrix = DomainMatrix::new();
        matrix.register_domain(ProcessingDomain {
            id: "eu".into(),
            jurisdiction: "GB".into(),
            provider_class: ProviderClass::SelfHosted,
            retention_policy: RetentionPolicy::ZeroRetention,
            isolation_tier: IsolationTier::Confidential,
        });
        assert!(matrix.allow(DataClass::Internal, "eu"));
        let mut list = ComplianceList::new(SystemClock.now(), Duration::from_secs(300));
        list.add_restricted("Project Juniper");
        list.add_ambiguous("Birch");
        Self {
            detector: DetectorPin::new("recordings", "1", "norm", 5000, 8000).unwrap(),
            classes: BTreeSet::from([DataClass::Internal]),
            matrix,
            list,
        }
    }

    fn route(&self) -> RecordingRoute<'_> {
        RecordingRoute {
            compartment: BackendName::parse("deal-a").unwrap(),
            inspector: MediaInspector {
                tenant: "shop",
                policy_digest: sha256(b"bundle"),
                domain: "eu",
                classes: &self.classes,
                matrix: &self.matrix,
                deadline: Duration::from_secs(5),
                detector: &self.detector,
                compliance: Some(&self.list),
            },
        }
    }
}

enum Response {
    Transcript(&'static str),
    WrongBytes,
    Pending,
    TreeAdvanced,
    LoseWriter,
}

struct Worker<'a> {
    world: &'a World,
    domain: &'static str,
    reply: Response,
    calls: AtomicUsize,
    pending: tokio::sync::Notify,
}

impl<'a> Worker<'a> {
    fn new(world: &'a World, reply: Response) -> Self {
        Self {
            world,
            domain: "eu",
            reply,
            calls: AtomicUsize::new(0),
            pending: tokio::sync::Notify::new(),
        }
    }
}

impl ConversionWorker for Worker<'_> {
    fn domain(&self) -> &str {
        self.domain
    }

    async fn convert(
        &self,
        request: ConversionRequest<'_>,
    ) -> Result<Conversion, ConversionUnavailable> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(request.bytes, INPUT);
        assert_eq!(request.source_digest, sha256(INPUT));
        // A different connection sees both the raised source and the
        // registered read before any conversion can happen.
        assert_eq!(self.world.query("SELECT count(*) FROM tatarus_taint.tree JOIN tatarus_taint.lease USING (tenant,txn) WHERE untrusted AND cardinality(labels)>=2"), "1");
        let mut digest = request.source_digest;
        let text = match self.reply {
            Response::Transcript(s) => s,
            Response::WrongBytes => {
                digest = sha256(b"other");
                "maintenance"
            }
            Response::Pending => {
                self.pending.notify_one();
                return std::future::pending().await;
            }
            Response::TreeAdvanced => {
                let peer = self.world.connect(WRITER).await.unwrap();
                let scope = super::Scope {
                    tenant: super::Namespace::parse("shop").unwrap(),
                    tree: super::Txn::from_random([17; 16]),
                    minimum: 1,
                };
                peer.raise(&scope, &super::sensitive()).await.unwrap();
                "maintenance"
            }
            Response::LoseWriter => {
                self.world.db.sql(
                    super::DATABASE,
                    "REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA tatarus_taint FROM tatarus_writer",
                );
                "maintenance"
            }
        };
        Ok(Conversion {
            format: request.format,
            source_digest: digest,
            extracted: ExtractedMedia::Audio {
                transcript: text.into(),
            },
        })
    }
}

// The policy callback waits for another session to commit after it sees
// the finished inspection. Neither case depends on scheduler timing.
async fn recheck_after_release_review(world: &World, db: &mut Authority) {
    let policy = Policy::new();
    for (id, pending) in [(19, false), (20, true)] {
        let mut scope = open(db, id).await;
        let worker = Worker::new(world, Response::Transcript("maintenance"));
        let peer = world.connect(WRITER).await.unwrap();
        let (start, ready) = tokio::sync::oneshot::channel::<super::Scope>();
        let mut start = Some(start);
        let (committed, done) = std::sync::mpsc::channel();
        let writer = tokio::spawn(async move {
            let reviewed = ready.await.unwrap();
            let lease = if pending {
                let lease = peer
                    .begin_read(&reviewed, Duration::from_secs(10), &Exposure::default())
                    .await
                    .unwrap();
                assert_eq!(lease.scope().minimum, 4);
                Some(lease)
            } else {
                // No new labels. The revision alone has changed.
                let state = peer.raise(&reviewed, &Exposure::default()).await.unwrap();
                assert_eq!(state.scope.minimum, 4);
                None
            };
            committed.send(()).unwrap();
            (peer, lease)
        });
        let result = db
            .inspect_recording(&mut scope, policy.route(), upload(), &worker, |review| {
                if review.stage == Stage::Release {
                    assert_eq!(review.scope.minimum, 3);
                    assert!(start.take().unwrap().send(review.scope.clone()).is_ok());
                    done.recv_timeout(Duration::from_secs(2)).unwrap();
                }
                true
            })
            .await;
        assert!(start.is_none());
        let (peer, lease) = writer.await.unwrap();
        assert_eq!(result.err(), Some(Refusal::Unavailable));
        assert_eq!(scope.minimum, 4);
        assert_eq!(worker.calls.load(Ordering::SeqCst), 1);
        if let Some(lease) = lease {
            assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "1");
            peer.finish(lease, &Exposure::default()).await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl and psql on PATH"]
async fn conversion_and_release_each_require_policy_and_durable_taint() {
    let world = World::new();
    let mut db = world.connect(WRITER).await.unwrap();
    let mut scope = open(&db, 10).await;
    let policy = Policy::new();
    let mut worker = Worker::new(&world, Response::Transcript("maintenance"));
    worker.domain = "uk";
    assert!(
        db.inspect_recording(&mut scope, policy.route(), upload(), &worker, |_| true)
            .await
            .is_err()
    );
    worker.domain = "eu";
    let mut wrong = policy.route();
    wrong.inspector.tenant = "other";
    assert!(
        db.inspect_recording(&mut scope, wrong, upload(), &worker, |_| true)
            .await
            .is_err()
    );
    let mut missing = policy.route();
    missing.inspector.compliance = None;
    assert!(
        db.inspect_recording(&mut scope, missing, upload(), &worker, |_| true)
            .await
            .is_err()
    );
    let stale = ComplianceList::new(UnixMillis(1), Duration::from_secs(1));
    let mut stale_route = policy.route();
    stale_route.inspector.compliance = Some(&stale);
    assert!(
        db.inspect_recording(&mut scope, stale_route, upload(), &worker, |_| true)
            .await
            .is_err()
    );
    assert!(
        db.inspect_recording(&mut scope, policy.route(), upload(), &worker, |_| false)
            .await
            .is_err()
    );
    assert_eq!(worker.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        db.sink_view(&scope).await,
        TaintView::Known(TaintFlags::CLEAN)
    );
    assert_eq!(world.query("SELECT revision FROM tatarus_taint.tree"), "1");

    let mut checks = Vec::new();
    let screened = db
        .inspect_recording(&mut scope, policy.route(), upload(), &worker, |review| {
            assert_eq!(review.source_digest, sha256(INPUT));
            assert_eq!(review.policy_digest, sha256(b"bundle"));
            assert!(review.exposure.flags.untrusted_content);
            checks.push(review.stage);
            if review.stage == Stage::Release {
                assert_eq!(world.query("SELECT revision FROM tatarus_taint.tree"), "3");
                assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "0");
            }
            true
        })
        .await
        .unwrap();
    assert!(checks == [Stage::Conversion, Stage::Release]);
    assert_eq!(scope.minimum, 3);
    assert_eq!(screened.recording.bytes.as_slice(), INPUT);
    assert_eq!(screened.transcript.as_str(), "maintenance\n");
    // Revoking authorization while a worker is running burns this read,
    // including its durable source classification.
    assert!(matches!(
        db.inspect_recording(&mut scope, policy.route(), upload(), &worker, |r| r.stage
            == Stage::Conversion)
            .await,
        Err(Refusal::Denied)
    ));
    assert_eq!(scope.minimum, 5);
    drop(db);
    let mut restarted = world.connect(WRITER).await.unwrap();
    let mut other = policy.route();
    other.compartment = BackendName::parse("deal-b").unwrap();
    assert!(
        restarted
            .inspect_recording(&mut scope, other, upload(), &worker, |_| true)
            .await
            .is_err()
    );
    assert_eq!(worker.calls.load(Ordering::SeqCst), 2);
    assert_eq!(world.query("SELECT revision FROM tatarus_taint.tree"), "5");
    // A previous lost lease left both flags, without a sensitive class.
    // Unknown data cannot be treated as Internal just because the new
    // route carries that label.
    restarted
        .raise(
            &scope,
            &Exposure {
                flags: TaintFlags::ALL,
                ..Exposure::default()
            },
        )
        .await
        .unwrap();
    assert!(
        restarted
            .inspect_recording(&mut scope, policy.route(), upload(), &worker, |_| true)
            .await
            .is_err()
    );
    assert_eq!(worker.calls.load(Ordering::SeqCst), 2);
    Box::pin(recheck_after_release_review(&world, &mut restarted)).await;
    Box::pin(upgrade_recording_state(&world, &restarted)).await;
}

// Recreate the previous table shape on this disposable primary, then
// reapply the upgrade after new labelled reads have been committed.
async fn upgrade_recording_state(world: &World, db: &Authority) {
    let source = Exposure {
        flags: TaintFlags::ALL,
        ..sensitive()
    };
    let previous = db.raise(&open(db, 21).await, &source).await.unwrap();
    let sensitive_only = db.raise(&open(db, 23).await, &sensitive()).await.unwrap();
    let row = "SELECT count(*) FROM tatarus_taint.tree WHERE revision=2 AND untrusted AND sensitive AND classification_incomplete";
    world.db.sql(
        super::DATABASE,
        "ALTER TABLE tatarus_taint.tree DROP COLUMN classification_incomplete",
    );
    world.db.sql(super::DATABASE, super::SCHEMA);
    assert_eq!(world.query(row), "1");
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.tree WHERE revision=2 AND NOT untrusted AND sensitive AND classification_incomplete"), "1");
    assert_eq!(sensitive_only.scope.minimum, 2);
    // Existing runtime grants must still work, and the upgrade must not
    // treat successful new classifications as historical ambiguity.
    let current = db.raise(&open(db, 22).await, &source).await.unwrap();
    world.db.sql(super::DATABASE, super::SCHEMA);
    assert_eq!(world.query(row), "1");
    for snapshot in [previous, current] {
        let view = db
            .raise(&snapshot.scope, &Exposure::default())
            .await
            .unwrap();
        assert_eq!(view.scope.minimum, 3);
        assert_eq!(view.exposure.labels, source.labels);
        assert_eq!(view.exposure.flags, TaintFlags::ALL);
    }
}

#[test]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl and psql on PATH"]
fn upgrade_refuses_foreign_schema_and_table_owners_before_backfill() {
    let world = World::new();
    let db = &world.db;
    db.sql(
        super::DATABASE,
        "ALTER TABLE tatarus_taint.tree DROP COLUMN classification_incomplete",
    );
    for object in [
        "SCHEMA tatarus_taint",
        "TABLE tatarus_taint.binding",
        "TABLE tatarus_taint.tree",
        "TABLE tatarus_taint.lease",
    ] {
        db.sql(
            super::DATABASE,
            &format!("ALTER {object} OWNER TO tatarus_writer"),
        );
        // The fixture's sql() requires success. Check the actual migration
        // diagnostic here so a connection error cannot pass as a refusal.
        let output = Command::new("psql")
            .env("PGPASSFILE", db.root.path().join("pgpass"))
            .env("PGSSLROOTCERT", db.root.path().join("server-ca.pem"))
            .env("PGSSLMODE", "verify-ca")
            .args(["-AXqtw", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p"])
            .arg(db.address.port().to_string())
            .args(["-U", "postgres", "-d", super::DATABASE, "-c", super::SCHEMA])
            .output()
            .unwrap();
        assert!(!output.status.success(), "adopted {object}");
        let expected = if object.starts_with("SCHEMA") {
            "taint schema ownership mismatch"
        } else {
            "taint table ownership or type mismatch"
        };
        assert!(String::from_utf8_lossy(&output.stderr).contains(expected));
        assert_eq!(world.query("SELECT count(*) FROM pg_attribute WHERE attrelid='tatarus_taint.tree'::regclass AND attname='classification_incomplete'"), "0");
        db.sql(
            super::DATABASE,
            &format!("ALTER {object} OWNER TO postgres"),
        );
    }
    db.sql(super::DATABASE, super::SCHEMA);
    assert_eq!(
        world.query("SELECT tenant FROM tatarus_taint.binding"),
        "shop"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl and psql on PATH"]
async fn hosted_dispatch_cannot_borrow_classes_from_prior_reads_or_siblings() {
    use std::collections::BTreeMap;
    use tatarus_core::{ActionClass, Effect, ToolName};
    use tatarus_state_store::live_taint::{CALL_DEADLINE, hosted::RegisteredRead};

    let world = World::new();
    let mut db = world.connect(WRITER).await.unwrap();
    let scope = db
        .raise(&open(&db, 29).await, &sensitive())
        .await
        .unwrap()
        .scope;
    let read = |source| RegisteredRead {
        pin: sha256(b"tool"),
        classes: BTreeSet::from([ActionClass::InternalRecord]),
        effect: Effect::ReadOnly,
        source,
    };
    let first = ToolName::parse("catalogue").unwrap();
    let second = ToolName::parse("directory").unwrap();
    let registry = BTreeMap::from([
        (first.clone(), read(sensitive())),
        (
            second.clone(),
            read(Exposure {
                flags: sensitive().flags,
                labels: BTreeSet::from([Label::Class(DataClass::Internal)]),
            }),
        ),
    ]);
    let bundle = sha256(b"policy");
    for enabled in [vec![second.clone()], vec![first.clone(), second]] {
        let result = db
            .begin_hosted(
                &scope,
                bundle,
                &registry,
                &enabled,
                CALL_DEADLINE,
                |_, _, _| panic!("incomplete source reached policy"),
            )
            .await;
        assert!(result.is_err());
        assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "0");
        assert_eq!(world.query("SELECT revision FROM tatarus_taint.tree"), "2");
    }

    // The inverse mismatch must fail before the policy callback, even
    // when the tree already carries the sensitive flag.
    for class in [
        DataClass::PersonalData,
        DataClass::Secret,
        DataClass::Mnpi,
        DataClass::Custom("regulated".into()),
        DataClass::Custom("  ".into()),
    ] {
        let mismatched = BTreeMap::from([(
            first.clone(),
            read(Exposure {
                flags: TaintFlags::CLEAN,
                labels: BTreeSet::from([Label::Class(class)]),
            }),
        )]);
        let result = db
            .begin_hosted(
                &scope,
                bundle,
                &mismatched,
                std::slice::from_ref(&first),
                CALL_DEADLINE,
                |_, _, _| panic!("inconsistent source reached policy"),
            )
            .await;
        assert!(result.is_err());
        assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "0");
        assert_eq!(world.query("SELECT revision FROM tatarus_taint.tree"), "2");
    }

    // Complete registrations still dispatch. Policy must see both the
    // prior sensitive class and the new, independently classified source.
    let mut registry = registry;
    registry.insert(
        first.clone(),
        read(Exposure {
            flags: sensitive().flags,
            labels: BTreeSet::from([Label::Class(DataClass::Secret)]),
        }),
    );
    db.begin_hosted(
        &scope,
        bundle,
        &registry,
        &[first],
        CALL_DEADLINE,
        |_, combined, _| {
            combined.labels
                == BTreeSet::from([
                    Label::Class(DataClass::PersonalData),
                    Label::Class(DataClass::Secret),
                ])
        },
    )
    .await
    .map(drop)
    .unwrap();
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "1");
    assert_eq!(
        world.query("SELECT classification_incomplete FROM tatarus_taint.tree"),
        "f"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl and psql on PATH"]
async fn sensitive_writes_need_their_own_sensitive_class() {
    let world = World::new();
    let db = world.connect(WRITER).await.unwrap();
    let mut policy = Policy::new();
    assert!(policy.matrix.allow(DataClass::PersonalData, "eu"));
    assert!(policy.matrix.allow(DataClass::Public, "eu"));
    let mut labels = BTreeSet::from([
        Label::Compartment(policy.route().compartment),
        Label::Class(DataClass::Public),
        Label::Class(DataClass::Internal),
    ]);
    let initial = db.raise(&open(&db, 24).await, &sensitive()).await.unwrap();
    // A known sensitive class both before and after this write cannot
    // supply its missing class. The route permits all the carried labels.
    let gap = Exposure {
        flags: sensitive().flags,
        labels: labels.clone(),
    };
    let raised = db.raise(&initial.scope, &gap).await.unwrap();
    world.db.sql(super::DATABASE, super::SCHEMA);
    let mut peer = world.connect(WRITER).await.unwrap();
    let mut scope = peer.raise(&raised.scope, &sensitive()).await.unwrap().scope;
    let worker = Worker::new(&world, Response::Transcript("maintenance"));
    let result = peer
        .inspect_recording(&mut scope, policy.route(), upload(), &worker, |_| true)
        .await;
    assert_eq!(result.err(), Some(Refusal::Unavailable));
    assert_eq!(scope.minimum, 4);
    assert_eq!(worker.calls.load(Ordering::SeqCst), 0);
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "0");
    assert_eq!(
        world.query("SELECT classification_incomplete FROM tatarus_taint.tree"),
        "t"
    );

    // Each supported sensitive class is sufficient alongside other labels.
    for (id, class) in [
        (25, DataClass::PersonalData),
        (26, DataClass::Secret),
        (27, DataClass::Mnpi),
        (28, DataClass::Custom("regulated".into())),
    ] {
        let label = Label::Class(class);
        labels.insert(label.clone());
        let complete = Exposure {
            flags: sensitive().flags,
            labels: labels.clone(),
        };
        db.raise(&open(&db, id).await, &complete).await.unwrap();
        labels.remove(&label);
    }
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.tree WHERE NOT classification_incomplete AND sensitive"), "4");
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl and psql on PATH"]
async fn restricted_and_ambiguous_recordings_persist_mnpi_even_when_withheld() {
    let world = World::new();
    let mut db = world.connect(WRITER).await.unwrap();
    let policy = Policy::new();
    for (id, text, refusal) in [
        (11, "Project Juniper", Refusal::Denied),
        (12, "Birch", Refusal::ComplianceHold),
    ] {
        let mut scope = open(&db, id).await;
        let worker = Worker::new(&world, Response::Transcript(text));
        let result = db
            .inspect_recording(&mut scope, policy.route(), upload(), &worker, |review| {
                assert!(review.stage == Stage::Conversion);
                true
            })
            .await;
        assert_eq!(result.err(), Some(refusal));
        assert_eq!(scope.minimum, 3);
        let peer = world.connect(WRITER).await.unwrap();
        let state = peer.raise(&scope, &Exposure::default()).await.unwrap();
        assert_eq!(state.view(), TaintView::Known(TaintFlags::ALL));
        assert!(
            state
                .exposure
                .labels
                .contains(&Label::Class(DataClass::Mnpi))
        );
        // This worker's domain is approved for Internal, not MNPI. The
        // carried class blocks even a new, otherwise benign submission.
        assert!(
            db.inspect_recording(&mut scope, policy.route(), upload(), &worker, |_| true)
                .await
                .is_err()
        );
        assert_eq!(worker.calls.load(Ordering::SeqCst), 1);
    }

    // This route permits the sensitive class already present. It cannot
    // explain the missing classification of an unrelated recording.
    let mut policy = Policy::new();
    assert!(policy.matrix.allow(DataClass::PersonalData, "eu"));
    let tree = open(&db, 13).await;
    let mut scope = db.raise(&tree, &sensitive()).await.unwrap().scope;
    let wrong = Worker::new(&world, Response::WrongBytes);
    let result = db
        .inspect_recording(&mut scope, policy.route(), upload(), &wrong, |_| true)
        .await;
    assert_eq!(result.err(), Some(Refusal::Unavailable));
    assert_eq!(wrong.calls.load(Ordering::SeqCst), 1);
    assert_eq!(scope.minimum, 4);
    assert_incomplete_after_raise(&world, &scope, &policy).await;
}

async fn assert_incomplete_after_raise(world: &World, scope: &super::Scope, policy: &Policy) {
    let mut restarted = world.connect(WRITER).await.unwrap();
    let mut raised = restarted.raise(scope, &sensitive()).await.unwrap().scope;
    let revision = raised.minimum;
    let worker = Worker::new(world, Response::Transcript("maintenance"));
    let result = restarted
        .inspect_recording(&mut raised, policy.route(), upload(), &worker, |_| true)
        .await;
    assert_eq!(result.err(), Some(Refusal::Unavailable));
    assert_eq!(worker.calls.load(Ordering::SeqCst), 0);
    assert_eq!(raised.minimum, revision);
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "0");
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.tree WHERE classification_incomplete AND untrusted AND sensitive"), "1");
}

async fn reap_cancelled_conversion(world: &World, db: &mut Authority) {
    let mut scope = open(db, 14).await;
    let mut policy = Policy::new();
    assert!(policy.matrix.allow(DataClass::PersonalData, "eu"));
    let worker = Worker::new(world, Response::Pending);
    // Drop the inspection only after the converter saw the committed lease.
    let started = tokio::select! {
        () = worker.pending.notified() => true,
        _ = db.inspect_recording(&mut scope, policy.route(), upload(), &worker, |_| true) => false,
    };
    assert!(started, "the recording finished before cancellation");
    assert_eq!(scope.minimum, 2);
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "1");
    world.db.sql(super::DATABASE, "UPDATE tatarus_taint.lease SET started = clock_timestamp()-interval '36s', deadline = clock_timestamp()-interval '1s'");
    let retry = Worker::new(world, Response::Transcript("maintenance"));
    let result = db
        .inspect_recording(&mut scope, policy.route(), upload(), &retry, |_| true)
        .await;
    assert_eq!(result.err(), Some(Refusal::Unavailable));
    assert_eq!(retry.calls.load(Ordering::SeqCst), 0);
    // Query the primary directly. A sink observation would itself reap a
    // lost lease and hide a rollback of cleanup on the refusal path.
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "0");
    assert_eq!(scope.minimum, 3);
    assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.tree WHERE revision=3 AND untrusted AND sensitive AND classification_incomplete"), "1");
    assert_incomplete_after_raise(world, &scope, &policy).await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl and psql on PATH"]
async fn mismatched_late_and_unacknowledged_recordings_never_release() {
    let world = World::new();
    let mut db = world.connect(WRITER).await.unwrap();
    Box::pin(reap_cancelled_conversion(&world, &mut db)).await;
    let policy = Policy::new();
    for (id, reply) in [
        (15, Response::WrongBytes),
        (16, Response::Pending),
        (17, Response::TreeAdvanced),
        (18, Response::LoseWriter),
    ] {
        let mut scope = open(&db, id).await;
        let mut route = policy.route();
        if id == 16 {
            route.inspector.deadline = Duration::from_millis(500);
        }
        let worker = Worker::new(&world, reply);
        assert!(matches!(
            db.inspect_recording(&mut scope, route, upload(), &worker, |review| {
                assert!(review.stage == Stage::Conversion);
                true
            })
            .await,
            Err(Refusal::Unavailable)
        ));
        assert_eq!(worker.calls.load(Ordering::SeqCst), 1);
        if id == 18 {
            assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "1");
        } else {
            assert_eq!(world.query("SELECT count(*) FROM tatarus_taint.lease"), "0");
            assert_eq!(
                db.sink_view(&scope).await,
                TaintView::Known(TaintFlags::ALL)
            );
        }
    }
}
