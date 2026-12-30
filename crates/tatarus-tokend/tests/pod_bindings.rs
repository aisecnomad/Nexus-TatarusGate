//! The pod binding journal: a pod held for one tree is still held for it after the process
//! restarts, and nothing is minted on a binding the disk does not hold.
//!
//! The planner agent is under `PerTxnPod` isolation: a pod of it serves one tree. Without
//! the journal a restart forgot which, and the next root mint could put a second tree, of
//! another person, on a pod that still held the first one's state.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Harness, T0, World, catalog_doc, exchange_body, name, refusal, root_body, spiffe};
use http::{Method, StatusCode};
use tatarus_core::{Reason, ResourceUri, Subject};
use tatarus_crypto::{SignatureAlgorithm, sha256};
use tatarus_registry::StateIsolation;
use tatarus_token_service::{MinimalEntryCatalogDoc, TokenService};
use tatarus_tokend::wire::{EXCHANGE_PATH, HEALTH_PATH, ROOT_PATH, TokenResponse};
use tatarus_tokend::{
    AdmissionLimits, EndpointParts, POD_BINDINGS_DIR, PodBindingJournal, PodBindingJournalError,
    TokenEndpoint,
};
use tatarus_wal::framed::{OsSegments, SegmentOpener, SegmentWriter};
use tatarus_wal::{FramedLog, FramedLogOptions, LogError};
use tempfile::TempDir;

/// The journal of a harness, as it is on disk now: what a process that died this instant
/// would find when it started again. The copy is the new process's own, so the old one's lock
/// on the original is not in the way.
fn journal_as_on_disk(harness: &Harness) -> TempDir {
    let copy = TempDir::new().unwrap();
    let to = copy.path().join(POD_BINDINGS_DIR);
    std::fs::DirBuilder::new().mode(0o700).create(&to).unwrap();
    for entry in std::fs::read_dir(harness._dir.path().join(POD_BINDINGS_DIR)).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
    copy
}

/// A new process: its own keys and memory, and the journal in `journal`. Also how many
/// records the journal held.
async fn restarted_over(journal: PathBuf) -> (World, u64) {
    let held = Arc::new(Mutex::new(0));
    let seen = held.clone();
    let world = start_with(move |mut parts| {
        let (bindings, records) = PodBindingJournal::open(&journal, &mut parts.service).unwrap();
        *seen.lock().unwrap() = records;
        parts.bindings = bindings;
        TokenEndpoint::new(parts)
    })
    .await;
    let records = *held.lock().unwrap();
    (world, records)
}

async fn start_with(make: impl FnOnce(EndpointParts) -> TokenEndpoint) -> World {
    start_catalog(catalog_doc(), make).await
}

async fn start_catalog(
    catalog: MinimalEntryCatalogDoc,
    make: impl FnOnce(EndpointParts) -> TokenEndpoint,
) -> World {
    World::over(
        Harness::start_with_parts(
            Duration::from_secs(5),
            AdmissionLimits::default(),
            catalog,
            false,
            None,
            T0,
            make,
        )
        .await,
    )
}

#[tokio::test]
async fn fresh_authorization_restores_exchange_on_a_replacement_pod() {
    // Keep the issuer roots, issuer key manager, and signed catalog across restart.
    // Only the service's working key and volatile authorization state are new.
    let mut catalog = None;
    let first = start_with(|parts| {
        catalog = Some(parts.service.catalog().clone());
        TokenEndpoint::new(parts)
    })
    .await;
    let old = first.root().await;
    let disk = journal_as_on_disk(&first.harness);
    let journal = disk.path().join(POD_BINDINGS_DIR);
    let issuer = first.harness.server_id.clone();
    let keys = first.harness.keys.clone();
    let roots = first.harness.roots.clone();
    drop(first);
    let restarted = start_with(|mut parts| {
        parts.service = TokenService::new(
            issuer,
            ResourceUri::parse("https://tokens.tatarus.internal").unwrap(),
            SignatureAlgorithm::Es256,
            keys.as_ref(),
            catalog.unwrap(),
            T0,
        )
        .unwrap();
        parts.roots = roots;
        parts.key_manager = keys;
        (parts.bindings, _) = PodBindingJournal::open(&journal, &mut parts.service).unwrap();
        TokenEndpoint::new(parts)
    })
    .await;
    let (status, response) = restarted
        .harness
        .post(
            &restarted.specialist,
            EXCHANGE_PATH,
            &exchange_body(old.access_token, None),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(refusal(&response).reason, Reason::InvalidToken);
    assert!(restarted.harness.records().is_empty());

    let replacement_pod = restarted
        .harness
        .workload(&spiffe("finance", "planner-agent"), common::pod(4));
    let replacement = root_body(replacement_pod.thumbprint, 4);
    let audience = ResourceUri::parse("https://specialist.internal/a2a").unwrap();
    let fresh = restarted
        .harness
        .token_client(&restarted.edge)
        .mint_root(
            &replacement,
            &audience,
            tokio::time::Instant::now()
                .checked_add(common::PATIENCE)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(fresh.txn, old.txn);
    let (status, response) = restarted
        .harness
        .post(
            &restarted.specialist,
            EXCHANGE_PATH,
            &exchange_body(fresh.token().to_owned(), None),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response)
    );
    let child: TokenResponse = serde_json::from_slice(&response).unwrap();
    assert_eq!(child.txn, fresh.txn);
    assert_eq!(child.scope, "payments:refund");
    assert_eq!(restarted.harness.records().len(), 2);
}

#[tokio::test]
async fn journalled_pods_keep_their_original_isolation_under_a_new_catalog() {
    let first = World::start().await;
    first.root().await; // Bind planner pod 1 to its tree.
    first.self_root().await; // Bind specialist pod 2 to its originating subject.
    let disk = journal_as_on_disk(&first.harness);
    let mut catalog = catalog_doc();
    catalog.version = 2;
    for agent in &mut catalog.agents {
        agent.state_isolation = Some(if agent.name == name("planner-agent") {
            StateIsolation::PerRequest
        } else {
            StateIsolation::SharedMutable
        });
    }
    let restarted = start_catalog(catalog, |mut parts| {
        (parts.bindings, _) =
            PodBindingJournal::open(&disk.path().join(POD_BINDINGS_DIR), &mut parts.service)
                .unwrap();
        TokenEndpoint::new(parts)
    })
    .await;
    assert_eq!(root_status(&restarted, 1).await, StatusCode::FORBIDDEN);
    restarted.root_on(4).await;

    restarted.self_root().await; // The same subject can open a fresh tree on its pod.
    let mut other = root_body(restarted.specialist.thumbprint, 2);
    other.entry_agent = name("specialist-agent");
    other.sub = Subject::Service(spiffe("finance", "other-scheduler"));
    let (status, response) = restarted
        .harness
        .post(&restarted.edge, ROOT_PATH, &other)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refusal(&response).reason, Reason::RouteForbidden);
    assert_eq!(restarted.harness.records().len(), 2);
}

async fn root_status(world: &World, planner_pod: u32) -> StatusCode {
    world
        .harness
        .post(
            &world.edge,
            ROOT_PATH,
            &root_body(sha256(b"planner"), planner_pod),
        )
        .await
        .0
}

#[tokio::test]
async fn a_pod_held_for_a_tree_is_still_held_after_a_restart() {
    let first = World::start().await;
    assert_eq!(root_status(&first, 1).await, StatusCode::OK);
    // In the running process the pod serves no second tree.
    assert!(root_status(&first, 1).await.is_client_error());

    let disk = journal_as_on_disk(&first.harness);
    let (second, records) = restarted_over(disk.path().join(POD_BINDINGS_DIR)).await;
    assert_eq!(records, 1, "one pod was bound, once");
    // Nor does it after the restart, though the tree itself is forgotten.
    let status = root_status(&second, 1).await;
    assert!(status.is_client_error(), "{status}");
    assert!(second.harness.records().is_empty());
    // A pod that held nothing is free, so the refusal above was the binding's.
    assert_eq!(root_status(&second, 2).await, StatusCode::OK);

    // The control: a process that starts over an empty journal admits the same pod. That is
    // what every restart did before the journal, and why it must not be deleted.
    let forgot = World::start().await;
    assert_eq!(root_status(&forgot, 1).await, StatusCode::OK);
}

/// A root whose record cannot be made durable is withdrawn, and the pod bound to it alone is
/// set free (`TokenService::withdraw`). The release is on disk too: after a restart the pod
/// is free, as it was in the process that withdrew.
#[tokio::test]
async fn a_binding_released_by_a_withdrawal_is_released_after_a_restart() {
    let first = World::start().await;
    first.harness.log.refuse.store(true, Ordering::SeqCst);
    assert_ne!(root_status(&first, 1).await, StatusCode::OK);
    first.harness.log.refuse.store(false, Ordering::SeqCst);

    let disk = journal_as_on_disk(&first.harness);
    let (second, records) = restarted_over(disk.path().join(POD_BINDINGS_DIR)).await;
    assert_eq!(records, 2, "the binding, then its release");
    assert_eq!(root_status(&second, 1).await, StatusCode::OK);
}

/// Withhold one root while the next mint holds the journal gate. The withdrawal
/// compacts immediately, so a stale live set would be visible after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawing_a_root_during_another_mint_preserves_the_durable_binding() {
    let world = start_with(|mut parts| {
        parts.bindings = parts.bindings.with_compact_after(0);
        TokenEndpoint::new(parts)
    })
    .await;
    let log = &world.harness.log;
    let (first_record, refuse_first) = log.hold_next();
    let (withdrawn, withdrawal_done) = tokio::sync::oneshot::channel();
    let first = async {
        let status = root_status(&world, 1).await;
        withdrawn.send(()).unwrap();
        status
    };
    let second = async {
        // The first bind is durable. Stop the second mint inside its revocation
        // read, with the journal gate and the service mutex held.
        first_record.await.unwrap();
        let common::GateHandle { entered, release } = world.harness.revocation.hold_next();
        let (second_record, accept_second) = log.hold_next();
        let sequence = async {
            tokio::task::spawn_blocking(move || entered.recv_timeout(common::PATIENCE))
                .await
                .unwrap()
                .unwrap();
            log.refuse.store(true, Ordering::SeqCst);
            refuse_first.send(()).unwrap();
            release.send(()).unwrap();

            // Keep the second acknowledgement pending until the first release
            // has been written and compacted. Only the first request is refused.
            second_record.await.unwrap();
            withdrawal_done.await.unwrap();
            log.refuse.store(false, Ordering::SeqCst);
            accept_second.send(()).unwrap();
        };
        tokio::join!(root_status(&world, 2), sequence).0
    };
    let (refused, admitted) =
        tokio::time::timeout(common::PATIENCE, async { tokio::join!(first, second) })
            .await
            .unwrap();
    assert_eq!(refused, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(admitted, StatusCode::OK);

    let disk = journal_as_on_disk(&world.harness);
    let (restarted, records) = restarted_over(disk.path().join(POD_BINDINGS_DIR)).await;
    assert_eq!(records, 1);
    assert!(root_status(&restarted, 2).await.is_client_error());
    assert_eq!(root_status(&restarted, 1).await, StatusCode::OK);
}

// ---- A disk that can be made to fail --------------------------------------------------------

/// A disk whose sync fails while the first flag is set, and does not return while the second is.
struct Faulty(Arc<AtomicBool>, Arc<AtomicBool>);

struct FaultyFile {
    inner: Box<dyn SegmentWriter>,
    fail: Arc<AtomicBool>,
    stall: Arc<AtomicBool>,
}

impl SegmentWriter for FaultyFile {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.inner.write_all(bytes)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        while self.stall.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected sync failure"));
        }
        self.inner.sync_data()
    }
}

impl SegmentOpener for Faulty {
    fn create(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>> {
        Ok(Box::new(FaultyFile {
            inner: OsSegments.create(path)?,
            fail: self.0.clone(),
            stall: self.1.clone(),
        }))
    }

    fn append(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>> {
        Ok(Box::new(FaultyFile {
            inner: OsSegments.append(path)?,
            fail: self.0.clone(),
            stall: self.1.clone(),
        }))
    }
}

/// The disk fails while a binding is written. The token that rested on it does not leave, no
/// record of it is made, and nothing else is minted by this process, on that pod or any
/// other, even once the disk works again: memory may hold what the disk does not.
#[tokio::test]
async fn a_binding_that_cannot_be_written_withholds_the_token_and_every_later_one() {
    let dir = TempDir::new().unwrap();
    let journal = dir.path().join(POD_BINDINGS_DIR);
    let fail = Arc::new(AtomicBool::new(false));
    let world = {
        let (journal, fail) = (journal.clone(), fail.clone());
        start_with(move |mut parts| {
            let (bindings, _) = PodBindingJournal::open_with(
                &journal,
                Arc::new(Faulty(fail, Arc::default())),
                &mut parts.service,
            )
            .unwrap();
            parts.bindings = bindings;
            TokenEndpoint::new(parts)
        })
        .await
    };
    assert_eq!(root_status(&world, 1).await, StatusCode::OK);
    let recorded = world.harness.records().len();

    fail.store(true, Ordering::SeqCst);
    let status = root_status(&world, 2).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(world.harness.records().len(), recorded);

    fail.store(false, Ordering::SeqCst);
    for pod in [2, 3] {
        let status = root_status(&world, pod).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "pod {pod}");
    }
    assert_eq!(world.harness.records().len(), recorded);
    // And the process does not say it is healthy.
    let (status, _) = world
        .harness
        .send(&world.edge, Method::GET, HEALTH_PATH, Vec::new())
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// Health checks stay responsive while a binding is written. A timeout withholds
/// the mint and stops further mints until recovery finishes the pending records.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disk_that_stops_answering_fails_the_journal_and_does_not_hold_the_service() {
    let dir = TempDir::new().unwrap();
    let journal = dir.path().join(POD_BINDINGS_DIR);
    let stall = Arc::new(AtomicBool::new(false));
    let world = {
        let (journal, stall) = (journal.clone(), stall.clone());
        start_with(move |mut parts| {
            let (bindings, _) = PodBindingJournal::open_with(
                &journal,
                Arc::new(Faulty(Arc::default(), stall)),
                &mut parts.service,
            )
            .unwrap();
            parts.bindings = bindings.with_write_limit(Duration::from_millis(400));
            TokenEndpoint::new(parts)
        })
        .await
    };
    assert_eq!(root_status(&world, 1).await, StatusCode::OK);
    let recorded = world.harness.records().len();

    stall.store(true, Ordering::SeqCst);
    // The mint waits out its limit on the disk. A health check in that interval must not
    // wait with it: the service lock is not held across the sync.
    let started = Instant::now();
    let (mint_status, health_during) = tokio::join!(root_status(&world, 2), async {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let asked = Instant::now();
        let (status, _) = world
            .harness
            .send(&world.edge, Method::GET, HEALTH_PATH, Vec::new())
            .await;
        (status, asked.elapsed())
    });
    assert_eq!(mint_status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the refusal took {:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() >= Duration::from_millis(150),
        "the mint returned before the disk wait: {:?}",
        started.elapsed()
    );
    let (health_status, health_elapsed) = health_during;
    assert_eq!(health_status, StatusCode::OK);
    assert!(
        health_elapsed < Duration::from_millis(150),
        "health waited {health_elapsed:?} behind the sync"
    );
    assert_eq!(world.harness.records().len(), recorded);
    // The disk is still silent. The journal is uncertain, so health and another mint are
    // refused at once, not queued behind the write, and not latched for the process life.
    let asked = Instant::now();
    let (status, _) = world
        .harness
        .send(&world.edge, Method::GET, HEALTH_PATH, Vec::new())
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        root_status(&world, 3).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(
        asked.elapsed() < Duration::from_secs(2),
        "{:?}",
        asked.elapsed()
    );

    // The sync that was in flight lands. Recovery writes the release of the withheld
    // mint, and minting resumes without a restart. The token never left.
    stall.store(false, Ordering::SeqCst);
    let recovered = Instant::now();
    let mut resumed = false;
    while recovered.elapsed() < Duration::from_secs(3) {
        if root_status(&world, 2).await == StatusCode::OK {
            resumed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(resumed, "minting did not resume after the disk answered");
    assert_eq!(world.harness.records().len(), recorded.saturating_add(1));
}

/// Released bindings are not kept forever. Once the log is longer than the live set by the
/// configured margin, it is replaced with one record per binding still held.
#[tokio::test]
async fn the_journal_compacts_released_bindings_back_to_the_live_set() {
    let dir = TempDir::new().unwrap();
    let journal = dir.path().join(POD_BINDINGS_DIR);
    let world = {
        let journal = journal.clone();
        start_with(move |mut parts| {
            let (bindings, _) = PodBindingJournal::open(&journal, &mut parts.service).unwrap();
            parts.bindings = bindings.with_compact_after(0);
            TokenEndpoint::new(parts)
        })
        .await
    };
    assert_eq!(root_status(&world, 1).await, StatusCode::OK);
    world.harness.log.refuse.store(true, Ordering::SeqCst);
    assert_ne!(root_status(&world, 2).await, StatusCode::OK);
    world.harness.log.refuse.store(false, Ordering::SeqCst);

    // The journal under test is `journal`, not the harness state directory.
    let disk = TempDir::new().unwrap();
    let to = disk.path().join(POD_BINDINGS_DIR);
    std::fs::DirBuilder::new().mode(0o700).create(&to).unwrap();
    for entry in std::fs::read_dir(&journal).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
    let (restarted, records) = restarted_over(to).await;
    // Without compaction the log would hold the live bind, the refused bind and its
    // release: three records. Compaction keeps the one binding still held.
    assert_eq!(records, 1, "the log was compacted to the live binding");
    assert!(root_status(&restarted, 1).await.is_client_error());
    assert_eq!(root_status(&restarted, 2).await, StatusCode::OK);
}

/// A journal whose records contradict each other stops the start.
#[tokio::test]
async fn a_journal_that_contradicts_itself_stops_the_start() {
    // Two processes' worth of records that bind one pod to two trees.
    let a = World::start().await;
    let b = World::start().await;
    assert_eq!(root_status(&a, 1).await, StatusCode::OK);
    assert_eq!(root_status(&b, 1).await, StatusCode::OK);
    let (disk_a, disk_b) = (
        journal_as_on_disk(&a.harness),
        journal_as_on_disk(&b.harness),
    );
    let (first, second) = (
        disk_a.path().join(POD_BINDINGS_DIR),
        disk_b.path().join(POD_BINDINGS_DIR),
    );
    let outcome = Arc::new(Mutex::new(None));
    let seen = outcome.clone();
    start_with(move |mut parts| {
        PodBindingJournal::open(&first, &mut parts.service).unwrap();
        *seen.lock().unwrap() = Some(
            PodBindingJournal::open(&second, &mut parts.service)
                .map(|_| ())
                .unwrap_err(),
        );
        TokenEndpoint::new(parts)
    })
    .await;
    assert!(matches!(
        outcome.lock().unwrap().take(),
        Some(PodBindingJournalError::Conflict { seq: 1 })
    ));
}

/// A record that is not a pod binding change, or is one in a format this version does not
/// know, is refused and not skipped: a skipped record is a pod set free.
#[tokio::test]
async fn a_record_of_another_format_stops_the_start() {
    let bound = r#"{"bound":{"agent":"spiffe://prod.tatarus.internal/ns/finance/sa/planner-agent","pod":"pod-00000000-0000-4000-8000-000000000001","held_for":{"tree":"del-99481a0c-3e12-4b77-88c1-0029a8f71c44"}}}"#;
    for (record, readable) in [
        (format!(r#"{{"v":1,"change":{bound}}}"#), true),
        (format!(r#"{{"v":2,"change":{bound}}}"#), false),
        (format!(r#"{{"v":1,"change":{bound},"note":"x"}}"#), false),
        (r#"{"v":1}"#.to_owned(), false),
        ("not json".to_owned(), false),
    ] {
        let dir = TempDir::new().unwrap();
        let journal = dir.path().join(POD_BINDINGS_DIR);
        {
            let (log, _) =
                FramedLog::open(&journal, FramedLogOptions::default(), &mut |_, _| {}).unwrap();
            log.append(record.clone().into_bytes()).await.unwrap();
        }
        let outcome = Arc::new(Mutex::new(None));
        let seen = outcome.clone();
        let path = journal.clone();
        start_with(move |mut parts| {
            // The log's lock is given up on its writer's thread, a moment after the handle.
            let opened = loop {
                match PodBindingJournal::open(&path, &mut parts.service) {
                    Err(PodBindingJournalError::Log(LogError::InUse)) => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    other => break other.map(|(_, records)| records),
                }
            };
            *seen.lock().unwrap() = Some(opened);
            TokenEndpoint::new(parts)
        })
        .await;
        let opened = outcome.lock().unwrap().take().unwrap();
        if readable {
            assert_eq!(opened.unwrap(), 1, "{record}");
        } else {
            assert!(
                matches!(opened, Err(PodBindingJournalError::Unreadable { seq: 1 })),
                "{record}: {opened:?}"
            );
        }
    }
}
