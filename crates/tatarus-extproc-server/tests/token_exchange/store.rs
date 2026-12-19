//! Exercise the authenticated Unix transport and durable store. Both roles
//! run as the test user. Deployment isolation needs separate identities.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tatarus_connector::uds::{BackendCredential, UdsBackend, serve_backend};
use tatarus_connector::{BackendPort, MemoryBackend, Record, RecordId};
use tatarus_core::Clock;
use tatarus_crypto::{b64url_encode, random::random_array};
use tatarus_net::{
    PeerCredPolicy, ServerLimits, ShutdownReport, SocketMode, UdsError, UdsListener,
};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::GENEROUS;

/// How long a reopen waits for a lock that a forked child still holds.
const REOPEN_PATIENCE: Duration = Duration::from_secs(5);

pub(super) struct Files {
    dir: TempDir,
    owner: u32,
    clock: Arc<dyn Clock>,
}

impl Files {
    fn open(&self, seed: Option<Vec<Record>>) -> MemoryBackend {
        MemoryBackend::open_durable(
            &self.dir.path().join("store"),
            self.owner,
            seed,
            self.clock.clone(),
        )
        .unwrap()
    }

    /// Opens the stopped store again to read what it recovered.
    ///
    /// The store is locked with `flock`, which belongs to the open file
    /// description and not to the descriptor. Tests in this binary run on
    /// parallel threads, and several start Envoy or token-service child
    /// processes. Between `fork` and `exec` a child holds a copy of every
    /// descriptor the process has open, the closed store's directory included,
    /// so the lock outlives `stop` by the time that child takes to `exec`
    /// (longer on a loaded runner). Production code does not fork while it
    /// holds the store. A busy lock here is that window, so wait it out, within
    /// a bound: whatever still refuses at the end is a failure, with its error.
    pub(super) fn reopen(&self) -> MemoryBackend {
        let started = Instant::now();
        loop {
            match MemoryBackend::open_durable(
                &self.dir.path().join("store"),
                self.owner,
                None,
                self.clock.clone(),
            ) {
                Ok(store) => return store,
                Err(error) if started.elapsed() >= REOPEN_PATIENCE => {
                    panic!("the stopped store did not reopen within {REOPEN_PATIENCE:?}: {error:?}")
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

pub(super) struct SocketStore {
    files: Files,
    pub(super) data: Arc<MemoryBackend>,
    stop: oneshot::Sender<()>,
    server: JoinHandle<Result<ShutdownReport, UdsError>>,
}

impl SocketStore {
    pub(super) fn start(clock: Arc<dyn Clock>, record: Record) -> (Self, UdsBackend) {
        let policy = PeerCredPolicy::current_process().unwrap();
        let files = Files {
            dir: TempDir::new().unwrap(),
            owner: policy.uid,
            clock,
        };
        let data = Arc::new(files.open(Some(vec![record])));
        let socket = files.dir.path().join("records.sock");
        let listener = UdsListener::bind(&socket, SocketMode::OwnerOnly).unwrap();
        let key = BackendCredential::parse(&b64url_encode(&random_array::<32>().unwrap())).unwrap();
        let client = UdsBackend::new(&socket, policy, key.clone()).with_timeout(GENEROUS);
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(serve_backend(
            listener,
            policy,
            ServerLimits::default(),
            data.clone(),
            Arc::new(key),
            async {
                let _stopped = stopped.await;
            },
        ));
        (
            Self {
                files,
                data,
                stop,
                server,
            },
            client,
        )
    }

    // End the listener and release the exclusive directory lock before
    // checking recovered state. No live store can answer a recovery query.
    pub(super) async fn stop(self) -> Files {
        self.stop.send(()).unwrap();
        let report = self.server.await.unwrap().unwrap();
        assert_eq!(report.connections_cut_off, 0);
        drop(self.data);
        self.files
    }
}

/// A lock that outlives `stop` is waited for, and the store that results is
/// the one that was saved. The second descriptor stands for the copy a forked
/// child keeps until it execs: it is a different open file description from
/// the store's own, which is what the lock is bound to.
#[tokio::test]
async fn a_reopen_waits_for_a_lock_a_descriptor_that_outlived_the_store_still_holds() {
    use std::fs::File;
    use std::thread;

    let policy = PeerCredPolicy::current_process().unwrap();
    let files = Files {
        dir: TempDir::new().unwrap(),
        owner: policy.uid,
        clock: Arc::new(tatarus_core::SystemClock),
    };
    let record = Record {
        id: RecordId::parse("inv-2026-001").unwrap(),
        body: "Invoice 2026-001".to_owned(),
        notes: Vec::new(),
    };
    drop(files.open(Some(vec![record.clone()])));

    let held = File::open(files.dir.path().join("store")).unwrap();
    held.try_lock().unwrap();
    let release = Duration::from_millis(300);
    let holder = thread::spawn(move || {
        thread::sleep(release);
        drop(held);
    });
    let started = Instant::now();
    let reopened = files.reopen();
    assert!(
        started.elapsed() >= release,
        "the store was opened while another descriptor held its lock"
    );
    holder.join().unwrap();
    let read = reopened.read(&record.id).await.unwrap();
    assert_eq!(read.body, record.body);
}
