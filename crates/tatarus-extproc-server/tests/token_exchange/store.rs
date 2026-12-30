//! Exercise the authenticated Unix transport and durable store. Both roles
//! run as the test user. Deployment isolation needs separate identities.

use std::fs::TryLockError;
use std::io;
use std::sync::Arc;
use std::time::Duration;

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
    pub(super) fn state_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("store")
    }

    fn open(&self, seed: Option<Vec<Record>>) -> io::Result<MemoryBackend> {
        MemoryBackend::open_durable(&self.state_dir(), self.owner, seed, self.clock.clone())
    }

    /// Opens the stopped store again to read what it recovered.
    ///
    /// The store is locked with `flock`, which belongs to the open file
    /// description and not to the descriptor. Tests in this binary run on
    /// parallel threads, and several start Envoy. Between `fork` and `exec` a
    /// child holds a copy of every descriptor the process has open, the closed
    /// store's directory included, so the lock outlives `stop` by the time
    /// that child takes to `exec` (longer on a loaded runner). Production code
    /// does not fork while it holds the store. Only a busy lock is that
    /// window, so only it is waited out, within a bound, as
    /// `DiskReplicas::reopen` waits out a busy replica. Any other error fails
    /// at once.
    pub(super) async fn reopen(&self) -> MemoryBackend {
        tokio::time::timeout(REOPEN_PATIENCE, async {
            loop {
                match self.open(None) {
                    Err(error) if held_by_another_description(&error) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    result => return result.unwrap(),
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("the stopped store's lock was still held after {REOPEN_PATIENCE:?}")
        })
    }
}

/// Whether opening failed only because another open file description holds
/// the store's directory lock.
fn held_by_another_description(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<TryLockError>())
        .is_some_and(|inner| matches!(inner, TryLockError::WouldBlock))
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
        // A new directory: no other open file description can hold its lock.
        let data = Arc::new(files.open(Some(vec![record])).unwrap());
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
    //
    // The lock goes with the last handle on the store, and the listener
    // having drained does not make this the last one: the server runs each
    // store call to its end on a blocking thread, whether or not the
    // connection that asked is still there (`at_store`), and that call holds
    // a handle until it returns. Reopening while one is still running finds
    // the directory locked. So wait for the handle to be the only one.
    pub(super) async fn stop(self) -> Files {
        self.stop.send(()).unwrap();
        let report = self.server.await.unwrap().unwrap();
        assert_eq!(report.connections_cut_off, 0);
        let mut data = self.data;
        let waited = tokio::time::timeout(GENEROUS, async {
            loop {
                match Arc::try_unwrap(data) {
                    Ok(last) => break drop(last),
                    Err(shared) => data = shared,
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await;
        assert!(
            waited.is_ok(),
            "a store call was still running long after the listener had stopped"
        );
        self.files
    }
}

/// A lock that outlives `stop` is waited for, and the store that results is
/// the one that was saved. The second descriptor stands for the copy a forked
/// child keeps until it execs: it is a different open file description from
/// the store's own, which is what the lock is bound to. Nothing else is
/// waited for.
#[tokio::test]
async fn a_reopen_waits_for_a_lock_a_descriptor_that_outlived_the_store_still_holds() {
    use std::fs::File;
    use std::future::{Future, poll_fn};
    use std::task::Poll;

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
    drop(files.open(Some(vec![record.clone()])).unwrap());

    let held = File::open(files.dir.path().join("store")).unwrap();
    held.try_lock().unwrap();
    assert!(held_by_another_description(&files.open(None).unwrap_err()));
    let mut reopen = std::pin::pin!(files.reopen());
    assert!(
        poll_fn(|cx| Poll::Ready(reopen.as_mut().poll(cx)))
            .await
            .is_pending(),
        "the store was opened while another descriptor held its lock"
    );
    drop(held);
    let reopened = reopen.await;
    let read = reopened.read(&record.id).await.unwrap();
    assert_eq!(read.body, record.body);
    drop(reopened);

    // A damaged snapshot fails at once: it is not a lock to wait for.
    std::fs::write(
        files.dir.path().join("store").join("records.v1"),
        b"damaged",
    )
    .unwrap();
    assert!(!held_by_another_description(&files.open(None).unwrap_err()));
}
