//! Exercise the authenticated Unix transport and durable store. Both roles
//! run as the test user. Deployment isolation needs separate identities.

use std::sync::Arc;

use tatarus_connector::uds::{BackendCredential, UdsBackend, serve_backend};
use tatarus_connector::{MemoryBackend, Record};
use tatarus_core::Clock;
use tatarus_crypto::{b64url_encode, random::random_array};
use tatarus_net::{
    PeerCredPolicy, ServerLimits, ShutdownReport, SocketMode, UdsError, UdsListener,
};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::GENEROUS;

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

    pub(super) fn reopen(&self) -> MemoryBackend {
        self.open(None)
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
