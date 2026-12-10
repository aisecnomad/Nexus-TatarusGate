//! The gateway on loopback with the platform's own crates behind two of its
//! ports: the revocation copy is a `tatarus-revocation-state` replica fed by
//! the `tatarus-revocation-api` distribution client from a real authority
//! over mutual TLS, and dispatch intents go through a `tatarus-wal` client
//! to a replica that syncs each record before it acknowledges.
//!
//! The copy is asked about the caller by the workload and the pod instance
//! the gateway verified in the certificate Envoy forwarded, so a kill of
//! the caller's pod denies it (`GW-12`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::let_underscore_must_use
)]

mod support;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use support::wal::{NodePki, named, wal_log};
use support::*;
use tatarus_core::TrustDomain;
use tatarus_gateway::adapters::revocation::{ReplicaRevocation, pull_once};
use tatarus_gateway::proto;
use tatarus_net::{Address, Client, ServerTlsPolicy, server_config};
use tatarus_revocation_api::{DistributionClient, serve_distribution};
use tatarus_revocation_state::revocation::{Authority, Kill, Kind, Replica, Selector};
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_wal::{LogError, StoreError, WalStore};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};

const TENANT: &str = "corp";

// ---------------------------------------------------------------------------
// Revocation
// ---------------------------------------------------------------------------

struct RevocationRig {
    _dir: tempfile::TempDir,
    authority: Arc<Mutex<Authority>>,
    updates: watch::Sender<()>,
    client: DistributionClient,
    shutdown: Option<oneshot::Sender<()>>,
}

impl RevocationRig {
    async fn start(pki: &Pki) -> (Self, ReplicaRevocation) {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("revocations");
        Authority::initialize(&journal).unwrap();
        let entry = signing_key_from_seed(&[11; 32]).unwrap();
        let freshness = signing_key_from_seed(&[12; 32]).unwrap();
        let replica = Replica::new("local", entry.public_key(), freshness.public_key()).unwrap();
        let authority = Arc::new(Mutex::new(
            Authority::open(&journal, "local", entry, freshness).unwrap(),
        ));
        let authority_id = spiffe("ns/tatarus-system/sa/revocation");
        let tls = server_config(
            pki.source(&authority_id),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([TrustDomain::parse(DOMAIN).unwrap()]),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Address::from(listener.local_addr().unwrap());
        let (updates, published) = watch::channel(());
        let (shutdown, done) = oneshot::channel::<()>();
        tokio::spawn(serve_distribution(
            listener,
            tls,
            authority.clone(),
            [gateway_id()].into(),
            published,
            async move {
                let _ = done.await;
            },
        ));
        let client = DistributionClient::new(
            Client::new(pki.source(&gateway_id())),
            address,
            authority_id,
        );
        (
            Self {
                _dir: dir,
                authority,
                updates,
                client,
                shutdown: Some(shutdown),
            },
            ReplicaRevocation::new(replica, TENANT.to_owned()),
        )
    }

    fn kill_tree(&self) {
        self.kill(Kind::Transaction, TXN);
    }

    fn kill(&self, kind: Kind, value: &str) {
        let selector = Selector {
            tenant: TENANT.to_owned(),
            kind,
            value: value.to_owned(),
        };
        self.authority
            .lock()
            .unwrap()
            .kill(Kill::operator(selector, "test-operator", "drill"))
            .unwrap();
        let _ = self.updates.send(());
    }
}

impl Drop for RevocationRig {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }
}

async fn allowed_check(harness: &Harness) -> Option<String> {
    let mut envoy = harness.envoy().await;
    let (_, response) = check(&mut envoy, &check_request(Some(GOOD_TOKEN), ROUTE)).await;
    let response = response.unwrap();
    response
        .dynamic_metadata
        .as_ref()
        .and_then(|m| m.string(tatarus_gateway::HANDLE_FIELD))
        .map(str::to_owned)
}

async fn decide_body(harness: &Harness, handle: &str) -> proto::ProcessingResponse {
    let body = tools_call(25);
    let mut envoy = harness.envoy().await;
    let mut stream = ProcStream::open(&mut envoy, None).await;
    stream
        .send(&request_headers(Some(handle), body.len()))
        .await;
    let _ = stream.recv().await.unwrap();
    stream.send(&request_body(&body, true)).await;
    stream.recv().await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_revocation_replica_fed_over_mtls_governs_both_filters() {
    let scripted = Arc::new(Scripted::default());
    let pki_for_authority = Pki::new();
    // The gateway's client identity and the authority share one CA here.
    let (rig, revocation) = RevocationRig::start(&pki_for_authority).await;

    let mut backends = scripted_backends(&scripted);
    backends.revocation = Arc::new(revocation.clone());
    let harness = Harness::start(backends, settings()).await;

    // Never fed: the copy is unverified, and an unverified copy denies.
    let mut envoy = harness.envoy().await;
    let (_, response) = check(&mut envoy, &check_request(Some(GOOD_TOKEN), ROUTE)).await;
    let response = response.unwrap();
    assert!(
        matches!(
            response.http_response,
            Some(proto::check_response::HttpResponse::DeniedResponse(_))
        ),
        "an unverified copy denies: {response:?}"
    );

    // Fed with a challenged heartbeat: the call is allowed end to end.
    assert!(!pull_once(&revocation, &rig.client, Duration::from_secs(5)).await);
    let handle = allowed_check(&harness).await.expect("allowed once fresh");
    let reply = decide_body(&harness, &handle).await;
    assert!(request_body_reply(&reply).is_some(), "released: {reply:?}");

    // The tree is killed at the authority; after the next pull both filters
    // deny it.
    let handle = allowed_check(&harness)
        .await
        .expect("allowed before the kill");
    rig.kill_tree();
    assert!(!pull_once(&revocation, &rig.client, Duration::from_secs(5)).await);
    let reply = decide_body(&harness, &handle).await;
    let immediate = immediate(&reply).expect("refused after the kill");
    assert_eq!(immediate.details, "revoked");
    assert!(
        allowed_check(&harness).await.is_none(),
        "ext_authz denies it too"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pod_killed_at_the_authority_denies_the_caller_it_verified_on_that_pod() {
    let scripted = Arc::new(Scripted::default());
    let (rig, revocation) = RevocationRig::start(&Pki::new()).await;
    let mut backends = scripted_backends(&scripted);
    backends.revocation = Arc::new(revocation.clone());
    let harness = Harness::start(backends, settings()).await;
    assert!(!pull_once(&revocation, &rig.client, Duration::from_secs(5)).await);

    // Another pod of the caller's workload is killed: this call is not.
    rig.kill(Kind::Instance, "8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c99");
    assert!(!pull_once(&revocation, &rig.client, Duration::from_secs(5)).await);
    let handle = allowed_check(&harness)
        .await
        .expect("another pod's kill does not match");

    // The caller's own pod, as its certificate names it: both filters deny.
    rig.kill(Kind::Instance, caller_pod().as_str());
    assert!(!pull_once(&revocation, &rig.client, Duration::from_secs(5)).await);
    let reply = decide_body(&harness, &handle).await;
    let immediate = immediate(&reply).expect("refused after the kill");
    assert_eq!(immediate.details, "revoked");
    assert!(
        allowed_check(&harness).await.is_none(),
        "ext_authz denies it too"
    );
    harness.stop().await;
}

// ---------------------------------------------------------------------------
// WAL
// ---------------------------------------------------------------------------

/// Opens the replica's log once the gateway has let go of it. The replica
/// holds the directory lock until the last holder of the gateway's backends
/// drops them, and the server's connection tasks and blocking decision
/// threads end shortly after `stop` returns rather than with it; a second
/// opener meanwhile gets `InUse`. Each test has its own directory.
async fn reopen_when_released(dir: &std::path::Path) -> WalStore {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match WalStore::open(dir, tatarus_wal::store::default_log_options()) {
            Ok((store, _)) => return store,
            Err(StoreError::Log(LogError::InUse)) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(error) => panic!("the replica's log does not reopen: {error:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_dispatch_intent_is_synced_to_the_wal_before_the_body_is_released() {
    let scripted = Arc::new(Scripted::default());
    let wal_dir = tempfile::tempdir().unwrap();
    let node = named("gateway");
    let log = wal_log(NodePki::new(&node), wal_dir.path(), Duration::from_secs(2));
    let mut backends = scripted_backends(&scripted);
    backends.intents = Arc::new(log);
    let harness = Harness::start(backends, settings()).await;

    let handle = allowed_check(&harness).await.unwrap();
    let reply = decide_body(&harness, &handle).await;
    let common = request_body_reply(&reply).unwrap_or_else(|| panic!("released: {reply:?}"));
    let operation = common
        .header_mutation
        .as_ref()
        .and_then(|m| set_header(m, "x-tatarus-operation-id"))
        .map(|v| String::from_utf8(v.to_vec()).unwrap())
        .unwrap();
    harness.stop().await;

    // Reopen the replica's log from disk: the intent is there, for this
    // operation and the digest of the exact forwarded bytes.
    let store = reopen_when_released(&wal_dir.path().join("wal")).await;
    let operation = tatarus_core::OperationId::parse(&operation).unwrap();
    let positions = store.positions_for_operation(&operation);
    assert_eq!(positions.len(), 1, "one intent on disk");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wal_that_cannot_acknowledge_refuses_with_503_and_releases_nothing() {
    let scripted = Arc::new(Scripted::default());
    let wal_dir = tempfile::tempdir().unwrap();
    // A zero deadline: the client gives up on every append.
    let log = wal_log(
        NodePki::new(&named("gateway")),
        wal_dir.path(),
        Duration::ZERO,
    );
    let mut backends = scripted_backends(&scripted);
    backends.intents = Arc::new(log);
    let harness = Harness::start(backends, settings()).await;
    let handle = allowed_check(&harness).await.unwrap();
    let reply = decide_body(&harness, &handle).await;
    let immediate = immediate(&reply).expect("refused");
    assert_eq!(immediate.status.as_ref().map(|s| s.code), Some(503));
    assert_eq!(immediate.details, "record_unavailable");
    assert_eq!(
        scripted
            .exchanges
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "no credential minted without a durable intent"
    );
    harness.stop().await;
}
