//! Loopback tests with mutually authenticated SPIFFE identities.

#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{ManualClock, Reason, Refusal, SpiffeId, TrustDomain, UnixMillis};
use tatarus_devpki::DevCa;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentitySource, ServerTlsPolicy, ShutdownReport,
    WorkloadIdentity, read_limited_within, server_config,
};
use tatarus_revocation_api::{DistributionClient, PULL_PATH, ReadError, serve_distribution};
use tatarus_revocation_state::revocation::{
    Authority, Block, Freshness, Head, Kill, Kind, Operation, PULL_PAGE_ENTRIES, PullEnd, PullPage,
    PullRequest, Replica, Selector, StreamEvent, unix_ms,
};
use tatarus_revocation_state::signing_key_from_seed;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const PATIENCE: Duration = Duration::from_secs(10);
const RESPONSE_LIMIT: Limits = Limits {
    max_bytes: 1024 * 1024,
    ..Limits::DEFAULT
};

fn spiffe(role: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://dev.example/ns/test/sa/{role}")).unwrap()
}

fn identity(ca: &DevCa, id: &SpiffeId, clock: Arc<ManualClock>) -> Arc<IdentitySource> {
    let leaf = ca
        .issue_workload(id, None, Duration::from_secs(3600), NOW)
        .unwrap();
    let credentials = WorkloadIdentity::from_pem(
        leaf.cert_chain_pem().as_bytes(),
        leaf.private_key_pem().as_bytes(),
        ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    IdentitySource::fixed(credentials, clock)
}

fn selector(number: usize) -> Selector {
    Selector {
        tenant: "drill".into(),
        kind: Kind::Transaction,
        value: format!("txn-{number}"),
    }
}

struct Rig {
    _directory: TempDir,
    reader: Client,
    unrelated: Client,
    address: Destination,
    replica: Replica,
    authority: Arc<Mutex<Authority>>,
    updates: watch::Sender<()>,
    shutdown: oneshot::Sender<()>,
    server: JoinHandle<ShutdownReport>,
}

impl Rig {
    async fn start(entries: usize) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let journal = directory.path().join("revocations");
        Authority::initialize(&journal).unwrap();
        let entry = signing_key_from_seed(&[11; 32]).unwrap();
        let freshness = signing_key_from_seed(&[12; 32]).unwrap();
        let replica = Replica::new("local", entry.public_key(), freshness.public_key()).unwrap();
        let mut authority = Authority::open(&journal, "local", entry, freshness).unwrap();
        for number in 0..entries {
            authority
                .kill(Kill {
                    selector: selector(number),
                    owner: "test-operator".into(),
                    reason_code: "drill".into(),
                })
                .unwrap();
        }

        let trust_domain = TrustDomain::parse("dev.example").unwrap();
        let ca = DevCa::generate(&trust_domain).unwrap();
        let clock = Arc::new(ManualClock::new(NOW));
        let server_id = spiffe("revocation");
        let reader_id = spiffe("reader");
        let tls = server_config(
            identity(&ca, &server_id, clock.clone()),
            ServerTlsPolicy {
                allowed_trust_domains: [trust_domain].into(),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = Destination {
            address: Address::from(listener.local_addr().unwrap()),
            expected: ExpectedServer::Exact(server_id),
        };
        let authority = Arc::new(Mutex::new(authority));
        let (updates, published) = watch::channel(());
        let (shutdown, done) = oneshot::channel();
        let server = tokio::spawn(serve_distribution(
            listener,
            tls,
            authority.clone(),
            [reader_id.clone()].into(),
            published,
            async move {
                let _shutdown = done.await;
            },
        ));
        Self {
            _directory: directory,
            reader: Client::new(identity(&ca, &reader_id, clock.clone())),
            unrelated: Client::new(identity(&ca, &spiffe("other"), clock)),
            address,
            replica,
            authority,
            updates,
            shutdown,
            server,
        }
    }

    async fn stop(self) {
        self.shutdown.send(()).unwrap();
        tokio::time::timeout(PATIENCE, self.server)
            .await
            .unwrap()
            .unwrap();
    }

    fn client(&self, reader: &Client) -> DistributionClient {
        DistributionClient::new(
            reader.clone(),
            self.address.address.clone(),
            spiffe("revocation"),
        )
    }
}

fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now().checked_add(PATIENCE).unwrap()
}

async fn request(
    client: &Client,
    address: &Destination,
    body: impl Into<Bytes>,
) -> (StatusCode, HeaderMap, Bytes) {
    let request = Request::builder()
        .method(Method::POST)
        .uri(PULL_PATH)
        .header(CONTENT_TYPE, "application/json")
        .header("x-spiffe-id", spiffe("reader").as_str())
        .body(Full::new(body.into()))
        .unwrap();
    let deadline = deadline();
    let response = client.send_until(address, request, deadline).await.unwrap();
    let (parts, response_body) = response.into_parts();
    let bytes = read_limited_within(response_body, RESPONSE_LIMIT.max_bytes, deadline)
        .await
        .unwrap();
    assert_eq!(
        parts
            .headers
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store"),
    );
    (parts.status, parts.headers, bytes)
}

#[tokio::test]
async fn authorized_reader_replays_bounded_signed_pages_and_a_challenge_bound_heartbeat() {
    let mut rig = Rig::start(PULL_PAGE_ENTRIES + 1).await;
    let first = PullRequest {
        head: Head::default(),
        challenge: [1; 32],
    };
    let (status, _, bytes) = request(
        &rig.reader,
        &rig.address,
        canonical_bytes_of(&first).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page: PullPage = parse_as(&bytes, &RESPONSE_LIMIT).unwrap();
    assert_eq!(page.entries.len(), PULL_PAGE_ENTRIES);
    assert!(matches!(page.end, PullEnd::More));
    for entry in &page.entries {
        rig.replica.apply_entry(entry).unwrap();
    }
    assert_eq!(rig.replica.freshness(Instant::now()), Freshness::Unverified);

    let last = PullRequest {
        head: rig.replica.head().clone(),
        challenge: [2; 32],
    };
    let (status, _, bytes) = request(
        &rig.reader,
        &rig.address,
        canonical_bytes_of(&last).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page: PullPage = parse_as(&bytes, &RESPONSE_LIMIT).unwrap();
    assert_eq!(page.entries.len(), 1);
    for entry in &page.entries {
        rig.replica.apply_entry(entry).unwrap();
    }
    let PullEnd::Heartbeat(heartbeat) = page.end else {
        panic!("expected the signed heartbeat at the final head");
    };
    let now = Instant::now();
    let wall = unix_ms().unwrap();
    assert!(
        rig.replica
            .apply_pull_heartbeat(&heartbeat, wall, now, first.challenge)
            .is_err()
    );
    rig.replica
        .apply_pull_heartbeat(&heartbeat, wall, now, last.challenge)
        .unwrap();
    assert_eq!(rig.replica.freshness(now), Freshness::Fresh);
    assert!(
        rig.replica
            .view(&[selector(PULL_PAGE_ENTRIES)], None, now)
            .unwrap()
            .listed
    );

    let invalid_cursor = PullRequest {
        head: Head {
            sequence: last.head.sequence,
            hash: Some("0".repeat(64)),
        },
        challenge: [3; 32],
    };
    let (status, headers, bytes) = request(
        &rig.reader,
        &rig.address,
        canonical_bytes_of(&invalid_cursor).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key(RETRY_AFTER));
    let refusal: Refusal = parse_as(&bytes, &RESPONSE_LIMIT).unwrap();
    assert_eq!(refusal.reason, Reason::StaleFreshness);
    assert!(!refusal.trace_id.unwrap().is_all_zero());
    rig.stop().await;
}

#[tokio::test]
async fn authorization_uses_the_tls_identity_and_precedes_body_parsing() {
    let rig = Rig::start(1).await;
    let unreadable = Bytes::from_static(b"not a JSON document");
    let (status, _, bytes) = request(&rig.unrelated, &rig.address, unreadable.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let refusal: Refusal = parse_as(&bytes, &RESPONSE_LIMIT).unwrap();
    assert_eq!(refusal.reason, Reason::RouteForbidden);
    let (status, _, _) = request(&rig.reader, &rig.address, unreadable).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = request(&rig.reader, &rig.address, vec![b' '; 8 * 1024 + 1]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    rig.stop().await;
}

#[tokio::test]
async fn subscription_verifies_live_kill_resumes_by_hash_and_ends_on_shutdown() {
    let mut rig = Rig::start(0).await;
    let client = rig.client(&rig.reader);
    let mut subscription = client
        .subscribe(rig.replica.head(), deadline())
        .await
        .unwrap();
    let StreamEvent::Heartbeat(initial) = subscription.next(deadline()).await.unwrap() else {
        panic!("expected an initial signed heartbeat");
    };
    rig.replica
        .apply_heartbeat(&initial, unix_ms().unwrap(), Instant::now())
        .unwrap();
    let target = selector(1);
    assert_eq!(
        rig.replica.check(
            std::slice::from_ref(&target),
            Operation::HighImpact,
            true,
            Instant::now()
        ),
        Ok(()),
    );
    let entry = rig
        .authority
        .lock()
        .unwrap()
        .kill(Kill {
            selector: target.clone(),
            owner: "test-operator".into(),
            reason_code: "drill".into(),
        })
        .unwrap();
    rig.updates.send_replace(());
    let StreamEvent::Entry(pushed) = subscription.next(deadline()).await.unwrap() else {
        panic!("expected the committed record before any new heartbeat");
    };
    assert_eq!(pushed.body.sequence, entry.body.sequence);
    rig.replica.apply_entry(&pushed).unwrap();
    assert_eq!(
        rig.replica
            .check(&[target], Operation::HighImpact, true, Instant::now()),
        Err(Block::Revoked)
    );

    let wrong_head = Head {
        sequence: rig.replica.head().sequence,
        hash: Some("0".repeat(64)),
    };
    let error = client
        .subscribe(&wrong_head, deadline())
        .await
        .err()
        .unwrap();
    assert!(matches!(error, ReadError::ResumeRejected));
    assert!(error.invalidates_proof());
    let unrelated = rig.client(&rig.unrelated);
    assert!(matches!(
        unrelated.subscribe(&Head::default(), deadline()).await,
        Err(ReadError::Status(StatusCode::FORBIDDEN)),
    ));
    let mut resumed = client
        .subscribe(rig.replica.head(), deadline())
        .await
        .unwrap();
    let StreamEvent::Heartbeat(heartbeat) = resumed.next(deadline()).await.unwrap() else {
        panic!("a valid cursor resumes after the already verified record");
    };
    rig.replica
        .apply_heartbeat(&heartbeat, unix_ms().unwrap(), Instant::now())
        .unwrap();
    let page = client
        .pull(
            &PullRequest {
                head: rig.replica.head().clone(),
                challenge: [4; 32],
            },
            deadline(),
        )
        .await
        .unwrap();
    assert!(page.entries.is_empty());
    assert!(matches!(page.end, PullEnd::Heartbeat(_)));
    rig.stop().await;
    assert!(matches!(
        resumed.next(deadline()).await,
        Err(ReadError::Closed)
    ));
}
