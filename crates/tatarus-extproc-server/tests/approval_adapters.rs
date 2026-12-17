//! Real mutual-TLS boundaries for the independently operated approval peers.
//! All identities and sessions are synthetic and remain on loopback.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde_json::{Value, json};
use tatarus_approval::verifier::{Delivery, Notifier};
use tatarus_approval::{CompareCode, IndependentNoticeView, NoticeCode, sanitize_display_text};
use tatarus_core::{
    ManualClock, Namespace, PersonId, RuleId, SpiffeId, TicketId, TrustDomain, UnixMillis,
};
use tatarus_crypto::sha256;
use tatarus_devpki::DevCa;
use tatarus_extproc_server::approval_host::adapters::{
    AdapterError, ApprovalAdaptersConfig, PeerConfig, RemoteNotifier, SessionAuthenticator,
    SessionConfig,
};
use tatarus_net::{
    Client, IdentitySource, PeerIdentity, ServerLimits, ServerTlsPolicy, WorkloadIdentity, serve,
    server_config,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const ORIGIN: &str = "https://approval.example";
const SESSION: &str = "synthetic-browser-session";
const SESSION_PATH: &str = "/v1/approval/session/introspect";
const DELIVERY_PATH: &str = "/v1/approval/notices/deliver";

fn id(account: &str) -> SpiffeId {
    SpiffeId::parse(&format!(
        "spiffe://approval.example/ns/services/sa/{account}"
    ))
    .unwrap()
}

fn session_reply(request: &Value) -> Value {
    assert_eq!(request["schema"], "tatarus.approval.session-request.v1");
    assert_eq!(request["origin"], ORIGIN);
    assert_eq!(request["session"], SESSION);
    json!({
        "schema":"tatarus.approval.session.v1", "nonce":request["nonce"],
        "active":true, "origin":ORIGIN, "tenant":"finance", "person":"approver-1",
        "session_sha256":sha256(SESSION.as_bytes()), "expires_at":NOW.plus(Duration::from_secs(60)),
    })
}

fn delivery_reply(request: &Value) -> Value {
    assert_eq!(request["schema"], "tatarus.approval.notice-request.v1");
    json!({
        "schema":"tatarus.approval.delivery.v1", "status":"delivered",
        "delivery":request["delivery"], "delivered_at":NOW,
    })
}

struct Script {
    status: StatusCode,
    media_type: &'static str,
    blocked: bool,
    reply: Arc<dyn Fn(&Value) -> Value + Send + Sync>,
}

impl Script {
    fn json(reply: impl Fn(&Value) -> Value + Send + Sync + 'static) -> Self {
        Self {
            status: StatusCode::OK,
            media_type: "application/json",
            blocked: false,
            reply: Arc::new(reply),
        }
    }
}

struct Peer {
    config: PeerConfig,
    client: Client,
    clock: Arc<ManualClock>,
    requests: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Value>>>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Peer {
    async fn start(path: &'static str, script: Script) -> Self {
        let domain = TrustDomain::parse("approval.example").unwrap();
        let ca = DevCa::generate(&domain).unwrap();
        let clock = Arc::new(ManualClock::new(NOW));
        let identity = |subject: &SpiffeId| {
            let issued = ca
                .issue_workload(subject, None, Duration::from_secs(3600), NOW)
                .unwrap();
            IdentitySource::fixed(
                WorkloadIdentity::from_pem(
                    issued.cert_chain_pem().as_bytes(),
                    issued.private_key_pem().as_bytes(),
                    ca.bundle_pem().as_bytes(),
                )
                .unwrap(),
                clock.clone(),
            )
        };
        let server_id = id("independent-authority");
        let tls = server_config(
            identity(&server_id),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain]),
                require_pod_uid: false,
            },
        )
        .unwrap();
        let client = Client::new(identity(&id("approval-host")));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handler_requests = requests.clone();
        let handler_seen = seen.clone();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let handler = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
                let requests = handler_requests.clone();
                let seen = handler_seen.clone();
                let reply = script.reply.clone();
                async move {
                    assert_eq!(peer.spiffe_id(), &id("approval-host"));
                    requests.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(request.method(), http::Method::POST);
                    assert_eq!(request.uri().path(), path);
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    seen.lock().unwrap().push(request.clone());
                    if script.blocked {
                        std::future::pending::<()>().await;
                    }
                    Response::builder()
                        .status(script.status)
                        .header(http::header::CONTENT_TYPE, script.media_type)
                        .body(Full::new(Bytes::from(
                            serde_json::to_vec(&reply(&request)).unwrap(),
                        )))
                        .unwrap()
                }
            };
            let _report = serve(
                listener,
                tls,
                ServerLimits {
                    shutdown_grace: Duration::from_millis(50),
                    ..ServerLimits::default()
                },
                handler,
                async {
                    let _closed = stopped.await;
                },
            )
            .await;
        });
        Self {
            config: PeerConfig {
                host: address.ip().to_string(),
                port: address.port(),
                identity: server_id,
                timeout_ms: 1000,
            },
            client,
            clock,
            requests,
            seen,
            stop,
            task,
        }
    }

    fn session(&self, peer: PeerConfig) -> SessionAuthenticator {
        SessionAuthenticator::new(
            SessionConfig {
                peer,
                tenant: Namespace::parse("finance").unwrap(),
                origin: ORIGIN.to_owned(),
                rp_id: "approval.example".to_owned(),
                max_session_ttl_ms: 60_000,
            },
            self.client.clone(),
            self.clock.clone(),
        )
        .unwrap()
    }

    async fn stop(self) {
        let _closed = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(3), self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

fn notice() -> (Delivery, IndependentNoticeView) {
    let h = sha256(b"reviewed synthetic request");
    let delivery = Delivery {
        tenant: Namespace::parse("finance").unwrap(),
        recipient: PersonId::parse("approver-1").unwrap(),
        ticket: TicketId::from_random([1; 16]),
        h,
        rule: RuleId::parse("finance::two-person-rule").unwrap(),
        nonce: [7; 32],
    };
    let notice = IndependentNoticeView {
        ticket_id: delivery.ticket.as_str().to_owned(),
        h_prefixed: h.to_prefixed(),
        tool: sanitize_display_text("annotate_record", 100),
        target: sanitize_display_text("https://records.example", 100),
        scopes: vec![sanitize_display_text("record:annotate", 100)],
        key_arguments: vec![sanitize_display_text("record=synthetic-1", 100)],
        code: NoticeCode::Compare(CompareCode::for_digest(&h)),
        total_truncated_fields: 0,
    };
    (delivery, notice)
}

async fn deliver(peer: &Peer, config: PeerConfig) -> Option<(Delivery, UnixMillis)> {
    let mut notifier = RemoteNotifier::new(config, peer.client.clone()).unwrap();
    tokio::task::spawn_blocking(move || {
        let (delivery, notice) = notice();
        notifier.deliver(&delivery, &notice)
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_is_authenticated_over_tls_with_a_fresh_nonce_for_every_action() {
    let peer = Peer::start(SESSION_PATH, Script::json(session_reply)).await;
    let authenticator = peer.session(peer.config.clone());
    let mut headers = http::HeaderMap::new();
    headers.insert(http::header::ORIGIN, ORIGIN.parse().unwrap());
    for _ in 0..2 {
        let authenticated = authenticator
            .authenticate_headers(&headers, SESSION)
            .await
            .unwrap();
        let login = authenticated.login();
        assert_eq!(login.origin, ORIGIN);
        assert_eq!(login.tenant.as_str(), "finance");
        assert_eq!(login.person.as_str(), "approver-1");
        assert_eq!(login.session, sha256(SESSION.as_bytes()));
        assert_eq!(login.expires, NOW.plus(Duration::from_secs(60)));
    }
    assert_eq!(peer.requests.load(Ordering::SeqCst), 2);
    {
        let seen = peer.seen.lock().unwrap();
        assert_ne!(seen[0]["nonce"], seen[1]["nonce"]);
        assert_eq!(seen[0]["nonce"].as_str().unwrap().len(), 43);
    }
    peer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_refuses_each_mismatched_authority_field_from_the_authenticated_peer() {
    let cases = [
        ("nonce", json!("a-different-request")),
        ("active", json!(false)),
        ("origin", json!("https://agent.example")),
        ("tenant", json!("other-tenant")),
        ("session_sha256", json!(sha256(b"another session"))),
        ("expires_at", json!(NOW)),
        ("expires_at", json!(NOW.plus(Duration::from_millis(60_001)))),
        ("schema", json!("tatarus.approval.session.v2")),
        ("unknown_authority", json!(true)),
    ];
    for (field, value) in cases {
        let peer = Peer::start(
            SESSION_PATH,
            Script::json(move |request| {
                let mut reply = session_reply(request);
                reply[field] = value.clone();
                reply
            }),
        )
        .await;
        assert!(
            matches!(
                peer.session(peer.config.clone())
                    .authenticate(ORIGIN, SESSION)
                    .await,
                Err(AdapterError::Denied)
            ),
            "authority field {field} was not rejected"
        );
        assert_eq!(peer.requests.load(Ordering::SeqCst), 1);
        peer.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_browser_origin_or_session_syntax_sends_no_request_to_the_idp() {
    let peer = Peer::start(SESSION_PATH, Script::json(session_reply)).await;
    let authenticator = peer.session(peer.config.clone());
    for (origin, session) in [
        ("https://agent.example", SESSION),
        (ORIGIN, ""),
        (ORIGIN, "session with spaces"),
    ] {
        assert!(matches!(
            authenticator.authenticate(origin, session).await,
            Err(AdapterError::Denied)
        ));
    }
    let mut headers = http::HeaderMap::new();
    assert!(matches!(
        authenticator.authenticate_headers(&headers, SESSION).await,
        Err(AdapterError::Denied)
    ));
    headers.append(http::header::ORIGIN, ORIGIN.parse().unwrap());
    headers.append(http::header::ORIGIN, ORIGIN.parse().unwrap());
    assert!(matches!(
        authenticator.authenticate_headers(&headers, SESSION).await,
        Err(AdapterError::Denied)
    ));
    headers.clear();
    headers.insert(
        http::header::ORIGIN,
        http::HeaderValue::from_bytes(&[0xff]).unwrap(),
    );
    assert!(matches!(
        authenticator.authenticate_headers(&headers, SESSION).await,
        Err(AdapterError::Denied)
    ));
    assert_eq!(peer.requests.load(Ordering::SeqCst), 0);
    peer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paired_configuration_refuses_one_identity_for_login_and_delivery() {
    let peer = Peer::start(SESSION_PATH, Script::json(session_reply)).await;
    let config = ApprovalAdaptersConfig {
        session: SessionConfig {
            peer: peer.config.clone(),
            tenant: Namespace::parse("finance").unwrap(),
            origin: ORIGIN.to_owned(),
            rp_id: "approval.example".to_owned(),
            max_session_ttl_ms: 60_000,
        },
        notifier: peer.config.clone(),
    };
    assert!(matches!(
        config.build(peer.client.clone(), peer.clock.clone()),
        Err(AdapterError::Config)
    ));
    assert_eq!(peer.requests.load(Ordering::SeqCst), 0);
    peer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neither_adapter_sends_http_to_an_unexpected_spiffe_identity() {
    let peer = Peer::start(SESSION_PATH, Script::json(session_reply)).await;
    let wrong = PeerConfig {
        identity: id("different-authority"),
        ..peer.config.clone()
    };
    assert!(matches!(
        peer.session(wrong.clone())
            .authenticate(ORIGIN, SESSION)
            .await,
        Err(AdapterError::Unavailable)
    ));
    assert!(deliver(&peer, wrong).await.is_none());
    assert_eq!(peer.requests.load(Ordering::SeqCst), 0);
    peer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notifier_accepts_only_the_independently_confirmed_exact_delivery() {
    let peer = Peer::start(DELIVERY_PATH, Script::json(delivery_reply)).await;
    let (actual, when) = deliver(&peer, peer.config.clone()).await.unwrap();
    assert!(actual == notice().0);
    assert_eq!(when, NOW);
    assert_eq!(peer.requests.load(Ordering::SeqCst), 1);
    {
        let seen = peer.seen.lock().unwrap();
        assert_eq!(seen[0]["notice"]["ticket_id"], notice().0.ticket.as_str());
        assert_eq!(seen[0]["notice"]["tool"], "annotate_record");
        assert_eq!(seen[0]["notice"]["scopes"], json!(["record:annotate"]));
        assert_eq!(seen[0]["notice"]["code"]["mode"], "compare");
    }
    peer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notice_for_another_ticket_or_digest_is_never_sent() {
    let peer = Peer::start(DELIVERY_PATH, Script::json(delivery_reply)).await;
    for replace_ticket in [true, false] {
        let mut notifier = RemoteNotifier::new(peer.config.clone(), peer.client.clone()).unwrap();
        let result = tokio::task::spawn_blocking(move || {
            let (expected, mut notice) = notice();
            if replace_ticket {
                notice.ticket_id = TicketId::from_random([2; 16]).as_str().to_owned();
            } else {
                notice.h_prefixed = sha256(b"another request").to_prefixed();
            }
            notifier.deliver(&expected, &notice)
        })
        .await
        .unwrap();
        assert!(result.is_none());
    }
    assert_eq!(peer.requests.load(Ordering::SeqCst), 0);
    peer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_or_substituted_notifications_never_become_delivery_confirmations() {
    let cases = [
        ("/status", json!("queued")),
        ("/delivery/tenant", json!("other-tenant")),
        ("/delivery/recipient", json!("other-person")),
        ("/delivery/ticket", json!(TicketId::from_random([2; 16]))),
        ("/delivery/h", json!(sha256(b"another request"))),
        ("/delivery/rule", json!("finance::another-rule")),
        ("/delivery/nonce", json!("different-delivery")),
        ("/schema", json!("tatarus.approval.delivery.v2")),
    ];
    for (field, value) in cases {
        let peer = Peer::start(
            DELIVERY_PATH,
            Script::json(move |request| {
                let mut reply = delivery_reply(request);
                *reply.pointer_mut(field).unwrap() = value.clone();
                reply
            }),
        )
        .await;
        assert!(
            deliver(&peer, peer.config.clone()).await.is_none(),
            "accepted {field}"
        );
        assert_eq!(
            peer.requests.load(Ordering::SeqCst),
            1,
            "no automatic retry"
        );
        peer.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unavailable_delivery_cannot_outlive_its_whole_operation_deadline() {
    let mut script = Script::json(delivery_reply);
    script.blocked = true;
    let peer = Peer::start(DELIVERY_PATH, script).await;
    let started = std::time::Instant::now();
    assert!(deliver(&peer, peer.config.clone()).await.is_none());
    assert_eq!(
        peer.requests.load(Ordering::SeqCst),
        1,
        "the authenticated request reached the peer"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "deadline was not bounded"
    );
    peer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_and_untyped_replies_cannot_authenticate_a_session_or_a_delivery() {
    for (status, media_type) in [
        (StatusCode::TEMPORARY_REDIRECT, "application/json"),
        (StatusCode::OK, "text/plain"),
    ] {
        let mut session = Script::json(session_reply);
        session.status = status;
        session.media_type = media_type;
        let peer = Peer::start(SESSION_PATH, session).await;
        assert!(matches!(
            peer.session(peer.config.clone())
                .authenticate(ORIGIN, SESSION)
                .await,
            Err(AdapterError::Denied)
        ));
        assert_eq!(peer.requests.load(Ordering::SeqCst), 1);
        peer.stop().await;

        let mut notification = Script::json(delivery_reply);
        notification.status = status;
        notification.media_type = media_type;
        let peer = Peer::start(DELIVERY_PATH, notification).await;
        assert!(deliver(&peer, peer.config.clone()).await.is_none());
        assert_eq!(peer.requests.load(Ordering::SeqCst), 1);
        peer.stop().await;
    }
}
