//! Disposable, separate mTLS session and delivery authorities for the host
//! integration. These are protocol fixtures, not production IdP/notifier claims.

use super::*;
use std::sync::OnceLock;
use tatarus_extproc_server::approval_host::adapters::{
    ApprovalAdaptersConfig, PeerConfig, RemoteNotifier, SessionAuthenticator, SessionConfig,
};

pub(super) struct Adapters {
    pub(super) config: ApprovalAdaptersConfig,
    pub(super) authenticator: SessionAuthenticator,
    pub(super) notifier: RemoteNotifier,
    confirmed: Arc<AtomicUsize>,
    delivered: Arc<OnceLock<Sha256Digest>>,
    stopped: Vec<oneshot::Sender<()>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Adapters {
    pub(super) async fn start(
        ca: &DevCa,
        source: Arc<IdentitySource>,
        clock: Arc<tatarus_core::ManualClock>,
    ) -> Self {
        let confirmed = Arc::new(AtomicUsize::new(0));
        let delivered = Arc::new(OnceLock::new());
        let mut peers = Vec::new();
        let mut stopped = Vec::new();
        let mut tasks = Vec::new();
        for (name, session) in [("approval-idp", true), ("approval-delivery", false)] {
            let id = tatarus_core::SpiffeId::parse(&format!("spiffe://{DOMAIN}/{name}")).unwrap();
            let identity = identity_of(ca, &id, Some(&pod(name)), &clock);
            let tls = server_config(
                identity,
                ServerTlsPolicy {
                    allowed_trust_domains: BTreeSet::from([domain()]),
                    require_pod_uid: true,
                },
            )
            .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            peers.push(PeerConfig {
                host: "127.0.0.1".to_owned(),
                port: listener.local_addr().unwrap().port(),
                identity: id,
                timeout_ms: 1000,
            });
            let (stop, receiver) = oneshot::channel();
            stopped.push(stop);
            let confirmed = confirmed.clone();
            let delivered = delivered.clone();
            let clock = clock.clone();
            let handler = move |request: http::Request<hyper::body::Incoming>,
                                peer: Arc<tatarus_net::PeerIdentity>| {
                let confirmed = confirmed.clone();
                let delivered = delivered.clone();
                let clock = clock.clone();
                async move {
                    assert_eq!(peer.spiffe_id(), &engine());
                    let expected_path = if session {
                        "/v1/approval/session/introspect"
                    } else {
                        "/v1/approval/notices/deliver"
                    };
                    assert_eq!(request.uri().path(), expected_path);
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let response = if session {
                        assert_eq!(body["session"], "opaque-browser-session");
                        serde_json::json!({
                            "schema":"tatarus.approval.session.v1", "nonce":body["nonce"],
                            "active":true, "origin":webauthn::ORIGIN, "tenant":"finance",
                            "person":"person:requester", "session_sha256":sha256(b"opaque-browser-session"),
                            "expires_at":clock.now().plus(common::HOUR),
                        })
                    } else {
                        assert_eq!(body["delivery"]["recipient"], "person:requester");
                        assert_eq!(body["notice"]["code"]["mode"], "compare");
                        let ready = confirmed.load(Ordering::SeqCst) == 1;
                        if ready {
                            let notice = &body["notice"];
                            let digest = delivery_digest(notice, &notice["code"]["value"]);
                            assert!(delivered.set(digest).is_ok(), "multiple approval notices");
                        }
                        serde_json::json!({
                            "schema":"tatarus.approval.delivery.v1",
                            "status": if ready { "delivered" } else { "queued" },
                            "delivery":body["delivery"], "delivered_at":clock.now(),
                        })
                    };
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(
                            serde_json::to_vec(&response).unwrap(),
                        )))
                        .unwrap()
                }
            };
            tasks.push(tokio::spawn(async move {
                let _report =
                    tatarus_net::serve(listener, tls, ServerLimits::default(), handler, async {
                        let _received = receiver.await;
                    })
                    .await;
            }));
        }
        let delivery = peers.pop().unwrap();
        let session = peers.pop().unwrap();
        let config = ApprovalAdaptersConfig {
            session: SessionConfig {
                peer: session,
                tenant: Namespace::parse("finance").unwrap(),
                origin: webauthn::ORIGIN.to_owned(),
                rp_id: webauthn::RP_ID.to_owned(),
                max_session_ttl_ms: 3_600_000,
            },
            notifier: delivery,
        };
        let (authenticator, notifier) = config
            .clone()
            .build(tatarus_net::Client::new(source), clock)
            .unwrap();
        Self {
            config,
            authenticator,
            notifier,
            confirmed,
            delivered,
            stopped,
            tasks,
        }
    }

    pub(super) fn confirm_delivery(&self) {
        self.confirmed.store(1, Ordering::SeqCst);
    }

    pub(super) fn check_delivery(&self, page: &serde_json::Value) {
        let digest = delivery_digest(page, &page["compare_code"]);
        assert!(
            self.delivered.get() == Some(&digest),
            "signing page differs from delivered notice"
        );
    }

    pub(super) async fn stop(self) {
        let Self {
            authenticator,
            notifier,
            stopped,
            tasks,
            ..
        } = self;
        drop((authenticator, notifier));
        for stop in stopped {
            let _stopped = stop.send(());
        }
        for task in tasks {
            task.await.unwrap();
        }
    }
}

/// Compare the fields common to the two channels without logging a code.
fn delivery_digest(view: &serde_json::Value, code: &serde_json::Value) -> Sha256Digest {
    assert!(!code.as_str().unwrap().is_empty());
    let fields = [
        &view["ticket_id"],
        &view["h"],
        &view["tool"],
        &view["target"],
        &view["scopes"],
        code,
    ];
    sha256(&serde_json::to_vec(&fields).unwrap())
}
