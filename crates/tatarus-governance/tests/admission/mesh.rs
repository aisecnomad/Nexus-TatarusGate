//! Two independent mTLS observers, one signed findings ingress and a
//! PostgreSQL-backed decision on the original peer at each dispatch.
use super::{
    Clock, DATABASE, Database, DevCa, PATIENCE, ScopeName, SystemClock, WRITER, database_client,
    identity, m_tls, post, sign, signing_pin, tenant, tls_policy, trust_domain,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::StatusCode;
use tatarus_core::{ManualClock, SpiffeId, TrustTier, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_governance::discovery::mesh::{AttestedMesh, MeshCatalog};
use tatarus_governance::discovery::webhook::{Findings, MeshSource};
use tatarus_governance::discovery::{self, PostgresAdmission, PostgresLedger, ScannerPin};
use tatarus_net::{
    Client, Destination, ExpectedServer, ServerLimits, empty_response, serve, server_config,
};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

fn scope() -> ScopeName {
    ScopeName::parse("cluster:reference").unwrap()
}

#[derive(Debug, Clone)]
struct ObservationClock(Arc<ManualClock>);

impl Clock for ObservationClock {
    fn now(&self) -> UnixMillis {
        self.0.now()
    }
}

async fn sample(ca: &DevCa, names: &[&str]) -> (AttestedMesh<ObservationClock>, ObservationClock) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let observer = identity("observer");
    let destination = Destination {
        address: listener.local_addr().unwrap().into(),
        expected: ExpectedServer::Exact(observer.clone()),
    };
    let started = SystemClock.now();
    let tls = server_config(m_tls(ca, &observer, started), tls_policy()).unwrap();
    let (sender, mut receiver) = mpsc::channel(16);
    let (stop, shutdown) = oneshot::channel::<()>();
    let handle = tokio::spawn(serve(
        listener,
        tls,
        ServerLimits::default(),
        move |_, peer| {
            let sender = sender.clone();
            async move {
                sender.send(peer.as_ref().clone()).await.unwrap();
                empty_response(StatusCode::NO_CONTENT)
            }
        },
        async {
            let _stop = shutdown.await;
        },
    ));
    let mut peers = Vec::new();
    for name in names {
        let client = Client::new(m_tls(ca, &identity(name), started));
        assert_eq!(
            post(&client, &destination, "/observe", vec![]).await.0,
            StatusCode::NO_CONTENT
        );
        peers.push(
            tokio::time::timeout(PATIENCE, receiver.recv())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    stop.send(()).unwrap();
    handle.await.unwrap();
    let catalog = MeshCatalog {
        tenant: tenant(),
        scope: scope(),
        generation: 9,
        trust_domain: trust_domain(),
        approved: BTreeMap::from([(identity("registered"), TrustTier::new(1).unwrap())]),
        platform: BTreeSet::from([identity("platform"), identity("scanner")]),
        backend_count: 40,
    };
    // A busy registered peer must not crowd out other observations.
    let repeated = peers.first().unwrap().clone();
    peers.resize(4097, repeated);
    let clock = ObservationClock(Arc::new(ManualClock::new(SystemClock.now())));
    let survey = AttestedMesh::capture(catalog, started, &peers, clock.clone()).unwrap();
    (survey, clock)
}

pub(super) async fn exercise(database: &Database, ca: &DevCa, reader: Arc<PostgresAdmission>) {
    database.sql(
        DATABASE,
        "INSERT INTO tatarus_discovery.scope(tenant,scope,scanner,generation,backend_count)
 VALUES('finance','cluster:reference','spiffe://discovery.test/ns/finance/sa/scanner',9,40)",
    );
    let names = ["registered", "platform", "a-shadow", "b-shadow", "c-shadow"];
    let foreign = SpiffeId::parse("spiffe://foreign.test/ns/finance/sa/registered").unwrap();
    assert!(
        reader
            .state(&tenant(), &scope(), 9, &foreign, SystemClock.now())
            .await
            .is_err()
    );
    let (observer, observer_clock) = sample(ca, &names).await;
    assert!(
        observer
            .load(&tenant(), &super::discovery_scope())
            .await
            .is_err()
    );
    // The unconfirmed name sorts first. It cannot use one of the two holds.
    let (scanner, scanner_clock) = sample(
        ca,
        &[
            "registered",
            "platform",
            "a-shadow",
            "b-shadow",
            "c-shadow",
            "a-absent",
        ],
    )
    .await;
    let started = SystemClock.now();
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let pin = ScannerPin {
        identity: identity("scanner"),
        scope: scope(),
        signer: signing_pin(&signer, started),
    };
    let writer = PostgresLedger::attach(
        database_client(
            m_tls(ca, &identity("database-client"), started),
            database,
            WRITER,
        )
        .await,
        DATABASE,
    )
    .await
    .unwrap();
    let findings = Arc::new(Findings::new(writer, pin, observer, SystemClock).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = Destination {
        address: listener.local_addr().unwrap().into(),
        expected: ExpectedServer::Exact(identity("mesh-gateway")),
    };
    let tls = server_config(m_tls(ca, &identity("mesh-gateway"), started), tls_policy()).unwrap();
    let (stop, shutdown) = oneshot::channel::<()>();
    let effects = Arc::new(AtomicUsize::new(0));
    let backend = effects.clone();
    let admission = reader.clone();
    let handle = tokio::spawn(serve(
        listener,
        tls,
        ServerLimits::default(),
        move |request, peer| {
            let findings = findings.clone();
            let reader = reader.clone();
            let backend = backend.clone();
            async move {
                if request.uri().path() == "/v1/findings" {
                    return findings.handle(request, &peer).await;
                }
                if request.uri().path() != "/dispatch" {
                    return empty_response(StatusCode::NOT_FOUND);
                }
                match reader
                    .hold_for_peer(&tenant(), &scope(), 9, &peer, &SystemClock)
                    .await
                {
                    Ok(false) => {
                        backend.fetch_add(1, Ordering::SeqCst);
                        empty_response(StatusCode::NO_CONTENT)
                    }
                    Ok(true) => empty_response(StatusCode::FORBIDDEN),
                    Err(_) => empty_response(StatusCode::SERVICE_UNAVAILABLE),
                }
            }
        },
        async {
            let _stop = shutdown.await;
        },
    ));
    let scanner_client = Client::new(m_tls(ca, &identity("scanner"), started));
    let upload = |seq, complete| {
        scanner_clock.0.set(SystemClock.now());
        let report = scanner.scan(seq, complete).unwrap();
        assert_eq!(report.findings.len(), 4);
        post(
            &scanner_client,
            &destination,
            "/v1/findings",
            sign(discovery::PAYLOAD_TYPE, &report, &signer),
        )
    };
    let dispatch = async |name: &str| {
        let c = Client::new(m_tls(ca, &identity(name), started));
        post(&c, &destination, "/dispatch", vec![]).await.0
    };
    let holds = || {
        database.sql(
            DATABASE,
            "SELECT identity FROM tatarus_discovery.hold
             WHERE scope='cluster:reference' ORDER BY identity",
        )
    };
    // Audit and a signed incomplete scan both exercise the real receiver.
    assert_eq!(upload(1, true).await.0, StatusCode::NO_CONTENT);
    assert!(holds().is_empty());
    assert_eq!(dispatch("a-shadow").await, StatusCode::NO_CONTENT);
    database.sql(
        DATABASE,
        "UPDATE tatarus_discovery.scope SET mode='enforce' WHERE scope='cluster:reference'",
    );
    assert_eq!(upload(2, false).await.0, StatusCode::NO_CONTENT);
    assert!(holds().is_empty());
    let incomplete = database.sql(
        DATABASE,
        "SELECT frozen,complete_generation IS NULL FROM tatarus_discovery.scope
         WHERE scope='cluster:reference'",
    );
    assert_eq!(incomplete.trim(), "t|t");
    assert_eq!(upload(3, true).await.0, StatusCode::NO_CONTENT);
    assert_eq!(upload(3, true).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        holds().trim(),
        format!("{}\n{}", identity("a-shadow"), identity("b-shadow"))
    );
    let before = effects.load(Ordering::SeqCst);
    for name in ["a-shadow", "b-shadow"] {
        assert_eq!(dispatch(name).await, StatusCode::FORBIDDEN);
    }
    assert_eq!(effects.load(Ordering::SeqCst), before);
    for name in ["registered", "platform", "c-shadow", "a-absent"] {
        assert_eq!(dispatch(name).await, StatusCode::NO_CONTENT);
    }
    assert_eq!(
        effects.load(Ordering::SeqCst),
        before.checked_add(4).unwrap()
    );
    assert_eq!(
        database
            .sql(
                DATABASE,
                "SELECT frozen FROM tatarus_discovery.scope WHERE scope='cluster:reference'"
            )
            .trim(),
        "t"
    );
    // The controller's sample has expired, while the scanner is still live.
    // No report is accepted and there is no change to the durable freeze.
    observer_clock.0.advance(discovery::MAX_REPORT_AGE);
    assert_eq!(upload(4, true).await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        database
            .sql(
                DATABASE,
                "SELECT last_sequence, frozen FROM tatarus_discovery.scope
             WHERE scope='cluster:reference'",
            )
            .trim(),
        "3|t"
    );
    // Simulate an operator resolving the freeze after the complete scan.
    // Even then a completion marker cannot outlive the freshness window.
    let accepted = database.sql(
        DATABASE,
        "UPDATE tatarus_discovery.scope SET frozen=false
         WHERE scope='cluster:reference' RETURNING last_seen",
    );
    let accepted = UnixMillis(accepted.lines().next().unwrap().trim().parse().unwrap());
    for (now, open) in [
        (accepted, true),
        (accepted.plus(discovery::MAX_REPORT_AGE), false),
    ] {
        let state = admission
            .state(&tenant(), &scope(), 9, &identity("a-shadow"), now)
            .await
            .unwrap();
        assert_eq!(state.promotions_open, open);
        assert!(state.held);
    }

    let before = effects.load(Ordering::SeqCst);
    // The listener accepts this trust domain, but the request belongs to
    // another tenant. Never let a failed lookup become a clear decision.
    let outsider = SpiffeId::parse("spiffe://discovery.test/ns/research/sa/registered").unwrap();
    let client = Client::new(m_tls(ca, &outsider, started));
    assert_eq!(
        post(&client, &destination, "/dispatch", vec![]).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(effects.load(Ordering::SeqCst), before);
    database.sql(
        DATABASE,
        "REVOKE SELECT ON tatarus_discovery.hold FROM tatarus_eraser",
    );
    assert_eq!(
        dispatch("registered").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    database.sql(
        DATABASE,
        "GRANT SELECT ON tatarus_discovery.hold TO tatarus_eraser",
    );
    database.sql(
        DATABASE,
        "UPDATE tatarus_discovery.scope SET generation=10 WHERE scope='cluster:reference'",
    );
    assert_eq!(
        dispatch("registered").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(effects.load(Ordering::SeqCst), before);
    stop.send(()).unwrap();
    handle.await.unwrap();
}
