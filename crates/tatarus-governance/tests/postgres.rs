//! Discovery persistence acceptance over a real PostgreSQL mTLS session.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

#[path = "../../../tests/support/postgres.rs"]
mod fixture;
#[path = "postgres/promotion.rs"]
mod promotion;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fixture::{DATABASE, Database, WRITER};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Clock, Namespace, ScopeName, SpiffeId, SystemClock, TrustDomain, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, dsse};
use tatarus_devpki::DevCa;
use tatarus_governance::discovery::{
    self, Finding, LedgerError, Mode, POSTGRES_SCHEMA, PostgresLedger, Report, ReviewReason,
    ScannerPin, Snapshot, VerifiedReport,
};
use tatarus_governance::{EvidenceError, SigningPin};
use tatarus_net::{ExpectedServer, IdentitySource, WorkloadIdentity, client_config};
use tokio::net::TcpStream;
use tokio_postgres::{Config, NoTls, config::SslMode};

async fn ledger(
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    database: &Database,
) -> Result<PostgresLedger, LedgerError> {
    let client = client_config(source.clone(), ExpectedServer::Exact(server.clone())).unwrap();
    let tcp = TcpStream::connect(database.address).await.unwrap();
    let (stream, _) = client.connect_with_alpn(tcp, b"postgresql").await.unwrap();
    let (client, connection) = Config::new()
        .dbname(DATABASE)
        .user(WRITER)
        .ssl_mode(SslMode::Disable)
        .connect_raw(stream, NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _result = connection.await;
    });
    PostgresLedger::attach(client, DATABASE).await
}

fn identity(name: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://discovery.test/ns/finance/sa/{name}")).unwrap()
}

fn reload_writer(database: &Database, settings: &str, expected: &str) {
    let mut config = std::fs::OpenOptions::new()
        .append(true)
        .open(database.root.path().join("data/postgresql.conf"))
        .unwrap();
    writeln!(config, "{settings}").unwrap();
    drop(config);
    assert_eq!(
        database.sql(DATABASE, "SELECT pg_reload_conf()").trim(),
        "t"
    );
    let started = Instant::now();
    let probe = "SELECT current_setting('synchronous_commit') || '/' || current_setting('transaction_read_only')";
    while database.sql(DATABASE, probe).trim() != expected {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "writer settings did not reload"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn finding(name: &str) -> Finding {
    Finding {
        finding_id: ScopeName::parse(name).unwrap(),
        in_inventory: false,
        inside_mesh: true,
        classified: true,
        mesh_attested_id: identity(name).as_str().to_owned(),
        description: "disposable finding".to_owned(),
    }
}

fn verified(
    pin: &ScannerPin,
    signer: &SigningKey,
    report: &Report,
    now: UnixMillis,
) -> VerifiedReport {
    let payload = canonical_bytes_of(report).unwrap();
    let envelope = dsse::sign(discovery::PAYLOAD_TYPE, &payload, &[signer]).unwrap();
    discovery::verify(
        &canonical_bytes_of(&envelope).unwrap(),
        &pin.identity,
        pin,
        now,
    )
    .unwrap()
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17+ initdb, pg_basebackup, pg_ctl and psql on PATH"]
async fn scope_budget_and_replay_state_survive_new_sessions() {
    let now = SystemClock.now();
    let ttl = Duration::from_secs(300);
    let domain = TrustDomain::parse("discovery.test").unwrap();
    let server_ca = DevCa::generate(&domain).unwrap();
    let client_ca = DevCa::generate(&domain).unwrap();
    let server = identity("postgres");
    let server_cert = server_ca.issue_workload(&server, None, ttl, now).unwrap();
    let client_cert = client_ca
        .issue_workload(&identity("findings-writer"), None, ttl, now)
        .unwrap();
    let database = Database::start(&server_cert, &server_ca, &client_ca);
    let standby_cert = server_ca.issue_workload(&server, None, ttl, now).unwrap();
    let standby = promotion::standby(&database, &standby_cert);
    database.sql(DATABASE, POSTGRES_SCHEMA);
    database.sql(DATABASE, "GRANT USAGE ON SCHEMA tatarus_discovery TO tatarus_writer;
        GRANT SELECT ON tatarus_discovery.scope TO tatarus_writer;
        GRANT UPDATE (last_sequence, last_seen, frozen, complete_generation) ON tatarus_discovery.scope TO tatarus_writer;
        GRANT SELECT, INSERT ON tatarus_discovery.hold TO tatarus_writer;
        INSERT INTO tatarus_discovery.scope (tenant, scope, scanner, generation, backend_count)
        VALUES ('finance', 'cluster:north', 'spiffe://discovery.test/ns/finance/sa/scanner', 1, 100)");
    let source = IdentitySource::fixed(
        WorkloadIdentity::from_pem(
            client_cert.cert_chain_pem().as_bytes(),
            client_cert.private_key_pem().as_bytes(),
            server_ca.bundle_pem().as_bytes(),
        )
        .unwrap(),
        Arc::new(SystemClock),
    );
    let mut first = ledger(&source, &server, &database).await.unwrap();
    let mut second = ledger(&source, &server, &database).await.unwrap();
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let pin = ScannerPin {
        identity: identity("scanner"),
        scope: ScopeName::parse("cluster:north").unwrap(),
        signer: SigningPin {
            key_id: signer.key_id(),
            key: signer.public_key(),
            valid_from: now,
            valid_until: now.plus(ttl),
        },
    };
    let tenant = Namespace::parse("finance").unwrap();
    let approved = BTreeMap::new();
    let exempt = BTreeSet::new();
    let mesh = BTreeSet::from([
        identity("alpha"),
        identity("beta"),
        identity("gamma"),
        identity("delta"),
    ]);
    let view = Snapshot {
        tenant: &tenant,
        scope: &pin.scope,
        generation: 1,
        mesh_sampled_at: now,
        approved: &approved,
        platform: &exempt,
        mesh: &mesh,
        backend_count: 100,
    };
    let mut report = Report {
        tenant: tenant.clone(),
        scope: pin.scope.clone(),
        inventory_generation: 1,
        sequence: 1,
        issued_at: now,
        exit_code: 2,
        findings: vec![finding("alpha")],
    };

    assert!(
        first
            .active_holds(&tenant, &pin.scope, now)
            .await
            .unwrap()
            .is_empty()
    );
    let unknown_scope = ScopeName::parse("cluster:unknown").unwrap();
    assert!(matches!(
        first.active_holds(&tenant, &unknown_scope, now).await,
        Err(LedgerError::Evidence(EvidenceError::Scope))
    ));
    reload_writer(
        &database,
        "synchronous_commit = remote_apply",
        "remote_apply/off",
    );
    let decision = first
        .record(verified(&pin, &signer, &report, now), &view, now)
        .await
        .unwrap();
    assert_eq!(decision.mode, Mode::Audit);
    assert!(decision.response.holds.is_empty());
    reload_writer(&database, "synchronous_commit = on", "on/off");
    database.sql(
        DATABASE,
        "UPDATE tatarus_discovery.scope SET mode = 'enforce'",
    );
    report.sequence = 2;
    report.findings = vec![finding("alpha"), finding("beta"), finding("gamma")];
    let (one, two) = tokio::join!(
        first.record(verified(&pin, &signer, &report, now), &view, now),
        second.record(verified(&pin, &signer, &report, now), &view, now),
    );
    match (one, two) {
        (Ok(decision), Err(LedgerError::Evidence(_)))
        | (Err(LedgerError::Evidence(_)), Ok(decision)) => {
            assert_eq!(decision.response.holds.len(), 3);
        }
        _ => panic!("concurrent scope writers must commit one matching report"),
    }

    let acknowledged = first.active_holds(&tenant, &pin.scope, now).await.unwrap();
    assert_eq!(acknowledged.len(), 3);
    let mut incomplete = report.clone();
    incomplete.sequence = 3;
    incomplete.exit_code = 3;
    for (settings, expected) in [
        ("synchronous_commit = off", "off/off"),
        (
            "synchronous_commit = on\ndefault_transaction_read_only = on",
            "on/on",
        ),
    ] {
        reload_writer(&database, settings, expected);
        let read_refused = matches!(
            first.active_holds(&tenant, &pin.scope, now).await,
            Err(LedgerError::Unavailable)
        );
        let write_refused = matches!(
            second
                .record(verified(&pin, &signer, &incomplete, now), &view, now)
                .await,
            Err(LedgerError::Unavailable)
        );
        assert!(
            read_refused && write_refused,
            "settings {expected}, read refused {read_refused}, write refused {write_refused}"
        );
        assert_eq!(
            database.sql(DATABASE, "SELECT last_sequence, frozen, (SELECT count(*) FROM tatarus_discovery.hold) FROM tatarus_discovery.scope").trim(),
            "2|f|3"
        );
    }
    reload_writer(&database, "default_transaction_read_only = off", "on/off");
    assert_eq!(
        first.active_holds(&tenant, &pin.scope, now).await.unwrap(),
        acknowledged
    );
    drop(first);
    promotion::wait_for_replay(&database, &standby);
    assert!(matches!(
        ledger(&source, &server, &standby).await,
        Err(LedgerError::Unavailable)
    ));
    promotion::fence_and_promote(&database, &standby);
    assert!(matches!(
        second
            .record(verified(&pin, &signer, &report, now), &view, now)
            .await,
        Err(LedgerError::Unavailable)
    ));
    drop(second);
    let mut restarted = ledger(&source, &server, &standby).await.unwrap();
    assert_eq!(
        restarted
            .active_holds(&tenant, &pin.scope, now)
            .await
            .unwrap(),
        acknowledged
    );
    assert!(matches!(
        restarted
            .record(verified(&pin, &signer, &report, now), &view, now)
            .await,
        Err(LedgerError::Evidence(EvidenceError::Scope))
    ));
    report.sequence = 3;
    report.findings = vec![finding("delta")];
    let limited = restarted
        .record(verified(&pin, &signer, &report, now), &view, now)
        .await
        .unwrap();
    assert!(limited.response.holds.is_empty());
    assert_eq!(
        limited
            .response
            .review
            .get(&ScopeName::parse("delta").unwrap()),
        Some(&ReviewReason::Budget)
    );

    report.sequence = 4;
    report.exit_code = 3;
    let incomplete = restarted
        .record(verified(&pin, &signer, &report, now), &view, now)
        .await
        .unwrap();
    assert!(incomplete.promotions_frozen);
    assert!(incomplete.response.holds.is_empty());
    assert!(incomplete.response.review.is_empty());
    assert_eq!(
        restarted
            .active_holds(&tenant, &pin.scope, now)
            .await
            .unwrap(),
        acknowledged
    );
    // Include expired rows: retries and denials may not persist a fourth hold.
    assert_eq!(
        standby
            .sql(DATABASE, "SELECT count(*) FROM tatarus_discovery.hold")
            .trim(),
        "3"
    );
    assert_eq!(
        standby
            .sql(
                DATABASE,
                "SELECT last_sequence, frozen FROM tatarus_discovery.scope"
            )
            .trim(),
        "4|t"
    );
}
