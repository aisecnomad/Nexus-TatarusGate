//! Local PostgreSQL primary and physical standby with disposable credentials.
//! The administrator and replication connections require SCRAM over TLS.
//! The writer uses its own certificate authority and a restricted role.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use super::*;
use tatarus_core::{SystemClock, TrustDomain};
use tatarus_crypto::{Secret, Zeroizing, sha256};
use tatarus_devpki::{DevCa, IssuedIdentity};
use tatarus_net::WorkloadIdentity;

struct Cluster {
    root: tempfile::TempDir,
    address: SocketAddr,
}

fn run(cmd: &mut Command) -> String {
    let output = cmd.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn private(path: &Path, value: &str) {
    let mut file = fs::OpenOptions::new()
        .mode(0o600)
        .create_new(true)
        .write(true)
        .open(path)
        .unwrap();
    file.write_all(value.as_bytes()).unwrap();
}

fn address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

impl Cluster {
    fn start(server: &IssuedIdentity, ca: &DevCa, client_ca: &DevCa) -> Self {
        let cluster = Cluster {
            root: tempfile::tempdir().unwrap(),
            address: address(),
        };
        let path = cluster.root.path();
        let data = path.join("primary");
        let password =
            Zeroizing::new(sha256(Secret::<32>::random().unwrap().expose_secret()).to_hex());
        private(&path.join("init"), &password);
        run(Command::new("initdb")
            .arg("-D")
            .arg(&data)
            .args([
                "--no-locale",
                "-A",
                "scram-sha-256",
                "-U",
                "postgres",
                "--pwfile",
            ])
            .arg(path.join("init")));
        fs::remove_file(path.join("init")).unwrap();
        private(
            &path.join("pgpass"),
            &Zeroizing::new(format!(
                "{}:*:postgres:{}\n",
                cluster.address,
                password.as_str()
            )),
        );
        fs::write(path.join("ca.pem"), ca.bundle_pem()).unwrap();
        fs::write(data.join("server.crt"), server.cert_chain_pem()).unwrap();
        private(&data.join("server.key"), server.private_key_pem());
        fs::write(data.join("writer-ca.crt"), client_ca.bundle_pem()).unwrap();
        fs::write(
            data.join("pg_hba.conf"),
            "hostssl replication postgres 127.0.0.1/32 scram-sha-256
hostssl postgres postgres 127.0.0.1/32 scram-sha-256
hostssl postgres proof_writer 127.0.0.1/32 cert map=writers
host all all all reject\n",
        )
        .unwrap();
        fs::write(
            data.join("pg_ident.conf"),
            "writers \"TatarusGate development workload certificate\" proof_writer\n",
        )
        .unwrap();
        let mut config = fs::OpenOptions::new()
            .append(true)
            .open(data.join("postgresql.conf"))
            .unwrap();
        writeln!(
            config,
            "listen_addresses='127.0.0.1'
unix_socket_directories=''
ssl=on
ssl_min_protocol_version='TLSv1.3'
ssl_ca_file='writer-ca.crt'"
        )
        .unwrap();
        cluster.launch("primary", cluster.address.port());
        cluster.sql(include_str!(
            "../../../tatarus-exchange-proof/sql/replay.sql"
        ));
        cluster.sql(
            "CREATE ROLE proof_writer LOGIN;
            GRANT USAGE ON SCHEMA tatarus_proof TO proof_writer;
            GRANT EXECUTE ON FUNCTION tatarus_proof.consume(text,uuid,bigint) TO proof_writer",
        );
        run(cluster
            .client("pg_basebackup")
            .args(["--checkpoint=fast", "-R", "-D"])
            .arg(path.join("standby")));
        cluster.launch("standby", address().port());
        cluster.sql("ALTER SYSTEM SET synchronous_standby_names='*'");
        cluster.sql("SELECT pg_reload_conf()");
        let until = Instant::now().checked_add(Duration::from_secs(10)).unwrap();
        while cluster.sql("SELECT count(*) FROM pg_stat_replication WHERE state='streaming' AND sync_state='sync'") != "1" {
            assert!(Instant::now() < until, "standby did not synchronise");
            std::thread::sleep(Duration::from_millis(50));
        }
        // A streaming standby may still be replaying the base backup. Require
        // it to apply a real commit before exercising the 50ms request budget.
        cluster.sql("SET synchronous_commit=remote_apply; CREATE TABLE fixture_ready (id int)");
        cluster
    }

    fn client(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.env("PGSSLMODE", "verify-ca")
            .env("PGSSLROOTCERT", self.root.path().join("ca.pem"))
            .env("PGPASSFILE", self.root.path().join("pgpass"))
            .env("PGCONNECT_TIMEOUT", "5")
            .args([
                "-w",
                "-h",
                "127.0.0.1",
                "-p",
                &self.address.port().to_string(),
                "-U",
                "postgres",
            ]);
        cmd
    }

    fn sql(&self, sql: &str) -> String {
        run(self.client("psql").args([
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-d",
            "postgres",
            "-c",
            sql,
        ]))
    }

    fn launch(&self, name: &str, port: u16) {
        let path = self.root.path();
        run(Command::new("pg_ctl")
            .arg("-D")
            .arg(path.join(name))
            .arg("-l")
            .arg(path.join(format!("{name}.log")))
            .env("PGSSLMODE", "verify-ca")
            .env("PGSSLROOTCERT", path.join("ca.pem"))
            .env("PGPASSFILE", path.join("pgpass"))
            .args(["-o", &format!("-p {port}"), "-w", "-t", "10", "start"]));
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for name in ["standby", "primary"] {
            let _stopped = Command::new("pg_ctl")
                .arg("-D")
                .arg(self.root.path().join(name))
                .args(["-m", "immediate", "-t", "10", "-w", "stop"])
                .output();
        }
    }
}

#[tokio::test]
#[ignore = "requires unprivileged PostgreSQL 17+ server and client binaries"]
async fn postgres_nonce_survives_writer_restart_and_refuses_lost_session() {
    let domain = TrustDomain::parse("replay.test").unwrap();
    let ca = DevCa::generate(&domain).unwrap();
    let writer_ca = DevCa::generate(&domain).unwrap();
    let server = SpiffeId::parse("spiffe://replay.test/ns/trust/sa/postgres").unwrap();
    let client = SpiffeId::parse("spiffe://replay.test/ns/trust/sa/tokend").unwrap();
    let actor = SpiffeId::parse("spiffe://replay.test/ns/finance/sa/planner").unwrap();
    let ttl = Duration::from_secs(300);
    let cert = ca
        .issue_workload(&server, None, ttl, SystemClock.now())
        .unwrap();
    let leaf = writer_ca
        .issue_workload(&client, None, ttl, SystemClock.now())
        .unwrap();
    let source = IdentitySource::fixed(
        WorkloadIdentity::from_pem(
            leaf.cert_chain_pem().as_bytes(),
            leaf.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap(),
        Arc::new(SystemClock),
    );
    let db = Cluster::start(&cert, &ca, &writer_ca);
    let config = |identity: &SpiffeId| Database {
        address: db.address,
        identity: identity.clone(),
        database: "postgres".into(),
        writer: "proof_writer".into(),
    };
    assert!(
        config(&client)
            .open(source.clone(), Requirements::default())
            .await
            .is_err()
    );
    let writer = config(&server)
        .open(source.clone(), Requirements::default())
        .await
        .unwrap();
    let expiry = SystemClock.now().plus(Duration::from_secs(60));
    let nonce = Jti::from_random([3; 16]);
    writer.consume(&actor, &nonce, expiry).await.unwrap();
    drop(writer);
    let restart = config(&server)
        .open(source.clone(), Requirements::default())
        .await
        .unwrap();
    assert_eq!(
        restart.consume(&actor, &nonce, expiry).await,
        Err(ReplayError::AlreadyUsed)
    );
    let terminate =
        "SELECT pg_terminate_backend(pid, 1000) FROM pg_stat_activity WHERE usename='proof_writer'";
    assert_eq!(db.sql(terminate), "t");
    let fresh = Jti::from_random([4; 16]);
    assert_eq!(
        restart.consume(&actor, &fresh, expiry).await,
        Err(ReplayError::Unavailable)
    );
    restart
        .consume(&actor, &Jti::from_random([5; 16]), expiry)
        .await
        .unwrap();
    assert_eq!(db.sql("SELECT count(*) FROM tatarus_proof.nonce"), "2");
    drop(restart);
    let federation = Requirements {
        federation: true,
        cumulative: false,
    };
    // Proof-only deployments work before the migration. An OIDC service
    // cannot start until both the function and the scoped grant exist.
    assert!(
        config(&server)
            .open(source.clone(), federation)
            .await
            .is_err()
    );
    db.sql(include_str!(
        "../../../tatarus-exchange-proof/sql/federation.sql"
    ));
    assert!(
        config(&server)
            .open(source.clone(), federation)
            .await
            .is_err()
    );
    db.sql(
        "GRANT EXECUTE ON FUNCTION tatarus_proof.consume_federated(bytea,bigint) TO proof_writer",
    );
    let open = async || {
        Authority::Postgres(Box::new(
            config(&server)
                .open(source.clone(), federation)
                .await
                .unwrap(),
        ))
    };
    let first = open().await;
    let second = open().await;
    let key = sha256(b"test federation admission");
    let until = SystemClock.now().plus(Duration::from_secs(3500));
    let (a, b) = tokio::join!(
        first.admit_federated(key, until),
        second.admit_federated(key, until)
    );
    assert!(matches!(
        (a, b),
        (Ok(()), Err(ReplayError::AlreadyUsed)) | (Err(ReplayError::AlreadyUsed), Ok(()))
    ));
    drop((first, second));
    let restarted = open().await;
    assert_eq!(
        restarted.admit_federated(key, until).await,
        Err(ReplayError::AlreadyUsed)
    );
    assert_eq!(db.sql(terminate), "t");
    assert_eq!(
        restarted
            .admit_federated(sha256(b"after disconnect"), until)
            .await,
        Err(ReplayError::Unavailable)
    );
    assert_eq!(
        restarted.admit_federated(key, until).await,
        Err(ReplayError::AlreadyUsed)
    );
    assert_eq!(db.sql("SELECT count(*) FROM tatarus_proof.nonce"), "3");

    drop(restarted);
    let both = Requirements {
        federation: true,
        cumulative: true,
    };
    let connect = async || config(&server).open(source.clone(), both).await;
    assert!(connect().await.is_err());
    db.sql(include_str!(
        "../../../tatarus-exchange-proof/sql/cumulative.sql"
    ));
    assert!(connect().await.is_err());
    db.sql("GRANT EXECUTE ON FUNCTION tatarus_proof.reserve_mint(bytea,bytea,bytea,bytea,numeric,numeric,bigint,bigint) TO proof_writer");
    db.sql("GRANT SELECT ON tatarus_proof.limited_mint TO proof_writer");
    assert!(connect().await.is_err());
    db.sql("REVOKE SELECT ON tatarus_proof.limited_mint FROM proof_writer");
    let first = connect().await.unwrap();
    let second = connect().await.unwrap();
    let charge = |op: u8, user: u8, agent: u8, amount: u64| LimitedMint {
        operation: sha256(&[0, op]),
        mint: sha256(&[1, op]),
        user: sha256(&[2, user]),
        agent: sha256(&[3, agent]),
        amount,
        ceiling: 100,
        window: Duration::from_secs(3600),
        expires_at: SystemClock.now().plus(Duration::from_secs(60)),
    };
    use tatarus_postgres_replay::MintReservationError;
    let exhausted = Err(MintReservationError::OverLimit);
    let reused = Err(MintReservationError::Duplicate);
    // Each pair would fit independently. Exercise both lock dimensions.
    for (a, b) in [
        (charge(1, 1, 1, 60), charge(2, 1, 2, 60)),
        (charge(3, 3, 3, 60), charge(4, 4, 3, 60)),
    ] {
        let (one, two) = tokio::join!(first.reserve_mint(&a), second.reserve_mint(&b));
        assert!(
            (one == Ok(()) && two == exhausted) || (one == exhausted && two == Ok(())),
            "{one:?} {two:?}"
        );
    }
    assert_eq!(
        db.sql("SELECT count(*),sum(amount) FROM tatarus_proof.limited_mint"),
        "2|120"
    );
    drop(first);
    drop(second);
    let fresh = connect().await.unwrap();
    assert_eq!(fresh.reserve_mint(&charge(5, 1, 5, 41)).await, exhausted);
    assert_eq!(fresh.reserve_mint(&charge(6, 5, 3, 41)).await, exhausted);
    let last = charge(7, 1, 3, 40);
    fresh.reserve_mint(&last).await.unwrap();
    let mut duplicate = charge(7, 8, 8, 10);
    duplicate.mint = sha256(b"resigned");
    assert_eq!(fresh.reserve_mint(&duplicate).await, reused);
    let mut duplicate_token = charge(8, 8, 8, 10);
    duplicate_token.mint = last.mint;
    assert_eq!(fresh.reserve_mint(&duplicate_token).await, reused);
    assert_eq!(
        db.sql("SELECT count(*),sum(amount) FROM tatarus_proof.limited_mint"),
        "3|160"
    );
    assert_eq!(db.sql(terminate), "t");
    assert_eq!(
        fresh.reserve_mint(&charge(9, 9, 9, 25)).await,
        Err(MintReservationError::Unavailable)
    );
    assert_eq!(fresh.reserve_mint(&charge(10, 1, 6, 1)).await, exhausted);
    let mut wide = charge(11, 10, 10, u64::MAX);
    wide.ceiling = u64::MAX;
    fresh.reserve_mint(&wide).await.unwrap();
    assert_eq!(fresh.reserve_mint(&charge(12, 10, 10, 1)).await, exhausted);
    // Simulate the end of a rolling window without sleeping an hour.
    db.sql("SET synchronous_commit=remote_apply; UPDATE tatarus_proof.limited_mint SET reserved_ms=reserved_ms-3601000");
    fresh.reserve_mint(&charge(13, 1, 3, 100)).await.unwrap();
    assert_eq!(fresh.reserve_mint(&duplicate).await, reused);
    assert_eq!(
        db.sql("SELECT count(*) FROM tatarus_proof.limited_mint"),
        "5"
    );

    // The same gate must apply through the actual mTLS exchange route.
    use limited::Path::{Direct, Forwarded, LateConflict, ReceiptOutage, Vouched};
    let count = "SELECT count(*),sum(amount) FROM tatarus_proof.limited_mint WHERE reserved_ms > (extract(epoch FROM clock_timestamp())*1000)::bigint - 3600000";
    assert_eq!(db.sql(count), "1|100");
    limited::exchange(Some(connect().await.unwrap()), 70, 60, Vouched, 401).await;
    limited::exchange(None, 71, 60, Direct, 503).await;
    assert_eq!(db.sql(count), "1|100");
    limited::exchange(Some(connect().await.unwrap()), 72, 60, Direct, 200).await;
    assert_eq!(db.sql(count), "2|160");
    // Duplicate operation with an amount that fits must have its own verdict.
    limited::exchange(Some(connect().await.unwrap()), 72, 10, Direct, 403).await;
    limited::exchange(Some(connect().await.unwrap()), 73, 60, Direct, 429).await;
    // PostgreSQL remembers 60 while the restarted service has empty local totals.
    // A definite refusal of 90 must leave the next 20 usable on this same tree.
    let mut restarted =
        limited::exchange(Some(connect().await.unwrap()), 74, 90, Forwarded, 429).await;
    assert_eq!(db.sql(count), "2|160");
    limited::exchange_again(&mut restarted, 75, 20, Forwarded, 200).await;
    drop(restarted);
    assert_eq!(db.sql(count), "3|180");
    // A late intent conflict withholds the token even when the WAL acknowledges it.
    limited::exchange(Some(connect().await.unwrap()), 78, 10, LateConflict, 503).await;
    assert_eq!(db.sql(count), "4|190");
    // A lost Receipt WAL acknowledgement never refunds an uncertain debit.
    limited::exchange(Some(connect().await.unwrap()), 76, 10, ReceiptOutage, 503).await;
    assert_eq!(db.sql(count), "5|200");
    limited::exchange(Some(connect().await.unwrap()), 77, 1, Forwarded, 429).await;
    assert_eq!(db.sql(count), "5|200");
}
