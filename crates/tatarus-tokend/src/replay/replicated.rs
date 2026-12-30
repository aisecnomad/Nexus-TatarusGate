//! Local PostgreSQL primary and physical standby with disposable credentials.
//! The administrator and replication connections require SCRAM over TLS.
//! The writer uses its own certificate authority and a restricted role.
#![cfg(test)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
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
    standby: SocketAddr,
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

impl Cluster {
    fn start(server: &IssuedIdentity, ca: &DevCa, client_ca: &DevCa) -> Self {
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        let cluster = Cluster {
            root: tempfile::tempdir().unwrap(),
            address: first.local_addr().unwrap(),
            standby: second.local_addr().unwrap(),
        };
        drop((first, second));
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
                "{}:*:postgres:{2}\n{}:*:postgres:{2}\n",
                cluster.address,
                cluster.standby,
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
        cluster.sql("CREATE TABLE fixture_ready (id int)");
        cluster.replicate("standby");
        cluster
    }

    fn replicate(&self, name: &str) {
        run(self
            .client("pg_basebackup", self.address)
            .args(["--checkpoint=fast", "-R", "-D"])
            .arg(self.root.path().join(name)));
        self.launch(name, self.standby.port());
        self.sql("ALTER SYSTEM SET synchronous_standby_names='*'");
        self.sql("SELECT pg_reload_conf()");
        let until = Instant::now().checked_add(Duration::from_secs(10)).unwrap();
        while self.sql("SELECT count(*) FROM pg_stat_replication WHERE state='streaming' AND sync_state='sync'") != "1" {
            assert!(Instant::now() < until, "standby did not synchronise");
            std::thread::sleep(Duration::from_millis(50));
        }
        // A streaming standby may still be replaying the base backup. Require
        // it to apply a real commit before exercising the 50ms request budget.
        self.sql("SET synchronous_commit=remote_apply; INSERT INTO fixture_ready VALUES (1)");
        assert_eq!(self.sql_at(self.standby, "SELECT pg_is_in_recovery()"), "t");
    }

    fn client(&self, program: &str, address: SocketAddr) -> Command {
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
                &address.port().to_string(),
                "-U",
                "postgres",
            ]);
        cmd
    }

    fn sql(&self, sql: &str) -> String {
        self.sql_at(self.address, sql)
    }

    fn sql_at(&self, address: SocketAddr, sql: &str) -> String {
        run(self.client("psql", address).args([
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-d",
            "postgres",
            "-c",
            sql,
        ]))
    }

    // Compare the complete state without printing any of the retained identifiers.
    fn state(&self, address: SocketAddr) -> String {
        self.sql_at(
            address,
            "SELECT 'n' || row_to_json(n)::text FROM tatarus_proof.nonce n
             UNION ALL SELECT 'w' || row_to_json(w)::text FROM tatarus_proof.collection w
             UNION ALL SELECT 'm' || row_to_json(m)::text FROM tatarus_proof.limited_mint m
             ORDER BY 1",
        )
    }

    fn fence_and_promote(&mut self) {
        // Explicit apply barrier before stopping the only writer. No old
        // data directory may be started on the previous timeline afterward.
        self.sql("SET synchronous_commit=remote_apply; INSERT INTO fixture_ready VALUES (2)");
        let before = self.state(self.address);
        assert!(!before.is_empty() && self.state(self.standby) == before);
        let path = self.root.path();
        let data = path.join("primary");
        run(Command::new("pg_ctl").arg("-D").arg(&data).args([
            "-m",
            "immediate",
            "-w",
            "-t",
            "10",
            "stop",
        ]));
        fs::rename(&data, path.join("fenced-primary")).unwrap();
        assert!(TcpStream::connect(self.address).is_err());
        assert!(
            !Command::new("pg_ctl")
                .arg("-D")
                .arg(&data)
                .args(["-w", "-t", "2", "start"])
                .output()
                .unwrap()
                .status
                .success()
        );
        run(Command::new("pg_ctl")
            .arg("-D")
            .arg(path.join("standby"))
            .args(["-w", "-t", "10", "promote"]));
        std::mem::swap(&mut self.address, &mut self.standby);
        assert!(TcpStream::connect(self.standby).is_err());
        assert_eq!(self.sql("SELECT pg_is_in_recovery()"), "f");
        assert!(
            self.state(self.address) == before,
            "promotion lost durable state"
        );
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
        for name in ["replacement", "standby", "primary"] {
            let _stopped = Command::new("pg_ctl")
                .arg("-D")
                .arg(self.root.path().join(name))
                .args(["-m", "immediate", "-t", "10", "-w", "stop"])
                .output();
        }
    }
}

/// The first call on the killed session must already have failed closed.
/// Only probe with a known duplicate or an exhausted allocation. A cold
/// reconnect can spend the entire production deadline on TLS and grants.
/// Never repeat a write that might legitimately succeed, a wrong verdict
/// or an early error. Persistent unavailability also fails the drill.
async fn expect_reconnected_denial<E: Eq + std::fmt::Debug>(
    unavailable: E,
    expected: E,
    mut probe: impl AsyncFnMut() -> Result<(), E>,
) {
    assert_ne!(unavailable, expected);
    for attempt in 1..=4 {
        let started = Instant::now();
        let answer = probe().await;
        if answer.as_ref() != Err(&unavailable) || started.elapsed() < POSTGRES || attempt == 4 {
            assert_eq!(answer, Err(expected), "reconnect probe {attempt}");
            return;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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
    let mut db = Cluster::start(&cert, &ca, &writer_ca);
    let original = db.address;
    // Cold setup performs TLS, authentication and privilege checks only.
    // A busy runner can exhaust the production budget here. Give setup a
    // bounded number of fresh sessions on deadline expiry, never retry an
    // early failure or a transaction. A timeout cannot prove a denied grant.
    let preflight = async |address, identity: &SpiffeId, required| {
        let mut timeouts = 0_u8;
        loop {
            let config = Database {
                address,
                identity: identity.clone(),
                database: "postgres".into(),
                writer: "proof_writer".into(),
            };
            let started = Instant::now();
            let result = config.open(source.clone(), required).await;
            if !matches!(result, Err(ReplayError::Unavailable)) || started.elapsed() < POSTGRES {
                return result;
            }
            timeouts = timeouts.saturating_add(1);
            assert!(
                timeouts < 4,
                "PostgreSQL setup repeatedly exceeded its deadline"
            );
        }
    };
    assert!(
        preflight(original, &client, Requirements::default())
            .await
            .is_err()
    );
    let writer = preflight(original, &server, Requirements::default())
        .await
        .unwrap();
    let expiry = SystemClock.now().plus(Duration::from_secs(60));
    let nonce = Jti::from_random([3; 16]);
    // A write can be durable even when its acknowledgement misses the
    // deadline. Report only the stage, verdict and elapsed time. Never
    // retry it or treat a later successful read as an acknowledgement.
    let commit_once = async |writer: &Writer, nonce: &Jti, stage: &str| {
        let started = Instant::now();
        let result = writer.consume(&actor, nonce, expiry).await;
        let elapsed = started.elapsed();
        assert_eq!(
            result,
            Ok(()),
            "{stage} nonce admission took {elapsed:?} with a {POSTGRES:?} budget"
        );
    };
    commit_once(&writer, &nonce, "initial").await;
    drop(writer);
    let restart = preflight(original, &server, Requirements::default())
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
    // Prove that the reconnected writer still rejects the original nonce
    // before asking it to commit a fresh one exactly once.
    expect_reconnected_denial(
        ReplayError::Unavailable,
        ReplayError::AlreadyUsed,
        async || restart.consume(&actor, &nonce, expiry).await,
    )
    .await;
    assert_eq!(db.sql("SELECT count(*) FROM tatarus_proof.nonce"), "1");
    commit_once(&restart, &Jti::from_random([5; 16]), "post-reconnect").await;
    assert_eq!(db.sql("SELECT count(*) FROM tatarus_proof.nonce"), "2");
    drop(restart);
    let federation = Requirements {
        federation: true,
        cumulative: false,
    };
    // Proof-only deployments work before the migration. An OIDC service
    // cannot start until both the function and the scoped grant exist.
    assert!(preflight(original, &server, federation).await.is_err());
    db.sql(include_str!(
        "../../../tatarus-exchange-proof/sql/federation.sql"
    ));
    assert!(preflight(original, &server, federation).await.is_err());
    db.sql(
        "GRANT EXECUTE ON FUNCTION tatarus_proof.consume_federated(bytea,bigint) TO proof_writer",
    );
    let open = async || {
        Authority::Postgres(Box::new(
            preflight(original, &server, federation).await.unwrap(),
        ))
    };
    let first = open().await;
    let second = open().await;
    let key = sha256(b"test federation admission");
    let until = SystemClock.now().plus(Duration::from_secs(3500));
    let started = Instant::now();
    let (a, b) = tokio::join!(
        first.admit_federated(key, until),
        second.admit_federated(key, until)
    );
    let elapsed = started.elapsed();
    assert!(
        matches!(
            (&a, &b),
            (Ok(()), Err(ReplayError::AlreadyUsed)) | (Err(ReplayError::AlreadyUsed), Ok(()))
        ),
        "concurrent federation admissions took {elapsed:?} with a {POSTGRES:?} budget each, results {a:?} and {b:?}"
    );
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
    expect_reconnected_denial(
        ReplayError::Unavailable,
        ReplayError::AlreadyUsed,
        async || restarted.admit_federated(key, until).await,
    )
    .await;
    assert_eq!(db.sql("SELECT count(*) FROM tatarus_proof.nonce"), "3");

    drop(restarted);
    let both = Requirements {
        federation: true,
        cumulative: true,
    };
    let connect = async || preflight(original, &server, both).await;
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
    let over_limit = charge(10, 1, 6, 1);
    expect_reconnected_denial(
        MintReservationError::Unavailable,
        MintReservationError::OverLimit,
        async || fresh.reserve_mint(&over_limit).await,
    )
    .await;
    assert_eq!(
        db.sql("SELECT count(*),sum(amount) FROM tatarus_proof.limited_mint"),
        "3|160"
    );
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
    // Withhold both responses. The late-conflict receipt exists and the lost
    // WAL acknowledgement is ambiguous. Neither reservation may be refunded.
    limited::exchange(Some(connect().await.unwrap()), 78, 10, LateConflict, 503).await;
    assert_eq!(db.sql(count), "3|170");
    limited::exchange(Some(connect().await.unwrap()), 76, 10, ReceiptOutage, 503).await;
    assert_eq!(db.sql(count), "4|180");
    let provider =
        tatarus_crypto::SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Es256).unwrap();
    limited::federated_root(connect().await.unwrap(), &provider, false).await;
    let stale = connect().await.unwrap();
    db.fence_and_promote();
    // A pre-cutover connection cannot mint through the old authority.
    limited::exchange(Some(stale), 75, 20, Direct, 503).await;
    let promoted = async || preflight(db.address, &server, both).await;
    // The initial backup predates quorum configuration. A writable server
    // alone is insufficient, and the old endpoint must never accept writes.
    assert!(promoted().await.is_err());
    db.replicate("replacement");
    assert!(connect().await.is_err());
    assert_eq!(db.sql(count), "4|180");
    let recovered = promoted().await.unwrap();
    assert_eq!(
        recovered.consume(&actor, &nonce, expiry).await,
        Err(ReplayError::AlreadyUsed)
    );
    let federation = Authority::Postgres(Box::new(recovered));
    assert_eq!(
        federation.admit_federated(key, until).await,
        Err(ReplayError::AlreadyUsed)
    );
    limited::federated_root(promoted().await.unwrap(), &provider, true).await;
    // A fresh service has no local totals. Duplicate and over-limit attempts
    // must reach distinct decisions without a new receipt or another debit.
    for operation in [72, 76, 78] {
        limited::exchange(Some(promoted().await.unwrap()), operation, 10, Direct, 403).await;
    }
    limited::exchange(Some(promoted().await.unwrap()), 79, 21, Direct, 429).await;
    assert_eq!(db.sql(count), "4|180");
    // A definite refusal leaves the last 20 usable on this same tree.
    let mut restarted =
        limited::exchange(Some(promoted().await.unwrap()), 74, 90, Forwarded, 429).await;
    limited::exchange_again(&mut restarted, 75, 20, Forwarded, 200).await;
    drop(restarted);
    assert_eq!(db.sql(count), "5|200");
    limited::exchange(Some(promoted().await.unwrap()), 77, 1, Forwarded, 429).await;
    assert_eq!(db.sql(count), "5|200");
    assert_eq!(db.sql_at(db.standby, count), "5|200");

    // Delay remote_apply past the client's deadline on the replacement.
    // The old connection cannot return a successful mint. Resolve the
    // unknown outcome from both servers before trying the same operation.
    let delayed = promoted().await.unwrap();
    let uncertain = charge(81, 81, 81, 45);
    db.sql_at(db.standby, "SELECT pg_wal_replay_pause()");
    let started = Instant::now();
    let result = delayed.reserve_mint(&uncertain).await;
    let elapsed = started.elapsed();
    db.sql_at(db.standby, "SELECT pg_wal_replay_resume()");
    assert_eq!(result, Err(MintReservationError::Unavailable));
    assert!(
        elapsed >= POSTGRES,
        "early failure before the commit deadline"
    );
    db.sql("SET synchronous_commit=remote_apply; INSERT INTO fixture_ready VALUES (3)");
    assert_eq!(db.sql(count), "6|245");
    assert_eq!(db.sql_at(db.standby, count), "6|245");
    let resolved = promoted().await.unwrap();
    assert_eq!(resolved.reserve_mint(&uncertain).await, reused);
    for request in [charge(82, 81, 82, 56), charge(83, 83, 81, 56)] {
        assert_eq!(resolved.reserve_mint(&request).await, exhausted);
    }
    assert_eq!(db.sql(count), "6|245");
    assert!(
        db.state(db.address) == db.state(db.standby),
        "replacement state differs"
    );
}
