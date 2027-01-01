//! The native Token Service and a real, certificate-authenticating PostgreSQL
//! share loopback inside a disposable network namespace. Only the SQL server
//! can accept the author's dedicated writer CA.

#![cfg(test)]

#[path = "postgres/promotion.rs"]
mod promotion;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::Method;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject};
use tatarus_core::{
    Clock, Jti, ManualClock, PodUid, ResourceUri, Sha256Digest, SpiffeId, SystemClock, TrustDomain,
    UnixMillis,
};
use tatarus_crypto::sig::{SignatureAlgorithm, SigningKey};
use tatarus_devpki::{DevCa, IssuedIdentity};
use tatarus_exchange_proof::{
    AsyncReplayStore, ExchangeRequest, ProofError, ReplayError, sign, verify_and_consume_async,
};
use tatarus_net::{IdentitySource, WorkloadIdentity};
use tatarus_postgres_replay::{
    AuthenticatorCounterError, GrantDebitError, GrantDebitItem, PostgresReplay,
};

const IMAGE: &str = "docker.io/library/postgres@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9";
const SCHEMA: &str = include_str!("../../tatarus-exchange-proof/sql/replay.sql");
const PORT: u16 = 55432;
const REPLICAS: [(&str, u16); 2] = [("r1", 55433), ("r2", 55434)];

fn command_ok(cmd: &mut Command) {
    let output = cmd.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

struct Database(tempfile::TempDir);

impl Database {
    fn new(server: &IssuedIdentity, writer_ca: &DevCa) -> Self {
        // The pinned image owns this anonymous, disk-backed data volume.
        // Docker removes it at exit. Replication timings must exercise fsync
        // on the backing filesystem, outside the container's /tmp tmpfs.
        let db = Self(tempfile::tempdir_in("/var/lib/postgresql/data").unwrap());
        let data = db.0.path().join("data");
        command_ok(Command::new("initdb").arg("-D").arg(&data).args([
            "-U",
            "postgres",
            "-A",
            "reject",
            "--no-locale",
        ]));
        fs::write(data.join("server.crt"), server.cert_chain_pem()).unwrap();
        let key = data.join("server.key");
        fs::write(&key, server.private_key_pem()).unwrap();
        fs::set_permissions(key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(data.join("writer-ca.crt"), writer_ca.bundle_pem()).unwrap();
        fs::write(data.join("pg_hba.conf"), "local all postgres trust\nlocal replication postgres trust\nhostssl postgres proof_writer,grant_writer,counter_writer,elevated 127.0.0.1/32 cert map=writers\nhost all all all reject\n").unwrap();
        // The test writer issuer signs only this writer. The database server
        // and the proof-producing agent use a different CA with the same CN.
        fs::write(data.join("pg_ident.conf"), "writers \"TatarusGate development workload certificate\" proof_writer\nwriters \"TatarusGate development workload certificate\" grant_writer\nwriters \"TatarusGate development workload certificate\" counter_writer\nwriters \"TatarusGate development workload certificate\" elevated\n").unwrap();
        let mut config = fs::OpenOptions::new()
            .append(true)
            .open(data.join("postgresql.conf"))
            .unwrap();
        writeln!(config, "listen_addresses = '127.0.0.1'\nport = {PORT}\nunix_socket_directories = '{}'\nssl = on\nssl_min_protocol_version = 'TLSv1.3'\nssl_ca_file = 'writer-ca.crt'", db.0.path().display()).unwrap();
        db.control("start");
        db.sql(SCHEMA);
        db.sql(include_str!(
            "../../tatarus-exchange-proof/sql/federation.sql"
        ));
        db.sql(include_str!(
            "../../tatarus-exchange-proof/sql/grant_counter.sql"
        ));
        db.sql(include_str!(
            "../../tatarus-exchange-proof/sql/authenticator_counter.sql"
        ));
        db.sql(
            "CREATE ROLE proof_writer LOGIN; CREATE ROLE elevated LOGIN SUPERUSER;
               CREATE ROLE grant_writer LOGIN; CREATE ROLE counter_writer LOGIN;
               GRANT USAGE ON SCHEMA tatarus_proof TO proof_writer, grant_writer, counter_writer;
               GRANT EXECUTE ON FUNCTION tatarus_proof.debit_grant(bytea,bytea,integer[],numeric[],numeric[],bigint[]) TO grant_writer;
               GRANT EXECUTE ON FUNCTION tatarus_proof.advance_authenticator_counter(text,bytea,bigint) TO counter_writer;
               GRANT EXECUTE ON FUNCTION tatarus_proof.consume(text,uuid,bigint) TO proof_writer;",
        );
        for (name, port) in REPLICAS {
            db.base_backup(name, PORT);
            db.replica(name, port, "start");
        }
        db.sql("ALTER SYSTEM SET synchronous_standby_names = 'ANY 2 (r1, r2)'");
        db.sql("SELECT pg_reload_conf()");
        db.wait_replicas(PORT, "r1,r2");
        // A streaming process can still be applying the base backup. Wait
        // for an actual WAL record to be applied on the configured quorum.
        db.sql("SET synchronous_commit=remote_apply; CREATE TABLE fixture_ready (id int)");
        db
    }

    fn replication_connection(&self, name: &str, primary: u16) -> String {
        format!(
            "host={} port={primary} user=postgres application_name={name}",
            self.0.path().display()
        )
    }

    fn base_backup(&self, name: &str, primary: u16) {
        let conninfo = self.replication_connection(name, primary);
        command_ok(
            Command::new("pg_basebackup")
                .args(["--checkpoint=fast", "-R", "-d", &conninfo, "-D"])
                .arg(self.0.path().join(name)),
        );
    }

    fn replica(&self, name: &str, port: u16, op: &str) {
        let mut cmd = Command::new("pg_ctl");
        cmd.arg("-D")
            .arg(self.0.path().join(name))
            .arg("-l")
            .arg(self.0.path().join(format!("{name}.log")))
            .args(["-w", "-m", "fast"]);
        if op == "start" {
            cmd.args(["-o", &format!("-p {port}")]);
        }
        command_ok(cmd.arg(op));
    }

    fn query(&self, port: u16, sql: &str) -> String {
        let res = self
            .psql()
            .args(["-p", &port.to_string(), "-c", sql])
            .output()
            .unwrap();
        assert!(
            res.status.success(),
            "{}",
            String::from_utf8_lossy(&res.stderr)
        );
        String::from_utf8(res.stdout).unwrap().trim().to_owned()
    }

    fn wait_replicas(&self, primary: u16, names: &str) {
        let until = Instant::now().checked_add(Duration::from_secs(15)).unwrap();
        let members = "SELECT string_agg(application_name, ',' ORDER BY application_name)
            FROM pg_stat_replication WHERE state='streaming' AND sync_state='quorum'";
        while self.query(primary, members) != names {
            assert!(
                Instant::now() < until,
                "synchronous standby membership did not become {names}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Streaming membership can appear before the standbys have applied the
    /// primary's newest WAL. A write acknowledged under `remote_apply` shows
    /// that the configured quorum is applying WAL again.
    fn apply_barrier(&self, primary: u16) {
        self.query(
            primary,
            "SET synchronous_commit=remote_apply; INSERT INTO fixture_ready (id) VALUES (0)",
        );
    }

    fn control(&self, op: &str) {
        let output = Command::new("pg_ctl")
            .arg("-D")
            .arg(self.0.path().join("data"))
            .arg("-l")
            .arg(self.0.path().join("postgres.log"))
            .args(["-w", "-m", "fast", op])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stderr),
            fs::read_to_string(self.0.path().join("postgres.log")).unwrap_or_default()
        );
    }

    fn psql(&self) -> Command {
        let mut cmd = Command::new("psql");
        cmd.env("PGCONNECT_TIMEOUT", "2");
        cmd.env("PGOPTIONS", "-c statement_timeout=5000");
        cmd.args(["-XqAtw", "-v", "ON_ERROR_STOP=1", "-h"])
            .arg(self.0.path())
            .args(["-p", &PORT.to_string(), "-U", "postgres", "-d", "postgres"]);
        cmd
    }

    fn sql(&self, statement: &str) {
        command_ok(self.psql().arg("-c").arg(statement));
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        for name in ["r1", "r2", "r3"] {
            let _stopped = Command::new("pg_ctl")
                .arg("-D")
                .arg(self.0.path().join(name))
                .args(["-w", "-m", "immediate", "stop"])
                .output();
        }
        let _stopped = Command::new("pg_ctl")
            .arg("-D")
            .arg(self.0.path().join("data"))
            .args(["-w", "-m", "immediate", "stop"])
            .output();
    }
}

fn identity(leaf: &IssuedIdentity, ca: &DevCa, clock: &Arc<ManualClock>) -> Arc<IdentitySource> {
    IdentitySource::fixed(
        WorkloadIdentity::from_pem(
            leaf.cert_chain_pem().as_bytes(),
            leaf.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap(),
        clock.clone(),
    )
}

async fn writer(
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    addr: SocketAddr,
) -> PostgresReplay {
    // Each connect still has the production 50 ms deadline. Retry only
    // connection establishment here. Nonce admission is retried only by
    // `answered`, and only after a fail-closed timeout.
    let until = Instant::now().checked_add(Duration::from_secs(3)).unwrap();
    loop {
        if let Ok(db) = PostgresReplay::connect(
            source.clone(),
            server.clone(),
            addr,
            "postgres",
            "proof_writer",
        )
        .await
        {
            return db;
        }
        assert!(
            Instant::now() < until,
            "could not establish authenticated writer connection"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// How long one admission after a restart or promotion may keep answering
/// `Unavailable` before the drill fails.
const SETTLE: Duration = Duration::from_secs(15);

/// An authenticated writer session that the drill replaces when the store
/// retires it.
struct Session<'a> {
    store: PostgresReplay,
    source: &'a Arc<IdentitySource>,
    server: &'a SpiffeId,
    addr: SocketAddr,
}

impl<'a> Session<'a> {
    async fn open(source: &'a Arc<IdentitySource>, server: &'a SpiffeId, addr: SocketAddr) -> Self {
        Self::adopt(writer(source, server, addr).await, source, server, addr)
    }

    fn adopt(
        store: PostgresReplay,
        source: &'a Arc<IdentitySource>,
        server: &'a SpiffeId,
        addr: SocketAddr,
    ) -> Self {
        Self {
            store,
            source,
            server,
            addr,
        }
    }
}

/// Hands each admission to the writer and keeps the nonce the verifier asked
/// it to store, so the drill can find that row on the standbys.
struct Recording<'a> {
    store: &'a PostgresReplay,
    nonce: Mutex<Option<Jti>>,
}

impl<'a> Recording<'a> {
    fn new(store: &'a PostgresReplay) -> Self {
        Self {
            store,
            nonce: Mutex::new(None),
        }
    }

    fn nonce(&self) -> Option<Jti> {
        self.nonce.lock().unwrap().clone()
    }
}

impl AsyncReplayStore for Recording<'_> {
    async fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        *self.nonce.lock().unwrap() = Some(nonce.clone());
        self.store.consume(actor, nonce, expires_at).await
    }
}

/// Runs `attempt` until the store gives an answer other than `Unavailable`,
/// and returns that answer for the caller to assert exactly.
///
/// Every outcome commits under `remote_apply` within the production
/// `deadline::POSTGRES` (50 ms). When a shared runner's storage is slower
/// than that, the store answers `Unavailable` and retires the session. That
/// is the fail-closed contract, not a defect, and a deployed caller sees it
/// as a refusal. After a restart or a promotion the drill therefore opens a
/// new session and asks again. An `Ok`, an `AlreadyUsed` or any other error
/// goes straight back to the caller, so a committed proof that is accepted
/// again still fails the drill on the first attempt. An attempt that must
/// admit a proof signs a fresh one each time. A proof whose commit timed out
/// may or may not be stored, so only acknowledged proofs are checked later.
async fn answered<T>(
    what: &str,
    session: &mut Session<'_>,
    mut attempt: impl AsyncFnMut(&PostgresReplay) -> Result<T, ProofError>,
) -> Result<T, ProofError> {
    let until = Instant::now().checked_add(SETTLE).unwrap();
    let mut timeouts = 0_u32;
    loop {
        match attempt(&session.store).await {
            Err(ProofError::Replay(ReplayError::Unavailable)) => {
                timeouts = timeouts.saturating_add(1);
                assert!(
                    Instant::now() < until,
                    "{what}: still Unavailable after {timeouts} fail-closed timeouts"
                );
                eprintln!("{what}: fail-closed timeout {timeouts}, opening a new session");
                session.store = writer(session.source, session.server, session.addr).await;
            }
            answer => return answer,
        }
    }
}

async fn federation_writer(
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    addr: SocketAddr,
) -> PostgresReplay {
    let until = Instant::now().checked_add(SETTLE).unwrap();
    loop {
        if let Ok(db) = writer(source, server, addr).await.with_federation().await {
            return db;
        }
        assert!(Instant::now() < until, "federated replay writer not ready");
    }
}

async fn race_federated(
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    addr: SocketAddr,
    expiry: UnixMillis,
) -> Sha256Digest {
    let until = Instant::now().checked_add(SETTLE).unwrap();
    let mut round = 0_u64;
    loop {
        round = round.saturating_add(1);
        let key = tatarus_crypto::sha256(&round.to_be_bytes());
        let left = federation_writer(source, server, addr).await;
        let right = federation_writer(source, server, addr).await;
        let (a, b) = tokio::join!(
            left.consume_federated(&key, expiry),
            right.consume_federated(&key, expiry)
        );
        assert!(
            !(a.is_ok() && b.is_ok()),
            "double admission for one provider token"
        );
        if a == Err(ReplayError::Unavailable) || b == Err(ReplayError::Unavailable) {
            // Never resubmit a key whose commit status is unknown.
            assert!(
                Instant::now() < until,
                "federated replay race did not settle"
            );
            continue;
        }
        assert!(matches!(
            (a, b),
            (Ok(()), Err(ReplayError::AlreadyUsed)) | (Err(ReplayError::AlreadyUsed), Ok(()))
        ));
        return key;
    }
}

async fn assert_federated_replay(
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    addr: SocketAddr,
    key: &Sha256Digest,
    expiry: UnixMillis,
) {
    let until = Instant::now().checked_add(SETTLE).unwrap();
    loop {
        let db = federation_writer(source, server, addr).await;
        match db.consume_federated(key, expiry).await {
            Err(ReplayError::AlreadyUsed) => return,
            Err(ReplayError::Unavailable) => {
                assert!(Instant::now() < until, "replay check did not settle")
            }
            Ok(()) => panic!("reopened a committed federated credential"),
        }
    }
}

// Three independent authenticated sessions compete for one unit of one grant.
// Gateway-local accounting remains outside this fixture.
async fn race_grant_writers(
    db: &Database,
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    addr: SocketAddr,
    expires: UnixMillis,
) {
    let connect = || {
        PostgresReplay::connect_grant_counter(
            source.clone(),
            server.clone(),
            addr,
            "postgres",
            "grant_writer",
        )
    };
    let charges = [GrantDebitItem {
        clause: 0,
        amount: 1,
        max: 1,
        window_ms: 60_000,
    }];
    let ops = [1, 2, 3].map(|id| Sha256Digest::from_bytes([id; 32]));
    let until = Instant::now().checked_add(SETTLE).unwrap();
    loop {
        assert!(Instant::now() < until, "grant debit race did not settle");
        let (Ok(a), Ok(b), Ok(c)) = (connect().await, connect().await, connect().await) else {
            continue;
        };
        let grant = Sha256Digest::from_bytes(tatarus_crypto::random::random_array().unwrap());
        let (first, second, third) = tokio::join!(
            a.debit_grant(grant, ops[0], &charges, expires),
            b.debit_grant(grant, ops[1], &charges, expires),
            c.debit_grant(grant, ops[2], &charges, expires),
        );
        drop((a, b, c));
        let results = [first, second, third];
        let wins = results.iter().filter(|r| r.is_ok()).count();
        assert!(wins <= 1, "{results:?}");
        assert!(!results.contains(&Err(GrantDebitError::Duplicate)));
        if results.contains(&Err(GrantDebitError::Unavailable)) {
            // An unacknowledged commit may have consumed this grant. Start
            // over with a new grant and never retry an ambiguous debit.
            continue;
        }
        let winner = results.iter().position(Result::is_ok).expect("one winner");
        let mut decisions = [Err(GrantDebitError::OverLimit); 3];
        decisions[winner] = Ok(());
        assert_eq!(results, decisions);
        let Ok(reopened) = connect().await else {
            continue;
        };
        let fresh = Sha256Digest::from_bytes([4; 32]);
        let denied = reopened.debit_grant(grant, fresh, &charges, expires).await;
        if denied == Err(GrantDebitError::Unavailable) {
            continue;
        }
        assert_eq!(denied, Err(GrantDebitError::OverLimit));

        // The primary and both synchronous standbys must have exactly the
        // acknowledged operation, with no charge for any refused operation.
        let rows = format!(
            "SELECT encode(operation_key, 'hex'), clause_idx, amount
             FROM tatarus_proof.grant_debit WHERE grant_key = decode('{}', 'hex')",
            grant.to_hex()
        );
        let expected = format!("{}|0|1", ops[winner].to_hex());
        for port in [PORT, REPLICAS[0].1, REPLICAS[1].1] {
            assert_eq!(db.query(port, &rows), expected);
        }
        return;
    }
}

async fn exercise_separate_counters(
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    addr: SocketAddr,
    expires: UnixMillis,
) {
    // A slow or ambiguous commit can only be retried with fresh test data.
    let until = Instant::now().checked_add(SETTLE).unwrap();
    loop {
        assert!(
            Instant::now() < until,
            "dedicated counter writers did not settle"
        );
        let Ok(grants) = PostgresReplay::connect_grant_counter(
            source.clone(),
            server.clone(),
            addr,
            "postgres",
            "grant_writer",
        )
        .await
        else {
            continue;
        };
        let Ok(auth) = PostgresReplay::connect_authenticator_counter(
            source.clone(),
            server.clone(),
            addr,
            "postgres",
            "counter_writer",
        )
        .await
        else {
            continue;
        };
        let key = Sha256Digest::from_bytes(tatarus_crypto::random::random_array().unwrap());
        let op = Sha256Digest::from_bytes([1; 32]);
        let other = Sha256Digest::from_bytes([2; 32]);
        let debit = GrantDebitItem {
            clause: 1,
            amount: 7,
            max: 10,
            window_ms: 60_000,
        };
        let exceeds = GrantDebitItem {
            clause: 2,
            amount: 11,
            ..debit
        };
        let denied = grants
            .debit_grant(key, op, &[debit, exceeds], expires)
            .await;
        if denied == Err(GrantDebitError::Unavailable) {
            continue;
        }
        assert_eq!(denied, Err(GrantDebitError::OverLimit));
        // The rejected two-clause charge must not leave any part committed.
        let allowed = grants.debit_grant(key, op, &[debit], expires).await;
        if allowed == Err(GrantDebitError::Unavailable) {
            continue;
        }
        assert_eq!(allowed, Ok(()));
        let duplicate = grants.debit_grant(key, op, &[debit], expires).await;
        if duplicate == Err(GrantDebitError::Unavailable) {
            continue;
        }
        assert_eq!(duplicate, Err(GrantDebitError::Duplicate));
        let denied = grants.debit_grant(key, other, &[debit], expires).await;
        if denied == Err(GrantDebitError::Unavailable) {
            continue;
        }
        assert_eq!(denied, Err(GrantDebitError::OverLimit));

        let advance = auth
            .advance_authenticator_counter("example.org", key.as_bytes(), 1, expires)
            .await;
        if advance == Err(AuthenticatorCounterError::Unavailable) {
            continue;
        }
        assert_eq!(advance, Ok(()));
        let replay = auth
            .advance_authenticator_counter("example.org", key.as_bytes(), 1, expires)
            .await;
        if replay == Err(AuthenticatorCounterError::Unavailable) {
            continue;
        }
        assert_eq!(replay, Err(AuthenticatorCounterError::Rollback));
        break;
    }
}

async fn exercise() {
    let now = SystemClock.now();
    let clock = Arc::new(ManualClock::new(now));
    let domain = TrustDomain::parse("replay.test").unwrap();
    let ca = DevCa::generate(&domain).unwrap();
    let writer_ca = DevCa::generate(&domain).unwrap();
    let server = SpiffeId::parse("spiffe://replay.test/ns/trust/sa/postgres").unwrap();
    let service = SpiffeId::parse("spiffe://replay.test/ns/trust/sa/token").unwrap();
    let actor = SpiffeId::parse("spiffe://replay.test/ns/finance/sa/agent").unwrap();
    let pod = PodUid::parse("7adca999-f6f4-45dc-846e-9ce753bd5615").unwrap();
    let ttl = Duration::from_secs(3600);
    let database_cert = ca.issue_workload(&server, None, ttl, now).unwrap();
    let service_cert = writer_ca.issue_workload(&service, None, ttl, now).unwrap();
    let agent_cert = ca.issue_workload(&actor, Some(&pod), ttl, now).unwrap();
    let source = identity(&service_cert, &ca, &clock);
    let db = Database::new(&database_cert, &writer_ca);
    let addr = SocketAddr::from(([127, 0, 0, 1], PORT));
    for (id, expected, user) in [
        (source.clone(), actor.clone(), "proof_writer"),
        (
            identity(&agent_cert, &ca, &clock),
            server.clone(),
            "proof_writer",
        ),
        (source.clone(), server.clone(), "elevated"),
        (source.clone(), server.clone(), "grant_writer"),
        (source.clone(), server.clone(), "counter_writer"),
    ] {
        assert!(
            PostgresReplay::connect(id, expected, addr, "postgres", user)
                .await
                .is_err()
        );
    }
    // Reject an otherwise valid writer that can exercise both authorities.
    db.sql("GRANT EXECUTE ON FUNCTION tatarus_proof.advance_authenticator_counter(text,bytea,bigint) TO grant_writer");
    assert!(
        PostgresReplay::connect_grant_counter(
            source.clone(),
            server.clone(),
            addr,
            "postgres",
            "grant_writer",
        )
        .await
        .is_err()
    );
    assert!(
        PostgresReplay::connect_authenticator_counter(
            source.clone(),
            server.clone(),
            addr,
            "postgres",
            "grant_writer",
        )
        .await
        .is_err()
    );
    db.sql("REVOKE EXECUTE ON FUNCTION tatarus_proof.advance_authenticator_counter(text,bytea,bigint) FROM grant_writer");
    exercise_separate_counters(&source, &server, addr, now.plus(ttl)).await;
    race_grant_writers(&db, &source, &server, addr, now.plus(ttl)).await;
    let target = ResourceUri::parse("https://backend.replay.test/fixture").unwrap();
    let request = ExchangeRequest::new(
        &target,
        &Method::POST,
        b"private fixture",
        "parent-token-fixture",
    )
    .unwrap();
    let key = PrivatePkcs8KeyDer::from_pem_slice(agent_cert.private_key_pem().as_bytes()).unwrap();
    let signer = SigningKey::from_pkcs8(SignatureAlgorithm::Es256, key.secret_pkcs8_der()).unwrap();
    let chain = [CertificateDer::from(agent_cert.certificate_der().to_vec())];
    // Two sessions present one proof at once. Exactly one admits it and the
    // other reports reuse. If either answer in a round is a fail-closed
    // timeout, the round settled nothing the drill can check, so it signs a
    // new proof and races two new sessions. No round may admit its proof
    // twice, and no answer other than these three is allowed.
    let until = Instant::now().checked_add(SETTLE).unwrap();
    let mut rounds = 0_u32;
    let (a, b, proof, admitted) = loop {
        rounds = rounds.saturating_add(1);
        let a = writer(&source, &server, addr).await;
        let b = writer(&source, &server, addr).await;
        let proof = sign(&signer, &chain[0], &request, now).unwrap();
        let (seen_a, seen_b) = (Recording::new(&a), Recording::new(&b));
        let (r1, r2) = tokio::join!(
            verify_and_consume_async(&source, &actor, &pod, &chain, &proof, &request, &seen_a),
            verify_and_consume_async(&source, &actor, &pod, &chain, &proof, &request, &seen_b),
        );
        let results = [r1, r2];
        assert!(
            results.iter().filter(|r| r.is_ok()).count() <= 1,
            "{results:?}"
        );
        assert!(
            results.iter().all(|r| matches!(
                r,
                Ok(())
                    | Err(ProofError::Replay(
                        ReplayError::AlreadyUsed | ReplayError::Unavailable
                    ))
            )),
            "{results:?}"
        );
        if results
            .iter()
            .any(|r| matches!(r, Err(ProofError::Replay(ReplayError::Unavailable))))
        {
            assert!(
                Instant::now() < until,
                "opening race still Unavailable after {rounds} rounds: {results:?}"
            );
            eprintln!("opening race round {rounds}: {results:?}, signing a new proof");
            continue;
        }
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(ProofError::Replay(ReplayError::AlreadyUsed))))
                .count(),
            1
        );
        let admitted = seen_a.nonce().or_else(|| seen_b.nonce()).unwrap();
        break (a, b, proof, admitted);
    };

    // The admitted nonce is on both synchronous standbys, exactly once. A
    // round that timed out may have stored its own nonce, and no more.
    let admitted_rows = format!(
        "SELECT count(*) FROM tatarus_proof.nonce WHERE jti = '{}'",
        admitted.as_str()
    );
    for (_, port) in REPLICAS {
        assert_eq!(db.query(port, &admitted_rows), "1");
        let stored: u32 = db
            .query(port, "SELECT count(*) FROM tatarus_proof.nonce")
            .parse()
            .unwrap();
        assert!(
            (1..=rounds).contains(&stored),
            "{stored} nonce rows after {rounds} opening rounds"
        );
    }
    // The writer cannot use the new function until the owner grants it.
    assert!(
        writer(&source, &server, addr)
            .await
            .with_federation()
            .await
            .is_err()
    );
    db.sql(
        "GRANT EXECUTE ON FUNCTION tatarus_proof.consume_federated(bytea,bigint) TO proof_writer",
    );
    let provider_expiry = now.plus(Duration::from_secs(3500));
    let provider_key = race_federated(&source, &server, addr, provider_expiry).await;
    for (_, port) in REPLICAS {
        let rows = db.query(port, &format!("SELECT count(*) FROM tatarus_proof.nonce WHERE actor_hash = sha256(convert_to('tatarusgate/federation/replay/v1/', 'UTF8') || decode('{}','hex')) AND expires_ms = {}", provider_key.to_hex(), provider_expiry.as_millis()));
        assert_eq!(rows, "1");
    }
    let bad = federation_writer(&source, &server, addr).await;
    assert_eq!(
        bad.consume_federated(
            &tatarus_crypto::sha256(b"late"),
            now.plus(Duration::from_secs(7200))
        )
        .await,
        Err(ReplayError::Unavailable)
    );
    if !cfg!(debug_assertions) {
        let body = [0x41; 2_048];
        let parent = "p".repeat(798);
        let mut signing = Vec::with_capacity(1_000);
        let mut admission = Vec::with_capacity(1_000);
        let mut unavailable = 0_u32;
        let mut timed_store = writer(&source, &server, addr).await;
        for i in 0..1_100 {
            let started = Instant::now();
            let request = ExchangeRequest::new(&target, &Method::POST, &body, &parent).unwrap();
            let sample = sign(&signer, &chain[0], &request, now).unwrap();
            let signed = started.elapsed().as_nanos();
            let started = Instant::now();
            let request = ExchangeRequest::new(&target, &Method::POST, &body, &parent).unwrap();
            let outcome = verify_and_consume_async(
                &source,
                &actor,
                &pod,
                &chain,
                &sample,
                &request,
                &timed_store,
            )
            .await;
            let elapsed = started.elapsed().as_nanos();
            if matches!(outcome, Err(ProofError::Replay(ReplayError::Unavailable))) {
                timed_store = writer(&source, &server, addr).await;
            }
            if i >= 100 {
                signing.push(signed);
                match outcome {
                    Ok(()) => admission.push(elapsed),
                    Err(ProofError::Replay(ReplayError::Unavailable)) => {
                        unavailable = unavailable.saturating_add(1)
                    }
                    other => panic!("unexpected fresh-proof outcome: {other:?}"),
                }
            }
        }
        assert!(!admission.is_empty());
        eprintln!(
            "replicated PostgreSQL samples: attempts=1000 accepted={} unavailable={unavailable}",
            admission.len()
        );
        for (name, values) in [
            ("sign", &mut signing),
            ("verify_and_commit", &mut admission),
        ] {
            values.sort_unstable();
            let quantile = |p: usize| {
                values[p
                    .saturating_mul(values.len())
                    .div_ceil(100)
                    .saturating_sub(1)]
            };
            eprintln!(
                "{name} nanoseconds p50={} p95={} p99={}",
                quantile(50),
                quantile(95),
                quantile(99)
            );
        }
    }
    let mut locker = db
        .psql()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = locker.stdin.take().unwrap();
    writeln!(
        input,
        "BEGIN; LOCK tatarus_proof.nonce IN ACCESS EXCLUSIVE MODE; SELECT 'locked';"
    )
    .unwrap();
    let mut output = BufReader::new(locker.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "locked");
    let nonce = Jti::parse("04269bf0-f985-4ee3-9c77-1c031bcde669").unwrap();
    let expiry = now.plus(Duration::from_secs(60));
    assert_eq!(
        a.consume(&actor, &nonce, expiry).await,
        Err(ReplayError::Unavailable)
    );
    drop(input);
    assert!(locker.wait().unwrap().success());
    // An ambiguous transaction retires the connection, even after the lock is released.
    assert_eq!(
        a.consume(&actor, &nonce, expiry).await,
        Err(ReplayError::Unavailable)
    );

    db.replica("r2", 55434, "stop");
    let other = Jti::parse("e21f47d6-86d6-4112-96c8-644cf07b884f").unwrap();
    assert_eq!(
        b.consume(&actor, &other, expiry).await,
        Err(ReplayError::Unavailable)
    );
    db.replica("r2", 55434, "start");
    db.wait_replicas(PORT, "r1,r2");

    db.control("stop");
    assert_eq!(
        a.consume(&actor, &nonce, expiry).await,
        Err(ReplayError::Unavailable)
    );
    db.control("start");
    db.wait_replicas(PORT, "r1,r2");
    db.apply_barrier(PORT);
    assert_federated_replay(&source, &server, addr, &provider_key, provider_expiry).await;
    let mut reopened = Session::open(&source, &server, addr).await;
    let duplicate = answered(
        "committed proof after restart",
        &mut reopened,
        async |store| {
            verify_and_consume_async(&source, &actor, &pod, &chain, &proof, &request, store).await
        },
    )
    .await;
    assert!(
        matches!(duplicate, Err(ProofError::Replay(ReplayError::AlreadyUsed))),
        "restarted writer returned {duplicate:?} for a committed proof"
    );
    let canary = answered("canary after restart", &mut reopened, async |store| {
        let canary = sign(&signer, &chain[0], &request, now)?;
        verify_and_consume_async(&source, &actor, &pod, &chain, &canary, &request, store)
            .await
            .map(|()| canary)
    })
    .await
    .unwrap();
    let cutover = Instant::now();
    let promoted = promotion::rehearse(&db, &source, &server, &actor, expiry).await;
    assert_eq!(
        reopened.store.consume(&actor, &nonce, expiry).await,
        Err(ReplayError::Unavailable)
    );
    let candidate = SocketAddr::from(([127, 0, 0, 1], REPLICAS[0].1));
    let mut promoted = Session::adopt(promoted, &source, &server, candidate);
    for acknowledged in [&proof, &canary] {
        let duplicate = answered(
            "committed proof after promotion",
            &mut promoted,
            async |store| {
                verify_and_consume_async(
                    &source,
                    &actor,
                    &pod,
                    &chain,
                    acknowledged,
                    &request,
                    store,
                )
                .await
            },
        )
        .await;
        assert!(
            matches!(duplicate, Err(ProofError::Replay(ReplayError::AlreadyUsed))),
            "promoted writer returned {duplicate:?} for a committed proof"
        );
    }
    answered(
        "fresh proof after promotion",
        &mut promoted,
        async |store| {
            let fresh = sign(&signer, &chain[0], &request, now)?;
            verify_and_consume_async(&source, &actor, &pod, &chain, &fresh, &request, store).await
        },
    )
    .await
    .unwrap();
    let recovered = cutover.elapsed();
    assert_federated_replay(&source, &server, candidate, &provider_key, provider_expiry).await;
    promotion::assert_same_rows(&db);
    assert!(
        recovered < Duration::from_secs(60),
        "one-host recovery took {recovered:?}"
    );
    eprintln!(
        "fenced promotion through first fresh accepted proof: {} ms",
        recovered.as_millis()
    );
    clock.advance(Duration::from_secs(3601));
    assert_eq!(
        promoted
            .store
            .consume(&actor, &nonce, UnixMillis::from_secs(i64::MAX))
            .await,
        Err(ReplayError::Unavailable)
    );
}

#[test]
#[ignore = "starts the pinned PostgreSQL 17 runtime"]
fn native_postgres_exchange() {
    if std::env::var_os("TATARUS_REPLAY_INNER").is_some() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(exercise());
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let exe = temp.path().join("replay-test");
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o555)).unwrap();
    let bind = format!(
        "type=bind,source={},target=/usr/local/bin/replay-test,readonly",
        Path::display(&exe)
    );
    let status = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--user",
            "postgres",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=768m,mode=1777",
            "--mount",
            &bind,
            "-e",
            "TATARUS_REPLAY_INNER=1",
            "--entrypoint",
            "/usr/local/bin/replay-test",
            IMAGE,
            "--exact",
            "--ignored",
            "native_postgres_exchange",
            "--nocapture",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "native PostgreSQL exchange did not pass");
}
