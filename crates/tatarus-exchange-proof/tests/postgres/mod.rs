//! One disposable, socket-only PostgreSQL. The runtime crate never shells out.

use super::*;
use std::io::Write;
use std::process::{Command, Output, Stdio};

const IMAGE: &str = "docker.io/library/postgres@sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7";
const SCHEMA: &str = include_str!("../../sql/replay.sql");

struct Database(String);

impl Drop for Database {
    fn drop(&mut self) {
        // The anonymous data volume and container belong to this test.
        let _cleanup = Command::new("docker").args(["rm", "-fv", &self.0]).output();
    }
}

impl Database {
    fn start() -> Self {
        let init = r#"
            if [ ! -s "$PGDATA/PG_VERSION" ]; then
                initdb --encoding=UTF8 --no-locale --auth-local=peer --auth-host=reject
            fi
            exec postgres -c listen_addresses= -c unix_socket_directories=/tmp
        "#;
        let start = Command::new("docker")
            .args([
                "run",
                "-d",
                "--network",
                "none",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--user",
                "postgres",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,size=16m",
                "--entrypoint",
                "sh",
                IMAGE,
                "-ec",
                init,
            ])
            .output()
            .unwrap();
        assert!(
            start.status.success(),
            "{}",
            String::from_utf8_lossy(&start.stderr)
        );
        let id = String::from_utf8(start.stdout).unwrap().trim().to_owned();
        assert!(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        let db = Self(id);
        db.wait();
        db
    }

    fn wait(&self) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(60) {
            if Command::new("docker")
                .args(["exec", &self.0, "pg_isready", "-h", "/tmp"])
                .output()
                .unwrap()
                .status
                .success()
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        let logs = Command::new("docker")
            .args(["logs", &self.0])
            .output()
            .unwrap();
        panic!(
            "PostgreSQL did not start: {}",
            String::from_utf8_lossy(&logs.stderr)
        );
    }

    fn sql(&self, sql: &str, params: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new("docker");
        cmd.args([
            "exec",
            "-i",
            &self.0,
            "psql",
            "-XqAt",
            "-h",
            "/tmp",
            "-d",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
        ]);
        for (name, val) in params {
            cmd.arg("-v").arg(format!("{name}={val}"));
        }
        let mut p = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin.take().unwrap().write_all(sql.as_bytes()).unwrap();
        p.wait_with_output().unwrap()
    }

    fn must_sql(&self, sql: &str) -> String {
        let result = self.sql(sql, &[]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap().trim().to_owned()
    }

    fn crash_and_recover(&self) {
        for op in [
            vec!["kill", "--signal", "KILL", &self.0],
            vec!["start", &self.0],
        ] {
            assert!(
                Command::new("docker")
                    .args(op)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        }
        self.wait();
    }
}

impl ReplayStore for Database {
    fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        expires: UnixMillis,
    ) -> Result<(), ReplayError> {
        let result = self.sql("SET ROLE proof_writer; SELECT tatarus_proof.consume(:'actor', :'nonce'::uuid, :'expiry'::bigint);",
            &[("actor", actor.as_str()), ("nonce", nonce.as_str()), ("expiry", &expires.as_millis().to_string())]);
        if !result.status.success() {
            return Err(ReplayError::Unavailable);
        }
        match result.stdout.as_slice() {
            b"t\n" => Ok(()),
            b"f\n" => Err(ReplayError::AlreadyUsed),
            _ => Err(ReplayError::Unavailable),
        }
    }
}

#[test]
#[ignore = "starts a digest-pinned PostgreSQL container; required in Verified CI"]
fn durable_nonce_consumption() {
    let db = Database::start();
    db.must_sql(SCHEMA);
    db.must_sql(
        "CREATE ROLE proof_writer; CREATE ROLE proof_collector;
        GRANT USAGE ON SCHEMA tatarus_proof TO proof_writer, proof_collector;
        GRANT EXECUTE ON FUNCTION tatarus_proof.consume(text, uuid, bigint) TO proof_writer;
        GRANT EXECUTE ON FUNCTION tatarus_proof.collect(bigint) TO proof_collector;",
    );
    assert_eq!(
        db.must_sql("SHOW fsync; SHOW synchronous_commit; SHOW listen_addresses;")
            .trim(),
        "on\non"
    );
    assert!(
        !db.sql(
            "SET ROLE proof_writer; SELECT tatarus_proof.collect(0);",
            &[]
        )
        .status
        .success()
    );
    assert!(
        !db.sql(
            "SET ROLE proof_writer; SET synchronous_commit = off;
        SELECT tatarus_proof.consume('issuer', 'cde6cd57-7d48-47b5-861a-78379f016830', 1000);",
            &[]
        )
        .status
        .success()
    );
    let now = tatarus_core::Clock::now(&tatarus_core::SystemClock);
    let lab = Lab::at(now);
    let proof = lab.proof();
    // CCA-046: far-future expiry (including i64::MAX) is refused inside consume().
    assert!(
        !db.sql(
            "SET ROLE proof_writer; SELECT tatarus_proof.consume('issuer', 'cde6cd57-7d48-47b5-861a-78379f016831', 9223372036854775807);",
            &[]
        )
        .status
        .success()
    );
    // CCA-046: far-future collect() cutoff is refused regardless of nonce rows.
    assert!(
        !db.sql(
            "SET ROLE proof_collector; SELECT tatarus_proof.collect(3000000000000000000);",
            &[]
        )
        .status
        .success()
    );
    let winners = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| match lab.check(&proof, &lab.request(), &db) {
                Ok(()) => {
                    winners.fetch_add(1, Ordering::Relaxed);
                }
                Err(ProofError::Replay(ReplayError::AlreadyUsed)) => {}
                other => panic!("unexpected database result {other:?}"),
            });
        }
    });
    assert_eq!(winners.load(Ordering::Relaxed), 1);
    db.crash_and_recover();
    assert_eq!(
        lab.check(&proof, &lab.request(), &db),
        Err(ProofError::Replay(ReplayError::AlreadyUsed))
    );
    let expiry = now.plus(Duration::from_secs(60)).as_millis();
    assert_eq!(
        db.must_sql(&format!(
            "SET ROLE proof_collector; SELECT tatarus_proof.collect({expiry});"
        )),
        "1"
    );
    // During a clock rollback the removed proof still cannot be consumed.
    assert_eq!(
        lab.check(&proof, &lab.request(), &db),
        Err(ProofError::Replay(ReplayError::Unavailable))
    );
    assert_eq!(
        db.must_sql("SELECT count(*) FROM tatarus_proof.nonce;"),
        "0"
    );
    let fresh = now.plus(Duration::from_secs(61));
    lab.clock.set(fresh);
    let next = sign(&lab.signer, &lab.leaf, &lab.request(), fresh).unwrap();
    assert_eq!(lab.check(&next, &lab.request(), &db), Ok(()));
}
