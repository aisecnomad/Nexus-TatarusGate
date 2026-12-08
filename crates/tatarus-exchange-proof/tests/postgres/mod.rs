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

/// Installs the migration and the two least-privilege roles.
fn install(db: &Database) {
    db.must_sql(SCHEMA);
    db.must_sql(
        "CREATE ROLE proof_writer; CREATE ROLE proof_collector;
        GRANT USAGE ON SCHEMA tatarus_proof TO proof_writer, proof_collector;
        GRANT EXECUTE ON FUNCTION tatarus_proof.consume(text, uuid, bigint) TO proof_writer;
        GRANT EXECUTE ON FUNCTION tatarus_proof.collect(bigint) TO proof_collector;",
    );
}

/// The database enforces its own clock, so the lab runs at wall-clock time.
fn wall_clock() -> UnixMillis {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    UnixMillis::from_secs(i64::try_from(secs).unwrap())
}

impl Lab {
    fn at(now: UnixMillis) -> Self {
        let domain = TrustDomain::parse("proof.test").unwrap();
        let ca = DevCa::generate(&domain).unwrap();
        let actor = SpiffeId::parse("spiffe://proof.test/ns/finance/sa/agent").unwrap();
        let pod = PodUid::parse("7adca999-f6f4-45dc-846e-9ce753bd5615").unwrap();
        let token_service = SpiffeId::parse("spiffe://proof.test/ns/trust/sa/exchange").unwrap();
        let valid_for = Duration::from_secs(3600);
        let agent = ca
            .issue_workload(&actor, Some(&pod), valid_for, now)
            .unwrap();
        let server = ca
            .issue_workload(&token_service, None, valid_for, now)
            .unwrap();
        let identity = WorkloadIdentity::from_pem(
            server.cert_chain_pem().as_bytes(),
            server.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        let clock = Arc::new(ManualClock::new(now));
        Self {
            ca,
            actor,
            pod,
            service: IdentitySource::fixed(identity, clock.clone()),
            clock,
            signer: key(&agent),
            leaf: CertificateDer::from(agent.certificate_der().to_vec()),
            target: ResourceUri::parse("https://tools.proof.test/catalog").unwrap(),
            method: Method::POST,
        }
    }
}

#[test]
#[ignore = "starts a digest-pinned PostgreSQL container; required in Verified CI"]
fn durable_nonce_consumption() {
    let db = Database::start();
    install(&db);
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
    let now = wall_clock();
    let lab = Lab::at(now);
    let proof = sign(&lab.signer, &lab.leaf, &lab.request(), now).unwrap();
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
    // A collector 60 s fast collects up to the database clock only: the proof is still live,
    // so its row stays and the replay stays refused as a duplicate.
    let expiry = now.plus(Duration::from_secs(60)).as_millis();
    assert_eq!(
        db.must_sql(&format!(
            "SET ROLE proof_collector; SELECT tatarus_proof.collect({expiry});"
        )),
        "0"
    );
    assert_eq!(
        lab.check(&proof, &lab.request(), &db),
        Err(ProofError::Replay(ReplayError::AlreadyUsed))
    );
    assert_eq!(
        db.must_sql("SELECT count(*) FROM tatarus_proof.nonce;"),
        "1"
    );
    // Once a nonce has expired on the database clock, collection removes it and a clock
    // rollback cannot make its proof usable again.
    let short = drawn_nonce_id(&db);
    let short_expiry = db.must_sql(&format!("SELECT {DB_NOW_MS} + 1500;"));
    assert_eq!(stdout(&consume_as_writer(&db, &short, &short_expiry)), "t");
    db.must_sql("SELECT pg_sleep(2);");
    assert_eq!(stdout(&collect_as_collector(&db, DB_NOW_MS)), "1");
    let rolled_back = consume_as_writer(&db, &short, &short_expiry);
    assert!(!rolled_back.status.success());
    assert!(
        stderr(&rolled_back).contains("proof precedes the collection watermark"),
        "{}",
        stderr(&rolled_back)
    );
    assert_eq!(
        db.must_sql("SELECT count(*) FROM tatarus_proof.nonce;"),
        "1"
    );
    let fresh = now.plus(Duration::from_secs(1));
    lab.clock.set(fresh);
    let next = sign(&lab.signer, &lab.leaf, &lab.request(), fresh).unwrap();
    assert_eq!(lab.check(&next, &lab.request(), &db), Ok(()));
}

#[test]
#[ignore = "starts a digest-pinned PostgreSQL container; required in Verified CI"]
fn caller_expiry_cannot_steer_the_collection_cutoff() {
    const NOW_MS: &str = "(extract(epoch FROM clock_timestamp()) * 1000)::bigint";
    let db = Database::start();
    install(&db);
    let consume = |expiry: &str| {
        db.sql(
            &format!(
                "SET ROLE proof_writer;
                SELECT tatarus_proof.consume('issuer', gen_random_uuid(), {expiry});"
            ),
            &[],
        )
    };
    let rows = || db.must_sql("SELECT count(*) FROM tatarus_proof.nonce;");

    // The writer cannot admit an expiry beyond a proof lifetime on the database clock.
    for expiry in [
        "9223372036854775807".to_owned(),
        "4000000000000000000".to_owned(),
        format!("{NOW_MS} + 300000"),
    ] {
        let refused = consume(&expiry);
        assert!(!refused.status.success(), "admitted expiry {expiry}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("proof expiry beyond"),
            "{}",
            String::from_utf8_lossy(&refused.stderr)
        );
    }
    assert_eq!(rows(), "0");
    // The owner-level table constraint is a second barrier.
    assert!(
        !db.sql(
            "INSERT INTO tatarus_proof.nonce VALUES
                (sha256('a'), gen_random_uuid(), 4000000000000000000);",
            &[]
        )
        .status
        .success()
    );

    // Rows stored before the bound existed (installed by an older migration)
    // must neither raise the collection cap nor make collection fail.
    db.must_sql(&format!(
        "ALTER TABLE tatarus_proof.nonce DROP CONSTRAINT nonce_expires_ms_check;
        INSERT INTO tatarus_proof.nonce VALUES
            (sha256('b'), gen_random_uuid(), 4000000000000000000),
            (sha256('c'), gen_random_uuid(), 9223372036854775807),
            (sha256('d'), gen_random_uuid(), {NOW_MS} - 1000);"
    ));
    let collect = |cutoff: &str| {
        db.sql(
            &format!("SET ROLE proof_collector; SELECT tatarus_proof.collect({cutoff});"),
            &[],
        )
    };
    let refused = collect("3000000000000000000");
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("invalid replay collection time"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(
        db.must_sql("SELECT through_ms FROM tatarus_proof.collection;"),
        "-1"
    );
    let collected = collect(NOW_MS);
    assert!(
        collected.status.success(),
        "{}",
        String::from_utf8_lossy(&collected.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&collected.stdout).trim(), "1");
    // Admission is still open for ordinary proofs after the rejected cutoff.
    let admitted = consume(&format!("{NOW_MS} + 60000"));
    assert!(
        admitted.status.success(),
        "{}",
        String::from_utf8_lossy(&admitted.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&admitted.stdout).trim(), "t");
}

/// The database clock in Unix milliseconds, as an SQL expression.
const DB_NOW_MS: &str = "(extract(epoch FROM clock_timestamp()) * 1000)::bigint";

/// Calls `tatarus_proof.consume` as `proof_writer`. Both arguments are SQL text and are named
/// after the function's parameters: `nonce_id` is a `uuid` expression, `expiry` a `bigint` one.
fn consume_as_writer(db: &Database, nonce_id: &str, expiry: &str) -> Output {
    db.sql(
        &format!(
            "SET ROLE proof_writer;
            SELECT tatarus_proof.consume('issuer', {nonce_id}, {expiry});"
        ),
        &[],
    )
}

/// The identifier of a proof that a test presents more than once, as a `uuid` expression. It
/// is drawn per run from the database's random source, as a signer draws a `jti`, so no test
/// replays a constant identifier.
fn drawn_nonce_id(db: &Database) -> String {
    let jti = Jti::parse(&db.must_sql("SELECT gen_random_uuid();")).unwrap();
    format!("'{jti}'::uuid")
}

fn collect_as_collector(db: &Database, cutoff: &str) -> Output {
    db.sql(
        &format!("SET ROLE proof_collector; SELECT tatarus_proof.collect({cutoff});"),
        &[],
    )
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).trim().to_owned()
}

fn watermark_is_at_most(db: &Database, bound: &str) -> bool {
    db.must_sql(&format!(
        "SELECT through_ms <= {bound} FROM tatarus_proof.collection;"
    )) == "t"
}

#[test]
fn consume_expiry_bound_is_the_token_lifetime_plus_the_clock_skew() {
    // `consume` refuses an expiry past the database clock plus this bound. A proof lives at
    // most `TOKEN_MAX_TTL`, and the extra 60 s absorbs clock disagreement between the Token
    // Service and the database. A lifetime above the bound would be refused on arrival.
    const LEAD: &str = "(extract(epoch FROM pg_catalog.clock_timestamp()) * 1000)::bigint + ";
    let consume = SCHEMA
        .split("FUNCTION tatarus_proof.consume(")
        .nth(1)
        .and_then(|rest| rest.split("FUNCTION tatarus_proof.").next())
        .expect("replay.sql defines consume");
    let bound = consume
        .lines()
        .find(|line| line.trim_start().starts_with("IF expiry > "))
        .and_then(|line| line.split_once(LEAD))
        .map(|(_, rest)| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        })
        .expect("consume bounds the expiry on the database clock");
    let skew = Duration::from_secs(60);
    assert_eq!(
        u128::from(bound),
        (tatarus_core::limits::delegation::TOKEN_MAX_TTL + skew).as_millis(),
        "replay.sql bounds the expiry at {bound} ms"
    );
}

#[test]
#[ignore = "starts a digest-pinned PostgreSQL container; required in Verified CI"]
fn collector_clock_cannot_move_the_watermark_past_the_database_clock() {
    let db = Database::start();
    install(&db);
    let rows = || db.must_sql("SELECT count(*) FROM tatarus_proof.nonce;");

    // A live nonce, and the expiry of a proof issued 2 s ago (it lives 58 s more).
    let live = drawn_nonce_id(&db);
    let admitted = consume_as_writer(&db, &live, &format!("{DB_NOW_MS} + 30000"));
    assert_eq!(stdout(&admitted), "t", "{}", stderr(&admitted));

    // A collector up to the permitted 60 s fast neither moves the watermark past the present
    // nor deletes a nonce that is still live.
    let collected = collect_as_collector(&db, &format!("{DB_NOW_MS} + 59000"));
    assert!(collected.status.success(), "{}", stderr(&collected));
    assert_eq!(stdout(&collected), "0");
    assert!(
        watermark_is_at_most(&db, DB_NOW_MS),
        "the watermark ran ahead of the database clock"
    );
    assert_eq!(rows(), "1");
    let replay = consume_as_writer(&db, &live, &format!("{DB_NOW_MS} + 30000"));
    assert_eq!(stdout(&replay), "f", "{}", stderr(&replay));

    // So every in-flight proof is still admitted.
    let in_flight = consume_as_writer(&db, "gen_random_uuid()", &format!("{DB_NOW_MS} + 58000"));
    assert_eq!(stdout(&in_flight), "t", "{}", stderr(&in_flight));
    let fresh = consume_as_writer(&db, "gen_random_uuid()", &format!("{DB_NOW_MS} + 60000"));
    assert_eq!(stdout(&fresh), "t", "{}", stderr(&fresh));
    // The watermark still refuses an expiry at or below it.
    let mark = db.must_sql("SELECT through_ms FROM tatarus_proof.collection;");
    let at_mark = consume_as_writer(&db, "gen_random_uuid()", &mark);
    assert!(!at_mark.status.success());
    assert!(
        stderr(&at_mark).contains("proof precedes the collection watermark"),
        "{}",
        stderr(&at_mark)
    );

    // An absurd collector clock still fails loudly, and the cap is exactly one minute.
    let before = db.must_sql("SELECT through_ms FROM tatarus_proof.collection;");
    for cutoff in [
        format!("{DB_NOW_MS} + 61000"),
        format!("{DB_NOW_MS} + 120000"),
        "3000000000000000000".to_owned(),
        "9223372036854775807".to_owned(),
        "-1".to_owned(),
    ] {
        let refused = collect_as_collector(&db, &cutoff);
        assert!(!refused.status.success(), "accepted cutoff {cutoff}");
        assert!(
            stderr(&refused).contains("invalid replay collection time"),
            "{}",
            stderr(&refused)
        );
    }
    assert_eq!(
        db.must_sql("SELECT through_ms FROM tatarus_proof.collection;"),
        before
    );
    assert_eq!(rows(), "3");
}

#[test]
#[ignore = "starts a digest-pinned PostgreSQL container; required in Verified CI"]
fn a_collected_nonce_cannot_be_replayed() {
    let db = Database::start();
    install(&db);
    let nonce = drawn_nonce_id(&db);
    // Lives 1.5 s, then expires on the database clock.
    let expiry = db.must_sql(&format!("SELECT {DB_NOW_MS} + 1500;"));
    let first = consume_as_writer(&db, &nonce, &expiry);
    assert_eq!(stdout(&first), "t", "{}", stderr(&first));
    let duplicate = consume_as_writer(&db, &nonce, &expiry);
    assert_eq!(stdout(&duplicate), "f", "{}", stderr(&duplicate));
    db.must_sql("SELECT pg_sleep(2);");

    // A collector 59 s fast collects the expired nonce, and only up to the present.
    let collected = collect_as_collector(&db, &format!("{DB_NOW_MS} + 59000"));
    assert_eq!(stdout(&collected), "1", "{}", stderr(&collected));
    assert_eq!(
        db.must_sql("SELECT count(*) FROM tatarus_proof.nonce;"),
        "0"
    );
    assert!(watermark_is_at_most(&db, DB_NOW_MS));

    // The replay is refused by the watermark although the row is gone.
    let replay = consume_as_writer(&db, &nonce, &expiry);
    assert!(!replay.status.success(), "a collected nonce was replayed");
    assert!(
        stderr(&replay).contains("proof precedes the collection watermark"),
        "{}",
        stderr(&replay)
    );
    assert_eq!(
        db.must_sql("SELECT count(*) FROM tatarus_proof.nonce;"),
        "0"
    );
}

/// The statement the migration header gives the owner of an installation whose watermark
/// an earlier collection raised.
fn documented_watermark_repair() -> String {
    const START: &str = "--   UPDATE tatarus_proof.collection";
    let mut statement = String::new();
    for line in SCHEMA.lines().skip_while(|l| !l.starts_with(START)) {
        statement.push_str(line.trim_start_matches('-').trim());
        statement.push(' ');
        if line.trim_end().ends_with(';') {
            return statement;
        }
    }
    panic!("the migration header documents no watermark repair");
}

#[test]
#[ignore = "starts a digest-pinned PostgreSQL container; required in Verified CI"]
fn the_documented_repair_lowers_a_raised_watermark() {
    let db = Database::start();
    install(&db);
    // An installation that already hit the defect.
    db.must_sql("UPDATE tatarus_proof.collection SET through_ms = 3000000000000000000;");
    let stuck = consume_as_writer(&db, "gen_random_uuid()", &format!("{DB_NOW_MS} + 60000"));
    assert!(!stuck.status.success());
    assert!(
        stderr(&stuck).contains("proof precedes the collection watermark"),
        "{}",
        stderr(&stuck)
    );

    let repair = documented_watermark_repair();
    db.must_sql(&format!("BEGIN; {repair} COMMIT;"));
    // Lowered to the largest expiry `consume` admits, and no lower.
    assert!(watermark_is_at_most(&db, &format!("{DB_NOW_MS} + 120000")));
    assert!(!watermark_is_at_most(&db, &format!("{DB_NOW_MS} + 100000")));
    // A proof inside the lowered mark is refused, which fails closed; the first admissible
    // expiry is the one past it.
    let inside = consume_as_writer(&db, "gen_random_uuid()", &format!("{DB_NOW_MS} + 60000"));
    assert!(!inside.status.success());
    let past = consume_as_writer(&db, "gen_random_uuid()", &format!("{DB_NOW_MS} + 120000"));
    assert_eq!(stdout(&past), "t", "{}", stderr(&past));

    // The repair never raises a watermark that is already lower.
    db.must_sql("UPDATE tatarus_proof.collection SET through_ms = 5;");
    db.must_sql(&format!("BEGIN; {repair} COMMIT;"));
    assert_eq!(
        db.must_sql("SELECT through_ms FROM tatarus_proof.collection;"),
        "5"
    );
}
