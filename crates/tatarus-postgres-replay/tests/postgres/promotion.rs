//! Process fencing and promotion inside the disposable three-server fixture.

use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tatarus_core::{Jti, SpiffeId, UnixMillis};
use tatarus_exchange_proof::{AsyncReplayStore, ReplayError};
use tatarus_net::IdentitySource;
use tatarus_postgres_replay::PostgresReplay;

use super::{Database, PORT, REPLICAS, command_ok, writer};

fn security_state(db: &Database, port: u16) -> String {
    // Keep these values inside the fixture. The row prefix separates the
    // collection watermark from nonce records, and the sort removes scan order.
    db.query(
        port,
        "SELECT 'N:' || encode(actor_hash, 'hex') || ':' || jti::text || ':' || expires_ms::text
             FROM tatarus_proof.nonce
         UNION ALL SELECT 'W:' || through_ms::text FROM tatarus_proof.collection
         ORDER BY 1",
    )
}

pub(super) async fn rehearse(
    db: &Database,
    source: &Arc<IdentitySource>,
    server: &SpiffeId,
    actor: &SpiffeId,
    expiry: UnixMillis,
) -> PostgresReplay {
    let [(candidate, candidate_port), (survivor, survivor_port)] = REPLICAS;
    let address = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let old_data = db.0.path().join("data");
    // Read the durable position after all acknowledged writes. The candidate must
    // have replayed at least this position before it can become the new writer.
    assert_eq!(
        db.query(
            PORT,
            "SET synchronous_commit=remote_apply; SELECT tatarus_proof.collect(1)"
        ),
        "0"
    );
    let before = security_state(db, PORT);
    assert!(before.lines().any(|line| line == "W:1"));
    let retained = before.lines().filter(|line| line.starts_with("N:")).count();
    assert!(retained >= 2);
    let lsn = db.query(PORT, "SELECT pg_current_wal_flush_lsn()");
    let (segment, offset) = lsn.split_once('/').unwrap();
    assert!(u32::from_str_radix(segment, 16).is_ok() && u32::from_str_radix(offset, 16).is_ok());
    let caught_up =
        format!("SELECT pg_is_in_recovery() AND pg_last_wal_replay_lsn() >= '{lsn}'::pg_lsn");
    let deadline = Instant::now().checked_add(Duration::from_secs(10)).unwrap();
    while db.query(candidate_port, &caught_up) != "t" {
        assert!(
            Instant::now() < deadline,
            "candidate did not apply the acknowledged WAL"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(TcpStream::connect(address(PORT)).is_ok());
    command_ok(Command::new("pg_ctl").arg("-D").arg(&old_data).args([
        "-w",
        "-m",
        "immediate",
        "stop",
    ]));
    let stopped = Command::new("pg_ctl")
        .arg("-D")
        .arg(&old_data)
        .arg("status")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(stopped.code(), Some(3));
    assert!(TcpStream::connect(address(PORT)).is_err());
    // A stale supervisor starting the old data path now fails. Keep those
    // files intact for inspection until this disposable cluster is destroyed.
    fs::rename(&old_data, db.0.path().join("fenced-primary")).unwrap();
    let stale_restart = Command::new("pg_ctl")
        .arg("-D")
        .arg(&old_data)
        .args(["-w", "-t", "2", "start"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!stale_restart.success());
    assert!(TcpStream::connect(address(PORT)).is_err());
    db.replica(candidate, candidate_port, "promote");
    assert_eq!(db.query(candidate_port, "SELECT pg_is_in_recovery()"), "f");
    assert!(
        security_state(db, candidate_port) == before,
        "promoted state differs from the durable primary snapshot"
    );
    eprintln!("fenced promotion retained {retained} nonce rows and the collection watermark");
    assert!(
        PostgresReplay::connect(
            source.clone(),
            server.clone(),
            address(candidate_port),
            "postgres",
            "proof_writer"
        )
        .await
        .is_err()
    );
    // The base backup predates the old primary's quorum setting. Configure
    // the new quorum before any proof can succeed, then exercise a missing peer.
    db.query(
        candidate_port,
        "ALTER SYSTEM SET synchronous_standby_names = 'ANY 2 (r2, r3)'",
    );
    db.query(candidate_port, "SELECT pg_reload_conf()");
    let connection = db.replication_connection(survivor, candidate_port);
    db.query(
        survivor_port,
        &format!("ALTER SYSTEM SET primary_conninfo = '{connection}'"),
    );
    db.query(survivor_port, "SELECT pg_reload_conf()");
    db.wait_replicas(candidate_port, survivor);
    let short = writer(source, server, address(candidate_port)).await;
    let nonce = Jti::parse("e4715641-7742-4ce5-b11b-90f1020cc045").unwrap();
    assert_eq!(
        short.consume(actor, &nonce, expiry).await,
        Err(ReplayError::Unavailable)
    );

    // Never restart the former primary on its old timeline. Rebuild a
    // replacement as a standby from the promoted writer, using the former port.
    db.base_backup("r3", candidate_port);
    db.replica("r3", PORT, "start");
    db.wait_replicas(candidate_port, "r2,r3");
    // Streaming precedes WAL catch-up after a fresh backup. A real durable
    // barrier and both independent reads establish that both replicas apply.
    db.query(
        candidate_port,
        "SET synchronous_commit=remote_apply; INSERT INTO fixture_ready (id) VALUES (1)",
    );
    for port in [survivor_port, PORT] {
        assert_eq!(
            db.query(port, "SELECT count(*) FROM fixture_ready WHERE id=1"),
            "1"
        );
    }
    assert_eq!(db.query(PORT, "SELECT pg_is_in_recovery()"), "t");
    assert!(
        PostgresReplay::connect(
            source.clone(),
            server.clone(),
            address(PORT),
            "postgres",
            "proof_writer"
        )
        .await
        .is_err()
    );
    writer(source, server, address(candidate_port)).await
}

pub(super) fn assert_same_rows(db: &Database) {
    // Compare every durable key and expiry independently on both standbys.
    // The rows stay inside this test process and are never included in reports.
    let expected = security_state(db, REPLICAS[0].1);
    for replica in [REPLICAS[1].1, PORT] {
        assert!(
            security_state(db, replica) == expected,
            "replica content differs after cutover"
        );
    }
}
