//! Physical streaming replication and process fencing in a disposable local cluster.

use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use tatarus_devpki::IssuedIdentity;
use zeroize::Zeroizing;

use super::fixture::{Database, run, write_private};

pub(super) fn standby(primary: &Database, certificate: &IssuedIdentity) -> Database {
    let standby = Database::empty();
    let root = standby.root.path();
    let data = root.join("data");
    let hba = primary.root.path().join("data/pg_hba.conf");
    let rules = fs::read_to_string(&hba).unwrap();
    fs::write(
        hba,
        format!("hostssl replication discovery_stream 127.0.0.1/32 scram-sha-256\n{rules}"),
    )
    .unwrap();
    assert_eq!(
        primary.sql("postgres", "SELECT pg_reload_conf()").trim(),
        "t"
    );

    // Generate the dedicated replication credential inside PostgreSQL so the
    // password never appears in an argument or a PostgreSQL configuration file.
    let password = Zeroizing::new(primary.sql(
        "postgres",
        "CREATE FUNCTION pg_temp.stream_role() RETURNS text LANGUAGE plpgsql AS $$
        DECLARE secret text := gen_random_uuid()::text;
        BEGIN
            EXECUTE format('CREATE ROLE discovery_stream LOGIN REPLICATION PASSWORD %L', secret);
            RETURN secret;
        END $$;
        SELECT pg_temp.stream_role()",
    ));
    let primary_port = primary.address.port();
    let replication_pass = Zeroizing::new(format!(
        "127.0.0.1:{primary_port}:replication:discovery_stream:{}\n",
        password.trim()
    ));
    let passfile = root.join("replication.pgpass");
    write_private(&passfile, replication_pass.as_bytes());
    let ca = root.join("server-ca.pem");
    fs::copy(primary.root.path().join("server-ca.pem"), &ca).unwrap();
    // pg_basebackup records the passfile path, not the secret, for the WAL receiver.
    run(Command::new("pg_basebackup")
        .env("PGPASSFILE", &passfile)
        .env("PGSSLROOTCERT", &ca)
        .env("PGSSLMODE", "verify-ca")
        .env("PGCONNECT_TIMEOUT", "3")
        .arg("-D")
        .arg(&data)
        .args([
            "-w",
            "-R",
            "--wal-method=stream",
            "--checkpoint=fast",
            "-U",
            "discovery_stream",
            "-h",
            "127.0.0.1",
            "-p",
            &primary_port.to_string(),
        ]));
    let recovery_config =
        Zeroizing::new(fs::read_to_string(data.join("postgresql.auto.conf")).unwrap());
    assert!(
        !recovery_config.contains(password.trim()),
        "recovery configuration contains a plaintext credential"
    );

    let port = standby.address.port();
    let admin = Zeroizing::new(fs::read_to_string(primary.root.path().join("pgpass")).unwrap());
    let standby_admin =
        Zeroizing::new(admin.replacen(&format!(":{primary_port}:"), &format!(":{port}:"), 1));
    write_private(&root.join("pgpass"), standby_admin.as_bytes());
    // The promoted endpoint has the same service identity and a distinct key.
    fs::remove_file(data.join("server.key")).unwrap();
    write_private(
        &data.join("server.key"),
        certificate.private_key_pem().as_bytes(),
    );
    fs::write(data.join("server.crt"), certificate.cert_chain_pem()).unwrap();
    let mut config = fs::OpenOptions::new()
        .append(true)
        .open(data.join("postgresql.conf"))
        .unwrap();
    writeln!(config, "port = {port}").unwrap();
    standby.start_process();
    assert_eq!(
        standby.sql("postgres", "SELECT pg_is_in_recovery()").trim(),
        "t"
    );
    standby
}

pub(super) fn wait_for_replay(primary: &Database, standby: &Database) {
    let lsn = primary.sql("postgres", "SELECT pg_current_wal_flush_lsn()");
    let lsn = lsn.trim();
    let (segment, offset) = lsn.split_once('/').unwrap();
    assert!(u32::from_str_radix(segment, 16).is_ok() && u32::from_str_radix(offset, 16).is_ok());
    let barrier =
        format!("SELECT pg_is_in_recovery() AND pg_last_wal_replay_lsn() >= '{lsn}'::pg_lsn");
    let start = Instant::now();
    while standby.sql("postgres", &barrier).trim() != "t" {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "standby did not replay acknowledged writes"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

pub(super) fn fence_and_promote(primary: &Database, standby: &Database) {
    let data = primary.root.path().join("data");
    run(Command::new("pg_ctl").arg("-D").arg(&data).args([
        "-w",
        "-t",
        "10",
        "-m",
        "immediate",
        "stop",
    ]));
    fs::rename(&data, primary.root.path().join("fenced-primary")).unwrap();
    let stale = Command::new("pg_ctl")
        .arg("-D")
        .arg(&data)
        .args(["-w", "-t", "2", "start"])
        .output()
        .unwrap();
    assert!(
        !stale.status.success(),
        "stale supervisor restarted former primary"
    );
    assert!(TcpStream::connect(primary.address).is_err());
    run(Command::new("pg_ctl")
        .arg("-D")
        .arg(standby.root.path().join("data"))
        .args(["-w", "-t", "10", "promote"]));
    assert_eq!(
        standby.sql("postgres", "SELECT pg_is_in_recovery()").trim(),
        "f"
    );
    assert!(TcpStream::connect(primary.address).is_err());
}
