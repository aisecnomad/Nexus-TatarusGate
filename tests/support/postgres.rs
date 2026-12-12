//! Disposable PostgreSQL fixture for mTLS integration tests.

use std::fs;
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;

use tatarus_crypto::{Secret, sha256};
use tatarus_devpki::{DevCa, IssuedIdentity};
use zeroize::Zeroizing;

pub(crate) const DATABASE: &str = "tatarus";
pub(crate) const WRITER: &str = "tatarus_writer";

pub(crate) struct Database {
    pub(crate) root: tempfile::TempDir,
    pub(crate) address: SocketAddr,
}

pub(crate) fn run(command: &mut Command) -> String {
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

impl Database {
    pub(crate) fn empty() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            address: TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap(),
        }
    }

    pub(crate) fn start(server: &IssuedIdentity, server_ca: &DevCa, client_ca: &DevCa) -> Self {
        let db = Self::empty();
        let data = db.root.path().join("data");
        let salt = Secret::<32>::random().unwrap();
        let password = Zeroizing::new(sha256(salt.expose_secret()).to_hex());
        let password_file = db.root.path().join("bootstrap-password");
        write_private(&password_file, password.as_bytes());
        run(Command::new("initdb")
            .arg("-D")
            .arg(&data)
            .args([
                "-U",
                "postgres",
                "-A",
                "scram-sha-256",
                "--no-locale",
                "--pwfile",
            ])
            .arg(&password_file));
        fs::remove_file(password_file).unwrap();
        let pgpass = Zeroizing::new(format!(
            "127.0.0.1:{}:*:postgres:{}\n",
            db.address.port(),
            password.as_str()
        ));
        write_private(&db.root.path().join("pgpass"), pgpass.as_bytes());
        fs::write(db.root.path().join("server-ca.pem"), server_ca.bundle_pem()).unwrap();
        write_private(
            &data.join("server.key"),
            server.private_key_pem().as_bytes(),
        );
        fs::write(data.join("server.crt"), server.cert_chain_pem()).unwrap();
        fs::write(data.join("client-ca.pem"), client_ca.bundle_pem()).unwrap();
        fs::write(data.join("pg_hba.conf"), "hostssl all postgres 127.0.0.1/32 scram-sha-256\nhostssl tatarus tatarus_writer,tatarus_eraser,elevated 127.0.0.1/32 cert map=writers\nhost all all all reject\n").unwrap();
        fs::write(data.join("pg_ident.conf"), "writers \"TatarusGate development workload certificate\" tatarus_writer\nwriters \"TatarusGate development workload certificate\" tatarus_eraser\nwriters \"TatarusGate development workload certificate\" elevated\n").unwrap();
        let mut config = fs::OpenOptions::new()
            .append(true)
            .open(data.join("postgresql.conf"))
            .unwrap();
        writeln!(config, "listen_addresses = '127.0.0.1'\nport = {}\nunix_socket_directories = ''\nssl = on\nssl_min_protocol_version = 'TLSv1.3'\nssl_ca_file = 'client-ca.pem'", db.address.port()).unwrap();
        db.start_process();
        db.sql("postgres", "CREATE DATABASE tatarus");
        db.sql(
            DATABASE,
            "CREATE ROLE tatarus_writer LOGIN; CREATE ROLE elevated LOGIN SUPERUSER",
        );
        db
    }

    pub(crate) fn start_process(&self) {
        let logfile = self.root.path().join("postgres.log");
        let startup = Command::new("pg_ctl")
            .arg("-D")
            .arg(self.root.path().join("data"))
            .arg("-l")
            .arg(&logfile)
            .args(["-t", "10", "-w", "start"])
            .output()
            .unwrap();
        assert!(
            startup.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&startup.stderr),
            fs::read_to_string(&logfile).unwrap_or_default()
        );
    }

    pub(crate) fn sql(&self, database: &str, sql: &str) -> String {
        run(Command::new("psql")
            .env("PGPASSFILE", self.root.path().join("pgpass"))
            .env("PGSSLROOTCERT", self.root.path().join("server-ca.pem"))
            .env("PGSSLMODE", "verify-ca")
            .args(["-AXqtw", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1"])
            .args([
                "-p",
                &self.address.port().to_string(),
                "-U",
                "postgres",
                "-d",
                database,
                "-c",
                sql,
            ]))
    }
}

pub(crate) fn write_private(path: &std::path::Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

impl Drop for Database {
    fn drop(&mut self) {
        let _stopped = Command::new("pg_ctl")
            .arg("-D")
            .arg(self.root.path().join("data"))
            .args(["-t", "10", "-m", "immediate", "stop"])
            .output();
    }
}
