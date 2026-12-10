//! PostgreSQL acceptance test with disposable TLS identities and a dedicated database.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{
    BackendName, Clock, DataZone, KeyId, Namespace, OperationId, SpiffeId, Subject, SystemClock,
    ToolName, TrustDomain, Txn, UserHandle,
};
use tatarus_crypto::{Secret, aead::SealingKey, sha256};
use tatarus_devpki::{DevCa, IssuedIdentity};
use tatarus_memory::{
    EntryKey, Insert, MemoryKeys, Owner, POSTGRES_SCHEMA, Partition, PartitionTrust, PostgresStore,
    Provenance, Record, Source, Store, Unavailable,
};
use tatarus_net::{IdentitySource, WorkloadIdentity};
use zeroize::Zeroizing;

struct Database {
    root: tempfile::TempDir,
    address: SocketAddr,
}

fn run(command: &mut Command) -> String {
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

impl Database {
    fn start(server: &IssuedIdentity, server_ca: &DevCa, client_ca: &DevCa) -> Self {
        let root = tempfile::tempdir().unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let db = Self {
            root,
            address: port,
        };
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
        fs::write(data.join("pg_hba.conf"), "hostssl all postgres 127.0.0.1/32 scram-sha-256\nhostssl memory memory_writer,elevated 127.0.0.1/32 cert map=writers\nhost all all all reject\n").unwrap();
        fs::write(data.join("pg_ident.conf"), "writers \"TatarusGate development workload certificate\" memory_writer\nwriters \"TatarusGate development workload certificate\" elevated\n").unwrap();
        let mut config = fs::OpenOptions::new()
            .append(true)
            .open(data.join("postgresql.conf"))
            .unwrap();
        writeln!(config, "listen_addresses = '127.0.0.1'\nport = {}\nunix_socket_directories = ''\nssl = on\nssl_min_protocol_version = 'TLSv1.3'\nssl_ca_file = 'client-ca.pem'", db.address.port()).unwrap();
        let logfile = db.root.path().join("postgres.log");
        let startup = Command::new("pg_ctl")
            .arg("-D")
            .arg(data)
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
        db.sql("postgres", "CREATE DATABASE memory");
        db.sql("memory", POSTGRES_SCHEMA);
        db.sql("memory", "CREATE ROLE memory_writer LOGIN; CREATE ROLE elevated LOGIN SUPERUSER; GRANT USAGE ON SCHEMA tatarus_memory TO memory_writer; GRANT SELECT, INSERT ON tatarus_memory.entry TO memory_writer");
        db
    }

    fn sql(&self, database: &str, sql: &str) -> String {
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

fn write_private(path: &std::path::Path, bytes: &[u8]) {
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

struct Keys {
    id: KeyId,
    key: SealingKey,
}

impl Keys {
    fn new() -> Self {
        Self {
            id: KeyId::parse("test-data-v1").unwrap(),
            key: SealingKey::new(&Secret::new(&[4; 32])).unwrap(),
        }
    }
}

impl MemoryKeys for Keys {
    fn active(&self, _: &Partition, _: DataZone) -> Result<(KeyId, &SealingKey), Unavailable> {
        Ok((self.id.clone(), &self.key))
    }

    fn by_id(&self, _: &Partition, _: DataZone, id: &KeyId) -> Result<&SealingKey, Unavailable> {
        if id == &self.id {
            Ok(&self.key)
        } else {
            Err(Unavailable)
        }
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl and psql on PATH"]
async fn tls_store_persists_encrypted_records_and_preserves_tombstones() {
    let now = SystemClock.now();
    let domain = TrustDomain::parse("memory.test").unwrap();
    let server_ca = DevCa::generate(&domain).unwrap();
    let client_ca = DevCa::generate(&domain).unwrap();
    let server = SpiffeId::parse("spiffe://memory.test/ns/trust/sa/memory-db").unwrap();
    let client = SpiffeId::parse("spiffe://memory.test/ns/trust/sa/memory-writer").unwrap();
    let ttl = Duration::from_secs(300);
    let server_cert = server_ca.issue_workload(&server, None, ttl, now).unwrap();
    let client_cert = client_ca.issue_workload(&client, None, ttl, now).unwrap();
    let db = Database::start(&server_cert, &server_ca, &client_ca);
    let identity = WorkloadIdentity::from_pem(
        client_cert.cert_chain_pem().as_bytes(),
        client_cert.private_key_pem().as_bytes(),
        server_ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    let source = IdentitySource::fixed(identity, Arc::new(SystemClock));
    assert!(
        PostgresStore::connect(
            source.clone(),
            client.clone(),
            db.address,
            "memory",
            "memory_writer",
            Keys::new()
        )
        .await
        .is_err()
    );
    assert!(
        PostgresStore::connect(
            source.clone(),
            server.clone(),
            db.address,
            "memory",
            "elevated",
            Keys::new()
        )
        .await
        .is_err()
    );
    let writer = PostgresStore::connect(
        source.clone(),
        server.clone(),
        db.address,
        "memory",
        "memory_writer",
        Keys::new(),
    )
    .await
    .unwrap();
    let another = PostgresStore::connect(
        source,
        server,
        db.address,
        "memory",
        "memory_writer",
        Keys::new(),
    )
    .await
    .unwrap();

    let owner = UserHandle::from_bytes([5; 8]);
    let key = EntryKey {
        partition: Partition {
            tenant: Namespace::parse("finance").unwrap(),
            domain: BackendName::parse("internal").unwrap(),
            store: BackendName::parse("notes").unwrap(),
            owner: Owner::Personal(owner.clone()),
            trust: PartitionTrust::Curated,
        },
        id: OperationId::from_random([1; 16]),
    };
    let bytes = "a note held only as ciphertext";
    let record = Record {
        provenance: Provenance {
            key: key.clone(),
            writer: Subject::User(owner),
            actor: client,
            tree: Txn::from_random([2; 16]),
            source: Source {
                tool: ToolName::parse("remember").unwrap(),
                model: None,
                zone: DataZone::Zone2,
                agent_output: false,
            },
            written_at: now,
            expires_at: now.plus(ttl),
            zone: DataZone::Zone2,
            digest: sha256(bytes.as_bytes()),
        },
        text: Zeroizing::new(bytes.to_owned()),
    };
    let (first, second) = tokio::join!(writer.insert(&record), another.insert(&record));
    assert!(matches!(
        (first.unwrap(), second.unwrap()),
        (Insert::Written, Insert::Existing(_)) | (Insert::Existing(_), Insert::Written)
    ));
    assert!(
        !db.sql(
            "memory",
            "SELECT encode(ciphertext, 'escape') FROM tatarus_memory.entry"
        )
        .contains(bytes)
    );
    assert_eq!(
        another.get(&key).await.unwrap().unwrap().text.as_str(),
        bytes
    );

    db.sql(
        "memory",
        "UPDATE tatarus_memory.entry SET ciphertext = NULL",
    );
    assert!(writer.get(&key).await.unwrap().is_none());
    assert!(another.insert(&record).await.is_err());
    assert_eq!(
        db.sql(
            "memory",
            "SELECT count(*) FROM tatarus_memory.entry WHERE ciphertext IS NULL"
        )
        .trim(),
        "1"
    );
}
