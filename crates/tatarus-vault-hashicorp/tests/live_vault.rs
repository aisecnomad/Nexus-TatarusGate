//! The adapter against a real Vault, or a real OpenBao.
//!
//! Ignored unless asked for, and they need a Vault binary, or OpenBao's
//! `bao`, which reads the same flags and the same `VAULT_ADDR` and
//! `VAULT_TOKEN`:
//!
//! ```text
//! TATARUS_VAULT_BIN=/path/to/vault \
//!   cargo test -p tatarus-vault-hashicorp --test live_vault -- --ignored --test-threads=1
//! ```
//!
//! Each test starts its own development server, with a second listener
//! that proves Vault's SPIFFE ID with a certificate from the test's
//! authority, and configures it through the development listener as root:
//! the certificate auth method with a role for the gateway's SPIFFE ID, a
//! policy, and secrets. The tests that need a dynamic secret also need
//! `TATARUS_VAULT_POSTGRES_URL`, the URL of a PostgreSQL server Vault's
//! database engine may create roles in (an administrator, with the
//! password in the URL), and `psql` on the path.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::io::Write as _;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    GLOBEX, World, billing, gateway, globex, globex_reference, reference, spec, spiffe, vault_id,
};
use tatarus_core::{BackendName, Clock, ManualClock, SpiffeId, Subject, SystemClock, UnixMillis};
use tatarus_net::{Address, Destination, ExpectedServer};
use tatarus_vault::conformance::{self, ConformanceBackend, Planted};
use tatarus_vault::{
    CallerRole, CredentialError, CredentialReleaseRequest, DelegationTokenProof, ExternalVaultPort,
    ReleaseOutcome, ReleaseProof, RouteKind, VAULT_DEADLINE, VaultBroker, VaultError,
};
use tatarus_vault_hashicorp::{CertLogin, HashiCorpConfig, HashiCorpVault, SecretSpec};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A Vault development server, with a mutual TLS listener for the adapter.
struct LiveVault {
    bin: PathBuf,
    dir: tempfile::TempDir,
    child: Child,
    dev: String,
    root: zeroize::Zeroizing<String>,
    tls: SocketAddr,
}

impl LiveVault {
    fn start(world: &World) -> Self {
        let bin = PathBuf::from(
            std::env::var_os("TATARUS_VAULT_BIN")
                .expect("set TATARUS_VAULT_BIN to the path of a vault binary"),
        );
        let dir = tempfile::tempdir().unwrap();
        let issued = world
            .ca
            .issue_workload(
                &vault_id(),
                None,
                Duration::from_secs(3_600),
                SystemClock.now(),
            )
            .unwrap();
        std::fs::write(dir.path().join("vault.pem"), issued.cert_chain_pem()).unwrap();
        std::fs::write(dir.path().join("vault.key"), issued.private_key_pem()).unwrap();
        std::fs::write(dir.path().join("bundle.pem"), world.ca.bundle_pem()).unwrap();
        let tls: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
        let dev = format!("127.0.0.1:{}", free_port());
        let d = dir.path().display();
        std::fs::write(
            dir.path().join("listener.hcl"),
            format!(
                "listener \"tcp\" {{\n  address = \"{tls}\"\n  tls_cert_file = \"{d}/vault.pem\"\n  tls_key_file = \"{d}/vault.key\"\n  tls_client_ca_file = \"{d}/bundle.pem\"\n}}\n"
            ),
        )
        .unwrap();
        let mut root = zeroize::Zeroizing::new(String::with_capacity(64));
        let bytes = zeroize::Zeroizing::new(tatarus_crypto::random::random_array::<32>().unwrap());
        for byte in bytes.iter() {
            use std::fmt::Write as _;
            write!(&mut *root, "{byte:02x}").unwrap();
        }
        let child = Command::new(&bin)
            .args([
                "server",
                "-dev",
                "-dev-no-store-token",
                &format!("-dev-listen-address={dev}"),
                &format!("-config={d}/listener.hcl"),
            ])
            .env_clear()
            .env("HOME", dir.path())
            .env("VAULT_DEV_ROOT_TOKEN_ID", root.as_str())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let vault = Self {
            bin,
            dir,
            child,
            dev,
            root,
            tls,
        };
        let give_up = Instant::now() + Duration::from_secs(30);
        while !vault.try_cli(&["status"], None).0 {
            assert!(Instant::now() < give_up, "Vault did not start");
            std::thread::sleep(Duration::from_millis(100));
        }
        vault
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn try_cli(&self, args: &[&str], stdin: Option<&str>) -> (bool, String) {
        self.run_cli(self.root.as_str(), args, stdin)
    }

    /// Runs the Vault CLI with `token` against the development listener.
    fn try_cli_as(&self, token: &str, args: &[&str]) -> (bool, String) {
        self.run_cli(token, args, None)
    }

    /// What the CLI writes to standard error is not kept: an error can
    /// quote what it was given, such as the database's URL.
    fn run_cli(&self, token: &str, args: &[&str], stdin: Option<&str>) -> (bool, String) {
        let mut child = Command::new(&self.bin)
            .args(args)
            .env_clear()
            .env("HOME", self.dir.path())
            .env("VAULT_ADDR", format!("http://{}", self.dev))
            .env("VAULT_TOKEN", token)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        if let Some(input) = stdin {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }

    /// Runs the Vault CLI as root against the development listener.
    fn cli(&self, args: &[&str]) -> String {
        self.cli_with(args, None)
    }

    fn cli_with(&self, args: &[&str], stdin: Option<&str>) -> String {
        let (ok, stdout) = self.try_cli(args, stdin);
        // The command and its path only: no value given to it.
        assert!(ok, "vault {:?} failed", &args[..args.len().min(2)]);
        stdout
    }

    /// Writes the gateway's policy: the paths of these tests, with the
    /// database engine's reports role or without it.
    fn write_policy(&self, reports: bool) {
        let mut policy = String::from(
            "path \"kv1/finance/*\" { capabilities = [\"read\"] }\n\
             path \"lkv/finance/*\" { capabilities = [\"read\"] }\n\
             path \"secret/data/finance/*\" { capabilities = [\"read\"] }\n\
             path \"transit/keys/finance\" { capabilities = [\"read\"] }\n\
             path \"database/creds/billing\" { capabilities = [\"read\"] }\n\
             path \"database/creds/globex\" { capabilities = [\"read\"] }\n\
             path \"database/creds/nothing\" { capabilities = [\"read\"] }\n\
             path \"sys/leases/revoke\" { capabilities = [\"update\"] }\n",
        );
        if reports {
            policy.push_str("path \"database/creds/reports\" { capabilities = [\"read\"] }\n");
        }
        self.cli_with(&["policy", "write", "egress", "-"], Some(&policy));
    }

    /// Stops the server's process without ending it: it keeps its
    /// connections, and answers nothing until [`Self::resume`].
    fn pause(&self) {
        self.signal("-STOP");
    }

    fn resume(&self) {
        self.signal("-CONT");
    }

    fn signal(&self, signal: &str) {
        let sent = Command::new("kill")
            .args([signal, &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success(), "kill {signal} failed");
    }

    /// The certificate auth method with two roles for the gateway, one
    /// whose tokens live five minutes and one whose tokens live twenty
    /// seconds; a policy that reads the paths of these tests; the secrets
    /// Vault stores; a transit key, which is read without a lease; and the
    /// database engine, not yet connected.
    fn configure(&self) {
        let bundle = format!("certificate=@{}", self.path("bundle.pem").display());
        self.cli(&["auth", "enable", "cert"]);
        for (role, ttl) in [
            ("tatarus", "token_ttl=300"),
            ("tatarus-short", "token_ttl=20"),
        ] {
            self.cli(&[
                "write",
                &format!("auth/cert/certs/{role}"),
                &bundle,
                &format!("allowed_uri_sans={}", gateway()),
                "token_policies=egress",
                ttl,
            ]);
        }
        self.write_policy(true);
        self.cli(&["secrets", "enable", "-path=kv1", "-version=1", "kv"]);
        self.cli(&[
            "write",
            "kv1/finance/with-ttl",
            "password=A1a-stored-value",
            "ttl=60s",
        ]);
        self.cli(&["write", "kv1/finance/plain", "password=A1a-stored-value"]);
        self.cli(&[
            "kv",
            "put",
            "secret/finance/api",
            "password=A1a-stored-value",
        ]);
        self.cli(&["secrets", "enable", "-path=other", "-version=1", "kv"]);
        self.cli(&["write", "other/api", "password=A1a-stored-value"]);
        // A key value mount that answers with a lease: what is stored in it
        // outlives the lease.
        self.cli(&[
            "secrets",
            "enable",
            "-path=lkv",
            "-version=1",
            "-options=leased_passthrough=true",
            "kv",
        ]);
        self.cli(&[
            "write",
            "lkv/finance/api",
            "password=A1a-stored-value",
            "ttl=2m",
        ]);
        self.cli(&["secrets", "enable", "transit"]);
        self.cli(&["write", "-f", "transit/keys/finance"]);
        self.cli(&["secrets", "enable", "database"]);
    }

    /// Vault's database engine on the PostgreSQL at `url`, with three roles
    /// whose credentials live four minutes: billing and reports, and globex
    /// for a second tenant.
    fn configure_database(&self, url: &str) {
        // The URL holds the administrator's password: on standard input,
        // and not on the command line.
        self.cli_with(
            &[
                "write",
                "database/config/billing",
                "plugin_name=postgresql-database-plugin",
                "connection_url=-",
                "allowed_roles=billing,reports,globex",
                "verify_connection=true",
            ],
            Some(url),
        );
        for role in ["billing", "reports", "globex"] {
            self.cli(&[
                "write",
                &format!("database/roles/{role}"),
                "db_name=billing",
                "creation_statements=CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
                "default_ttl=4m",
                "max_ttl=4m",
            ]);
        }
    }

    /// The accessors of the tokens the certificate method issued.
    fn accessors(&self) -> Vec<String> {
        let listed = self.cli(&["list", "-format=json", "auth/token/accessors"]);
        let accessors: Vec<String> = serde_json::from_str(&listed).unwrap();
        accessors
            .into_iter()
            .filter(|accessor| {
                let token = self.cli(&["token", "lookup", "-format=json", "-accessor", accessor]);
                let token: serde_json::Value = serde_json::from_str(&token).unwrap();
                token["data"]["path"] == "auth/cert/login"
            })
            .collect()
    }

    fn config(&self, secrets: Vec<SecretSpec>) -> HashiCorpConfig {
        self.config_as("tatarus", secrets)
    }

    /// The configuration, logging in under the certificate role `role`.
    fn config_as(&self, role: &str, secrets: Vec<SecretSpec>) -> HashiCorpConfig {
        HashiCorpConfig {
            server: Destination {
                address: Address::from(self.tls),
                expected: ExpectedServer::Exact(vault_id()),
            },
            login: CertLogin::cert(role),
            secrets,
        }
    }

    /// The adapter, as `id`, dating credentials from `clock`.
    fn adapter(
        &self,
        world: &World,
        id: &SpiffeId,
        secrets: Vec<SecretSpec>,
        clock: Arc<dyn Clock>,
    ) -> HashiCorpVault {
        HashiCorpVault::start(self.config(secrets), world.client(id), clock).unwrap()
    }
}

impl Drop for LiveVault {
    /// Revokes what the database engine issued, whether or not the test
    /// passed, so that no role is left in PostgreSQL, and stops the server.
    /// A server a test paused is resumed first.
    fn drop(&mut self) {
        drop(
            Command::new("kill")
                .args(["-CONT", &self.child.id().to_string()])
                .status(),
        );
        drop(self.try_cli(&["lease", "revoke", "-sync", "-prefix", "database/"], None));
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

fn manual() -> Arc<dyn Clock> {
    Arc::new(ManualClock::new(T0))
}

/// A secret at `vault_path`, from an engine of type `engine`, whose
/// credential is the member `field`.
fn spec_of(reference: &str, vault_path: &str, engine: &str, field: &str) -> SecretSpec {
    SecretSpec {
        engine: engine.to_owned(),
        field: field.to_owned(),
        ..spec(reference, vault_path)
    }
}

/// The secrets these tests read, each named by its own reference. All but
/// the transit key are configured as the database engine's, as a mistake
/// would.
fn stored() -> Vec<SecretSpec> {
    vec![
        spec("finance/with-ttl", "kv1/finance/with-ttl"),
        spec("finance/plain", "kv1/finance/plain"),
        spec("finance/kv2", "secret/data/finance/api"),
        spec("finance/passthrough", "lkv/finance/api"),
        spec("finance/other", "other/api"),
        spec("finance/missing", "database/creds/nothing"),
        // Transit answers a read of a key with no lease. The member `type`
        // is a string: the name of the key's algorithm.
        spec_of("finance/transit", "transit/keys/finance", "transit", "type"),
    ]
}

fn named(reference: &str) -> tatarus_vault::VaultSecretRef {
    tatarus_vault::VaultSecretRef::new(
        tatarus_vault::ExternalVaultKind::HashiCorpVault,
        common::TENANT,
        reference,
    )
    .unwrap()
}

fn read(vault: &mut HashiCorpVault, reference: &str) -> Result<(), VaultError> {
    vault
        .fetch_short_lived_credential(&named(reference), VAULT_DEADLINE)
        .map(drop)
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN"]
fn live_a_value_vault_stores_is_never_released() {
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    let mut adapter = vault.adapter(&world, &gateway(), stored(), manual());
    adapter.probe(Duration::from_secs(5)).unwrap();
    let forbidden = Err(VaultError::NonCompliantCredential(
        CredentialError::ForbiddenCredentialKind,
    ));
    // The key value engine, version 1 with a `ttl`, version 1 without,
    // version 2, and version 1 with `leased_passthrough`, which answers
    // with a lease. Vault says the mount is `kv`, and the value is not
    // read.
    assert_eq!(read(&mut adapter, "finance/with-ttl"), forbidden);
    assert_eq!(read(&mut adapter, "finance/plain"), forbidden);
    assert_eq!(read(&mut adapter, "finance/kv2"), forbidden);
    assert_eq!(read(&mut adapter, "finance/passthrough"), forbidden);
    // An engine of the configured type that answers without a lease: read,
    // and refused.
    assert_eq!(read(&mut adapter, "finance/transit"), forbidden);
    // A path the policy does not allow, and a role that does not exist.
    assert_eq!(
        read(&mut adapter, "finance/other"),
        Err(VaultError::SecretNotFound)
    );
    assert_eq!(
        read(&mut adapter, "finance/missing"),
        Err(VaultError::SecretNotFound)
    );
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN"]
fn live_a_passthrough_lease_is_what_it_looks_like() {
    // What the mount check is for: a read of the passthrough mount by hand
    // gets a lease, and revoking the lease leaves the value as it was.
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    let read = vault.cli(&["read", "-format=json", "lkv/finance/api"]);
    let read: serde_json::Value = serde_json::from_str(&read).unwrap();
    let lease_id = read["lease_id"].as_str().unwrap().to_owned();
    // The reply holds the stored value: only the lease is printed.
    assert!(lease_id.starts_with("lkv/finance/api/"), "{lease_id}");
    assert_eq!(read["lease_duration"], 120);
    vault.cli(&["lease", "revoke", "-sync", &lease_id]);
    let again = vault.cli(&["read", "-format=json", "lkv/finance/api"]);
    let again: serde_json::Value = serde_json::from_str(&again).unwrap();
    assert!(again["data"]["password"] == "A1a-stored-value");
    // What Vault says is mounted there, to a token of the gateway's policy.
    let token = vault.cli(&[
        "token",
        "create",
        "-policy=egress",
        "-no-default-policy",
        "-field=token",
    ]);
    let (ok, mount) = vault.try_cli_as(
        token.trim(),
        &[
            "read",
            "-format=json",
            "sys/internal/ui/mounts/lkv/finance/api",
        ],
    );
    assert!(ok, "a token of the gateway's policy could not ask");
    let mount: serde_json::Value = serde_json::from_str(&mount).unwrap();
    assert_eq!(mount["data"]["type"], "kv", "{mount}");
    assert_eq!(mount["data"]["path"], "lkv/", "{mount}");
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN"]
fn live_only_the_configured_identity_logs_in() {
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    // An SVID of the same trust domain, for another workload. The probe
    // says only that no login could be made; a read is not found, and not
    // an outage that a model route's lease would cover.
    let mut other = vault.adapter(&world, &spiffe("billing-agent"), stored(), manual());
    assert_eq!(
        other.probe(Duration::from_secs(5)),
        Err(VaultError::Unavailable)
    );
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(
        read(&mut other, "finance/transit"),
        Err(VaultError::SecretNotFound)
    );
    // The gateway, through a role that names another SPIFFE ID.
    vault.cli(&[
        "write",
        "auth/cert/certs/tatarus",
        &format!("certificate=@{}", vault.path("bundle.pem").display()),
        &format!("allowed_uri_sans={}", spiffe("someone-else")),
        "token_policies=egress",
    ]);
    let mut gateway = vault.adapter(&world, &gateway(), stored(), manual());
    assert_eq!(
        gateway.probe(Duration::from_secs(5)),
        Err(VaultError::Unavailable)
    );
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN"]
fn live_the_listener_must_prove_the_configured_identity() {
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    let mut config = vault.config(stored());
    config.server.expected = ExpectedServer::Exact(spiffe("not-vault"));
    let mut adapter = HashiCorpVault::start(config, world.client(&gateway()), manual()).unwrap();
    assert_eq!(
        adapter.probe(Duration::from_secs(5)),
        Err(VaultError::Unavailable)
    );
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN"]
fn live_a_revoked_token_is_replaced() {
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    let mut adapter = vault.adapter(&world, &gateway(), stored(), manual());
    adapter.probe(Duration::from_secs(5)).unwrap();
    let forbidden = Err(VaultError::NonCompliantCredential(
        CredentialError::ForbiddenCredentialKind,
    ));
    // The transit key is refused by the adapter only once Vault has
    // answered `200`, so the answer shows that the read was allowed.
    assert_eq!(read(&mut adapter, "finance/transit"), forbidden);
    let first = vault.accessors();
    assert_eq!(first.len(), 1, "{first:?}");
    // Revocation is queued unless asked for with `-sync`.
    vault.cli(&["lease", "revoke", "-sync", "-prefix", "auth/cert"]);
    assert!(vault.accessors().is_empty());
    // The read finds its token revoked, logs in once more, and is allowed.
    assert_eq!(read(&mut adapter, "finance/transit"), forbidden);
    let second = vault.accessors();
    assert_eq!(second.len(), 1, "{second:?}");
    assert_ne!(second, first);
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN"]
fn live_a_sealed_vault_is_an_outage() {
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    let mut adapter = vault.adapter(&world, &gateway(), stored(), manual());
    adapter.probe(Duration::from_secs(5)).unwrap();
    vault.cli(&["operator", "seal"]);
    assert_eq!(
        read(&mut adapter, "finance/transit"),
        Err(VaultError::Unavailable)
    );
    assert_eq!(
        adapter.probe(Duration::from_secs(5)),
        Err(VaultError::Unavailable)
    );
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN"]
fn live_reads_answer_inside_the_deadline() {
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    let mut adapter = vault.adapter(&world, &gateway(), stored(), manual());
    adapter.probe(Duration::from_secs(5)).unwrap();
    let mut times = Vec::new();
    for _ in 0..200 {
        let started = Instant::now();
        // Each is a read that Vault answers: the transit key, without a
        // lease.
        assert_eq!(
            read(&mut adapter, "finance/transit"),
            Err(VaultError::NonCompliantCredential(
                CredentialError::ForbiddenCredentialKind
            ))
        );
        times.push(started.elapsed());
    }
    times.sort();
    eprintln!(
        "200 reads of a transit key: median {:?}, 99th percentile {:?}, slowest {:?}",
        times[100], times[197], times[199]
    );
    assert!(times[199] < VAULT_DEADLINE);
}

/// The PostgreSQL URL for Vault, and where `psql` reaches the same server.
fn postgres() -> (String, String, String) {
    let url = std::env::var("TATARUS_VAULT_POSTGRES_URL")
        .expect("set TATARUS_VAULT_POSTGRES_URL to an administrator's PostgreSQL URL");
    let authority = url
        .split_once('@')
        .map(|(_, rest)| rest.split(['/', '?']).next().unwrap().to_owned())
        .expect("a URL with user@host:port");
    let (host, port) = authority.rsplit_once(':').unwrap();
    (url.clone(), host.to_owned(), port.to_owned())
}

/// Whether `user` can log in to PostgreSQL with `password`.
fn logs_in(host: &str, port: &str, user: &str, password: &str) -> bool {
    Command::new("psql")
        .args([
            "-X", "-w", "-h", host, "-p", port, "-U", user, "-d", "postgres", "-Atc", "select 1",
        ])
        .env("PGPASSWORD", password)
        .env("PGCONNECT_TIMEOUT", "5")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// The roles Vault's database engine made.
fn vault_roles(url: &str) -> Vec<String> {
    // Keep the bootstrap URL off the command line. Parse its credentials
    // with the workspace driver, including percent-encoded characters.
    let config = url.parse::<tokio_postgres::Config>().unwrap();
    let password = std::str::from_utf8(config.get_password().unwrap()).unwrap();
    let (_, location) = url.split_once('@').unwrap();
    let endpoint = format!("postgresql://{location}");
    let output = Command::new("psql")
        .env("PGUSER", config.get_user().unwrap())
        .env("PGPASSWORD", password)
        .args([
            "-X",
            "-w",
            "-d",
            &endpoint,
            "-Atc",
            "select rolname from pg_roles where rolname like 'v-%' order by rolname",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "database role query failed");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN, TATARUS_VAULT_POSTGRES_URL and psql"]
fn live_a_database_credential_is_released_with_its_lease_and_ends_with_it() {
    let (url, host, port) = postgres();
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    vault.configure_database(&url);
    let before = vault_roles(&url);
    let mut adapter = vault.adapter(&world, &gateway(), vec![billing()], manual());
    adapter.probe(Duration::from_secs(5)).unwrap();

    let target = BackendName::parse("billing-api").unwrap();
    let secret = reference().with_bound_backend(target.clone());
    let proof = ReleaseProof::DelegationToken(DelegationTokenProof {
        token_id: "jti_live".to_owned(),
        subject: Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
        tenant_id: common::TENANT.to_owned(),
        audience: target.clone(),
        expires_at: T0.plus(Duration::from_secs(600)),
        revoked: false,
        approval_digest: None,
    });
    let mut broker = VaultBroker::default();
    let request = CredentialReleaseRequest {
        caller_role: CallerRole::EgressGateway,
        route_kind: RouteKind::ToolBackend,
        target_backend: &target,
        requires_brokered_credential: true,
        secret_ref: Some(&secret),
        proof: Some(&proof),
        required_approval_digest: None,
        action_digest: None,
    };
    let credential = match broker.release_for_egress(&request, &mut adapter, T0) {
        ReleaseOutcome::Released { credential, .. } => credential,
        other @ (ReleaseOutcome::NotRequired
        | ReleaseOutcome::Denied { .. }
        | ReleaseOutcome::Outage(_)) => panic!("{other:?}"),
    };
    // The role's four minutes, counted from when the read was asked.
    assert_eq!(credential.expires_at(), T0.plus(Duration::from_secs(240)));
    let password = credential.format_egress_header_value();

    // It is a working credential, of one role Vault made for this lease.
    let made: Vec<String> = vault_roles(&url)
        .into_iter()
        .filter(|role| !before.contains(role))
        .collect();
    assert_eq!(made.len(), 1, "{made:?}");
    assert!(logs_in(&host, &port, &made[0], &password));

    // A second release is a second lease and a second role.
    let second = match broker.release_for_egress(&request, &mut adapter, T0) {
        ReleaseOutcome::Released { credential, .. } => credential,
        other @ (ReleaseOutcome::NotRequired
        | ReleaseOutcome::Denied { .. }
        | ReleaseOutcome::Outage(_)) => panic!("{other:?}"),
    };
    assert!(second.format_egress_header_value() != password);
    assert_eq!(
        vault_roles(&url)
            .iter()
            .filter(|r| !before.contains(r))
            .count(),
        2
    );

    // The credential ends with its lease: once a synchronous revocation
    // returns, the role is gone. Without `-sync` it is dropped later, in the
    // background.
    vault.cli(&[
        "lease",
        "revoke",
        "-sync",
        "-prefix",
        "database/creds/billing",
    ]);
    assert!(!logs_in(&host, &port, &made[0], &password));
    assert!(vault_roles(&url).iter().all(|r| before.contains(r)));

    // Reads that each make a role still answer inside the deadline.
    let mut times = Vec::new();
    for _ in 0..50 {
        let reply = adapter
            .fetch_short_lived_credential(&reference(), VAULT_DEADLINE)
            .unwrap();
        times.push(reply.elapsed);
    }
    times.sort();
    eprintln!(
        "50 database credentials: median {:?}, slowest {:?}",
        times[25], times[49]
    );
    assert!(times[49] < VAULT_DEADLINE);
    vault.cli(&[
        "lease",
        "revoke",
        "-sync",
        "-prefix",
        "database/creds/billing",
    ]);
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN, TATARUS_VAULT_POSTGRES_URL and psql"]
fn live_a_database_credential_ends_with_the_token_that_read_it() {
    let (url, host, port) = postgres();
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    vault.configure_database(&url);
    let before = vault_roles(&url);
    // Tokens of twenty seconds, and a role whose credentials live four
    // minutes.
    let mut adapter = HashiCorpVault::start(
        vault.config_as("tatarus-short", vec![billing()]),
        world.client(&gateway()),
        manual(),
    )
    .unwrap();
    adapter.probe(Duration::from_secs(5)).unwrap();
    let started = Instant::now();
    let reply = adapter
        .fetch_short_lived_credential(&reference(), VAULT_DEADLINE)
        .unwrap();
    // Announced with the token's life, not the lease's.
    assert!(
        reply.expires_at <= T0.plus(Duration::from_secs(20)),
        "{:?}",
        reply.expires_at
    );
    let made: Vec<String> = vault_roles(&url)
        .into_iter()
        .filter(|role| !before.contains(role))
        .collect();
    assert_eq!(made.len(), 1, "{made:?}");
    assert!(logs_in(&host, &port, &made[0], &reply.secret));
    // Vault revokes the lease when the token ends, well inside the four
    // minutes of the role.
    while vault_roles(&url).contains(&made[0]) {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the role outlived the token"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    eprintln!(
        "a credential read with a 20 s token ended after {:?}",
        started.elapsed()
    );
    assert!(!logs_in(&host, &port, &made[0], &reply.secret));
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN, TATARUS_VAULT_POSTGRES_URL and psql"]
fn live_gateway_policy_allows_revoking_an_undelivered_database_lease() {
    let (url, host, port) = postgres();
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    vault.configure_database(&url);
    let before = vault_roles(&url);

    let mut adapter = vault.adapter(&world, &gateway(), vec![billing()], manual());
    adapter.probe(Duration::from_secs(5)).unwrap();

    // A short deadline that expires while Vault is issuing a real PostgreSQL
    // role causes the adapter to revoke the undelivered lease synchronously
    // with its own token (requiring `update` on `sys/leases/revoke`).
    let mut timed_out = false;
    for micros in [100, 500, 1_000, 2_000, 5_000] {
        match adapter.fetch_short_lived_credential(&reference(), Duration::from_micros(micros)) {
            Err(VaultError::Timeout) => {
                timed_out = true;
                break;
            }
            Ok(reply) => {
                let made: Vec<String> = vault_roles(&url)
                    .into_iter()
                    .filter(|role| !before.contains(role))
                    .collect();
                for role in made {
                    assert!(logs_in(&host, &port, &role, &reply.secret));
                }
                vault.cli(&[
                    "lease",
                    "revoke",
                    "-sync",
                    "-prefix",
                    "database/creds/billing",
                ]);
            }
            Err(other) => panic!("unexpected vault error during timeout test: {other:?}"),
        }
    }
    assert!(timed_out, "expected at least one short-deadline timeout");
    // Allow the background cleanup request inside the adapter actor to finish.
    let settle_by = Instant::now() + Duration::from_secs(5);
    while vault_roles(&url).iter().any(|role| !before.contains(role)) {
        assert!(
            Instant::now() < settle_by,
            "undelivered lease survived past synchronous revoke budget"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A real server for the broker conformance suite (`IDN-114`): the billing
/// role of the database engine for the short-lived secret, the globex role
/// for the second tenant's, the value of the passthrough mount for the
/// long-lived one, a path of the database engine with no role for the
/// missing one, the reports role for the one whose access is withdrawn from
/// the gateway's policy, a paused process for a vault that does not answer,
/// and a seal to stop it.
struct Live {
    adapter: HashiCorpVault,
    vault: LiveVault,
    url: String,
    host: String,
    port: String,
    /// The roles in PostgreSQL before the suite.
    before: Vec<String>,
}

impl ConformanceBackend for Live {
    type Port = HashiCorpVault;

    fn port(&mut self) -> &mut HashiCorpVault {
        &mut self.adapter
    }

    fn now(&self) -> UnixMillis {
        T0
    }

    fn short_lived(&mut self) -> Planted {
        Planted {
            reference: reference(),
            header_name: "x-api-key".to_owned(),
            header_prefix: String::new(),
            life: Duration::from_secs(240),
        }
    }

    /// Whether the header logs in to PostgreSQL as a role that Vault made
    /// during the suite from the database role of the tenant asked for:
    /// Vault's user names carry the role's name (`v-<auth>-<role>-...`).
    fn issued(&mut self, planted: &Planted, header_value: &str) -> Option<bool> {
        let role = if planted.reference.tenant_id() == GLOBEX {
            "-globex-"
        } else {
            "-billing-"
        };
        Some(
            vault_roles(&self.url)
                .iter()
                .filter(|made| !self.before.contains(made) && made.contains(role))
                .any(|made| logs_in(&self.host, &self.port, made, header_value)),
        )
    }

    /// The globex role, for the tenant globex, under the same reference as
    /// the billing credential.
    fn second_tenant(&mut self) -> Planted {
        Planted {
            reference: globex_reference(),
            header_name: "x-api-key".to_owned(),
            header_prefix: String::new(),
            life: Duration::from_secs(240),
        }
    }

    fn long_lived(&mut self) -> tatarus_vault::VaultSecretRef {
        named("finance/passthrough")
    }

    fn missing(&mut self) -> tatarus_vault::VaultSecretRef {
        named("finance/missing")
    }

    fn withdrawable(&mut self) -> Planted {
        Planted {
            reference: named("finance/reports"),
            header_name: "x-api-key".to_owned(),
            header_prefix: String::new(),
            life: Duration::from_secs(240),
        }
    }

    /// The gateway's policy no longer allows the reports role. Vault looks
    /// the policy up on each request: the token in hand is refused, and so
    /// is the token of a new login.
    fn withdraw(&mut self) {
        self.vault.write_policy(false);
    }

    fn silence(&mut self) {
        self.vault.pause();
    }

    fn stop(&mut self) {
        // The process goes on, and answers what was asked while it was
        // paused. The credentials it issued end first, so that no role
        // outlives the test: the broker's lease is its own copy.
        self.vault.resume();
        let give_up = Instant::now() + Duration::from_secs(30);
        while !self.vault.try_cli(&["status"], None).0 {
            assert!(Instant::now() < give_up, "Vault did not resume");
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_secs(1));
        self.vault
            .cli(&["lease", "revoke", "-sync", "-prefix", "database/creds"]);
        self.vault.cli(&["operator", "seal"]);
    }
}

#[test]
#[ignore = "needs TATARUS_VAULT_BIN, TATARUS_VAULT_POSTGRES_URL and psql"]
fn live_the_broker_conformance_suite_passes() {
    let (url, _, _) = postgres();
    let world = World::new();
    let vault = LiveVault::start(&world);
    vault.configure();
    vault.configure_database(&url);
    let before = vault_roles(&url);
    let mut secrets = stored();
    secrets.push(billing());
    secrets.push(spec("finance/reports", "database/creds/reports"));
    secrets.push(globex());
    let mut adapter = vault.adapter(&world, &gateway(), secrets, manual());
    adapter.probe(Duration::from_secs(5)).unwrap();
    let (_, host, port) = postgres();
    let mut backend = Live {
        adapter,
        vault,
        url: url.clone(),
        host,
        port,
        before: before.clone(),
    };
    let report = conformance::run(&mut backend).unwrap();
    eprintln!(
        "conformance: {} releases, slowest {:?}",
        report.releases, report.slowest
    );
    assert_eq!(report.releases, 17);
    // The released values logged in to PostgreSQL, each as its tenant's
    // role.
    assert!(report.value_confirmed);
    // The credentials it was given are gone from PostgreSQL.
    assert!(vault_roles(&url).iter().all(|role| before.contains(role)));
}
