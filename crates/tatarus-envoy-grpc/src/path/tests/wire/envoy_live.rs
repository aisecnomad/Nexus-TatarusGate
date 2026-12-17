//! The server behind unmodified Envoy.
//!
//! The tests above play Envoy, from the same hand as the server or, in `interop`, from an
//! independent implementation of the protocol. What neither can show is what Envoy itself does
//! with the server's answers: which header mutations it applies, which it refuses, whether it
//! carries the claim from one filter to the next, whether an immediate response still takes
//! effect while the response is held, and what its clients see. These tests start the
//! digest-pinned stock Envoy that the repository rehearses against (`examples/envoy-baseline`)
//! with a configuration that audits clean (`tatarus_envoy::audit_envoy_config`), put this server
//! behind its `ext_authz` and `ext_proc` filters over mutual TLS, a plain HTTP backend behind its
//! router, and a client in front, and check what each of them sees.
//!
//! The configuration has no `header_mutation` filter, so every header that does not reach the
//! backend was removed by the server: by the Check's removal list or by the mutation that
//! comes with the body.
//!
//! They are ignored by default because they need the executable. Fetch the release the
//! workflow `envoy-wire-baseline.yml` downloads, and run
//!
//! ```text
//! TATARUS_ENVOY_BIN=/path/to/envoy-1.40.2-linux-x86_64 \
//!     cargo test -p tatarus-envoy-grpc --lib envoy_live -- --ignored
//! ```
//!
//! Set `TATARUS_ENVOY_DEBUG=1` to have Envoy log its two filters and its connections at debug
//! level. Envoy's log is printed when a test fails.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use http_body_util::Full;
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use tatarus_envoy::config::ProcessingMode;
use tatarus_envoy::{
    EnvoyRuntimeConfig, EnvoyVersion, ExtAuthzConfig, ExtProcConfig, audit_envoy_config,
};

use super::interop::{document, write_identity};
use super::*;

/// Names the Envoy executable the tests run.
const ENVOY_BIN: &str = "TATARUS_ENVOY_BIN";
/// The most of an executable the harness reads. The release is a little over 100 MiB.
const MAX_ENVOY_BYTES: u64 = 128 << 20;
/// What a client may send that the backend must never be shown, as it was sent. The names are
/// spelled the ways an upstream might read as the same header (`TG-AUD-002`).
const FORGED: &[(&str, &str)] = &[
    ("x-tatarus-subject", "usr_forged"),
    ("X_Tatarus_Txn", "txn_forged"),
    ("X.Tatarus.Zone", "zone_forged"),
    ("x-tatarus-operation-id", "op_forged"),
    ("x-forwarded-for", "203.0.113.9"),
    ("x-forwarded-user", "user_forged"),
    ("baggage", "tenant=forged"),
    ("mcp-session-id", "session_forged"),
    ("proxy-authorization", "Basic Zm9yZ2Vk"),
];

// ---- What is run ----------------------------------------------------------------------------

/// The digest the repository pins its stock Envoy to, read from the one place it is declared.
fn pinned_digest() -> String {
    let harness =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/envoy-baseline/main.go");
    let source = fs::read_to_string(&harness)
        .unwrap_or_else(|e| panic!("cannot read the pin in {}: {e}", harness.display()));
    let line = source
        .lines()
        .find(|line| line.trim_start().starts_with("envoySHA"))
        .expect("the harness declares envoySHA");
    let digest = line.split('"').nth(1).expect("envoySHA is a quoted string");
    assert!(
        digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "envoySHA is not a SHA-256 digest"
    );
    digest.to_owned()
}

/// Reads the executable named by `TATARUS_ENVOY_BIN`, checks its digest against the pin, and
/// writes the bytes that were checked to a file only this test can reach. What runs is that
/// copy, so the executable cannot change between the check and the run.
fn staged_envoy(dir: &Path) -> PathBuf {
    let given = std::env::var_os(ENVOY_BIN).unwrap_or_else(|| {
        panic!("set {ENVOY_BIN} to the pinned Envoy executable (see the module documentation)")
    });
    let size = fs::metadata(&given)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", Path::new(&given).display()))
        .len();
    assert!(size <= MAX_ENVOY_BYTES, "{ENVOY_BIN} is {size} bytes");
    let bytes = fs::read(&given).unwrap();
    let digest = hex::encode(tatarus_crypto::sha256(&bytes).as_bytes());
    assert_eq!(
        digest,
        pinned_digest(),
        "{ENVOY_BIN} is not the Envoy this repository pins"
    );
    let staged = dir.join("envoy");
    fs::write(&staged, &bytes).unwrap();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o700)).unwrap();
    staged
}

fn real_now() -> UnixMillis {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    UnixMillis(i64::try_from(since.as_millis()).unwrap())
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// How many times to claim a port before giving up. The claim is dropped before
/// Envoy binds it, so another listener in this process can take it first.
const ENVOY_BIND_ATTEMPTS: u8 = 8;

/// Bringing a rig up binds three ports. The Envoy one is claimed and then
/// released (`free_port`) so Envoy can bind it, and a connect is not proof
/// that Envoy won the race: the peer may be this process's own TLS listener.
/// Hyper then reads the TLS alert as `Parse(Version)`.
fn rig_setup() -> &'static tokio::sync::Mutex<()> {
    static SETUP: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));
    &SETUP
}

/// Whether `pid` has an IPv4 TCP listener on `127.0.0.1:port`.
///
/// `/proc/net/tcp` prints the address little-endian (`127.0.0.1` is
/// `0100007F`) and `TCP_LISTEN` as `0A`. The inode has to be one of the
/// process's sockets, not merely a listener on that port.
fn process_listens_on(pid: u32, port: u16) -> bool {
    let wanted = format!("0100007F:{port:04X}");
    let mut inodes = Vec::new();
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        let text = target.to_string_lossy();
        let Some(number) = text
            .strip_prefix("socket:[")
            .and_then(|rest| rest.strip_suffix(']'))
        else {
            continue;
        };
        let Ok(inode) = number.parse::<u64>() else {
            continue;
        };
        inodes.push(inode);
    }
    let Ok(table) = fs::read_to_string("/proc/net/tcp") else {
        return false;
    };
    for line in table.lines().skip(1) {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() < 10 {
            continue;
        }
        if !columns[1].eq_ignore_ascii_case(&wanted) || !columns[3].eq_ignore_ascii_case("0A") {
            continue;
        }
        let Ok(inode) = columns[9].parse::<u64>() else {
            continue;
        };
        if inodes.contains(&inode) {
            return true;
        }
    }
    false
}

/// The last of a log, for a failure message. Envoy logs the headers it was sent, so the log
/// may hold bytes that are not text: they are shown as replacement characters and not lost.
fn tail(path: &Path) -> String {
    let bytes = fs::read(path).unwrap_or_default();
    let start = bytes.len().saturating_sub(12 * 1024);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

// ---- The configuration ---------------------------------------------------------------------

/// How the `ext_authz` filter writes a request's headers into its Check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderForm {
    /// `headers`: one text value for each name. It is what the filter does unless told
    /// otherwise.
    Joined,
    /// `header_map`: every header line, its value as bytes (`encode_raw_headers: true`).
    Raw,
}

/// Where everything is, for the configuration.
struct Wiring<'a> {
    listen: u16,
    backend: u16,
    gate: u16,
    dir: &'a Path,
    form: HeaderForm,
}

/// A cluster that reaches the server over HTTP/2 and mutual TLS 1.3, and accepts only the
/// server's SPIFFE ID.
fn gate_cluster(name: &str, wiring: &Wiring<'_>) -> String {
    let dir = wiring.dir.display();
    format!(
        r#"
    - name: {name}
      connect_timeout: 2s
      type: STATIC
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {{}}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          common_tls_context:
            tls_params:
              tls_minimum_protocol_version: TLSv1_3
              tls_maximum_protocol_version: TLSv1_3
            tls_certificates:
              - certificate_chain: {{filename: "{dir}/envoy.pem"}}
                private_key: {{filename: "{dir}/envoy.key"}}
            validation_context:
              trusted_ca: {{filename: "{dir}/ca.pem"}}
              match_typed_subject_alt_names:
                - san_type: URI
                  matcher: {{exact: "spiffe://corp.example/{GATE}"}}
      load_assignment:
        cluster_name: {name}
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {{address: 127.0.0.1, port_value: {port}}}
"#,
        port = wiring.gate,
    )
}

/// A governed route: both filters, every part of both messages sent to the server, both
/// bodies buffered, a refusal of the server's mutations an error, and a 503 when a filter's
/// server fails. See `tatarus_envoy::audit_envoy_config`, which [`audited`] runs on the same
/// settings.
fn envoy_config(wiring: &Wiring<'_>) -> String {
    format!(
        r#"static_resources:
  listeners:
    - name: first_party
      address:
        socket_address: {{address: 127.0.0.1, port_value: {listen}}}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: first_party
                use_remote_address: true
                route_config:
                  name: first_party
                  virtual_hosts:
                    - name: governed
                      domains: ["*"]
                      routes:
                        - match: {{prefix: /}}
                          route: {{cluster: backend, timeout: 10s}}
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      transport_api_version: V3
                      failure_mode_allow: false
                      status_on_error: {{code: ServiceUnavailable}}
                      include_peer_certificate: true
                      encode_raw_headers: {raw}
                      grpc_service:
                        envoy_grpc: {{cluster_name: authorize}}
                        timeout: 5s
                  - name: envoy.filters.http.ext_proc
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
                      grpc_service:
                        envoy_grpc: {{cluster_name: process}}
                      failure_mode_allow: false
                      status_on_error: {{code: ServiceUnavailable}}
                      observability_mode: false
                      allow_mode_override: false
                      message_timeout: 5s
                      processing_mode:
                        request_header_mode: SEND
                        request_body_mode: BUFFERED
                        request_trailer_mode: SEND
                        response_header_mode: SEND
                        response_body_mode: BUFFERED
                        response_trailer_mode: SEND
                      mutation_rules: {{disallow_is_error: true}}
                      metadata_options:
                        forwarding_namespaces:
                          untyped: [envoy.filters.http.ext_authz]
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
    - name: backend
      connect_timeout: 2s
      type: STATIC
      load_assignment:
        cluster_name: backend
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {{address: 127.0.0.1, port_value: {backend}}}
{authorize}{process}"#,
        listen = wiring.listen,
        backend = wiring.backend,
        raw = wiring.form == HeaderForm::Raw,
        authorize = gate_cluster("authorize", wiring),
        process = gate_cluster("process", wiring),
    )
}

/// The settings [`envoy_config`] makes, as the audit reads them. Inbound credentials are
/// stripped by the Check's removal list, which Envoy applies before the second filter runs.
fn audited() -> EnvoyRuntimeConfig {
    EnvoyRuntimeConfig {
        version: EnvoyVersion {
            major: 1,
            minor: 40,
            patch: 2,
        },
        ext_authz: ExtAuthzConfig {
            failure_mode_allow: false,
            status_on_error: Some(503),
            disabled_route_overrides: Vec::new(),
        },
        ext_proc: ExtProcConfig {
            failure_mode_allow: false,
            processing_mode: ProcessingMode::buffered(),
            observability_mode: false,
            allow_mode_override: false,
            disable_immediate_response: false,
            status_on_error: Some(503),
            mutation_rejection_is_error: true,
            processing_request_modifier: false,
            on_processing_response: false,
            message_timeout: Some(Duration::from_secs(5)),
            route_uses_inline_deep_path: true,
            route_uses_hold_mode: false,
            envoy_strips_inbound_authorization: true,
            disabled_route_overrides: Vec::new(),
            route_overrides: Vec::new(),
        },
    }
}

#[test]
fn the_configuration_the_tests_run_is_one_the_audit_accepts() {
    audit_envoy_config(&audited()).unwrap();
}

#[test]
fn a_listener_is_attributed_to_the_process_that_holds_it_and_not_after_it_is_dropped() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    assert!(process_listens_on(std::process::id(), port));
    drop(listener);
    assert!(
        !process_listens_on(std::process::id(), port),
        "a closed listener is still credited to this process"
    );
}

// ---- The backend, Envoy and the client ---------------------------------------------------------

/// One request as the backend received it.
#[derive(Debug)]
struct Seen {
    method: String,
    uri: String,
    /// Names as the backend read them, lowercased, in the order they arrived.
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Seen {
    /// Every value the request carried under `name`.
    fn values(&self, name: &str) -> Vec<&[u8]> {
        self.headers
            .iter()
            .filter(|(header, _)| header == name)
            .map(|(_, value)| value.as_slice())
            .collect()
    }

    fn names(&self) -> Vec<&str> {
        self.headers.iter().map(|(name, _)| name.as_str()).collect()
    }
}

/// The upstream behind Envoy: records what it is sent and answers every request with one body.
struct Backend {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    task: JoinHandle<()>,
}

impl Backend {
    /// A backend that takes `delay` to answer each request, after it has recorded it.
    async fn start(answer: Vec<u8>, delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let record = Arc::clone(&record);
                let answer = answer.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: http::Request<Incoming>| {
                        let record = Arc::clone(&record);
                        let answer = answer.clone();
                        async move {
                            let (head, body) = request.into_parts();
                            let body = body.collect().await?.to_bytes().to_vec();
                            record.lock().unwrap().push(Seen {
                                method: head.method.to_string(),
                                uri: head.uri.to_string(),
                                headers: head
                                    .headers
                                    .iter()
                                    .map(|(name, value)| {
                                        (name.as_str().to_owned(), value.as_bytes().to_vec())
                                    })
                                    .collect(),
                                body,
                            });
                            tokio::time::sleep(delay).await;
                            Ok::<_, hyper::Error>(
                                http::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(answer)))
                                    .unwrap(),
                            )
                        }
                    });
                    server_http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                        .ok();
                });
            }
        });
        Self { addr, seen, task }
    }

    /// Takes what has arrived so far.
    fn take(&self) -> Vec<Seen> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A running stock Envoy.
struct Envoy {
    child: Child,
    listen: SocketAddr,
    log: PathBuf,
}

impl Envoy {
    /// Checks the configuration the way an operator would, then runs it and waits until this
    /// process is listening. A successful `connect` is not that: the port was free only when
    /// it was probed, and another listener can own it by the time Envoy starts.
    async fn start(binary: &Path, dir: &Path, config: &str, listen: u16) -> Result<Self, String> {
        let path = dir.join("envoy.yaml");
        fs::write(&path, config).unwrap();
        let checked = Command::new(binary)
            .args(["--mode", "validate", "-c"])
            .arg(&path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        if !checked.status.success() {
            return Err(format!(
                "Envoy rejects the configuration:\n{}\n{}",
                String::from_utf8_lossy(&checked.stderr),
                config
            ));
        }

        let log = dir.join("envoy.log");
        let sink = fs::File::create(&log).unwrap();
        let mut command = Command::new(binary);
        command
            .arg("-c")
            .arg(&path)
            .args(["--disable-hot-restart", "--concurrency", "1"])
            .args(["--log-level", "warning"]);
        if std::env::var_os("TATARUS_ENVOY_DEBUG").is_some() {
            command.args([
                "--component-log-level",
                "ext_proc:debug,ext_authz:debug,http:debug,connection:debug,router:debug",
            ]);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(sink.try_clone().unwrap())
            .stderr(sink)
            .spawn()
            .unwrap();
        let listen: SocketAddr = ([127, 0, 0, 1], listen).into();
        let mut envoy = Self { child, listen, log };

        let deadline = Instant::now().checked_add(PATIENCE).unwrap();
        loop {
            if let Some(status) = envoy.child.try_wait().unwrap() {
                return Err(format!(
                    "Envoy ended at start ({status}):\n{}",
                    tail(&envoy.log)
                ));
            }
            if process_listens_on(envoy.child.id(), listen.port()) {
                return Ok(envoy);
            }
            if Instant::now() >= deadline {
                return Err(format!("Envoy never listened:\n{}", tail(&envoy.log)));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for Envoy {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
        if std::thread::panicking() {
            eprintln!("---- Envoy's log ----\n{}", tail(&self.log));
        }
    }
}

/// What the client got back.
struct Reply {
    status: u16,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// The refusal the body carries, which is ADR 0015's JSON and nothing else.
    fn refusal(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("invalid refusal JSON ({} bytes)", self.body.len()))
    }

    fn reason(&self) -> String {
        self.refusal()["reason"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
}

/// A request as a client sends it, with a credential of its own and headers of its choosing.
fn request(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> http::Request<Full<Bytes>> {
    let mut builder = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "payments.example")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {CLIENT_TOKEN}"));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap()
}

/// Everything: this server, a backend, Envoy in front of them, and a place to put files.
struct Rig {
    server: Server,
    backend: Backend,
    envoy: Envoy,
    /// Held so the directory outlives Envoy. Declared last: it is removed last.
    _dir: tempfile::TempDir,
}

impl Rig {
    async fn start(scenario: Scenario, backend_answers: &[u8]) -> Self {
        Self::start_with(scenario, backend_answers, Duration::ZERO, |_| {}).await
    }

    /// A rig whose backend takes `backend_delay` to answer, and whose server is configured by
    /// `tune`.
    async fn start_with(
        scenario: Scenario,
        backend_answers: &[u8],
        backend_delay: Duration,
        tune: impl FnOnce(&mut ShellConfig),
    ) -> Self {
        Self::assemble(
            scenario,
            backend_answers,
            backend_delay,
            tune,
            HeaderForm::Joined,
        )
        .await
    }

    /// A rig whose Envoy writes the headers of its Checks in `form`.
    async fn start_form(scenario: Scenario, backend_answers: &[u8], form: HeaderForm) -> Self {
        Self::assemble(scenario, backend_answers, Duration::ZERO, |_| {}, form).await
    }

    async fn assemble(
        scenario: Scenario,
        backend_answers: &[u8],
        backend_delay: Duration,
        tune: impl FnOnce(&mut ShellConfig),
        form: HeaderForm,
    ) -> Self {
        // The claim of Envoy's port is dropped before Envoy binds it. Hold every
        // other rig off its own binds until this Envoy owns the port it was given.
        let _setup = rig_setup().lock().await;
        // Envoy reads the clock of the machine, so the certificates are issued by it.
        let server = Server::start_tuned(Pki::at(real_now()), scenario, tune).await;
        let backend = Backend::start(backend_answers.to_vec(), backend_delay).await;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        assert!(
            !path.to_string_lossy().contains(['"', '\\', '\n']),
            "a directory that cannot be written into the configuration unescaped"
        );
        fs::write(path.join("ca.pem"), server.pki.ca.bundle_pem()).unwrap();
        let issued = server
            .pki
            .ca
            .issue_workload(&spiffe(ENVOY), Some(&pod(1)), HOUR, server.pki.now)
            .unwrap();
        write_identity(path, "envoy", &issued);

        let binary = staged_envoy(path);
        let mut failure = String::new();
        for _ in 0..ENVOY_BIND_ATTEMPTS {
            let listen = free_port();
            let wiring = Wiring {
                listen,
                backend: backend.addr.port(),
                gate: server.addr.port(),
                dir: path,
                form,
            };
            match Envoy::start(&binary, path, &envoy_config(&wiring), listen).await {
                Ok(envoy) => {
                    return Self {
                        server,
                        backend,
                        envoy,
                        _dir: dir,
                    };
                }
                Err(message) => failure = message,
            }
        }
        panic!("Envoy never owned its listener:\n{failure}");
    }

    /// Sends one request to Envoy on a connection of its own, and reads the whole answer.
    async fn send(&self, request: http::Request<Full<Bytes>>) -> Reply {
        let tcp = TcpStream::connect(self.envoy.listen).await.unwrap();
        let (mut sender, connection) = client_http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            connection.await.ok();
        });
        let response = timeout(PATIENCE, sender.send_request(request))
            .await
            .expect("Envoy did not answer")
            .expect("the connection to Envoy failed");
        let (head, body) = response.into_parts();
        let body = timeout(PATIENCE, body.collect())
            .await
            .expect("Envoy did not finish the answer")
            .expect("the answer ended badly")
            .to_bytes()
            .to_vec();
        Reply {
            status: head.status.as_u16(),
            headers: head.headers,
            body,
        }
    }

    /// A governed call: a JSON body POSTed with the forged headers a hostile client would add.
    async fn governed(&self, body: &[u8]) -> Reply {
        self.send(request("POST", "/mcp", FORGED, body)).await
    }
}

// ---- What the backend and the client are shown --------------------------------------------------

/// What every request that reaches the backend must look like.
fn assert_governed(seen: &Seen, body: &[u8]) {
    let names = seen.names();
    assert_eq!(seen.method, "POST", "{seen:?}");
    assert_eq!(seen.uri, "/mcp");
    assert!(
        seen.body == body,
        "the backend was not given the Engine's body ({} bytes, not {})",
        seen.body.len(),
        body.len()
    );
    // One credential, the one the Token Service minted for this call, and not the caller's.
    assert_eq!(
        seen.values("authorization"),
        [format!("Bearer {MINTED}").as_bytes()],
        "{names:?}"
    );
    // The body was replaced, so the framing says so.
    assert_eq!(
        seen.values("content-length"),
        [body.len().to_string().as_bytes()],
        "{names:?}"
    );
    assert!(seen.values("transfer-encoding").is_empty(), "{names:?}");
    // Nothing the caller chose to say about who it is.
    let values: Vec<&[u8]> = seen
        .headers
        .iter()
        .map(|(_, value)| value.as_slice())
        .collect();
    for (name, value) in FORGED {
        assert!(
            !values.contains(&value.as_bytes()),
            "the backend was shown {name}: {value}; it saw {names:?}"
        );
    }
    for name in &names {
        assert!(
            !name.contains("tatarus") || *name == "x-tatarus-operation-id",
            "the backend was shown {name}"
        );
        assert!(!name.starts_with("x-forwarded"), "{name}");
    }
    // The server names the operation, once, in its own words.
    assert_eq!(seen.values("x-tatarus-operation-id").len(), 1, "{names:?}");
}

/// A reply that is exactly `body`, with framing that says so.
fn assert_delivered(reply: &Reply, body: &[u8]) {
    assert_eq!(reply.status, 200);
    assert!(
        reply.body == body,
        "the client was given {} bytes, not the {} released",
        reply.body.len(),
        body.len()
    );
    if let Some(length) = reply.header("content-length") {
        assert!(length == body.len().to_string(), "incorrect content length");
    }
}

/// A refusal Envoy passed on: its status, its closed reason, and nothing of what was behind it.
fn assert_refused(reply: &Reply, status: u16, reason: &str) {
    assert_eq!(reply.status, status);
    assert!(reply.reason() == reason, "unexpected refusal reason");
    assert!(reply.header("content-type") == Some("application/json"));
    let text = String::from_utf8_lossy(&reply.body);
    for secret in ["raw", "inspected", MINTED, CLIENT_TOKEN] {
        assert!(!text.contains(secret), "refusal contains protected data");
    }
}

fn nothing_reached_the_backend(rig: &Rig) {
    let seen = rig.backend.take();
    assert!(seen.is_empty(), "the backend was reached: {seen:?}");
}

// ---- A governed call ----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_governed_call_reaches_the_backend_as_decided_and_returns_as_gate_8_released_it() {
    let rig = Rig::start(Scenario::new(), BACKEND_BODY).await;
    let reply = rig.governed(CLIENT_BODY).await;
    assert_delivered(&reply, RELEASED_BODY);

    let seen = rig.backend.take();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_governed(&seen[0], CANONICAL_BODY);

    rig.server
        .eventually("no request is left in flight", |_| {
            rig.server.shell.pending() == 0
        })
        .await;
    let record = rig.server.log.lock().unwrap();
    // The Engine decided on what the caller sent, not on what was released.
    assert_eq!(record.engine_bodies, [CLIENT_BODY.to_vec()]);
    assert_eq!(record.order, ["engine", "intent", "exchange", "inspect"]);
    assert_eq!(record.inspections, [(200, BACKEND_BODY.to_vec())]);
    assert!(record.settled.is_empty(), "a clean call owes nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn bodies_of_hundreds_of_kilobytes_cross_every_hop_byte_for_byte() {
    let request = document("pad", 120 * 1024);
    let canonical = document("canonical", 300 * 1024);
    let backend = document("raw", 400 * 1024);
    let released = document("inspected", 500 * 1024);
    let mut scenario = Scenario::new();
    scenario.payload = canonical.clone();
    scenario.inspect = InspectScript::Release(released.clone());
    let rig = Rig::start(scenario, &backend).await;

    let reply = rig.governed(&request).await;
    assert_delivered(&reply, &released);
    let seen = rig.backend.take();
    assert_eq!(seen.len(), 1);
    assert_governed(&seen[0], &canonical);
    let record = rig.server.log.lock().unwrap();
    assert!(
        record.engine_bodies == [request],
        "the Engine saw another body"
    );
    assert!(
        record.inspections == [(200, backend)],
        "gate 8 saw another body"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn concurrent_calls_each_get_their_own_claim_credential_and_answer() {
    const CALLS: usize = 16;
    let rig = Arc::new(Rig::start(Scenario::new(), BACKEND_BODY).await);
    let mut calls = Vec::new();
    for _ in 0..CALLS {
        let rig = Arc::clone(&rig);
        calls.push(tokio::spawn(async move { rig.governed(CLIENT_BODY).await }));
    }
    for call in calls {
        assert_delivered(&call.await.unwrap(), RELEASED_BODY);
    }
    let seen = rig.backend.take();
    assert_eq!(seen.len(), CALLS);
    for request in &seen {
        assert_governed(request, CANONICAL_BODY);
    }
    // Every call has a request id of its own, and so a claim of its own.
    let mut ids: Vec<&[u8]> = seen
        .iter()
        .flat_map(|request| request.values("x-request-id"))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), CALLS);
    rig.server
        .eventually("no request is left in flight", |_| {
            rig.server.shell.pending() == 0
        })
        .await;
    assert_eq!(rig.server.log.lock().unwrap().inspections.len(), CALLS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_call_without_a_body_is_released_by_its_headers_alone() {
    let mut scenario = Scenario::new();
    scenario.payload = Vec::new();
    let rig = Rig::start(scenario, BACKEND_BODY).await;

    let reply = rig.send(request("GET", "/mcp", FORGED, b"")).await;
    assert_delivered(&reply, RELEASED_BODY);
    let seen = rig.backend.take();
    assert_eq!(seen.len(), 1);
    let seen = &seen[0];
    assert_eq!(seen.method, "GET");
    assert!(seen.body.is_empty());
    assert_eq!(
        seen.values("authorization"),
        [format!("Bearer {MINTED}").as_bytes()]
    );
    let values: Vec<&[u8]> = seen
        .headers
        .iter()
        .map(|(_, value)| value.as_slice())
        .collect();
    for (name, value) in FORGED {
        assert!(
            !values.contains(&value.as_bytes()),
            "{name}: {:?}",
            seen.names()
        );
    }
    let record = rig.server.log.lock().unwrap();
    assert_eq!(record.engine_bodies, [Vec::<u8>::new()]);
    assert_eq!(record.order, ["engine", "intent", "exchange", "inspect"]);
}

// ---- What is refused ----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_check_the_gates_refuse_is_the_status_and_reason_the_client_sees() {
    let mut scenario = Scenario::new();
    scenario.route_rules = RouteRules::Fail;
    let rig = Rig::start(scenario, BACKEND_BODY).await;

    let reply = rig.governed(CLIENT_BODY).await;
    assert_refused(&reply, 403, "route_forbidden");
    nothing_reached_the_backend(&rig);
    // The Engine was never asked, and the reservation made before the rules refused is back.
    rig.server
        .eventually("the reservation was given back", |record| {
            record.settled.len() == 1
        })
        .await;
    assert!(rig.server.log.lock().unwrap().engine_bodies.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn an_engine_refusal_is_the_status_and_reason_the_client_sees() {
    let mut scenario = Scenario::new();
    scenario.engine = EngineScript::Deny(
        Refusal::new(Reason::PolicyDenied, Stage::Authorize).with_trace(trace()),
    );
    let rig = Rig::start(scenario, BACKEND_BODY).await;

    let reply = rig.governed(CLIENT_BODY).await;
    assert_refused(&reply, 403, "policy_denied");
    nothing_reached_the_backend(&rig);
    let record = rig.server.log.lock().unwrap();
    assert_eq!(record.engine_bodies, [CLIENT_BODY.to_vec()]);
    assert_eq!((record.intents, record.exchanges), (0, 0));
    assert_eq!(record.settled.len(), 1, "{:?}", record.settled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_credential_that_cannot_be_minted_is_a_503_with_a_retry_delay_and_no_call() {
    let mut scenario = Scenario::new();
    scenario.exchange = Err(PortFailure::Unavailable);
    let rig = Rig::start(scenario, BACKEND_BODY).await;

    let reply = rig.governed(CLIENT_BODY).await;
    assert_refused(&reply, 503, "dependency_unavailable");
    assert!(reply.header("retry-after") == Some("1"));
    nothing_reached_the_backend(&rig);
    let record = rig.server.log.lock().unwrap();
    assert_eq!((record.intents, record.exchanges), (1, 1));
    assert_eq!(record.settled.len(), 1, "{:?}", record.settled);
    assert_eq!(record.settled[0].outcome, Some(Outcome::NotSent));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_response_gate_8_withholds_never_reaches_the_client() {
    let mut scenario = Scenario::new();
    scenario.inspect = InspectScript::Withhold;
    let rig = Rig::start(scenario, BACKEND_BODY).await;

    let reply = rig.governed(CLIENT_BODY).await;
    // The backend was reached and answered: that is what is held back.
    assert_eq!(rig.backend.take().len(), 1);
    assert_refused(&reply, 403, "response_withheld");
    assert_eq!(
        rig.server.log.lock().unwrap().inspections,
        [(200, BACKEND_BODY.to_vec())]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn when_the_server_is_gone_the_call_fails_closed_with_a_503() {
    let mut rig = Rig::start(Scenario::new(), BACKEND_BODY).await;
    // The chain works first, so the failure below is the server's and not the rig's.
    assert_delivered(&rig.governed(CLIENT_BODY).await, RELEASED_BODY);
    assert_eq!(rig.backend.take().len(), 1);

    rig.server.stop().await;
    let reply = rig.governed(CLIENT_BODY).await;
    assert_eq!(reply.status, 503);
    nothing_reached_the_backend(&rig);
}

// ---- Exploration: headers Envoy treats as its own ------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_caller_header_in_envoys_own_namespace_is_stripped_and_the_call_still_goes_through() {
    let rig = Rig::start(Scenario::new(), BACKEND_BODY).await;
    // Envoy's own control headers, forged: one under a name Envoy will not let a
    // processor remove, one that would cut the route's timeout to a millisecond, and
    // two that claim the call came from inside the mesh.
    let own = [
        ("x-envoy-foo", "forged"),
        ("x-envoy-upstream-rq-timeout-ms", "1"),
        ("x-envoy-internal", "true"),
        ("x-envoy-external-address", "203.0.113.9"),
    ];
    let extras: Vec<(&str, &str)> = FORGED.iter().chain(own.iter()).copied().collect();
    let reply = rig
        .send(request("POST", "/mcp", &extras, CLIENT_BODY))
        .await;
    // The Check's answer has Envoy remove the names, so the processor is not shown
    // them and does not ask for a removal Envoy would refuse, which is a 503 for the
    // whole call (observed against 1.40.2 when it did).
    assert_delivered(&reply, RELEASED_BODY);
    let seen = rig.backend.take();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_governed(&seen[0], CANONICAL_BODY);
    let names = seen[0].names();
    for (name, _) in own {
        assert!(
            !names.contains(&name),
            "the backend was shown {name}: {names:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_server_at_capacity_turns_a_call_away_with_a_429_and_a_retry_delay() {
    // The server has one place, and the first call holds it while the backend is slow.
    let rig = Rig::start_with(
        Scenario::new(),
        BACKEND_BODY,
        Duration::from_millis(800),
        |config| config.max_in_flight = 1,
    )
    .await;
    let first = rig.governed(CLIENT_BODY);
    let second = async {
        let deadline = tokio::time::Instant::now().checked_add(PATIENCE).unwrap();
        while rig.backend.seen.lock().unwrap().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the first call never reached the backend"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        rig.governed(CLIENT_BODY).await
    };
    let (first, second) = tokio::join!(first, second);

    assert_delivered(&first, RELEASED_BODY);
    // The server refused the second at its Check, and Envoy passed on the refusal with the
    // delay it names, not the empty 503 it makes of a stream the server will not answer.
    assert_refused(&second, 429, "overloaded");
    assert!(second.header("retry-after") == Some("1"));
    let seen = rig.backend.take();
    assert_eq!(seen.len(), 1, "only the first call reached the backend");
}

// ---- The two forms of a Check's headers ----------------------------------------------------------
//
// `ext_authz` writes a request's headers into its Check in one of two ways, and `ext_proc`
// always sends them as bytes. These tests pin what stock Envoy does with each, because the
// difference is between what the server decides on and what the backend is sent.

/// Sends a governed call that carries [`PROBE`] as `lines`, one header line each. Returns the
/// reply, what each Check was shown under that name, and what the backend was sent under it.
async fn probe(rig: &Rig, lines: &[&[u8]]) -> (Reply, Vec<Vec<String>>, Vec<Vec<u8>>) {
    let mut call = request("POST", "/mcp", FORGED, CLIENT_BODY);
    for line in lines {
        call.headers_mut()
            .append(PROBE, http::HeaderValue::from_bytes(line).unwrap());
    }
    let reply = rig.send(call).await;
    let sent = rig
        .backend
        .take()
        .iter()
        .flat_map(|seen| seen.values(PROBE))
        .map(<[u8]>::to_vec)
        .collect();
    let shown = std::mem::take(&mut rig.server.log.lock().unwrap().probes);
    (reply, shown, sent)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_governed_call_goes_through_with_raw_headers_as_it_does_without() {
    let rig = Rig::start_form(Scenario::new(), BACKEND_BODY, HeaderForm::Raw).await;
    let reply = rig.governed(CLIENT_BODY).await;
    assert_delivered(&reply, RELEASED_BODY);

    let seen = rig.backend.take();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_governed(&seen[0], CANONICAL_BODY);
    rig.server
        .eventually("no request is left in flight", |_| {
            rig.server.shell.pending() == 0
        })
        .await;
    let record = rig.server.log.lock().unwrap();
    assert_eq!(record.engine_bodies, [CLIENT_BODY.to_vec()]);
    assert_eq!(record.order, ["engine", "intent", "exchange", "inspect"]);
    assert_eq!(record.inspections, [(200, BACKEND_BODY.to_vec())]);
    assert!(record.settled.is_empty(), "a clean call owes nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_repeated_header_reaches_the_check_joined_by_default_and_apart_when_raw() {
    let lines: [&[u8]; 2] = [b"one", b"two"];

    // By default the Check has one value for the name, the lines joined by a comma. The
    // backend is sent two lines, and a single line `one,two` would have looked the same to
    // the server.
    let rig = Rig::start_form(Scenario::new(), BACKEND_BODY, HeaderForm::Joined).await;
    let (reply, shown, sent) = probe(&rig, &lines).await;
    assert_delivered(&reply, RELEASED_BODY);
    assert_eq!(shown, [vec!["one,two".to_owned()]]);
    assert_eq!(sent, lines);

    // Raw, the Check has the two lines the backend is sent.
    let rig = Rig::start_form(Scenario::new(), BACKEND_BODY, HeaderForm::Raw).await;
    let (reply, shown, sent) = probe(&rig, &lines).await;
    assert_delivered(&reply, RELEASED_BODY);
    assert_eq!(shown, [vec!["one".to_owned(), "two".to_owned()]]);
    assert_eq!(sent, lines);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_header_value_that_is_not_text_never_reaches_the_backend_in_either_form() {
    // "café" in Latin-1: bytes a header value may carry, and that are not UTF-8.
    let lines: [&[u8]; 1] = [b"caf\xe9"];

    // Raw, the Check is shown the bytes, and the server refuses the call there, before it
    // reserves anything.
    let rig = Rig::start_form(Scenario::new(), BACKEND_BODY, HeaderForm::Raw).await;
    let (reply, shown, sent) = probe(&rig, &lines).await;
    assert_refused(&reply, 400, "malformed_request");
    assert!(shown.is_empty(), "unexpected header values");
    assert!(sent.is_empty(), "the backend was reached: {sent:?}");
    assert_eq!(rig.server.shell.pending(), 0);
    assert!(rig.server.log.lock().unwrap().settled.is_empty());

    // By default Envoy rewrites the value for the Check, which passes on a value nobody
    // sent, and gives the processor the bytes, which the server will not read. The stream
    // ends in an error and Envoy fails closed with a 503 of its own. The claim was never
    // redeemed, so what the Check reserved comes back when the claim runs out.
    let rig = Rig::assemble(
        Scenario::new(),
        BACKEND_BODY,
        Duration::ZERO,
        |config| config.claim_ttl = Duration::from_millis(400),
        HeaderForm::Joined,
    )
    .await;
    let (reply, shown, sent) = probe(&rig, &lines).await;
    assert_eq!(reply.status, 503);
    assert!(reply.body.is_empty());
    assert_eq!(shown, [vec!["caf!".to_owned()]]);
    assert!(sent.is_empty(), "the backend was reached: {sent:?}");
    rig.server
        .eventually("the reservation was given back", |record| {
            record.settled.len() == 1
        })
        .await;
    assert_eq!(rig.server.shell.pending(), 0);
    let record = rig.server.log.lock().unwrap();
    assert!(record.engine_bodies.is_empty(), "the Engine was asked");
    assert_eq!((record.intents, record.exchanges), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy executable; see the module documentation"]
async fn a_call_with_two_credentials_is_refused_whichever_way_the_check_is_written() {
    // Envoy joins the lines of this one name into a single value by itself, so in neither
    // form is the server shown two headers: it is shown one value with a comma in it, which
    // is no token. That two headers are no credential either is pinned without Envoy, by
    // `a_credential_is_read_from_one_header_and_never_from_an_alias`.
    for form in [HeaderForm::Joined, HeaderForm::Raw] {
        let rig = Rig::start_form(Scenario::new(), BACKEND_BODY, form).await;
        // `request` sends the caller's credential. This is a second line of the same name.
        let second = [("authorization", "Bearer second.token.s3cr3t")];
        let reply = rig
            .send(request("POST", "/mcp", &second, CLIENT_BODY))
            .await;
        assert_refused(&reply, 401, "invalid_token");
        assert!(
            !String::from_utf8_lossy(&reply.body).contains("second.token"),
            "{form:?}"
        );
        nothing_reached_the_backend(&rig);
        let record = rig.server.log.lock().unwrap();
        assert!(record.engine_bodies.is_empty(), "{form:?}");
        assert_eq!((record.intents, record.exchanges), (0, 0), "{form:?}");
    }
}
