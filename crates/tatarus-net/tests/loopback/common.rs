//! Shared scaffolding: a development certificate authority, servers that
//! report what they saw, and hand-built TLS peers that break one rule.
//!
//! Everything runs on the loopback interface with ports chosen by the
//! operating system and a manual clock, so no test depends on the date.

use std::fs;
use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use tatarus_core::{ManualClock, PodUid, SpiffeId, TrustDomain, UnixMillis};
use tatarus_devpki::{DevCa, IssuedIdentity, LeafTemplate};
use tatarus_net::{
    Address, BoxError, Client, ClientTls, Destination, ExpectedServer, HandshakeError,
    IdentitySource, PeerIdentity, ServerLimits, ServerTls, ServerTlsPolicy, ShutdownReport,
    WorkloadIdentity, json_response, read_limited, serve,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// The time every test starts at, as milliseconds since the epoch.
pub(crate) const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
/// An upper bound on how long any single wait in a test may take. It is never
/// the thing a test measures; a test that reaches it has hung.
pub(crate) const PATIENCE: Duration = Duration::from_secs(20);
/// A day, for certificates that must outlive a test's clock moves.
pub(crate) const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// The lifetime of the certificates tests issue.
pub(crate) const HOUR: Duration = Duration::from_secs(60 * 60);

/// The trust domain of the development authority.
pub(crate) fn trust_domain() -> TrustDomain {
    TrustDomain::parse("dev.example").unwrap()
}

/// A workload SPIFFE ID in the test trust domain.
pub(crate) fn spiffe(name: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://dev.example/ns/test/sa/{name}")).unwrap()
}

/// A pod instance.
pub(crate) fn pod(n: u8) -> PodUid {
    PodUid::parse(&format!("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c{n:02}")).unwrap()
}

/// The DER bytes of the one certificate in a PEM document, read with an
/// parser that is not the one under test.
pub(crate) fn der_of(pem: &str) -> Vec<u8> {
    let (rest, document) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
    assert!(rest.iter().all(u8::is_ascii_whitespace));
    document.contents
}

/// A development authority and the clock its certificates are judged by.
pub(crate) struct Pki {
    pub(crate) ca: DevCa,
    pub(crate) clock: Arc<ManualClock>,
}

impl Pki {
    pub(crate) fn new() -> Self {
        Self {
            ca: DevCa::generate(&trust_domain()).unwrap(),
            clock: Arc::new(ManualClock::new(NOW)),
        }
    }

    /// A certificate of the shape of an X.509-SVID, valid for an hour.
    pub(crate) fn issue(&self, id: &SpiffeId, pod: Option<&PodUid>) -> IssuedIdentity {
        self.ca.issue_workload(id, pod, HOUR, NOW).unwrap()
    }

    /// The identity of a certificate issued by this authority, trusting this
    /// authority's bundle.
    pub(crate) fn identity(&self, issued: &IssuedIdentity) -> WorkloadIdentity {
        identity_trusting(issued, self.ca.bundle_pem())
    }

    pub(crate) fn source(&self, issued: &IssuedIdentity) -> Arc<IdentitySource> {
        IdentitySource::fixed(self.identity(issued), self.clock.clone())
    }

    /// A source for a workload with this SPIFFE ID and pod instance.
    pub(crate) fn workload(&self, name: &str, pod_n: Option<u8>) -> Arc<IdentitySource> {
        let pod = pod_n.map(pod);
        self.source(&self.issue(&spiffe(name), pod.as_ref()))
    }
}

/// An identity for `issued` that trusts the authorities in `bundle_pem`.
pub(crate) fn identity_trusting(issued: &IssuedIdentity, bundle_pem: &str) -> WorkloadIdentity {
    WorkloadIdentity::from_pem(
        issued.cert_chain_pem().as_bytes(),
        issued.private_key_pem().as_bytes(),
        bundle_pem.as_bytes(),
    )
    .unwrap()
}

/// A policy for a listener in the test trust domain.
pub(crate) fn policy(require_pod_uid: bool) -> ServerTlsPolicy {
    ServerTlsPolicy {
        allowed_trust_domains: std::iter::once(trust_domain()).collect(),
        require_pod_uid,
    }
}

pub(crate) fn server_tls(source: &Arc<IdentitySource>, require_pod_uid: bool) -> ServerTls {
    tatarus_net::server_config(source.clone(), policy(require_pod_uid)).unwrap()
}

pub(crate) fn client_tls(source: &Arc<IdentitySource>, expected: &SpiffeId) -> ClientTls {
    tatarus_net::client_config(source.clone(), ExpectedServer::Exact(expected.clone())).unwrap()
}

/// The place and the pin for a request to `address`.
pub(crate) fn destination(address: SocketAddr, expected: &SpiffeId) -> Destination {
    Destination {
        address: Address::from(address),
        expected: ExpectedServer::Exact(expected.clone()),
    }
}

/// A request for `path` with an empty body.
pub(crate) fn get(path: &str) -> Request<Full<Bytes>> {
    Request::builder()
        .uri(path)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

/// A POST request with a body.
pub(crate) fn post(path: &str, body: &'static [u8]) -> Request<Full<Bytes>> {
    Request::builder()
        .method("POST")
        .uri(path)
        .body(Full::new(Bytes::from_static(body)))
        .unwrap()
}

/// The text of a response body, at most a megabyte.
pub(crate) async fn text<B: Body<Data = Bytes>>(response: Response<B>) -> String
where
    B::Error: std::fmt::Debug,
{
    let bytes = read_limited(response.into_body(), 1 << 20).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// The value of `key=` in the report [`describe`] writes.
pub(crate) fn field<'a>(report: &'a str, key: &str) -> &'a str {
    report
        .lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or_else(|| panic!("no {key} in {report:?}"))
}

/// A handler that says what it saw: the identity from the TLS session, and,
/// separately, what the request claimed in a header.
pub(crate) async fn describe(
    request: Request<Incoming>,
    peer: Arc<PeerIdentity>,
) -> Response<Full<Bytes>> {
    let claimed = request
        .headers()
        .get("x-tatarus-spiffe-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let version = format!("{:?}", request.version());
    let path = request.uri().path().to_owned();
    let body_len = read_limited(request.into_body(), 1 << 20)
        .await
        .map_or(0, |body| body.len());
    let report = format!(
        "spiffe_id={}\npod_uid={}\nthumbprint={}\nnot_after={}\nversion={version}\nbody_len={body_len}\nclaimed={claimed}\npath={path}\n",
        peer.spiffe_id(),
        peer.pod_uid()
            .map_or_else(String::new, |pod| pod.as_str().to_owned()),
        peer.certificate_thumbprint().to_hex(),
        peer.not_after().as_millis(),
    );
    json_response(StatusCode::OK, report)
}

/// A running server on a loopback port.
pub(crate) struct TestServer {
    pub(crate) addr: SocketAddr,
    /// How many requests reached the handler.
    pub(crate) calls: Arc<AtomicUsize>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<ShutdownReport>,
}

impl TestServer {
    pub(crate) async fn start<H, Fut, B>(tls: ServerTls, limits: ServerLimits, handler: H) -> Self
    where
        H: Fn(Request<Incoming>, Arc<PeerIdentity>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response<B>> + Send + 'static,
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let counted = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
            counter.fetch_add(1, Ordering::SeqCst);
            handler(request, peer)
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(serve(listener, tls, limits, counted, async move {
            drop(stopped.await);
        }));
        Self {
            addr,
            calls,
            stop: Some(stop),
            task,
        }
    }

    /// A server that answers with [`describe`].
    pub(crate) async fn describing(tls: ServerTls) -> Self {
        Self::start(tls, ServerLimits::default(), describe).await
    }

    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Asks the server to stop and waits for it to finish draining.
    pub(crate) async fn stop(mut self) -> ShutdownReport {
        self.signal_stop();
        tokio::time::timeout(PATIENCE, &mut self.task)
            .await
            .unwrap()
            .unwrap()
    }

    /// Asks the server to stop, without waiting.
    pub(crate) fn signal_stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            // An error means the server has already ended, which is fine.
            stop.send(()).unwrap_or_default();
        }
    }
}

/// A client for `source`, and a request through it with the standard patience.
pub(crate) async fn send_get(
    client: &Client,
    address: SocketAddr,
    expected: &SpiffeId,
) -> Result<Response<Incoming>, tatarus_net::ClientError> {
    client
        .send(&destination(address, expected), get("/x"), PATIENCE)
        .await
}

// ---- Hand-built peers that break one rule --------------------------------

/// The time a hand-built TLS peer judges certificates by: [`NOW`].
#[derive(Debug)]
struct FixedTime;

impl TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            NOW.as_secs().try_into().unwrap(),
        )))
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn chain_of(issued: &IssuedIdentity) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(issued.cert_chain_pem().as_bytes())
        .map(Result::unwrap)
        .collect()
}

fn key_of(issued: &IssuedIdentity) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(issued.private_key_pem().as_bytes()).unwrap()
}

/// The DNS name hand-built servers answer to.
pub(crate) const ROGUE_SERVER_NAME: &str = "localhost";

/// A TLS 1.3 client built straight on the TLS library: it verifies the
/// server against `bundle_pem` and by the DNS name `localhost`, and presents
/// `issued` as its certificate, or none.
///
/// This is how a test presents a certificate that a [`WorkloadIdentity`]
/// would refuse to load, such as one with two URI names.
pub(crate) fn rogue_client(
    bundle_pem: &str,
    issued: Option<&IssuedIdentity>,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for anchor in CertificateDer::pem_slice_iter(bundle_pem.as_bytes()) {
        roots.add(anchor.unwrap()).unwrap();
    }
    let builder = rustls::ClientConfig::builder_with_details(provider(), Arc::new(FixedTime))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let config = match issued {
        Some(issued) => builder
            .with_client_auth_cert(chain_of(issued), key_of(issued))
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    Arc::new(config)
}

/// A TLS 1.3 server built straight on the TLS library that presents `issued`
/// and asks for no client certificate.
pub(crate) fn rogue_server(issued: &IssuedIdentity) -> Arc<rustls::ServerConfig> {
    let config = rustls::ServerConfig::builder_with_details(provider(), Arc::new(FixedTime))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain_of(issued), key_of(issued))
        .unwrap();
    Arc::new(config)
}

/// A certified key that pairs the certificate of `victim` with the private
/// key of `thief`: what an attacker who copied a public certificate can offer.
/// The TLS library's own consistency check is deliberately not applied.
fn stolen_certificate(
    victim: &IssuedIdentity,
    thief: &IssuedIdentity,
) -> Arc<rustls::sign::SingleCertAndKey> {
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_of(thief)).unwrap();
    let certified = rustls::sign::CertifiedKey::new(chain_of(victim), signing_key);
    Arc::new(rustls::sign::SingleCertAndKey::from(certified))
}

/// A client that presents `victim`'s certificate and signs with `thief`'s key.
pub(crate) fn rogue_client_with_stolen_certificate(
    bundle_pem: &str,
    victim: &IssuedIdentity,
    thief: &IssuedIdentity,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for anchor in CertificateDer::pem_slice_iter(bundle_pem.as_bytes()) {
        roots.add(anchor.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_details(provider(), Arc::new(FixedTime))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_cert_resolver(stolen_certificate(victim, thief));
    Arc::new(config)
}

/// A server that presents `victim`'s certificate and signs with `thief`'s key.
pub(crate) fn rogue_server_with_stolen_certificate(
    victim: &IssuedIdentity,
    thief: &IssuedIdentity,
) -> Arc<rustls::ServerConfig> {
    let config = rustls::ServerConfig::builder_with_details(provider(), Arc::new(FixedTime))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(stolen_certificate(victim, thief));
    Arc::new(config)
}

/// A certificate for the template, with `localhost` added so that hand-built
/// clients can check the name. The SPIFFE rules never look at the name.
pub(crate) fn with_localhost(pki: &Pki, mut template: LeafTemplate) -> IssuedIdentity {
    template.dns_names.push(ROGUE_SERVER_NAME.to_owned());
    pki.ca.issue_unchecked(&template).unwrap()
}

/// A workload template for `name` valid for an hour from [`NOW`].
pub(crate) fn template(name: &str) -> LeafTemplate {
    LeafTemplate::workload(&spiffe(name), None, HOUR, NOW)
}

// ---- Running one handshake ----------------------------------------------

/// What each side learned from a handshake between this crate's client and
/// this crate's server.
pub(crate) struct Pair {
    /// What the client's handshake returned: the server's identity, or why not.
    pub(crate) client: Result<PeerIdentity, HandshakeError>,
    /// What the server's handshake returned: the client's identity, or why not.
    pub(crate) server: Result<PeerIdentity, HandshakeError>,
    /// Whether the client then received data the server sent after its
    /// handshake. TLS 1.3 lets a client finish before the server has judged
    /// the client's certificate, so only this shows a connection is usable.
    pub(crate) established: bool,
}

/// What a hand-built client got from this crate's server.
pub(crate) struct AgainstServer {
    /// What the server's handshake returned.
    pub(crate) server: Result<PeerIdentity, HandshakeError>,
    /// Whether the client received the byte the server sends after a
    /// successful handshake.
    pub(crate) established: bool,
}

/// What this crate's client got from a hand-built server.
pub(crate) struct AgainstClient {
    /// What the client's handshake returned.
    pub(crate) client: Result<PeerIdentity, HandshakeError>,
    /// Whether the client received the byte the server sends after a
    /// successful handshake.
    pub(crate) established: bool,
}

type ServerOutcome = JoinHandle<Result<PeerIdentity, HandshakeError>>;

/// Starts a listener that completes one handshake with `server` and then
/// sends a byte.
async fn accept_once(server: &ServerTls) -> (SocketAddr, ServerOutcome) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = server.clone();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let (mut stream, peer) = server.accept(tcp).await?;
        drop(stream.write_all(b"x").await);
        drop(stream.flush().await);
        // Keep the connection open until the client has read the byte.
        let mut sink = [0_u8; 1];
        drop(stream.read(&mut sink).await);
        Ok(peer)
    });
    (addr, task)
}

async fn received_a_byte<S: AsyncReadExt + Unpin>(stream: &mut S) -> bool {
    let mut byte = [0_u8; 1];
    matches!(
        tokio::time::timeout(PATIENCE, stream.read(&mut byte)).await,
        Ok(Ok(1))
    )
}

/// One handshake between this crate's client and this crate's server.
pub(crate) async fn handshake(client: &ClientTls, server: &ServerTls) -> Pair {
    let (addr, accepted) = accept_once(server).await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let connected = tokio::time::timeout(PATIENCE, client.connect(tcp))
        .await
        .unwrap();
    let mut established = false;
    let client = match connected {
        Ok((mut stream, peer)) => {
            established = received_a_byte(&mut stream).await;
            Ok(peer)
        }
        Err(error) => Err(error),
    };
    let server = tokio::time::timeout(PATIENCE, accepted)
        .await
        .unwrap()
        .unwrap();
    Pair {
        client,
        server,
        established,
    }
}

/// One handshake between a hand-built client and this crate's server.
pub(crate) async fn handshake_rogue_client(
    config: Arc<rustls::ClientConfig>,
    server: &ServerTls,
) -> AgainstServer {
    let (addr, accepted) = accept_once(server).await;
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from(ROGUE_SERVER_NAME).unwrap();
    let connected = tokio::time::timeout(
        PATIENCE,
        tokio_rustls::TlsConnector::from(config).connect(name, tcp),
    )
    .await
    .unwrap();
    let established = match connected {
        Ok(mut stream) => received_a_byte(&mut stream).await,
        Err(_) => false,
    };
    let server = tokio::time::timeout(PATIENCE, accepted)
        .await
        .unwrap()
        .unwrap();
    AgainstServer {
        server,
        established,
    }
}

/// One handshake between this crate's client and a hand-built server.
pub(crate) async fn handshake_rogue_server(
    client: &ClientTls,
    config: Arc<rustls::ServerConfig>,
) -> AgainstClient {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        if let Ok(mut stream) = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await {
            drop(stream.write_all(b"x").await);
            drop(stream.flush().await);
            let mut sink = [0_u8; 1];
            drop(stream.read(&mut sink).await);
        }
    });
    let tcp = TcpStream::connect(addr).await.unwrap();
    let connected = tokio::time::timeout(PATIENCE, client.connect(tcp))
        .await
        .unwrap();
    let mut established = false;
    let client = match connected {
        Ok((mut stream, peer)) => {
            established = received_a_byte(&mut stream).await;
            Ok(peer)
        }
        Err(error) => Err(error),
    };
    drop(tokio::time::timeout(PATIENCE, accepted).await);
    AgainstClient {
        client,
        established,
    }
}

/// Writes a file with exactly `mode`, whether or not it existed.
pub(crate) fn write_file(path: &Path, contents: &[u8], mode: u32) {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(mode);
    let mut file = options.open(path).unwrap();
    file.write_all(contents).unwrap();
    // The mode given at creation applies to new files only.
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// How each of three handshakes with a hand-built server went, as the client
/// saw it. The server issues session tickets and keeps a session cache, as a
/// stock TLS server does, so a client that is willing to resume will.
pub(crate) async fn client_handshake_kinds(
    server: Arc<rustls::ServerConfig>,
    connect: impl AsyncFn(TcpStream) -> Option<(Vec<u8>, Option<rustls::HandshakeKind>)>,
) -> Vec<Option<rustls::HandshakeKind>> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    let serving = tokio::spawn(async move {
        for _ in 0..3 {
            let (tcp, _) = listener.accept().await.unwrap();
            if let Ok(mut stream) = acceptor.accept(tcp).await {
                drop(stream.write_all(b"x").await);
                drop(stream.flush().await);
                let mut sink = [0_u8; 1];
                drop(stream.read(&mut sink).await);
            }
        }
    });
    let mut kinds = Vec::new();
    for _ in 0..3 {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (byte, kind) = tokio::time::timeout(PATIENCE, connect(tcp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(byte, b"x");
        kinds.push(kind);
    }
    drop(tokio::time::timeout(PATIENCE, serving).await);
    kinds
}

/// A stock TLS client connection: reads the byte the server sends, which
/// is after any session tickets, and reports the kind of handshake.
pub(crate) async fn plain_connect(
    config: &Arc<rustls::ClientConfig>,
    tcp: TcpStream,
) -> Option<(Vec<u8>, Option<rustls::HandshakeKind>)> {
    let name = ServerName::try_from(ROGUE_SERVER_NAME).unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(config.clone())
        .connect(name, tcp)
        .await
        .ok()?;
    let mut byte = [0_u8; 1];
    stream.read_exact(&mut byte).await.ok()?;
    Some((byte.to_vec(), stream.get_ref().1.handshake_kind()))
}

/// This crate's client connection, as [`plain_connect`].
pub(crate) async fn our_connect(
    client: &ClientTls,
    tcp: TcpStream,
) -> Option<(Vec<u8>, Option<rustls::HandshakeKind>)> {
    let (mut stream, _) = client.connect(tcp).await.ok()?;
    let mut byte = [0_u8; 1];
    stream.read_exact(&mut byte).await.ok()?;
    Some((byte.to_vec(), stream.get_ref().1.handshake_kind()))
}

// ---- Watching connections and logs ---------------------------------------

/// A TCP relay that counts the connections made through it, and how many are
/// still open, without looking inside them. The TLS session runs end to end
/// through it, so it shows what a client does with its connections.
pub(crate) struct CountingProxy {
    pub(crate) addr: SocketAddr,
    /// How many connections have been made.
    pub(crate) opened: Arc<AtomicUsize>,
    /// How many are open now.
    pub(crate) live: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl CountingProxy {
    pub(crate) async fn to(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let opened = Arc::new(AtomicUsize::new(0));
        let live = Arc::new(AtomicUsize::new(0));
        let (opened_by, live_by) = (opened.clone(), live.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    return;
                };
                opened_by.fetch_add(1, Ordering::SeqCst);
                live_by.fetch_add(1, Ordering::SeqCst);
                let live_by = live_by.clone();
                tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(target).await {
                        drop(tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await);
                    }
                    live_by.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            addr,
            opened,
            live,
            task,
        }
    }

    pub(crate) fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    pub(crate) fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }
}

impl Drop for CountingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Waits until `condition` holds, or fails the test after [`PATIENCE`].
pub(crate) async fn eventually(what: &str, condition: impl Fn() -> bool) {
    let waited = tokio::time::timeout(PATIENCE, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "gave up waiting until {what}");
}

/// A log subscriber that counts the events a production listener would write:
/// those at `INFO` and above. It stands in for the filter an operator runs
/// with, and shows how much a peer can make the server write.
struct CountEvents(Arc<AtomicUsize>);

impl tracing::Subscriber for CountEvents {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }

    fn new_span(&self, _attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, _event: &tracing::Event<'_>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Counts the events at `INFO` and above that the current thread writes while
/// the returned guard lives. Tests that use it run on a current-thread
/// runtime, which is what `#[tokio::test]` gives, so every task of the test
/// runs on this thread.
pub(crate) fn count_log_events() -> (Arc<AtomicUsize>, tracing::subscriber::DefaultGuard) {
    let events = Arc::new(AtomicUsize::new(0));
    let guard = tracing::subscriber::set_default(CountEvents(events.clone()));
    (events, guard)
}
