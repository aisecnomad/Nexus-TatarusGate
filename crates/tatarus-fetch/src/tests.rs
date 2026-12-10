//! The client against scripted name servers and in-memory TLS servers.
//!
//! Every test here drives the whole client: policy, lookup, address check,
//! dial, TLS 1.3 handshake against a certificate issued for the test, and an
//! HTTP/1.1 exchange. Only the two ends of the network are replaced. The
//! resolver is a script, and the dialer hands back one end of an in-memory
//! pipe and records the address it was asked for, so a test can state which
//! addresses the client tried to reach and which it never did.

use std::collections::{BTreeMap, VecDeque};
use std::future::pending;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::StatusCode;
use http::header::LOCATION;
use proptest::prelude::*;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{HandshakeKind, ServerConfig};
use tatarus_egress::PinnedOrigin;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

use crate::net::Sealed;
use crate::{
    AddressRule, BuildError, CheckedAddress, Dial, FetchClient, FetchError, FetchLimits,
    FetchPolicy, FetchUrl, LimitsError, MAX_CONNECT_ATTEMPTS, MAX_DESTINATIONS,
    MAX_RESOLVED_ADDRESSES, PolicyError, Refusal, Resolve, TlsFailure, TrustAnchors, TrustError,
    UnexpectedStatus, Unlisted, UrlError, check_addresses,
};
use crate::{SystemResolver, TcpDialer};

const IDP: &str = "idp.example.com";
const IDP_URL: &str = "https://idp.example.com/.well-known/jwks.json";
const PUBLIC_A: &str = "93.184.216.34";
const PUBLIC_B: &str = "151.101.1.69";
const JSON: &str = "application/json";

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

/// A certificate authority made for one test.
struct Authority {
    params: CertificateParams,
    key: KeyPair,
    pem: String,
}

impl Authority {
    fn new() -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let pem = params.self_signed(&key).unwrap().pem();
        Self { params, key, pem }
    }

    fn anchors(&self) -> TrustAnchors {
        TrustAnchors::from_pem(self.pem.as_bytes()).unwrap()
    }

    /// A TLS server identity for `name`, valid now.
    fn server(&self, name: &str) -> Arc<ServerConfig> {
        self.server_with(name, |_| {})
    }

    fn server_with(
        &self,
        name: &str,
        adjust: impl FnOnce(&mut CertificateParams),
    ) -> Arc<ServerConfig> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        adjust(&mut params);
        let issuer = Issuer::from_params(&self.params, &self.key);
        let certificate: CertificateDer<'static> =
            params.signed_by(&key, &issuer).unwrap().der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }
}

// ---------------------------------------------------------------------------
// The scripted network
// ---------------------------------------------------------------------------

/// What stands at one socket address.
#[derive(Clone)]
enum Server {
    /// Completes TLS, reads the request, writes these bytes and closes the
    /// TLS session properly.
    Answers(Arc<ServerConfig>, Vec<u8>),
    /// As [`Server::Answers`], but drops the connection without the TLS
    /// closing message, as an attacker who cuts the stream would.
    AnswersThenCuts(Arc<ServerConfig>, Vec<u8>),
    /// Completes TLS, reads the request, waits to be released, then answers.
    AnswersWhenReleased(Arc<ServerConfig>, Vec<u8>, Arc<Notify>),
    /// Completes TLS, reads the request and never answers.
    NeverAnswers(Arc<ServerConfig>),
    /// The connect never completes.
    BlackHole,
}

#[derive(Default)]
struct NetState {
    servers: Mutex<BTreeMap<SocketAddr, Server>>,
    dialed: Mutex<Vec<SocketAddr>>,
    requests: Mutex<Vec<String>>,
    /// For each completed handshake: the name the client asked for (SNI)
    /// and whether the session was new or resumed.
    handshakes: Mutex<Vec<(Option<String>, Option<HandshakeKind>)>>,
}

#[derive(Clone, Default)]
struct TestNet(Arc<NetState>);

impl TestNet {
    fn put(&self, address: &str, server: Server) {
        self.0
            .servers
            .lock()
            .unwrap()
            .insert(address.parse().unwrap(), server);
    }

    /// Every address the client asked to be connected to, in order.
    fn dialed(&self) -> Vec<String> {
        self.0
            .dialed
            .lock()
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The name the client asked for and the kind of each handshake that
    /// completed, in order.
    fn handshakes(&self) -> Vec<(Option<String>, Option<HandshakeKind>)> {
        self.0.handshakes.lock().unwrap().clone()
    }

    /// Every request head a server read, in order.
    fn requests(&self) -> Vec<String> {
        self.0.requests.lock().unwrap().clone()
    }

    async fn until_requests(&self, count: usize) {
        while self.0.requests.lock().unwrap().len() < count {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

impl Sealed for TestNet {}

impl Dial for TestNet {
    type Stream = DuplexStream;

    async fn dial(&self, address: CheckedAddress) -> io::Result<DuplexStream> {
        let address = address.socket_addr();
        self.0.dialed.lock().unwrap().push(address);
        let server = self.0.servers.lock().unwrap().get(&address).cloned();
        match server {
            None => Err(io::ErrorKind::ConnectionRefused.into()),
            Some(Server::BlackHole) => pending().await,
            Some(server) => {
                let (near, far) = tokio::io::duplex(64 * 1_024);
                tokio::spawn(serve(server, far, self.0.clone()));
                Ok(near)
            }
        }
    }
}

async fn serve(server: Server, pipe: DuplexStream, state: Arc<NetState>) {
    let (config, answer, cut, release, silent) = match server {
        Server::Answers(config, answer) => (config, answer, false, None, false),
        Server::AnswersThenCuts(config, answer) => (config, answer, true, None, false),
        Server::AnswersWhenReleased(config, answer, release) => {
            (config, answer, false, Some(release), false)
        }
        Server::NeverAnswers(config) => (config, Vec::new(), false, None, true),
        Server::BlackHole => return,
    };
    let Ok(mut tls) = TlsAcceptor::from(config).accept(pipe).await else {
        return;
    };
    let session = tls.get_ref().1;
    let handshake = (
        session.server_name().map(ToOwned::to_owned),
        session.handshake_kind(),
    );
    state.handshakes.lock().unwrap().push(handshake);
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if tls.read_exact(&mut byte).await.is_err() {
            return;
        }
        head.push(byte[0]);
    }
    state
        .requests
        .lock()
        .unwrap()
        .push(String::from_utf8(head).unwrap());
    if silent {
        pending::<()>().await;
    }
    if let Some(release) = release {
        release.notified().await;
    }
    // The client may stop reading part-way through a response it refuses;
    // a failed write is then the expected end of this task.
    if tls.write_all(&answer).await.is_ok() && !cut {
        drop(tls.shutdown().await);
    }
}

#[derive(Default)]
struct DnsState {
    answers: Mutex<BTreeMap<String, VecDeque<Vec<IpAddr>>>>,
    asked: Mutex<Vec<String>>,
}

#[derive(Clone, Default)]
struct TestDns(Arc<DnsState>);

impl TestDns {
    /// Sets the replies for `host`. Each lookup takes the next reply; the
    /// last one repeats.
    fn answer(&self, host: &str, replies: &[&[&str]]) {
        let replies = replies
            .iter()
            .map(|reply| reply.iter().map(|ip| ip.parse().unwrap()).collect())
            .collect();
        self.0
            .answers
            .lock()
            .unwrap()
            .insert(host.to_owned(), replies);
    }

    fn asked(&self) -> Vec<String> {
        self.0.asked.lock().unwrap().clone()
    }
}

impl Resolve for TestDns {
    async fn resolve(&self, host: &str, _port: u16) -> io::Result<Vec<IpAddr>> {
        self.0.asked.lock().unwrap().push(host.to_owned());
        let mut answers = self.0.answers.lock().unwrap();
        let Some(replies) = answers.get_mut(host) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        if replies.len() > 1 {
            Ok(replies.pop_front().unwrap())
        } else {
            Ok(replies.front().cloned().unwrap_or_default())
        }
    }
}

/// One test's network, name server and certificate authority.
struct World {
    net: TestNet,
    dns: TestDns,
    authority: Authority,
}

impl World {
    fn new() -> Self {
        Self {
            net: TestNet::default(),
            dns: TestDns::default(),
            authority: Authority::new(),
        }
    }

    /// A world where `idp.example.com` resolves to [`PUBLIC_A`] and a server
    /// there answers with `answer`.
    fn with_idp(answer: Vec<u8>) -> Self {
        let world = Self::new();
        world.dns.answer(IDP, &[&[PUBLIC_A]]);
        world.net.put(
            &format!("{PUBLIC_A}:443"),
            Server::Answers(world.authority.server(IDP), answer),
        );
        world
    }

    fn client(&self, policy: FetchPolicy) -> FetchClient<TestDns, TestNet> {
        self.client_with(policy, quick())
    }

    fn client_with(
        &self,
        policy: FetchPolicy,
        limits: FetchLimits,
    ) -> FetchClient<TestDns, TestNet> {
        FetchClient::assemble(
            policy,
            self.authority.anchors(),
            limits,
            self.dns.clone(),
            self.net.clone(),
        )
        .unwrap()
    }
}

/// Limits short enough that a test of a timeout finishes quickly.
fn quick() -> FetchLimits {
    FetchLimits {
        deadline: Duration::from_millis(1_500),
        connect_timeout: Duration::from_millis(150),
        ..FetchLimits::DEFAULT
    }
}

fn origin(raw: &str) -> PinnedOrigin {
    PinnedOrigin::parse(raw).unwrap()
}

fn url(raw: &str) -> FetchUrl {
    FetchUrl::parse(raw).unwrap()
}

/// A policy that names `idp.example.com` as a public destination and refuses
/// everything else.
fn idp_only() -> FetchPolicy {
    FetchPolicy::new(
        [(origin("https://idp.example.com"), AddressRule::Public)],
        Unlisted::Refused,
    )
    .unwrap()
}

fn any_public() -> FetchPolicy {
    FetchPolicy::new([], Unlisted::Public).unwrap()
}

/// A complete HTTP/1.1 response with a `content-length`.
fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut bytes = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\n", body.len()).into_bytes();
    for (name, value) in headers {
        bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(body);
    bytes
}

fn ok(body: &[u8]) -> Vec<u8> {
    response("200 OK", &[("content-type", JSON)], body)
}

// ---------------------------------------------------------------------------
// The fetch that should work, and exactly what it sends
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_allowed_public_url_is_fetched_from_the_address_that_was_checked() {
    let world = World::with_idp(ok(br#"{"keys":[]}"#));
    let client = world.client(idp_only());

    let response = client.get(&url(IDP_URL), JSON).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("content-type").unwrap(), JSON);
    assert_eq!(response.body().as_ref(), br#"{"keys":[]}"#);
    assert_eq!(
        response.connected_to(),
        format!("{PUBLIC_A}:443").parse().unwrap()
    );
    assert_eq!(response.into_ok_body().unwrap().as_ref(), br#"{"keys":[]}"#);
    assert_eq!(world.dns.asked(), [IDP]);
    assert_eq!(world.net.dialed(), [format!("{PUBLIC_A}:443")]);
    // The server was asked, by name, to prove it is the host of the URL.
    assert_eq!(
        world.net.handshakes(),
        [(Some(IDP.to_owned()), Some(HandshakeKind::Full))]
    );
}

/// Every fetch makes a full handshake, so every fetch checks the
/// certificate. A resumed session would not, and would carry state from one
/// fetch to the next.
#[tokio::test]
async fn no_session_is_resumed_from_one_fetch_to_the_next() {
    let world = World::with_idp(ok(b"{}"));
    let client = world.client(idp_only());

    for _ in 0..3 {
        client.get(&url(IDP_URL), JSON).await.unwrap();
    }

    let kinds: Vec<_> = world
        .net
        .handshakes()
        .into_iter()
        .map(|(_, kind)| kind)
        .collect();
    assert_eq!(kinds, [Some(HandshakeKind::Full); 3]);
}

/// The request is these bytes and no others: nothing of the caller's but the
/// `Accept` value, no credential, no cookie, and the target as configured.
#[tokio::test]
async fn the_request_carries_only_what_the_client_put_there() {
    let world = World::with_idp(ok(b"{}"));
    let client = world.client(idp_only());

    client
        .get(
            &url("https://idp.example.com/keys/a%20b;v=1?kid=x&alg=ES256"),
            "application/jwk-set+json, application/json",
        )
        .await
        .unwrap();

    assert_eq!(
        world.net.requests(),
        ["GET /keys/a%20b;v=1?kid=x&alg=ES256 HTTP/1.1\r\n\
          host: idp.example.com\r\n\
          accept: application/jwk-set+json, application/json\r\n\
          accept-encoding: identity\r\n\
          connection: close\r\n\
          user-agent: tatarus-fetch\r\n\
          \r\n"]
    );
}

#[tokio::test]
async fn a_port_other_than_443_is_dialed_and_named_in_the_host_header() {
    let world = World::new();
    world.dns.answer(IDP, &[&[PUBLIC_A]]);
    world.net.put(
        &format!("{PUBLIC_A}:8443"),
        Server::Answers(world.authority.server(IDP), ok(b"{}")),
    );
    let policy = FetchPolicy::new(
        [(origin("https://idp.example.com:8443"), AddressRule::Public)],
        Unlisted::Refused,
    )
    .unwrap();
    let client = world.client(policy);

    let response = client
        .get(&url("https://idp.example.com:8443"), JSON)
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(world.net.dialed(), [format!("{PUBLIC_A}:8443")]);
    let requests = world.net.requests();
    assert!(requests[0].starts_with("GET / HTTP/1.1\r\nhost: idp.example.com:8443\r\n"));

    // The listing is for the origin. The same host on the default port is
    // another destination, and it is not allowed.
    assert_eq!(
        client
            .get(&url("https://idp.example.com/"), JSON)
            .await
            .unwrap_err(),
        FetchError::Refused(Refusal::NotAllowed)
    );
}

// ---------------------------------------------------------------------------
// RMP-070: a destination outside the allowed set
// ---------------------------------------------------------------------------

/// A destination nobody listed is fetched on port 443 only, so a feature
/// whose URLs someone else chooses cannot probe the ports of public hosts.
#[tokio::test]
async fn an_unlisted_destination_is_fetched_on_port_443_only() {
    let world = World::with_idp(ok(b"{}"));
    world.net.put(
        &format!("{PUBLIC_A}:8443"),
        Server::Answers(world.authority.server(IDP), ok(b"{}")),
    );
    let client = world.client(any_public());

    for other_port in [
        "https://idp.example.com:8443/",
        "https://idp.example.com:22/",
        "https://idp.example.com:6379/",
    ] {
        assert_eq!(
            client.get(&url(other_port), JSON).await.unwrap_err(),
            FetchError::Refused(Refusal::NotAllowed),
            "{other_port}"
        );
    }
    assert!(world.dns.asked().is_empty(), "nothing was looked up");
    assert!(world.net.dialed().is_empty());

    client.get(&url(IDP_URL), JSON).await.unwrap();
    assert_eq!(world.net.dialed(), [format!("{PUBLIC_A}:443")]);
}

#[tokio::test]
async fn a_destination_outside_the_allowed_set_is_refused_before_any_lookup() {
    let world = World::with_idp(ok(b"{}"));
    // The other host exists, resolves to a public address and has a server
    // with a valid certificate. Only the policy stands in the way.
    world.dns.answer("other.example.com", &[&[PUBLIC_B]]);
    world.net.put(
        &format!("{PUBLIC_B}:443"),
        Server::Answers(world.authority.server("other.example.com"), ok(b"{}")),
    );
    let client = world.client(idp_only());

    for outside in [
        "https://other.example.com/",
        "https://idp.example.com:444/",
        "https://idp.example.com.evil.example/",
        "https://sub.idp.example.com/",
    ] {
        assert_eq!(
            client.get(&url(outside), JSON).await.unwrap_err(),
            FetchError::Refused(Refusal::NotAllowed),
            "{outside}"
        );
    }
    assert!(world.dns.asked().is_empty(), "no name was looked up");
    assert!(world.net.dialed().is_empty(), "no connection was opened");
}

#[tokio::test]
async fn an_empty_policy_fetches_nothing() {
    let world = World::with_idp(ok(b"{}"));
    let client = world.client(FetchPolicy::default());

    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::Refused(Refusal::NotAllowed)
    );
    assert!(world.dns.asked().is_empty());
}

// ---------------------------------------------------------------------------
// MED-097, MED-098: addresses the client does not connect to
// ---------------------------------------------------------------------------

/// Addresses that are not public, written as IPv4 and IPv6. A server with a
/// valid certificate stands at each, so only the address check stops the
/// fetch.
const NOT_PUBLIC: &[&str] = &[
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.1.1",
    "169.254.169.254",
    "127.0.0.1",
    "0.0.0.0",
    "100.64.0.1",
    "100.100.100.200",
    "192.0.2.1",
    "198.18.0.1",
    "224.0.0.1",
    "255.255.255.255",
    "fe80::1",
    "::1",
    "::",
    "fc00::1",
    "fd00:ec2::254",
    "ff02::1",
    "2001:db8::1",
];

/// The same kind of address carried inside an IPv6 address.
const NOT_PUBLIC_IN_IPV6: &[&str] = &[
    "::ffff:10.0.0.1",
    "::ffff:192.168.1.1",
    "::ffff:169.254.169.254",
    "::ffff:127.0.0.1",
    "::10.0.0.1",
    "::169.254.169.254",
    "64:ff9b::10.0.0.1",
    "64:ff9b::169.254.169.254",
    "64:ff9b:1::1",
    "2002:a00:1::1",
];

fn socket(ip: &str, port: u16) -> String {
    SocketAddr::new(ip.parse().unwrap(), port).to_string()
}

async fn assert_never_dialed(policy: FetchPolicy, addresses: &[&str], expected: Refusal) {
    for address in addresses {
        let world = World::new();
        world.dns.answer(IDP, &[&[address]]);
        world.net.put(
            &socket(address, 443),
            Server::Answers(world.authority.server(IDP), ok(b"secret")),
        );
        let client = world.client(policy.clone());

        assert_eq!(
            client.get(&url(IDP_URL), JSON).await.unwrap_err(),
            FetchError::Refused(expected),
            "{address}"
        );
        assert!(
            world.net.dialed().is_empty(),
            "{address} was refused before a connection was opened"
        );
    }
}

#[tokio::test]
async fn private_link_local_and_metadata_addresses_are_refused_before_a_connection() {
    assert_never_dialed(idp_only(), NOT_PUBLIC, Refusal::NotPublic).await;
    assert_never_dialed(any_public(), NOT_PUBLIC, Refusal::NotPublic).await;
}

/// Azure's WireServer answers on a globally routable address, in each of
/// the spellings that reach it.
#[tokio::test]
async fn a_platform_service_on_a_public_address_is_refused() {
    let wire_server = &[
        "168.63.129.16",
        "::ffff:168.63.129.16",
        "64:ff9b::168.63.129.16",
    ];
    assert_never_dialed(idp_only(), wire_server, Refusal::LocalOrMetadata).await;
    assert_never_dialed(any_public(), wire_server, Refusal::LocalOrMetadata).await;
    assert_never_dialed(idp_listed(), wire_server, Refusal::LocalOrMetadata).await;
}

#[tokio::test]
async fn the_same_addresses_carried_inside_ipv6_are_refused() {
    assert_never_dialed(idp_only(), NOT_PUBLIC_IN_IPV6, Refusal::NotPublic).await;
    assert_never_dialed(any_public(), NOT_PUBLIC_IN_IPV6, Refusal::NotPublic).await;
}

/// One private address among public ones refuses the reply, wherever it
/// stands in it. Otherwise the client could be steered to it by a first
/// address that does not answer.
#[tokio::test]
async fn a_reply_that_mixes_public_and_private_addresses_is_refused_whole() {
    for reply in [
        [PUBLIC_A, "10.0.0.1"],
        ["10.0.0.1", PUBLIC_A],
        [PUBLIC_A, "::ffff:169.254.169.254"],
    ] {
        let world = World::with_idp(ok(b"{}"));
        world.dns.answer(IDP, &[&reply]);
        let client = world.client(idp_only());

        assert_eq!(
            client.get(&url(IDP_URL), JSON).await.unwrap_err(),
            FetchError::Refused(Refusal::NotPublic)
        );
        assert!(world.net.dialed().is_empty());
    }
}

#[tokio::test]
async fn an_empty_or_oversized_reply_is_refused() {
    let world = World::with_idp(ok(b"{}"));
    let client = world.client(idp_only());

    world.dns.answer(IDP, &[&[]]);
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::Refused(Refusal::NoAddress)
    );

    let many: Vec<String> = (0..=MAX_RESOLVED_ADDRESSES)
        .map(|n| format!("93.184.216.{n}"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    world.dns.answer(IDP, &[&many]);
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::Refused(Refusal::TooManyAddresses)
    );
    assert!(world.net.dialed().is_empty());

    // A reply of exactly the bound is checked and used. Nothing listens at
    // these addresses, so the fetch ends as a failed connection.
    world.dns.answer(IDP, &[&many[1..]]);
    assert_eq!(many[1..].len(), MAX_RESOLVED_ADDRESSES);
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::Connect(io::ErrorKind::ConnectionRefused)
    );
    assert_eq!(world.net.dialed().len(), MAX_CONNECT_ATTEMPTS);
}

#[tokio::test]
async fn a_name_that_does_not_resolve_fails_without_a_connection() {
    let world = World::new();
    let client = world.client(idp_only());

    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::Resolve(io::ErrorKind::NotFound)
    );
    assert!(world.net.dialed().is_empty());
}

// ---------------------------------------------------------------------------
// MED-099: address literals, in any spelling, are not URLs
// ---------------------------------------------------------------------------

#[test]
fn an_address_written_as_the_host_is_not_a_url_the_client_reads() {
    for literal in [
        // Canonical.
        "https://10.0.0.1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/",
        "https://93.184.216.34/",
        // One decimal number: 127.0.0.1 and 169.254.169.254.
        "https://2130706433/",
        "https://2852039166/",
        // Octal.
        "https://017700000001/",
        "https://0177.0.0.01/",
        "https://0251.0376.0251.0376/",
        // Hexadecimal.
        "https://0x7f000001/",
        "https://0x7f.0x0.0x0.0x1/",
        "https://0xa9.0xfe.0xa9.0xfe/",
        "https://0xA9FEA9FE/",
        // Shortened dotted parts.
        "https://127.1/",
        "https://10.1/",
        "https://169.254.43518/",
        // Mixed, and a name whose last label is a number.
        "https://0x7f.1/",
        "https://example.0x7f000001/",
        "https://example.2130706433/",
        // IPv6, mapped and plain, with and without a port.
        "https://[::1]/",
        "https://[::ffff:10.0.0.1]/",
        "https://[::ffff:169.254.169.254]:443/",
        "https://[fe80::1]/",
        "https://[fd00:ec2::254]/",
        "https://[2001:4860:4860::8888]/",
        // A trailing dot does not make a number a name.
        "https://127.0.0.1./",
        "https://2130706433./",
    ] {
        assert!(
            matches!(FetchUrl::parse(literal), Err(UrlError::Origin(_))),
            "{literal}"
        );
        // Nor can it be put on the allowed set: there is no origin to list.
        let authority = literal
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap();
        assert!(PinnedOrigin::parse(&format!("https://{authority}")).is_err());
    }
}

#[test]
fn only_a_plain_https_url_with_a_dns_name_is_read() {
    for (raw, target) in [
        ("https://idp.example.com", "/"),
        ("https://idp.example.com/", "/"),
        ("HTTPS://IDP.Example.COM/Keys", "/Keys"),
        ("https://idp.example.com?x=1", "/?x=1"),
        (
            "https://idp.example.com:8443/a/b?c=d&e=%2F",
            "/a/b?c=d&e=%2F",
        ),
        (
            "https://idp.example.com/.well-known/oauth-authorization-server",
            "/.well-known/oauth-authorization-server",
        ),
        (
            "https://idp.example.com/a:b@c/!$&'()*+,;=~",
            "/a:b@c/!$&'()*+,;=~",
        ),
    ] {
        let url = FetchUrl::parse(raw).unwrap();
        assert_eq!(url.target(), target, "{raw}");
        assert_eq!(url.origin().host(), "idp.example.com", "{raw}");
        // What it displays as reads back as the same URL.
        assert_eq!(FetchUrl::parse(&url.to_string()).unwrap(), url);
    }

    for refused in [
        "",
        "idp.example.com",
        "//idp.example.com/",
        "http://idp.example.com/",
        "ftp://idp.example.com/",
        "file:///etc/passwd",
        "gopher://idp.example.com/",
        // Someone else's host behind a user name, a password or a backslash.
        "https://idp.example.com@evil.example/",
        "https://idp.example.com:443@evil.example/",
        "https://user:pass@idp.example.com/",
        "https://idp.example.com\\@evil.example/",
        "https://evil.example\\idp.example.com/",
        // Names that are not public DNS names.
        "https://localhost/",
        "https://metadata/",
        "https://kubernetes.default.svc.cluster.local/",
        "https://vault.internal/",
        "https://idp.example.com./",
        "https://idp..example.com/",
        "https://-idp.example.com/",
        "https://idp_1.example.com/",
        "https://ïdp.example.com/",
        "https://idp.example.com:0/",
        "https://idp.example.com:65536/",
        "https://idp.example.com:/",
        "https:///path",
        // A path or query that cannot be sent as written.
        "https://idp.example.com/a b",
        "https://idp.example.com/a\tb",
        "https://idp.example.com/a\r\nx-injected: 1",
        "https://idp.example.com/a\\b",
        "https://idp.example.com/a#fragment",
        "https://idp.example.com#fragment",
        "https://idp.example.com/a?b#c",
        "https://idp.example.com/%",
        "https://idp.example.com/%2",
        "https://idp.example.com/%zz",
        "https://idp.example.com/%z2",
        "https://idp.example.com/%2z",
        "https://idp.example.com/a%2",
        "https://idp.example.com/caf\u{e9}",
        "https://idp.example.com/\"quoted\"",
        "https://idp.example.com/<a>",
        "https://idp.example.com/{a}",
        "https://idp.example.com/a|b",
        "https://idp.example.com/a^b",
        "https://idp.example.com/a`b",
        "https://idp.example.com/[a]",
        " https://idp.example.com/",
        "https://idp.example.com/ ",
    ] {
        assert!(FetchUrl::parse(refused).is_err(), "{refused:?}");
    }

    let long = format!("https://idp.example.com/{}", "a".repeat(crate::MAX_URL_LEN));
    assert_eq!(FetchUrl::parse(&long), Err(UrlError::TooLong));
    let longest = format!(
        "https://idp.example.com/{}",
        "a".repeat(crate::MAX_URL_LEN - 24)
    );
    assert_eq!(longest.len(), crate::MAX_URL_LEN);
    assert!(FetchUrl::parse(&longest).is_ok());
}

#[test]
fn a_url_in_configuration_passes_the_same_checks() {
    let url: FetchUrl = serde_json::from_str(r#""https://IDP.example.com/keys""#).unwrap();
    assert_eq!(url.to_string(), "https://idp.example.com:443/keys");
    assert_eq!(
        serde_json::to_string(&url).unwrap(),
        r#""https://idp.example.com:443/keys""#
    );
    for refused in [
        r#""https://169.254.169.254/latest""#,
        r#""http://idp.example.com/""#,
        r#""https://idp.example.com/a b""#,
        r#"{"origin":{"host":"169.254.169.254","port":443},"target":"/"}"#,
    ] {
        assert!(
            serde_json::from_str::<FetchUrl>(refused).is_err(),
            "{refused}"
        );
    }
}

// ---------------------------------------------------------------------------
// MED-100: a listed host may be private, and nothing more
// ---------------------------------------------------------------------------

fn idp_listed() -> FetchPolicy {
    FetchPolicy::new(
        [(origin("https://idp.example.com"), AddressRule::Listed)],
        Unlisted::Public,
    )
    .unwrap()
}

#[tokio::test]
async fn a_listed_host_is_fetched_at_a_private_address_and_refused_once_unlisted() {
    for private in [
        "10.1.2.3",
        "172.20.0.9",
        "192.168.7.7",
        "100.64.0.1",
        "fd12:3456::1",
    ] {
        let world = World::new();
        world.dns.answer(IDP, &[&[private]]);
        world.net.put(
            &socket(private, 443),
            Server::Answers(world.authority.server(IDP), ok(b"internal")),
        );

        let listed = world.client(idp_listed());
        let response = listed.get(&url(IDP_URL), JSON).await.unwrap();
        assert_eq!(response.body().as_ref(), b"internal", "{private}");
        assert_eq!(world.net.dialed(), [socket(private, 443)]);

        // Remove the listing: the same fetch is refused, under a policy that
        // names the host as public and under one that does not name it.
        for unlisted in [idp_only(), any_public()] {
            let client = world.client(unlisted);
            assert_eq!(
                client.get(&url(IDP_URL), JSON).await.unwrap_err(),
                FetchError::Refused(Refusal::NotPublic),
                "{private}"
            );
        }
        assert_eq!(world.net.dialed().len(), 1, "no second connection");
    }
}

/// A listing lifts the block on private addresses. It does not reach this
/// host, its link or a cloud metadata service (the reading this crate takes
/// of `MED-Q16`).
#[tokio::test]
async fn a_listing_does_not_reach_loopback_link_local_or_metadata_addresses() {
    assert_never_dialed(
        idp_listed(),
        &[
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "169.254.169.254",
            "100.100.100.200",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            // The rest of the AWS platform block (`::23` is the EKS pod
            // identity agent) and the Google Cloud metadata service.
            "fd00:ec2::23",
            "fd00:ec2::253",
            "fd20:ce::254",
            "::ffff:100.100.100.200",
        ],
        Refusal::LocalOrMetadata,
    )
    .await;
}

/// What a listing admits is a list: public addresses and the private
/// ranges. Special-purpose space, and IPv4 addresses inside tunnel and
/// translation forms the check cannot follow, are refused, so are blocks
/// this crate has not heard of.
#[tokio::test]
async fn a_listing_admits_only_public_and_private_addresses() {
    assert_never_dialed(
        idp_listed(),
        &[
            // IETF protocol assignments, including `192.0.0.192`, which
            // Oracle's classic cloud served metadata on.
            "192.0.0.192",
            "192.0.0.9",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            // 6to4 and Teredo carry an IPv4 address a relay delivers to.
            "2002:7f00:1::1",
            "2002:a9fe:a9fe::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            // IPv4-translated (RFC 2765) is neither mapped nor in `::/96`.
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            // Site-local, deprecated, and the benchmarking and ORCHID blocks.
            "fec0::1",
            "2001:2::1",
            "2001:20::1",
            "2001:db8::1",
        ],
        Refusal::NotPrivate,
    )
    .await;
}

#[tokio::test]
async fn a_listing_covers_its_own_origin_and_no_other() {
    let world = World::new();
    world.dns.answer("other.example.com", &[&["10.1.2.3"]]);
    world.net.put(
        "10.1.2.3:443",
        Server::Answers(world.authority.server("other.example.com"), ok(b"internal")),
    );
    let client = world.client(idp_listed());

    assert_eq!(
        client
            .get(&url("https://other.example.com/"), JSON)
            .await
            .unwrap_err(),
        FetchError::Refused(Refusal::NotPublic)
    );
    assert!(world.net.dialed().is_empty());
}

#[test]
fn a_policy_refuses_a_destination_listed_twice() {
    let twice = FetchPolicy::new(
        [
            (origin("https://idp.example.com"), AddressRule::Public),
            (origin("https://IDP.example.com:443"), AddressRule::Listed),
        ],
        Unlisted::Refused,
    );
    assert_eq!(
        twice,
        Err(PolicyError::Duplicate(origin("https://idp.example.com")))
    );

    let host = |n: usize| {
        (
            origin(&format!("https://h{n}.example.com")),
            AddressRule::Public,
        )
    };
    let full = FetchPolicy::new((0..MAX_DESTINATIONS).map(host), Unlisted::Refused).unwrap();
    assert_eq!(full.len(), MAX_DESTINATIONS);
    assert!(!full.is_empty());
    assert_eq!(
        FetchPolicy::new((0..=MAX_DESTINATIONS).map(host), Unlisted::Refused),
        Err(PolicyError::TooMany)
    );
    assert!(FetchPolicy::default().is_empty());
}

// ---------------------------------------------------------------------------
// MED-101: the connection goes to the address that was checked
// ---------------------------------------------------------------------------

/// The name server answers the first query with a public address and every
/// later one with a private address. A server with a valid certificate
/// stands at both.
#[tokio::test]
async fn a_name_server_that_changes_its_answer_cannot_move_the_connection() {
    let world = World::with_idp(ok(b"public"));
    world.dns.answer(IDP, &[&[PUBLIC_A], &["10.0.0.5"]]);
    world.net.put(
        "10.0.0.5:443",
        Server::Answers(world.authority.server(IDP), ok(b"private")),
    );
    let client = world.client(idp_only());

    let first = client.get(&url(IDP_URL), JSON).await.unwrap();
    assert_eq!(first.body().as_ref(), b"public");
    assert_eq!(
        first.connected_to(),
        format!("{PUBLIC_A}:443").parse().unwrap()
    );
    assert_eq!(world.dns.asked().len(), 1, "one lookup for one fetch");
    assert_eq!(world.net.dialed(), [format!("{PUBLIC_A}:443")]);

    // The next fetch gets the private answer, and is refused on it.
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::Refused(Refusal::NotPublic)
    );
    assert_eq!(world.dns.asked().len(), 2);
    assert_eq!(
        world.net.dialed(),
        [format!("{PUBLIC_A}:443")],
        "no connection to the private address was made"
    );
}

/// When the first checked address does not answer, the client moves to the
/// next checked address without asking the name server again.
#[tokio::test]
async fn a_failed_connection_moves_to_the_next_checked_address_without_a_new_lookup() {
    let world = World::new();
    world
        .dns
        .answer(IDP, &[&[PUBLIC_A, PUBLIC_B], &["10.0.0.5"]]);
    world.net.put(
        &format!("{PUBLIC_B}:443"),
        Server::Answers(world.authority.server(IDP), ok(b"second")),
    );
    world.net.put(
        "10.0.0.5:443",
        Server::Answers(world.authority.server(IDP), ok(b"private")),
    );
    let client = world.client(idp_only());

    let response = client.get(&url(IDP_URL), JSON).await.unwrap();

    assert_eq!(response.body().as_ref(), b"second");
    assert_eq!(
        response.connected_to(),
        format!("{PUBLIC_B}:443").parse().unwrap()
    );
    assert_eq!(world.dns.asked().len(), 1);
    assert_eq!(
        world.net.dialed(),
        [format!("{PUBLIC_A}:443"), format!("{PUBLIC_B}:443")]
    );
}

#[tokio::test]
async fn the_client_gives_up_after_a_bounded_number_of_addresses() {
    let world = World::new();
    world.dns.answer(
        IDP,
        &[&[
            "93.184.216.1",
            "93.184.216.2",
            "93.184.216.3",
            "93.184.216.4",
            "93.184.216.5",
        ]],
    );
    // The fourth address would answer. The client does not get that far.
    world.net.put(
        "93.184.216.4:443",
        Server::Answers(world.authority.server(IDP), ok(b"{}")),
    );
    let client = world.client(idp_only());

    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::Connect(io::ErrorKind::ConnectionRefused)
    );
    assert_eq!(world.net.dialed().len(), MAX_CONNECT_ATTEMPTS);
}

#[tokio::test]
async fn a_connection_that_never_completes_times_out_and_the_next_address_is_tried() {
    let world = World::new();
    world.dns.answer(IDP, &[&[PUBLIC_A, PUBLIC_B]]);
    world.net.put(&format!("{PUBLIC_A}:443"), Server::BlackHole);
    world.net.put(
        &format!("{PUBLIC_B}:443"),
        Server::Answers(world.authority.server(IDP), ok(b"second")),
    );
    let client = world.client(idp_only());

    let response = client.get(&url(IDP_URL), JSON).await.unwrap();
    assert_eq!(response.body().as_ref(), b"second");

    world.dns.answer(IDP, &[&[PUBLIC_A]]);
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::Connect(io::ErrorKind::TimedOut)
    );
}

// ---------------------------------------------------------------------------
// MED-102: no redirect is followed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_redirect_is_returned_and_neither_target_is_requested() {
    for (status, code, location) in [
        (
            "302 Found",
            302,
            "http://169.254.169.254/latest/meta-data/iam/",
        ),
        (
            "302 Found",
            302,
            "https://169.254.169.254/latest/meta-data/iam/",
        ),
        (
            "307 Temporary Redirect",
            307,
            "https://other.example.com/keys",
        ),
        (
            "301 Moved Permanently",
            301,
            "https://other.example.com/keys",
        ),
        ("303 See Other", 303, "/elsewhere"),
        (
            "308 Permanent Redirect",
            308,
            "https://idp.example.com/.well-known/jwks.json",
        ),
        ("300 Multiple Choices", 300, "//other.example.com/keys"),
    ] {
        let world = World::with_idp(response(status, &[("location", location)], b"moved"));
        // The other public host exists, is allowed, and would answer.
        world.dns.answer("other.example.com", &[&[PUBLIC_B]]);
        world.net.put(
            &format!("{PUBLIC_B}:443"),
            Server::Answers(world.authority.server("other.example.com"), ok(b"followed")),
        );
        let policy = FetchPolicy::new(
            [
                (origin("https://idp.example.com"), AddressRule::Public),
                (origin("https://other.example.com"), AddressRule::Public),
            ],
            Unlisted::Public,
        )
        .unwrap();
        let client = world.client(policy);

        let response = client.get(&url(IDP_URL), JSON).await.unwrap();

        assert_eq!(response.status().as_u16(), code);
        assert_eq!(response.headers().get(LOCATION).unwrap(), location);
        assert_eq!(response.body().as_ref(), b"moved");
        assert_eq!(world.dns.asked(), [IDP], "{status}: one name was looked up");
        assert_eq!(world.net.dialed(), [format!("{PUBLIC_A}:443")], "{status}");
        assert_eq!(
            world.net.requests().len(),
            1,
            "{status}: one request was sent"
        );
        // A caller that wants the document does not get the redirect's body.
        assert_eq!(
            response.into_ok_body().unwrap_err(),
            UnexpectedStatus(StatusCode::from_u16(code).unwrap())
        );
    }
}

#[tokio::test]
async fn an_error_status_is_a_response_and_not_a_document() {
    let world = World::with_idp(response("404 Not Found", &[], b"no such key set"));
    let client = world.client(idp_only());

    let response = client.get(&url(IDP_URL), JSON).await.unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response.into_ok_body().unwrap_err(),
        UnexpectedStatus(StatusCode::NOT_FOUND)
    );
}

// ---------------------------------------------------------------------------
// The server must prove who it is before anything is sent
// ---------------------------------------------------------------------------

async fn handshake_failure(server: Arc<ServerConfig>, world: &World) -> TlsFailure {
    world.dns.answer(IDP, &[&[PUBLIC_A]]);
    world.net.put(
        &format!("{PUBLIC_A}:443"),
        Server::Answers(server, ok(b"secret")),
    );
    let client = world.client(idp_only());

    let error = client.get(&url(IDP_URL), JSON).await.unwrap_err();

    assert!(world.net.requests().is_empty(), "no request was sent");
    let FetchError::Tls(failure) = error else {
        panic!("not a TLS failure: {error:?}");
    };
    failure
}

async fn assert_handshake_fails(server: Arc<ServerConfig>, world: &World) {
    assert_eq!(
        handshake_failure(server, world).await,
        TlsFailure::Certificate
    );
}

#[tokio::test]
async fn a_certificate_from_an_authority_the_client_does_not_trust_is_refused() {
    let world = World::new();
    let stranger = Authority::new();
    assert_handshake_fails(stranger.server(IDP), &world).await;
}

#[tokio::test]
async fn a_certificate_for_another_name_is_refused() {
    let world = World::new();
    assert_handshake_fails(world.authority.server("other.example.com"), &world).await;
    // A certificate for the address is not one for the name either.
    let for_address = world.authority.server(PUBLIC_A);
    assert_handshake_fails(for_address, &world).await;
}

#[tokio::test]
async fn an_expired_certificate_is_refused() {
    let world = World::new();
    let expired = world.authority.server_with(IDP, |params| {
        params.not_before = rcgen::date_time_ymd(2019, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 1, 1);
    });
    assert_handshake_fails(expired, &world).await;
}

#[tokio::test]
async fn a_certificate_that_is_not_for_a_server_is_refused() {
    let world = World::new();
    let client_only = world.authority.server_with(IDP, |params| {
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    });
    assert_handshake_fails(client_only, &world).await;
}

#[tokio::test]
async fn a_server_that_offers_only_another_protocol_is_refused() {
    let world = World::new();
    let mut config = (*world.authority.server(IDP)).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    assert!(matches!(
        handshake_failure(Arc::new(config), &world).await,
        TlsFailure::Handshake(_)
    ));
}

/// A server that names no application protocol completes the handshake in
/// rustls. It has not agreed to HTTP/1.1, and nothing is sent to it.
#[tokio::test]
async fn a_server_that_agrees_to_no_protocol_is_refused() {
    let world = World::new();
    let mut config = (*world.authority.server(IDP)).clone();
    config.alpn_protocols = Vec::new();
    assert_eq!(
        handshake_failure(Arc::new(config), &world).await,
        TlsFailure::Protocol
    );
}

/// The error names the failure in its own words. The names in the server's
/// certificate, which the TLS library quotes, do not reach the caller.
#[tokio::test]
async fn a_handshake_error_carries_nothing_the_server_sent() {
    let world = World::new();
    let named = world
        .authority
        .server("marker-zq9.injected-name.example.org");
    let failure = handshake_failure(named, &world).await;
    let error = FetchError::Tls(failure);

    assert_eq!(failure, TlsFailure::Certificate);
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("marker"), "{text}");
        assert!(!text.contains("injected"), "{text}");
    }
}

#[test]
fn trust_anchors_are_read_whole_or_not_at_all() {
    let one = Authority::new();
    let two = Authority::new();
    assert_eq!(TrustAnchors::from_pem(one.pem.as_bytes()).unwrap().len(), 1);
    let both = format!("{}{}", one.pem, two.pem);
    let anchors = TrustAnchors::from_pem(both.as_bytes()).unwrap();
    assert_eq!(anchors.len(), 2);
    assert!(!anchors.is_empty());

    assert_eq!(TrustAnchors::from_pem(b"").unwrap_err(), TrustError::Empty);
    assert_eq!(
        TrustAnchors::from_pem(b"not a certificate").unwrap_err(),
        TrustError::Empty
    );
    // A private key is not a certificate.
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    assert_eq!(
        TrustAnchors::from_pem(key.serialize_pem().as_bytes()).unwrap_err(),
        TrustError::Empty
    );
    // A good certificate followed by a damaged one refuses both.
    let damaged = format!(
        "{}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        one.pem
    );
    assert_eq!(
        TrustAnchors::from_pem(damaged.as_bytes()).unwrap_err(),
        TrustError::NotAnAnchor { index: 1 }
    );
    let broken = format!("{}-----BEGIN CERTIFICATE-----\n!!!!\n", one.pem);
    assert_eq!(
        TrustAnchors::from_pem(broken.as_bytes()).unwrap_err(),
        TrustError::Pem
    );

    let at_the_bound = one.pem.repeat(crate::MAX_TRUST_ANCHORS);
    assert_eq!(
        TrustAnchors::from_pem(at_the_bound.as_bytes())
            .unwrap()
            .len(),
        crate::MAX_TRUST_ANCHORS
    );
    let over = one.pem.repeat(crate::MAX_TRUST_ANCHORS + 1);
    assert_eq!(
        TrustAnchors::from_pem(over.as_bytes()).unwrap_err(),
        TrustError::TooMany
    );
}

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

fn small_body(limit: usize) -> FetchLimits {
    FetchLimits {
        max_body_bytes: limit,
        ..quick()
    }
}

#[tokio::test]
async fn a_body_at_the_bound_is_returned_and_one_byte_more_fails_the_fetch() {
    let world = World::with_idp(ok(&[b'a'; 100]));
    let client = world.client_with(idp_only(), small_body(100));
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap().body().len(),
        100
    );

    let world = World::with_idp(ok(&[b'a'; 101]));
    let client = world.client_with(idp_only(), small_body(100));
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::BodyTooLarge { limit: 100 }
    );

    // A declared length over the bound ends the fetch on the head alone. The
    // server here sends no body at all, so an error about the body's size
    // can only have come from the declaration.
    let world = World::with_idp(b"HTTP/1.1 200 OK\r\ncontent-length: 101\r\n\r\n".to_vec());
    let client = world.client_with(idp_only(), small_body(100));
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::BodyTooLarge { limit: 100 }
    );
}

/// A body with no declared length is counted as it arrives.
#[tokio::test]
async fn a_chunked_or_unbounded_body_over_the_bound_fails_the_fetch() {
    let mut chunked = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..11 {
        chunked.extend_from_slice(b"a\r\n0123456789\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let world = World::with_idp(chunked.clone());
    let client = world.client_with(idp_only(), small_body(100));
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::BodyTooLarge { limit: 100 }
    );
    // The same body under a bound it fits is returned without its framing.
    let world = World::with_idp(chunked);
    let client = world.client_with(idp_only(), small_body(110));
    let response = client.get(&url(IDP_URL), JSON).await.unwrap();
    assert_eq!(response.body().as_ref(), "0123456789".repeat(11).as_bytes());

    let mut until_close = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    until_close.extend_from_slice(&[b'a'; 101]);
    let world = World::with_idp(until_close);
    let client = world.client_with(idp_only(), small_body(100));
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::BodyTooLarge { limit: 100 }
    );
}

/// A body that runs until the connection closes is complete only if the
/// server closed the TLS session. A stream cut short by someone on the path
/// is an error, not a shorter document.
#[tokio::test]
async fn a_body_cut_short_on_the_wire_is_not_returned_as_a_shorter_one() {
    let until_close = b"HTTP/1.1 200 OK\r\n\r\n{\"keys\":[".to_vec();

    let world = World::new();
    world.dns.answer(IDP, &[&[PUBLIC_A]]);
    world.net.put(
        &format!("{PUBLIC_A}:443"),
        Server::AnswersThenCuts(world.authority.server(IDP), until_close.clone()),
    );
    let client = world.client(idp_only());
    let error = client.get(&url(IDP_URL), JSON).await.unwrap_err();
    assert!(matches!(error, FetchError::Http(_)), "{error:?}");

    // Closed properly, the same bytes are a response.
    let world = World::with_idp(until_close);
    let client = world.client(idp_only());
    let response = client.get(&url(IDP_URL), JSON).await.unwrap();
    assert_eq!(response.body().as_ref(), b"{\"keys\":[");

    // A declared length that the stream does not reach is an error however
    // the connection ended.
    let mut short = b"HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\n".to_vec();
    short.extend_from_slice(b"only this");
    let world = World::with_idp(short);
    let client = world.client(idp_only());
    let error = client.get(&url(IDP_URL), JSON).await.unwrap_err();
    assert!(matches!(error, FetchError::Http(_)), "{error:?}");
}

#[tokio::test]
async fn a_response_head_over_the_bound_fails_the_fetch() {
    let padding = "a".repeat(FetchLimits::MIN_HEAD_BYTES);
    let world = World::with_idp(response("200 OK", &[("x-padding", &padding)], b"{}"));
    let limits = FetchLimits {
        max_head_bytes: FetchLimits::MIN_HEAD_BYTES,
        ..quick()
    };
    let client = world.client_with(idp_only(), limits);

    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::HeadTooLarge
    );
}

/// The client asks for no content coding and decodes none. A server that
/// sends one anyway is refused, so nothing can expand past the body bound.
/// The head bound is exact at the default too, where the read buffer can
/// grow well past it in one read.
#[tokio::test]
async fn a_head_at_the_default_bound_is_read_and_one_byte_more_is_refused() {
    let bound = FetchLimits::DEFAULT.max_head_bytes;
    let head_of = |length: usize| {
        let start = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nx-pad: ";
        let end = "\r\n\r\n";
        let pad = "p".repeat(length - start.len() - end.len());
        format!("{start}{pad}{end}").into_bytes()
    };
    assert_eq!(head_of(bound).len(), bound);

    let world = World::with_idp(head_of(bound));
    let client = world.client(idp_only());
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap().status(),
        StatusCode::OK
    );

    let world = World::with_idp(head_of(bound + 1));
    let client = world.client(idp_only());
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::HeadTooLarge
    );
}

#[tokio::test]
async fn a_body_with_a_content_coding_is_refused() {
    for coding in ["gzip", "br", "deflate", "identity, gzip", "GZIP"] {
        let world = World::with_idp(response(
            "200 OK",
            &[("content-encoding", coding)],
            b"\x1f\x8b",
        ));
        let client = world.client(idp_only());
        assert_eq!(
            client.get(&url(IDP_URL), JSON).await.unwrap_err(),
            FetchError::Encoded,
            "{coding}"
        );
    }
    // A coding on a second header line is a coding all the same.
    let world = World::with_idp(response(
        "200 OK",
        &[
            ("content-encoding", "identity"),
            ("content-encoding", "gzip"),
        ],
        b"\x1f\x8b",
    ));
    let client = world.client(idp_only());
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::Encoded
    );
    let world = World::with_idp(response(
        "200 OK",
        &[("content-encoding", "Identity")],
        b"{}",
    ));
    let client = world.client(idp_only());
    assert_eq!(
        client
            .get(&url(IDP_URL), JSON)
            .await
            .unwrap()
            .body()
            .as_ref(),
        b"{}"
    );
}

#[tokio::test]
async fn what_is_not_http_is_an_error() {
    for garbage in [
        b"SSH-2.0-OpenSSH_9.6\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-length: 3\r\n\r\n{}".to_vec(),
        b"HTTP/1.1 200 OK\r\nbad header\r\n\r\n".to_vec(),
        Vec::new(),
    ] {
        let world = World::with_idp(garbage.clone());
        let client = world.client(idp_only());
        let error = client.get(&url(IDP_URL), JSON).await.unwrap_err();
        assert!(
            matches!(error, FetchError::Http(_)),
            "{:?}: {error:?}",
            String::from_utf8_lossy(&garbage)
        );
    }
}

#[tokio::test]
async fn a_server_that_never_answers_is_cut_off_at_the_deadline() {
    let world = World::new();
    world.dns.answer(IDP, &[&[PUBLIC_A]]);
    world.net.put(
        &format!("{PUBLIC_A}:443"),
        Server::NeverAnswers(world.authority.server(IDP)),
    );
    let limits = FetchLimits {
        deadline: Duration::from_millis(300),
        connect_timeout: Duration::from_millis(100),
        ..FetchLimits::DEFAULT
    };
    let client = world.client_with(idp_only(), limits);

    let started = std::time::Instant::now();
    assert_eq!(
        client.get(&url(IDP_URL), JSON).await.unwrap_err(),
        FetchError::Timeout
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_millis(1_500));
    assert_eq!(world.net.requests().len(), 1, "the request had been sent");
}

/// A fetch over the in-flight bound is refused at once and touches nothing.
/// The place is given back when a fetch ends, however it ends.
#[tokio::test]
async fn fetches_over_the_in_flight_bound_are_refused_and_the_place_is_returned() {
    let world = World::new();
    let release = Arc::new(Notify::new());
    world.dns.answer(IDP, &[&[PUBLIC_A]]);
    world.net.put(
        &format!("{PUBLIC_A}:443"),
        Server::AnswersWhenReleased(world.authority.server(IDP), ok(b"{}"), release.clone()),
    );
    let limits = FetchLimits {
        max_in_flight: 1,
        ..quick()
    };
    let client = world.client_with(idp_only(), limits);
    let target = url(IDP_URL);

    let (first, second) = tokio::join!(client.get(&target, JSON), async {
        world.net.until_requests(1).await;
        let second = client.get(&target, JSON).await;
        let lookups_while_busy = world.dns.asked().len();
        release.notify_one();
        (second, lookups_while_busy)
    });

    assert_eq!(first.unwrap().status(), StatusCode::OK);
    assert_eq!(second.0.unwrap_err(), FetchError::Busy);
    assert_eq!(second.1, 1, "the refused fetch looked nothing up");

    // The place came back after a success.
    release.notify_one();
    assert_eq!(
        client.get(&target, JSON).await.unwrap().status(),
        StatusCode::OK
    );
    // And it comes back after a failure and after a refusal.
    world.dns.answer(IDP, &[&["10.0.0.1"]]);
    assert_eq!(
        client.get(&target, JSON).await.unwrap_err(),
        FetchError::Refused(Refusal::NotPublic)
    );
    world.dns.answer(IDP, &[&[PUBLIC_A]]);
    release.notify_one();
    assert_eq!(
        client.get(&target, JSON).await.unwrap().status(),
        StatusCode::OK
    );
}

/// Fetches of destinations nobody listed have places of their own. When a
/// slow server holds all of them, a fetch the deployment configured still
/// goes through, and the reverse.
#[tokio::test]
async fn unlisted_fetches_cannot_take_the_places_of_listed_ones() {
    let world = World::with_idp(ok(b"listed"));
    let release = Arc::new(Notify::new());
    world.dns.answer("slow.example.net", &[&[PUBLIC_B]]);
    world.net.put(
        &format!("{PUBLIC_B}:443"),
        Server::AnswersWhenReleased(
            world.authority.server("slow.example.net"),
            ok(b"slow"),
            release.clone(),
        ),
    );
    let policy = FetchPolicy::new(
        [(origin("https://idp.example.com"), AddressRule::Public)],
        Unlisted::Public,
    )
    .unwrap();
    assert!(policy.names(&origin("https://idp.example.com")));
    assert!(!policy.names(&origin("https://slow.example.net")));
    let limits = FetchLimits {
        max_in_flight: 1,
        ..quick()
    };
    let client = world.client_with(policy, limits);
    let slow = url("https://slow.example.net/doc");

    let (held, others) = tokio::join!(client.get(&slow, JSON), async {
        world.net.until_requests(1).await;
        let second_unlisted = client.get(&slow, JSON).await;
        let listed = client.get(&url(IDP_URL), JSON).await;
        release.notify_one();
        (second_unlisted, listed)
    });

    assert_eq!(held.unwrap().body().as_ref(), b"slow");
    assert_eq!(others.0.unwrap_err(), FetchError::Busy);
    assert_eq!(others.1.unwrap().body().as_ref(), b"listed");
}

#[tokio::test]
async fn an_accept_value_that_cannot_be_a_header_sends_nothing() {
    let world = World::with_idp(ok(b"{}"));
    let client = world.client(idp_only());

    for accept in [
        "application/json\r\nx-injected: 1",
        "a\nb",
        "a\0b",
        "a\x7fb",
    ] {
        assert_eq!(
            client.get(&url(IDP_URL), accept).await.unwrap_err(),
            FetchError::Accept,
            "{accept:?}"
        );
    }
    assert!(world.dns.asked().is_empty());
    assert!(world.net.dialed().is_empty());
}

#[test]
fn limits_outside_their_ranges_do_not_build_a_client() {
    let build = |limits: FetchLimits| {
        let authority = Authority::new();
        FetchClient::new(idp_only(), authority.anchors(), limits).map(|client| *client.limits())
    };
    assert_eq!(build(FetchLimits::DEFAULT), Ok(FetchLimits::default()));

    let d = FetchLimits::DEFAULT;
    for (limits, error) in [
        (
            FetchLimits {
                deadline: Duration::ZERO,
                ..d
            },
            LimitsError::Deadline,
        ),
        (
            FetchLimits {
                deadline: FetchLimits::MAX_DEADLINE + Duration::from_nanos(1),
                ..d
            },
            LimitsError::Deadline,
        ),
        (
            FetchLimits {
                connect_timeout: Duration::ZERO,
                ..d
            },
            LimitsError::ConnectTimeout,
        ),
        (
            FetchLimits {
                connect_timeout: d.deadline + Duration::from_nanos(1),
                ..d
            },
            LimitsError::ConnectTimeout,
        ),
        (
            FetchLimits {
                max_body_bytes: 0,
                ..d
            },
            LimitsError::Body,
        ),
        (
            FetchLimits {
                max_body_bytes: FetchLimits::MAX_BODY_BYTES + 1,
                ..d
            },
            LimitsError::Body,
        ),
        (
            FetchLimits {
                max_head_bytes: FetchLimits::MIN_HEAD_BYTES - 1,
                ..d
            },
            LimitsError::Head,
        ),
        (
            FetchLimits {
                max_head_bytes: FetchLimits::MAX_HEAD_BYTES + 1,
                ..d
            },
            LimitsError::Head,
        ),
        (
            FetchLimits {
                max_in_flight: 0,
                ..d
            },
            LimitsError::InFlight,
        ),
        (
            FetchLimits {
                max_in_flight: FetchLimits::MAX_IN_FLIGHT + 1,
                ..d
            },
            LimitsError::InFlight,
        ),
    ] {
        assert_eq!(build(limits), Err(BuildError::Limits(error)), "{limits:?}");
    }
    // The ends of each range build.
    for limits in [
        FetchLimits {
            deadline: FetchLimits::MAX_DEADLINE,
            connect_timeout: FetchLimits::MAX_DEADLINE,
            max_body_bytes: FetchLimits::MAX_BODY_BYTES,
            max_head_bytes: FetchLimits::MAX_HEAD_BYTES,
            max_in_flight: FetchLimits::MAX_IN_FLIGHT,
        },
        FetchLimits {
            deadline: Duration::from_nanos(1),
            connect_timeout: Duration::from_nanos(1),
            max_body_bytes: 1,
            max_head_bytes: FetchLimits::MIN_HEAD_BYTES,
            max_in_flight: 1,
        },
    ] {
        assert_eq!(build(limits), Ok(limits));
    }
}

// ---------------------------------------------------------------------------
// The two ends the tests above replace
// ---------------------------------------------------------------------------

/// A path that looks like another authority is still a path. It is sent to
/// the host the URL names and to no other.
#[tokio::test]
async fn a_path_that_looks_like_another_host_goes_to_the_host_of_the_url() {
    let world = World::with_idp(ok(b"{}"));
    world.dns.answer("evil.example", &[&[PUBLIC_B]]);
    let client = world.client(any_public());

    client
        .get(&url("https://idp.example.com//evil.example/x@y"), JSON)
        .await
        .unwrap();

    assert_eq!(world.dns.asked(), [IDP]);
    assert_eq!(world.net.dialed(), [format!("{PUBLIC_A}:443")]);
    assert!(
        world.net.requests()[0]
            .starts_with("GET //evil.example/x@y HTTP/1.1\r\nhost: idp.example.com\r\n")
    );
}

/// The system resolver hands back what the host's resolver says, and the
/// address check is what stands between that and a connection: `localhost`
/// resolves, and to nothing the client would connect to.
#[tokio::test]
async fn the_system_resolver_returns_addresses_that_are_then_checked() {
    let resolved = tokio::time::timeout(
        Duration::from_secs(5),
        SystemResolver.resolve("localhost", 443),
    )
    .await
    .expect("a place was free")
    .unwrap();

    assert!(!resolved.is_empty());
    assert!(resolved.iter().all(IpAddr::is_loopback), "{resolved:?}");
    assert_eq!(
        check_addresses(AddressRule::Public, &resolved),
        Err(Refusal::NotPublic)
    );
    assert_eq!(
        check_addresses(AddressRule::Listed, &resolved),
        Err(Refusal::LocalOrMetadata)
    );
}

/// Each lookup gives its place back when the operating system answers, so
/// more lookups than the bound, one after another, all complete.
#[tokio::test]
async fn the_system_resolver_gives_its_places_back() {
    for _ in 0..=crate::MAX_SYSTEM_LOOKUPS + 8 {
        let resolved = tokio::time::timeout(
            Duration::from_secs(5),
            SystemResolver.resolve("localhost", 443),
        )
        .await
        .expect("a place was free")
        .unwrap();
        assert!(!resolved.is_empty());
    }
}

/// The TCP dialer connects to the socket address it is given: that address
/// and that port, with no name involved.
#[tokio::test]
async fn the_tcp_dialer_connects_to_the_address_it_is_given() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    let stream = TcpDialer
        .dial(CheckedAddress::after_check(address))
        .await
        .unwrap();
    let (_accepted, from) = listener.accept().await.unwrap();

    assert_eq!(stream.peer_addr().unwrap(), address);
    assert_eq!(stream.local_addr().unwrap(), from);
    assert_ne!(address, other.local_addr().unwrap());

    // Nothing listens once the listener is gone, and the dialer says so
    // instead of trying anything else.
    drop(listener);
    drop(stream);
    assert!(
        TcpDialer
            .dial(CheckedAddress::after_check(address))
            .await
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

/// An IPv4 address that is not public, drawn from every block the client
/// refuses.
fn not_public_v4() -> impl Strategy<Value = [u8; 4]> {
    prop_oneof![
        any::<[u8; 3]>().prop_map(|[b, c, d]| [10, b, c, d]),
        any::<[u8; 3]>().prop_map(|[b, c, d]| [127, b, c, d]),
        any::<[u8; 3]>().prop_map(|[b, c, d]| [0, b, c, d]),
        (16_u8..=31, any::<[u8; 2]>()).prop_map(|(b, [c, d])| [172, b, c, d]),
        any::<[u8; 2]>().prop_map(|[c, d]| [192, 168, c, d]),
        any::<[u8; 2]>().prop_map(|[c, d]| [169, 254, c, d]),
        (64_u8..=127, any::<[u8; 2]>()).prop_map(|(b, [c, d])| [100, b, c, d]),
        (224_u8..=255, any::<[u8; 3]>()).prop_map(|(a, [b, c, d])| [a, b, c, d]),
        // IETF protocol assignments, the documentation networks, the old
        // 6to4 relays and the benchmarking block.
        any::<u8>().prop_map(|d| [192, 0, 0, d]),
        any::<u8>().prop_map(|d| [192, 0, 2, d]),
        any::<u8>().prop_map(|d| [192, 88, 99, d]),
        (18_u8..=19, any::<[u8; 2]>()).prop_map(|(b, [c, d])| [198, b, c, d]),
        any::<u8>().prop_map(|d| [198, 51, 100, d]),
        any::<u8>().prop_map(|d| [203, 0, 113, d]),
    ]
}

/// The ways one IPv4 address can be handed to a connect call. The first
/// four are forms the address check reads through; the last two are tunnel
/// and translation forms it refuses whole.
fn spellings([a, b, c, d]: [u8; 4]) -> [IpAddr; 6] {
    let v4 = format!("{a}.{b}.{c}.{d}");
    [
        v4.parse().unwrap(),
        format!("::ffff:{v4}").parse().unwrap(),
        format!("::{v4}").parse().unwrap(),
        format!("64:ff9b::{v4}").parse().unwrap(),
        format!("2002:{a:02x}{b:02x}:{c:02x}{d:02x}::1")
            .parse()
            .unwrap(),
        format!("::ffff:0:{v4}").parse().unwrap(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// No reply that holds an address that is not public is admitted for a
    /// public destination, in any spelling of that address and wherever it
    /// stands among public ones.
    #[test]
    fn no_reply_holding_a_non_public_address_is_admitted_as_public(
        bad in not_public_v4(),
        spelling in 0_usize..6,
        position in 0_usize..4,
        public_count in 0_usize..=3,
    ) {
        let mut reply: Vec<IpAddr> = (1..=public_count)
            .map(|n| format!("93.184.216.{n}").parse().unwrap())
            .collect();
        reply.insert(position.min(reply.len()), spellings(bad)[spelling]);

        prop_assert_eq!(
            check_addresses(AddressRule::Public, &reply),
            Err(Refusal::NotPublic)
        );
    }

    /// A listing never admits an address on this host, on its link or in the
    /// metadata block, in any spelling.
    #[test]
    fn no_listing_admits_a_loopback_link_local_or_metadata_address(
        block in prop_oneof![Just(127_u8), Just(0_u8), Just(169_u8)],
        rest in any::<[u8; 3]>(),
        spelling in 0_usize..6,
        private_first in any::<bool>(),
    ) {
        let bad = if block == 169 {
            [169, 254, rest[1], rest[2]]
        } else {
            [block, rest[0], rest[1], rest[2]]
        };
        let private: IpAddr = "10.1.2.3".parse().unwrap();
        let bad = spellings(bad)[spelling];
        let reply = if private_first { vec![private, bad] } else { vec![bad, private] };
        // A form the check reads through is refused for what it carries; a
        // tunnel form is refused for being one.
        let refusal = if spelling < 4 { Refusal::LocalOrMetadata } else { Refusal::NotPrivate };

        prop_assert_eq!(check_addresses(AddressRule::Listed, &reply), Err(refusal));
        prop_assert_eq!(check_addresses(AddressRule::Listed, &[private]), Ok(()));
    }

    /// Whatever string is read as a URL names a DNS host, never an address,
    /// and reads back as itself.
    #[test]
    fn whatever_parses_names_a_dns_host_and_reads_back_the_same(
        raw in "(https|HTTPS|http)://[a-z0-9.:@\\[\\]x-]{0,24}(/[a-zA-Z0-9%/?#&=. \\\\-]{0,16})?",
    ) {
        if let Ok(url) = FetchUrl::parse(&raw) {
            let host = url.origin().host();
            prop_assert!(host.parse::<IpAddr>().is_err());
            prop_assert!(host.contains('.'));
            let last = host.rsplit('.').next().unwrap();
            prop_assert!(last.starts_with(|c: char| c.is_ascii_lowercase()));
            prop_assert!(url.target().starts_with('/'));
            prop_assert!(url.target().bytes().all(|b| b.is_ascii_graphic() && b != b'#' && b != b'\\'));
            prop_assert_eq!(FetchUrl::parse(&url.to_string()).unwrap(), url);
        }
    }
}
