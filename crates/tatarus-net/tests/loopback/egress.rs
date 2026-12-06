//! A client built with `Client::hardened` refuses the addresses a gateway
//! must never connect to, and connects to the address it checked.
//!
//! Two instruments carry these tests.
//!
//! - [`Scripted`] is a resolver that answers from a list, one answer to each
//!   question, and records every question. It stands in for DNS, so a test can
//!   make a name resolve to the metadata address, or to loopback the first
//!   time and to something else the second.
//! - [`Bystander`] is a listening socket that nothing is expected to reach. A
//!   TCP handshake to a listener on loopback is finished by the kernel before
//!   `connect` returns, whether or not the process ever calls `accept`. So
//!   once a client call has returned, a non-blocking `accept` either has a
//!   connection to hand over or says `WouldBlock`. There is no timing in
//!   "no connection was made", and a control test shows the instrument can
//!   tell the two apart.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tatarus_net::egress::MAX_RESOLVED_ADDRESSES;
use tatarus_net::{
    Address, AddressClass, Client, ClientError, Destination, EgressError, EgressGuard,
    EgressPolicy, ExpectedServer, Resolve, Resolved, ServerLimits, SystemResolver,
};

use crate::common::{PATIENCE, Pki, TestServer, describe, get, server_tls, spiffe, text};

// ---- Instruments ---------------------------------------------------------

/// A resolver that answers from a script and writes down every question.
struct Scripted {
    answers: Mutex<VecDeque<io::Result<Vec<SocketAddr>>>>,
    asked: Mutex<Vec<(String, u16)>>,
}

impl Scripted {
    /// A resolver whose n-th answer is the n-th item. A question after the
    /// last answer gets an error, which no test expects to see.
    fn new(answers: impl IntoIterator<Item = io::Result<Vec<SocketAddr>>>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into_iter().collect()),
            asked: Mutex::new(Vec::new()),
        })
    }

    /// A resolver that answers every question once, with these addresses.
    fn answering(addresses: &[&str]) -> Arc<Self> {
        Self::new([Ok(sockets(addresses))])
    }

    /// A resolver that must never be asked.
    fn silent() -> Arc<Self> {
        Self::new([])
    }

    /// The host and port of every question so far.
    fn asked(&self) -> Vec<(String, u16)> {
        self.asked.lock().unwrap().clone()
    }
}

impl Resolve for Scripted {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Resolved<'a> {
        self.asked.lock().unwrap().push((host.to_owned(), port));
        let answer = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(io::Error::other("the script has no more answers")));
        Box::pin(async move { answer })
    }
}

/// The socket addresses of these IP literals, each with a port that is not
/// the one the client will use. A resolver does not get to choose the port.
fn sockets(addresses: &[&str]) -> Vec<SocketAddr> {
    addresses
        .iter()
        .map(|text| SocketAddr::new(text.parse::<IpAddr>().unwrap(), 9))
        .collect()
}

/// A listener that nothing should connect to.
struct Bystander {
    listener: TcpListener,
}

impl Bystander {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { listener }
    }

    fn port(&self) -> u16 {
        self.listener.local_addr().unwrap().port()
    }

    /// How many connections are waiting to be accepted. Accepting them
    /// empties the queue, so this is the number since it was last asked.
    fn connections(&self) -> usize {
        let mut count = 0usize;
        loop {
            match self.listener.accept() {
                Ok(_) => count = count.checked_add(1).unwrap(),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return count,
                Err(error) => panic!("accept failed: {error}"),
            }
        }
    }
}

/// A guard that applies `policy` to the answers of `resolver`.
fn guard(policy: EgressPolicy, resolver: &Arc<Scripted>) -> EgressGuard {
    EgressGuard::with_resolver(policy, resolver.clone())
}

/// A destination: the host named as given, the port, and a pin on `name`.
fn named(host: &str, port: u16, name: &str) -> Destination {
    Destination {
        address: Address::new(host, port).unwrap(),
        expected: ExpectedServer::Exact(spiffe(name)),
    }
}

/// The refusal inside an error, if it is one.
fn refusal(error: &ClientError) -> Option<(IpAddr, AddressClass)> {
    match error {
        ClientError::AddressRefused(refusal) => Some((refusal.address(), refusal.class())),
        ClientError::InvalidRequest(_)
        | ClientError::Connect(_)
        | ClientError::Handshake(_)
        | ClientError::IdentityMismatch(_)
        | ClientError::PeerCredentials
        | ClientError::DeadlineBeforeSend
        | ClientError::ClosedBeforeSend(_)
        | ClientError::AfterSend(_) => None,
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

// ---- The instrument ------------------------------------------------------

#[test]
fn the_bystander_sees_a_connection_that_is_made_and_only_that() {
    let bystander = Bystander::new();
    assert_eq!(bystander.connections(), 0);
    let first = TcpStream::connect(("127.0.0.1", bystander.port())).unwrap();
    let second = TcpStream::connect(("127.0.0.1", bystander.port())).unwrap();
    // Neither stream has been accepted by the process, and both are counted.
    assert_eq!(bystander.connections(), 2);
    assert_eq!(bystander.connections(), 0);
    drop((first, second));
}

// ---- A name that resolves to somewhere it must not -----------------------

#[tokio::test]
async fn a_name_that_resolves_to_loopback_is_refused_and_nothing_connects() {
    let pki = Pki::new();
    let bystander = Bystander::new();
    let resolver = Scripted::answering(&["127.0.0.1"]);
    let client = Client::hardened(
        pki.workload("agent", None),
        guard(EgressPolicy::public_and_private(), &resolver),
    );

    let error = client
        .send(
            &named("backend.internal", bystander.port(), "backend"),
            get("/x"),
            PATIENCE,
        )
        .await
        .unwrap_err();

    assert_eq!(
        refusal(&error),
        Some((ip("127.0.0.1"), AddressClass::Loopback)),
        "{error:?}"
    );
    assert!(error.nothing_was_sent());
    assert_eq!(bystander.connections(), 0, "a connection was made");
    // The name was looked up, once, for the port the caller gave.
    assert_eq!(
        resolver.asked(),
        [("backend.internal".to_owned(), bystander.port())]
    );
}

#[tokio::test]
async fn a_name_that_resolves_to_the_metadata_address_is_refused_in_every_form() {
    // The same address, as the resolver may spell it: IPv4, IPv4-mapped, and
    // the NAT64 well-known prefix. The loosest policy there is.
    let policy = EgressPolicy::public_and_private().with_loopback();
    for answer in [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "::ffff:0:169.254.169.254",
    ] {
        let pki = Pki::new();
        let bystander = Bystander::new();
        let resolver = Scripted::answering(&[answer]);
        let client = Client::hardened(pki.workload("agent", None), guard(policy, &resolver));

        let error = client
            .send(
                &named("metadata.backend.example", bystander.port(), "backend"),
                get("/latest/meta-data/"),
                PATIENCE,
            )
            .await
            .unwrap_err();

        assert_eq!(
            refusal(&error),
            Some((ip(answer), AddressClass::CloudMetadata)),
            "{answer}: {error:?}"
        );
        assert!(error.nothing_was_sent(), "{answer}");
        assert_eq!(
            bystander.connections(),
            0,
            "{answer}: a connection was made"
        );
    }
}

#[tokio::test]
async fn an_answer_with_one_refused_address_is_refused_whole_in_either_order() {
    // 127.0.0.1 is permitted by this policy and the bystander is listening on
    // it. The metadata address is not. A client that skipped the bad address
    // would connect to the good one; this one does not connect at all.
    let policy = EgressPolicy::public_and_private().with_loopback();
    for answer in [
        ["127.0.0.1", "169.254.169.254"],
        ["169.254.169.254", "127.0.0.1"],
    ] {
        let pki = Pki::new();
        let bystander = Bystander::new();
        let resolver = Scripted::answering(&answer);
        let client = Client::hardened(pki.workload("agent", None), guard(policy, &resolver));

        let error = client
            .send(
                &named("backend.internal", bystander.port(), "backend"),
                get("/x"),
                PATIENCE,
            )
            .await
            .unwrap_err();

        assert_eq!(
            refusal(&error),
            Some((ip("169.254.169.254"), AddressClass::CloudMetadata)),
            "{answer:?}: {error:?}"
        );
        assert!(error.nothing_was_sent());
        assert_eq!(
            bystander.connections(),
            0,
            "{answer:?}: a connection was made"
        );
    }
}

// ---- A literal address ---------------------------------------------------

#[tokio::test]
async fn a_literal_address_is_checked_without_asking_the_resolver() {
    let policy = EgressPolicy::public_and_private().with_loopback();
    let refused = [
        // MED-097: link-local and cloud metadata, the named endpoints of the
        // providers the table lists.
        ("169.254.169.254", AddressClass::CloudMetadata),
        ("169.254.170.2", AddressClass::CloudMetadata),
        ("168.63.129.16", AddressClass::CloudMetadata),
        ("100.100.100.200", AddressClass::CloudMetadata),
        ("fd00:ec2::254", AddressClass::CloudMetadata),
        ("169.254.1.1", AddressClass::LinkLocal),
        ("fe80::1", AddressClass::LinkLocal),
        // MED-098: IPv4-mapped IPv6, written both ways.
        ("::ffff:169.254.169.254", AddressClass::CloudMetadata),
        ("::ffff:a9fe:a9fe", AddressClass::CloudMetadata),
        ("::ffff:169.254.1.1", AddressClass::LinkLocal),
        // On Linux a connection to the unspecified address reaches this host.
        ("0.0.0.0", AddressClass::Unspecified),
        ("::", AddressClass::Unspecified),
        ("::ffff:0.0.0.0", AddressClass::Unspecified),
        ("224.0.0.1", AddressClass::Multicast),
        ("ff02::1", AddressClass::Multicast),
        ("240.0.0.1", AddressClass::Reserved),
        ("255.255.255.255", AddressClass::Reserved),
        ("2001:db8::1", AddressClass::Reserved),
    ];
    for (literal, class) in refused {
        let pki = Pki::new();
        let resolver = Scripted::silent();
        let client = Client::hardened(pki.workload("agent", None), guard(policy, &resolver));

        let error = client
            .send(&named(literal, 8443, "backend"), get("/x"), PATIENCE)
            .await
            .unwrap_err();

        let (address, refused_as) =
            refusal(&error).unwrap_or_else(|| panic!("{literal}: {error:?}"));
        assert_eq!(refused_as, class, "{literal}");
        // `Address` writes an address in one canonical form; the refusal names
        // the address and not the spelling, so it matches the parse.
        assert_eq!(address, ip(literal), "{literal}");
        assert!(error.nothing_was_sent(), "{literal}");
        assert_eq!(resolver.asked(), [], "{literal}: the resolver was asked");
    }
}

#[tokio::test]
async fn the_policy_decides_private_and_loopback_and_nothing_else() {
    let cases = [
        // (policy, address, whether it is refused)
        (EgressPolicy::public_only(), "10.0.0.1", true),
        (EgressPolicy::public_only(), "fd00::1", true),
        (EgressPolicy::public_only(), "127.0.0.1", true),
        (EgressPolicy::public_and_private(), "10.0.0.1", false),
        (EgressPolicy::public_and_private(), "100.64.0.1", false),
        (EgressPolicy::public_and_private(), "fd00::1", false),
        (EgressPolicy::public_and_private(), "127.0.0.1", true),
        (EgressPolicy::public_and_private(), "::1", true),
        (
            EgressPolicy::public_and_private().with_loopback(),
            "127.0.0.1",
            false,
        ),
        (
            EgressPolicy::public_only().with_loopback(),
            "10.0.0.1",
            true,
        ),
    ];
    for (policy, literal, is_refused) in cases {
        let pki = Pki::new();
        let bystander = Bystander::new();
        let resolver = Scripted::silent();
        let client = Client::hardened(pki.workload("agent", None), guard(policy, &resolver));
        // A private address is not reachable from here, and so the deadline is
        // the shortest that still lets a refusal show: a refused address
        // fails before the connection, so a permitted one is the slow one.
        let outcome = client
            .send(
                &named(literal, bystander.port(), "backend"),
                get("/x"),
                Duration::from_millis(200),
            )
            .await;
        let error = outcome.unwrap_err();
        assert_eq!(
            refusal(&error).is_some(),
            is_refused,
            "{policy:?} {literal}: {error:?}"
        );
    }
}

// ---- A permitted name ----------------------------------------------------

#[tokio::test]
async fn a_permitted_name_is_dialled_at_the_address_that_was_checked_on_the_callers_port() {
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    // The resolver names port 9. The client uses the port it was given, and
    // the address it was told, which is the one that was checked.
    let resolver = Scripted::answering(&["127.0.0.1"]);
    let client = Client::hardened(
        pki.workload("agent", None),
        guard(
            EgressPolicy::public_and_private().with_loopback(),
            &resolver,
        ),
    );

    let response = client
        .send(
            &named("backend.internal", server.addr.port(), "backend"),
            get("/x"),
            PATIENCE,
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert!(
        text(response)
            .await
            .contains("spiffe_id=spiffe://dev.example/ns/test/sa/agent")
    );
    assert_eq!(server.calls(), 1);
    assert_eq!(
        resolver.asked(),
        [("backend.internal".to_owned(), server.addr.port())]
    );
}

#[tokio::test]
async fn a_name_is_resolved_once_per_connection_and_the_next_connection_is_checked_again() {
    // DNS rebinding: the name answers with an address that is permitted, and
    // the next time with the metadata address. A client that resolved to check
    // and again to connect would be sent to the second.
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    let resolver = Scripted::new([
        Ok(sockets(&["127.0.0.1"])),
        Ok(sockets(&["169.254.169.254"])),
    ]);
    let client = Client::hardened(
        pki.workload("agent", None),
        guard(
            EgressPolicy::public_and_private().with_loopback(),
            &resolver,
        ),
    );
    let port = server.addr.port();

    let response = client
        .send(
            &named("backend.internal", port, "backend"),
            get("/x"),
            PATIENCE,
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    // One question, to check and to connect. Not two.
    assert_eq!(resolver.asked().len(), 1);
    assert_eq!(server.calls(), 1);

    // A destination with a different pin cannot share the connection, so it
    // opens its own: it asks again, and now the name is somewhere else.
    let error = client
        .send(
            &named("backend.internal", port, "someone-else"),
            get("/x"),
            PATIENCE,
        )
        .await
        .unwrap_err();
    assert_eq!(
        refusal(&error),
        Some((ip("169.254.169.254"), AddressClass::CloudMetadata)),
        "{error:?}"
    );
    assert!(error.nothing_was_sent());
    assert_eq!(resolver.asked().len(), 2);
    assert_eq!(server.calls(), 1, "the second request reached the server");
}

// ---- A name that does not resolve ----------------------------------------

#[tokio::test]
async fn a_name_that_does_not_resolve_is_a_connect_failure_and_nothing_is_sent() {
    let pki = Pki::new();
    for answer in [
        Err(io::Error::new(io::ErrorKind::NotFound, "no such host")),
        Ok(Vec::new()),
    ] {
        let resolver = Scripted::new([answer]);
        let client = Client::hardened(
            pki.workload("agent", None),
            guard(EgressPolicy::public_and_private(), &resolver),
        );
        let error = client
            .send(&named("gone.internal", 443, "backend"), get("/x"), PATIENCE)
            .await
            .unwrap_err();
        assert!(matches!(error, ClientError::Connect(_)), "{error:?}");
        assert!(error.nothing_was_sent());
        assert_eq!(resolver.asked().len(), 1);
    }
}

// ---- The system resolver -------------------------------------------------

#[tokio::test]
async fn the_system_resolver_gives_localhost_as_loopback_and_it_is_refused() {
    // RFC 6761, 6.3: `localhost` is the loopback address. It is the one name
    // every machine resolves without a network, and the one a request aimed
    // at the gateway itself would use.
    let pki = Pki::new();
    let bystander = Bystander::new();
    let client = Client::hardened(
        pki.workload("agent", None),
        EgressGuard::new(EgressPolicy::public_and_private()),
    );

    let error = client
        .send(
            &named("localhost", bystander.port(), "backend"),
            get("/x"),
            PATIENCE,
        )
        .await
        .unwrap_err();

    let (address, class) = refusal(&error).unwrap_or_else(|| panic!("{error:?}"));
    assert_eq!(class, AddressClass::Loopback, "{address}");
    assert!(address.is_loopback());
    assert_eq!(bystander.connections(), 0, "a connection was made");
}

#[tokio::test]
async fn the_system_resolver_is_what_a_guard_without_a_resolver_uses() {
    // Both guards ask the operating system and judge what it says; they agree
    // on `localhost` under a policy that allows loopback.
    let default = EgressGuard::new(EgressPolicy::public_only().with_loopback());
    let explicit = EgressGuard::with_resolver(
        EgressPolicy::public_only().with_loopback(),
        Arc::new(SystemResolver),
    );
    let address = Address::new("localhost", 8443).unwrap();
    let mut from_default = default.resolve_checked(&address).await.unwrap();
    let mut from_explicit = explicit.resolve_checked(&address).await.unwrap();
    from_default.sort();
    from_explicit.sort();
    assert_eq!(from_default, from_explicit);
    assert!(!from_default.is_empty());
    assert!(from_default.iter().all(|socket| socket.ip().is_loopback()));
    assert!(from_default.iter().all(|socket| socket.port() == 8443));
}

// ---- The guard itself ----------------------------------------------------

#[tokio::test]
async fn what_the_guard_returns_is_cut_at_the_limit_and_carries_the_callers_port() {
    // Thirty-two loopback addresses and then the metadata address. Only the
    // first thirty-two are ever looked at, and so only they are returned: the
    // address past the limit is neither dialled nor allowed to refuse a name
    // that the client would never have connected to it for.
    let loopbacks: Vec<String> = (1..=MAX_RESOLVED_ADDRESSES)
        .map(|n| format!("127.0.0.{n}"))
        .collect();
    let mut answer: Vec<&str> = loopbacks.iter().map(String::as_str).collect();
    answer.push("169.254.169.254");
    let resolver = Scripted::answering(&answer);
    let guard = guard(EgressPolicy::public_only().with_loopback(), &resolver);

    let checked = guard
        .resolve_checked(&Address::new("many.internal", 8443).unwrap())
        .await
        .unwrap();

    assert_eq!(checked.len(), MAX_RESOLVED_ADDRESSES);
    assert!(checked.iter().all(|socket| socket.port() == 8443));
    assert!(
        checked
            .iter()
            .all(|socket| socket.ip() != ip("169.254.169.254"))
    );
    let expected: Vec<IpAddr> = loopbacks.iter().map(|text| ip(text)).collect();
    let returned: Vec<IpAddr> = checked.iter().map(SocketAddr::ip).collect();
    assert_eq!(returned, expected, "the order the resolver gave");
}

#[tokio::test]
async fn the_guard_refuses_a_metadata_address_at_the_limit_itself() {
    // The thirty-second address is looked at, and is the bad one.
    let mut answer: Vec<String> = (1..MAX_RESOLVED_ADDRESSES)
        .map(|n| format!("127.0.0.{n}"))
        .collect();
    answer.push("169.254.169.254".to_owned());
    assert_eq!(answer.len(), MAX_RESOLVED_ADDRESSES);
    let answer: Vec<&str> = answer.iter().map(String::as_str).collect();
    let resolver = Scripted::answering(&answer);
    let guard = guard(EgressPolicy::public_only().with_loopback(), &resolver);

    let error = guard
        .resolve_checked(&Address::new("many.internal", 8443).unwrap())
        .await
        .unwrap_err();

    assert!(
        matches!(&error, EgressError::Refused(r) if r.class() == AddressClass::CloudMetadata),
        "{error:?}"
    );
}

// ---- What `Client::new` still does ---------------------------------------

#[tokio::test]
async fn the_plain_client_is_unchanged_and_the_hardened_one_refuses_the_same_destination() {
    // The default client has not been given an opinion about addresses: it
    // connects to loopback, as every other test in this crate relies on. The
    // gateway adapter must build its client with `Client::hardened`.
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    let destination = Destination {
        address: Address::from(server.addr),
        expected: ExpectedServer::Exact(spiffe("backend")),
    };

    let plain = Client::new(pki.workload("agent", None));
    assert_eq!(
        plain
            .send(&destination, get("/x"), PATIENCE)
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(server.calls(), 1);

    let hardened = Client::hardened(
        pki.workload("agent", None),
        EgressGuard::new(EgressPolicy::public_and_private()),
    );
    let error = hardened
        .send(&destination, get("/x"), PATIENCE)
        .await
        .unwrap_err();
    assert_eq!(
        refusal(&error),
        Some((ip("127.0.0.1"), AddressClass::Loopback)),
        "{error:?}"
    );
    assert_eq!(server.calls(), 1, "the hardened client reached the server");
}
