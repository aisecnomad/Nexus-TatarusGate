//! Mutual TLS: who each side learns the other is, and every way a peer is
//! refused. Each refusal is asserted as a failed handshake, and where it
//! matters also as "no byte reached the application".

use std::collections::BTreeSet;
use std::sync::Arc;

use rustls::CertificateError;
use tatarus_core::ManualClock;
use tatarus_devpki::{DevCa, ExtendedKeyUsage};
use tatarus_net::{
    ExpectedServer, HandshakeError, IdentitySource, PeerIdentityError, ServerLimits, ServerTls,
    TlsConfigError, client_config, server_config,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::{
    DAY, HOUR, NOW, PATIENCE, Pki, TestServer, client_handshake_kinds, client_tls, der_of,
    handshake, handshake_rogue_client, handshake_rogue_server, identity_trusting, our_connect,
    plain_connect, pod, policy, rogue_client, rogue_client_with_stolen_certificate, rogue_server,
    rogue_server_with_stolen_certificate, server_tls, spiffe, template, trust_domain,
    with_localhost,
};

fn is_certificate_refusal(error: &HandshakeError) -> bool {
    matches!(
        error,
        HandshakeError::Certificate(rustls::Error::InvalidCertificate(_))
    )
}

/// A server whose own certificate also carries the name `localhost`, so that
/// hand-built clients can check it, and the source it uses.
fn server_for_rogue_clients(pki: &Pki, require_pod_uid: bool) -> ServerTls {
    let issued = with_localhost(pki, template("server"));
    server_tls(&pki.source(&issued), require_pod_uid)
}

#[tokio::test]
async fn each_side_learns_the_others_spiffe_id_pod_uid_and_thumbprint() {
    let pki = Pki::new();
    let client_cert = pki.issue(&spiffe("agent"), Some(&pod(1)));
    let server_cert = pki.issue(&spiffe("backend"), Some(&pod(2)));
    let client_source = pki.source(&client_cert);
    let server_source = pki.source(&server_cert);

    let pair = handshake(
        &client_tls(&client_source, &spiffe("backend")),
        &server_tls(&server_source, true),
    )
    .await;
    assert!(pair.established);

    // The server learned who the client is.
    let client_seen = pair.server.unwrap();
    assert_eq!(client_seen.spiffe_id(), &spiffe("agent"));
    assert_eq!(client_seen.pod_uid(), Some(&pod(1)));
    assert_eq!(client_seen.not_after(), client_cert.not_after());
    // The thumbprint is SHA-256 over the DER leaf, which RFC 8705 encodes as
    // x5t#S256. The DER here comes from a PEM reader this crate does not use.
    assert_eq!(
        client_seen.certificate_thumbprint(),
        &tatarus_crypto::sha256(&der_of(client_cert.cert_chain_pem()))
    );
    assert_eq!(
        client_seen.certificate_thumbprint(),
        &tatarus_crypto::sha256(client_cert.certificate_der())
    );

    // The client learned who the server is.
    let server_seen = pair.client.unwrap();
    assert_eq!(server_seen.spiffe_id(), &spiffe("backend"));
    assert_eq!(server_seen.pod_uid(), Some(&pod(2)));
    assert_eq!(
        server_seen.certificate_thumbprint(),
        &tatarus_crypto::sha256(&der_of(server_cert.cert_chain_pem()))
    );
    assert_ne!(
        server_seen.certificate_thumbprint(),
        client_seen.certificate_thumbprint()
    );

    // The identity an endpoint reports about itself is what its peer sees.
    assert_eq!(
        client_source.current().certificate_thumbprint(),
        client_seen.certificate_thumbprint()
    );
    assert_eq!(
        server_source.current().certificate_thumbprint(),
        server_seen.certificate_thumbprint()
    );
}

#[tokio::test]
async fn the_handshake_is_tls_1_3_with_a_full_handshake_every_time() {
    let pki = Pki::new();
    let client_source = pki.workload("agent", Some(1));
    let server_source = pki.workload("backend", Some(2));
    let client = client_tls(&client_source, &spiffe("backend"));
    let server = server_tls(&server_source, false);

    for _ in 0..3 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = server.clone();
        let accepting = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let (mut stream, _) = server.accept(tcp).await.unwrap();
            let kind = stream.get_ref().1.handshake_kind();
            let version = stream.get_ref().1.protocol_version();
            let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
            drop(stream.write_all(b"x").await);
            drop(stream.flush().await);
            let mut sink = [0_u8; 1];
            drop(stream.read(&mut sink).await);
            (kind, version, alpn)
        });
        let (mut stream, _) = client
            .connect(TcpStream::connect(addr).await.unwrap())
            .await
            .unwrap();
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        // Resumption is off: a session ticket from one connection is never
        // offered on the next, so every connection is judged afresh.
        assert_eq!(
            stream.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full)
        );
        assert_eq!(
            stream.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        drop(stream);
        let (kind, version, alpn) = accepting.await.unwrap();
        assert_eq!(kind, Some(rustls::HandshakeKind::Full));
        assert_eq!(version, Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(alpn.as_deref(), Some(&b"h2"[..]));
    }
}

// ---- The server refuses a client -----------------------------------------

#[tokio::test]
async fn a_client_without_a_certificate_is_refused() {
    let pki = Pki::new();
    let server = server_for_rogue_clients(&pki, false);
    let result = handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), None), &server).await;
    assert!(
        matches!(result.server, Err(HandshakeError::NoCertificate)),
        "{:?}",
        result.server
    );
    assert!(!result.established);
}

#[tokio::test]
async fn a_certificate_from_an_unrelated_authority_with_a_correct_spiffe_id_is_refused() {
    // This is the test that catches a verifier that trusts a certificate's
    // contents. The certificate is perfectly shaped, names an allowed SPIFFE
    // ID, and is signed by an authority this server does not trust. The two
    // authorities even have the same subject name.
    let pki = Pki::new();
    let other_ca = DevCa::generate(&trust_domain()).unwrap();
    let forged = other_ca
        .issue_workload(&spiffe("agent"), Some(&pod(1)), HOUR, NOW)
        .unwrap();

    let server = server_for_rogue_clients(&pki, false);

    // A client that loads the forged identity through this crate...
    let forged_source = IdentitySource::fixed(
        identity_trusting(&forged, pki.ca.bundle_pem()),
        pki.clock.clone(),
    );
    let pair = handshake(&client_tls(&forged_source, &spiffe("server")), &server).await;
    let error = pair.server.unwrap_err();
    assert!(is_certificate_refusal(&error), "{error:?}");
    assert!(!pair.established);

    // ...and one that presents it straight from the TLS library.
    let result =
        handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&forged)), &server).await;
    assert!(is_certificate_refusal(&result.server.unwrap_err()));
    assert!(!result.established);

    // The same SPIFFE ID from the authority the server trusts is accepted, so
    // the refusal above is about the issuer and nothing else.
    let genuine = pki.issue(&spiffe("agent"), Some(&pod(1)));
    let result =
        handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&genuine)), &server).await;
    assert_eq!(result.server.unwrap().spiffe_id(), &spiffe("agent"));
    assert!(result.established);
}

#[tokio::test]
async fn a_server_does_not_serve_a_request_from_a_refused_client() {
    let pki = Pki::new();
    let other_ca = DevCa::generate(&trust_domain()).unwrap();
    let forged = other_ca
        .issue_workload(&spiffe("agent"), None, HOUR, NOW)
        .unwrap();
    let server = TestServer::describing(server_tls(&pki.workload("backend", None), false)).await;

    let forged_source = IdentitySource::fixed(
        identity_trusting(&forged, pki.ca.bundle_pem()),
        pki.clock.clone(),
    );
    let client = tatarus_net::Client::new(forged_source);
    let error = crate::common::send_get(&client, server.addr, &spiffe("backend"))
        .await
        .unwrap_err();
    assert!(error.nothing_was_sent(), "{error:?}");
    let report = server.stop().await;
    assert_eq!(report.connections_cut_off, 0);
}

#[tokio::test]
async fn an_expired_or_not_yet_valid_client_certificate_is_refused() {
    let pki = Pki::new();
    let server = server_for_rogue_clients(&pki, false);
    let expired = pki.ca.issue_expired(&spiffe("agent"), None, NOW).unwrap();
    let future = pki
        .ca
        .issue_not_yet_valid(&spiffe("agent"), None, NOW)
        .unwrap();

    let result =
        handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&expired)), &server).await;
    assert!(
        matches!(
            result.server,
            Err(HandshakeError::Certificate(
                rustls::Error::InvalidCertificate(
                    CertificateError::ExpiredContext { .. } | CertificateError::Expired
                )
            ))
        ),
        "{:?}",
        result.server
    );
    assert!(!result.established);

    let result =
        handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&future)), &server).await;
    assert!(
        matches!(
            result.server,
            Err(HandshakeError::Certificate(
                rustls::Error::InvalidCertificate(
                    CertificateError::NotValidYetContext { .. } | CertificateError::NotValidYet
                )
            ))
        ),
        "{:?}",
        result.server
    );
    assert!(!result.established);
}

#[tokio::test]
async fn a_certificate_that_expires_between_issue_and_handshake_is_refused_by_the_servers_clock() {
    let pki = Pki::new();
    let client_cert = pki.issue(&spiffe("agent"), None);
    // The client's clock still reads the issue time, so it presents the
    // certificate; the server's clock has moved on by two hours.
    let client_source = pki.source(&client_cert);
    let later = Arc::new(ManualClock::new(NOW));
    later.advance(HOUR * 2);
    let server_cert = with_localhost_long_lived(&pki);
    let server_source = IdentitySource::fixed(pki.identity(&server_cert), later);
    let server = server_tls(&server_source, false);

    let pair = handshake(&client_tls(&client_source, &spiffe("server")), &server).await;
    let error = pair.server.unwrap_err();
    assert!(
        matches!(
            error,
            HandshakeError::Certificate(rustls::Error::InvalidCertificate(
                CertificateError::ExpiredContext { .. } | CertificateError::Expired
            ))
        ),
        "{error:?}"
    );
    assert!(!pair.established);
}

fn with_localhost_long_lived(pki: &Pki) -> tatarus_devpki::IssuedIdentity {
    let mut long = template("server");
    long.not_after = NOW.plus(DAY);
    with_localhost(pki, long)
}

#[tokio::test]
async fn a_workload_whose_own_certificate_has_expired_does_not_connect_or_accept() {
    let pki = Pki::new();
    let client_source = pki.workload("agent", None);
    let server_source = pki.workload("backend", None);
    pki.clock.advance(HOUR * 2);

    // Neither side presents an expired certificate: "a node whose rotation
    // lapses stops serving" is a property of the node itself.
    let client = client_tls(&client_source, &spiffe("backend"));
    let server = server_tls(&server_source, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let error = tokio::time::timeout(PATIENCE, client.connect(tcp))
        .await
        .expect("connect must refuse at once, not wait")
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(error, HandshakeError::OwnIdentityExpired),
        "{error:?}"
    );

    let (_peer_end, accepted_end) = tokio::io::duplex(64);
    let error = tokio::time::timeout(PATIENCE, server.accept(accepted_end))
        .await
        .expect("accept must refuse at once, not wait")
        .map(|_| ())
        .unwrap_err();
    assert!(
        matches!(error, HandshakeError::OwnIdentityExpired),
        "{error:?}"
    );
    drop(listener);
}

#[tokio::test]
async fn a_certificate_with_two_uri_names_is_refused_in_either_order() {
    let pki = Pki::new();
    let server = server_for_rogue_clients(&pki, false);
    for (first, second) in [("agent", "admin"), ("admin", "agent")] {
        let issued = pki
            .ca
            .issue_with_two_uri_names(&spiffe(first), &spiffe(second), HOUR, NOW)
            .unwrap();
        let result =
            handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&issued)), &server).await;
        assert!(
            matches!(
                result.server,
                Err(HandshakeError::Identity(
                    PeerIdentityError::MultipleUriNames { count: 2 }
                ))
            ),
            "{:?}",
            result.server
        );
        assert!(!result.established);
    }
}

#[tokio::test]
async fn a_certificate_with_no_uri_name_is_refused() {
    let pki = Pki::new();
    let server = server_for_rogue_clients(&pki, false);
    let issued = pki
        .ca
        .issue_without_uri_name(&["agent.dev.example"], HOUR, NOW)
        .unwrap();
    let result =
        handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&issued)), &server).await;
    assert!(
        matches!(
            result.server,
            Err(HandshakeError::Identity(PeerIdentityError::NoUriName))
        ),
        "{:?}",
        result.server
    );
    assert!(!result.established);
}

#[tokio::test]
async fn a_spiffe_id_outside_the_allowed_trust_domains_is_refused() {
    let pki = Pki::new();
    let server = server_for_rogue_clients(&pki, false);
    // The authority signs them, as a real one could for a federated domain;
    // the listener's policy does not allow them.
    for foreign in [
        "spiffe://other.example/ns/test/sa/agent",
        "spiffe://dev.example.evil/ns/test/sa/agent",
        "spiffe://dev.exampl/ns/test/sa/agent",
    ] {
        let mut leaf = template("agent");
        leaf.uri_names = vec![foreign.to_owned()];
        let issued = pki.ca.issue_unchecked(&leaf).unwrap();
        let result =
            handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&issued)), &server).await;
        assert!(
            matches!(
                result.server,
                Err(HandshakeError::Identity(
                    PeerIdentityError::TrustDomainNotAllowed
                ))
            ),
            "{foreign}: {:?}",
            result.server
        );
        assert!(!result.established, "{foreign}");
    }
}

#[tokio::test]
async fn an_unpartitioned_bundle_vouches_for_the_own_trust_domain_only() {
    let pki = Pki::new();
    let issued = with_localhost(&pki, template("server"));
    let source = pki.source(&issued);
    let allowed: BTreeSet<_> = ["dev.example", "other.example"]
        .into_iter()
        .map(|name| tatarus_core::TrustDomain::parse(name).unwrap())
        .collect();
    let server = server_config(
        source,
        tatarus_net::ServerTlsPolicy {
            allowed_trust_domains: allowed,
            require_pod_uid: false,
        },
    )
    .unwrap();
    // The policy allows `other.example`, but the listener's bundle is the
    // own domain's: its anchors carry no SPIFFE URI name, so they cannot be
    // partitioned by domain, and they vouch for `dev.example` alone. A leaf
    // the own authority signs with a SPIFFE ID in the other domain is
    // refused as from an unknown issuer, as the SPIFFE X.509-SVID profile
    // requires: an authority is scoped to its trust domain (`TG-AUD-007`).
    // Serving `other.example` needs that domain's anchors, given by domain
    // (see `federated_trust_bundles_block_cross_domain_ca_impersonation`).
    let mut leaf = template("agent");
    leaf.uri_names = vec!["spiffe://other.example/ns/test/sa/agent".to_owned()];
    let issued = pki.ca.issue_unchecked(&leaf).unwrap();
    let result =
        handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&issued)), &server).await;
    assert!(
        matches!(
            result.server,
            Err(HandshakeError::Certificate(
                rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)
            ))
        ),
        "{:?}",
        result.server
    );
    assert!(!result.established);

    // The same listener still serves its own domain.
    let own = pki.issue(&spiffe("agent"), None);
    let result =
        handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&own)), &server).await;
    assert_eq!(
        result.server.unwrap().spiffe_id().trust_domain(),
        "dev.example"
    );
    assert!(result.established);
}

#[tokio::test]
async fn a_certificate_without_a_pod_instance_is_refused_when_one_is_required() {
    let pki = Pki::new();
    let strict = server_tls(&pki.workload("backend", Some(2)), true);
    let lax = server_tls(&pki.workload("backend", Some(2)), false);

    let without = pki.workload("agent", None);
    let with = pki.workload("agent", Some(1));

    let pair = handshake(&client_tls(&without, &spiffe("backend")), &strict).await;
    assert!(
        matches!(
            pair.server,
            Err(HandshakeError::Identity(PeerIdentityError::PodUidRequired))
        ),
        "{:?}",
        pair.server
    );
    assert!(!pair.established);

    let pair = handshake(&client_tls(&with, &spiffe("backend")), &strict).await;
    assert_eq!(pair.server.unwrap().pod_uid(), Some(&pod(1)));
    assert!(pair.established);

    // Where no pod instance is required, none is needed.
    let pair = handshake(&client_tls(&without, &spiffe("backend")), &lax).await;
    assert_eq!(pair.server.unwrap().pod_uid(), None);
    assert!(pair.established);
}

#[tokio::test]
async fn a_client_certificate_that_may_only_authenticate_servers_is_refused() {
    let pki = Pki::new();
    let server = server_for_rogue_clients(&pki, false);
    let mut leaf = template("agent");
    leaf.extended_key_usages = vec![ExtendedKeyUsage::ServerAuth];
    let issued = pki.ca.issue_unchecked(&leaf).unwrap();
    let result =
        handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&issued)), &server).await;
    assert!(is_certificate_refusal(&result.server.unwrap_err()));
    assert!(!result.established);
}

// ---- The client refuses a server -----------------------------------------

#[tokio::test]
async fn a_server_that_is_not_the_expected_spiffe_id_is_refused() {
    let pki = Pki::new();
    let client_source = pki.workload("agent", None);
    let server = server_tls(&pki.workload("imposter", None), false);
    let pair = handshake(&client_tls(&client_source, &spiffe("backend")), &server).await;
    assert!(
        matches!(
            pair.client,
            Err(HandshakeError::Identity(
                PeerIdentityError::UnexpectedServer
            ))
        ),
        "{:?}",
        pair.client
    );
    assert!(!pair.established);
}

#[tokio::test]
async fn an_expected_set_accepts_each_member_and_nobody_else() {
    let pki = Pki::new();
    let client_source = pki.workload("agent", None);
    let expected = ExpectedServer::AnyOf([spiffe("one"), spiffe("two")].into_iter().collect());
    let client = client_config(client_source, expected).unwrap();
    for name in ["one", "two"] {
        let server = server_tls(&pki.workload(name, None), false);
        let pair = handshake(&client, &server).await;
        assert_eq!(pair.client.unwrap().spiffe_id(), &spiffe(name));
        assert!(pair.established);
    }
    let server = server_tls(&pki.workload("three", None), false);
    let pair = handshake(&client, &server).await;
    assert!(matches!(
        pair.client,
        Err(HandshakeError::Identity(
            PeerIdentityError::UnexpectedServer
        ))
    ));
}

#[tokio::test]
async fn a_server_certificate_from_an_unrelated_authority_with_the_expected_id_is_refused() {
    let pki = Pki::new();
    let other_ca = DevCa::generate(&trust_domain()).unwrap();
    let forged = other_ca
        .issue_workload(&spiffe("backend"), None, HOUR, NOW)
        .unwrap();
    let client_source = pki.workload("agent", None);

    // A server that loads the forged identity through this crate...
    let forged_source = IdentitySource::fixed(
        identity_trusting(&forged, pki.ca.bundle_pem()),
        pki.clock.clone(),
    );
    let pair = handshake(
        &client_tls(&client_source, &spiffe("backend")),
        &server_tls(&forged_source, false),
    )
    .await;
    let error = pair.client.unwrap_err();
    assert!(is_certificate_refusal(&error), "{error:?}");
    assert!(!pair.established);

    // ...and one that presents it straight from the TLS library.
    let result = handshake_rogue_server(
        &client_tls(&client_source, &spiffe("backend")),
        rogue_server(&forged),
    )
    .await;
    assert!(is_certificate_refusal(&result.client.unwrap_err()));
    assert!(!result.established);
}

#[tokio::test]
async fn an_expired_or_unusable_server_certificate_is_refused() {
    let pki = Pki::new();
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));

    let expired = pki.ca.issue_expired(&spiffe("backend"), None, NOW).unwrap();
    let result = handshake_rogue_server(&client, rogue_server(&expired)).await;
    assert!(is_certificate_refusal(&result.client.unwrap_err()));
    assert!(!result.established);

    let future = pki
        .ca
        .issue_not_yet_valid(&spiffe("backend"), None, NOW)
        .unwrap();
    let result = handshake_rogue_server(&client, rogue_server(&future)).await;
    assert!(is_certificate_refusal(&result.client.unwrap_err()));

    // A certificate that may only authenticate clients is not a server's.
    let mut leaf = template("backend");
    leaf.extended_key_usages = vec![ExtendedKeyUsage::ClientAuth];
    let client_only = pki.ca.issue_unchecked(&leaf).unwrap();
    let result = handshake_rogue_server(&client, rogue_server(&client_only)).await;
    assert!(is_certificate_refusal(&result.client.unwrap_err()));
    assert!(!result.established);

    // The control: the same certificate with both usages is accepted.
    let good = pki.issue(&spiffe("backend"), None);
    let result = handshake_rogue_server(&client, rogue_server(&good)).await;
    assert_eq!(result.client.unwrap().spiffe_id(), &spiffe("backend"));
    assert!(result.established);
}

#[tokio::test]
async fn a_server_certificate_with_two_or_no_uri_names_is_refused() {
    let pki = Pki::new();
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));

    let two = pki
        .ca
        .issue_with_two_uri_names(&spiffe("backend"), &spiffe("other"), HOUR, NOW)
        .unwrap();
    let result = handshake_rogue_server(&client, rogue_server(&two)).await;
    assert!(
        matches!(
            result.client,
            Err(HandshakeError::Identity(
                PeerIdentityError::MultipleUriNames { count: 2 }
            ))
        ),
        "{:?}",
        result.client
    );
    assert!(!result.established);

    // The expected ID listed second must not win either.
    let swapped = pki
        .ca
        .issue_with_two_uri_names(&spiffe("other"), &spiffe("backend"), HOUR, NOW)
        .unwrap();
    let result = handshake_rogue_server(&client, rogue_server(&swapped)).await;
    assert!(matches!(
        result.client,
        Err(HandshakeError::Identity(
            PeerIdentityError::MultipleUriNames { count: 2 }
        ))
    ));

    let none = pki
        .ca
        .issue_without_uri_name(&["backend.dev.example"], HOUR, NOW)
        .unwrap();
    let result = handshake_rogue_server(&client, rogue_server(&none)).await;
    assert!(matches!(
        result.client,
        Err(HandshakeError::Identity(PeerIdentityError::NoUriName))
    ));
    assert!(!result.established);
}

#[tokio::test]
async fn dns_names_play_no_part_in_who_a_server_is() {
    let pki = Pki::new();
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));

    // The right SPIFFE ID with DNS names that name some other host, and the
    // client connects by IP address: accepted.
    let mut leaf = template("backend");
    leaf.dns_names = vec![
        "somewhere-else.example".to_owned(),
        "mail.example".to_owned(),
    ];
    let issued = pki.ca.issue_unchecked(&leaf).unwrap();
    let result = handshake_rogue_server(&client, rogue_server(&issued)).await;
    assert_eq!(result.client.unwrap().spiffe_id(), &spiffe("backend"));
    assert!(result.established);

    // The wrong SPIFFE ID with a DNS name that looks exactly right: refused.
    let mut leaf = template("imposter");
    leaf.dns_names = vec!["backend.dev.example".to_owned(), "127.0.0.1".to_owned()];
    let issued = pki.ca.issue_unchecked(&leaf).unwrap();
    let result = handshake_rogue_server(&client, rogue_server(&issued)).await;
    assert!(matches!(
        result.client,
        Err(HandshakeError::Identity(
            PeerIdentityError::UnexpectedServer
        ))
    ));
}

// ---- Proof of possession -------------------------------------------------

#[tokio::test]
async fn a_client_that_copied_a_certificate_but_does_not_hold_its_key_is_refused() {
    // The certificate is genuine, from the trusted authority, names an
    // allowed SPIFFE ID, and is valid. Certificates are public, so this is
    // what anyone who has seen the real client's handshake can present. Only
    // the signature over the handshake, made with the private key, tells the
    // real client from the copy.
    let pki = Pki::new();
    let server = server_for_rogue_clients(&pki, false);
    let victim = pki.issue(&spiffe("agent"), Some(&pod(1)));
    let thief = pki.issue(&spiffe("attacker"), None);

    let result = handshake_rogue_client(
        rogue_client_with_stolen_certificate(pki.ca.bundle_pem(), &victim, &thief),
        &server,
    )
    .await;
    assert!(
        matches!(
            result.server,
            Err(HandshakeError::Certificate(_) | HandshakeError::Tls(_))
        ),
        "{:?}",
        result.server
    );
    assert!(!result.established);

    // The control: the same certificate with its own key is accepted.
    let result =
        handshake_rogue_client(rogue_client(pki.ca.bundle_pem(), Some(&victim)), &server).await;
    assert_eq!(result.server.unwrap().spiffe_id(), &spiffe("agent"));
    assert!(result.established);
}

#[tokio::test]
async fn a_server_that_copied_a_certificate_but_does_not_hold_its_key_is_refused() {
    let pki = Pki::new();
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let victim = pki.issue(&spiffe("backend"), None);
    let thief = pki.issue(&spiffe("attacker"), None);

    let result = handshake_rogue_server(
        &client,
        rogue_server_with_stolen_certificate(&victim, &thief),
    )
    .await;
    assert!(
        matches!(
            result.client,
            Err(HandshakeError::Certificate(_) | HandshakeError::Tls(_))
        ),
        "{:?}",
        result.client
    );
    assert!(!result.established);

    // The control: the real server, holding its key, is accepted.
    let result = handshake_rogue_server(&client, rogue_server(&victim)).await;
    assert_eq!(result.client.unwrap().spiffe_id(), &spiffe("backend"));
}

#[tokio::test]
async fn a_client_never_resumes_a_session_even_when_the_server_offers_tickets() {
    // Every connection must be judged afresh against the trust bundle, the
    // clock and the certificates as they are at that moment. A resumed
    // session would skip all of that, and the client's cache could hand a
    // session from one server to another (every server is addressed by the
    // same placeholder name).
    let pki = Pki::new();
    let issued = with_localhost(&pki, template("backend"));
    let server = rogue_server(&issued);

    // The control: a stock client does resume against this server, so the
    // test is able to see resumption.
    let stock = rogue_client(pki.ca.bundle_pem(), None);
    let kinds =
        client_handshake_kinds(server.clone(), async |tcp| plain_connect(&stock, tcp).await).await;
    assert_eq!(kinds[0], Some(rustls::HandshakeKind::Full));
    assert_eq!(kinds[1], Some(rustls::HandshakeKind::Resumed), "{kinds:?}");

    // This crate's client does not.
    let ours = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let kinds = client_handshake_kinds(server, async |tcp| our_connect(&ours, tcp).await).await;
    assert_eq!(kinds, vec![Some(rustls::HandshakeKind::Full); 3]);
}

// ---- Configuration -------------------------------------------------------

#[test]
fn a_listener_that_allows_no_trust_domain_and_a_client_that_expects_nobody_are_refused() {
    let pki = Pki::new();
    let source = pki.workload("agent", None);
    let none = tatarus_net::ServerTlsPolicy {
        allowed_trust_domains: BTreeSet::new(),
        require_pod_uid: false,
    };
    assert!(matches!(
        server_config(source.clone(), none),
        Err(TlsConfigError::NoAllowedTrustDomains)
    ));
    assert!(matches!(
        client_config(source.clone(), ExpectedServer::AnyOf(BTreeSet::new())),
        Err(TlsConfigError::NoExpectedServer)
    ));
    assert!(client_config(source, ExpectedServer::Exact(spiffe("backend"))).is_ok());
    assert!(policy(false).allowed_trust_domains.len() == 1);
}

// ---- TLS 1.2 -------------------------------------------------------------

/// A TLS 1.2 ClientHello, built by hand: no `supported_versions` extension, a
/// single ECDHE-ECDSA-AES128-GCM cipher suite, and the extensions a TLS 1.2
/// server needs to pick a curve and a signature algorithm.
fn tls12_client_hello() -> Vec<u8> {
    fn u16_be(value: usize) -> [u8; 2] {
        u16::try_from(value).unwrap().to_be_bytes()
    }
    fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend(u16_be(body.len()));
        out.extend(body);
        out
    }
    let mut extensions = Vec::new();
    // supported_groups: secp256r1.
    extensions.extend(extension(0x000a, &[0x00, 0x02, 0x00, 0x17]));
    // ec_point_formats: uncompressed.
    extensions.extend(extension(0x000b, &[0x01, 0x00]));
    // signature_algorithms: ecdsa_secp256r1_sha256.
    extensions.extend(extension(0x000d, &[0x00, 0x02, 0x04, 0x03]));

    let mut hello = vec![0x03, 0x03]; // legacy_version = TLS 1.2
    hello.extend([0x42; 32]); // random
    hello.push(0); // session id
    hello.extend([0x00, 0x02, 0xc0, 0x2b]); // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    hello.extend([0x01, 0x00]); // compression: null
    hello.extend(u16_be(extensions.len()));
    hello.extend(extensions);

    let mut handshake = vec![0x01]; // ClientHello
    let length = u32::try_from(hello.len()).unwrap().to_be_bytes();
    handshake.extend(&length[1..]);
    handshake.extend(hello);

    let mut record = vec![0x16, 0x03, 0x01]; // handshake, TLS 1.0 record version
    record.extend(u16_be(handshake.len()));
    record.extend(handshake);
    record
}

#[tokio::test]
async fn tls_1_2_is_refused() {
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        crate::common::describe,
    )
    .await;

    let mut tcp = TcpStream::connect(server.addr).await.unwrap();
    tcp.write_all(&tls12_client_hello()).await.unwrap();
    let mut answer = Vec::new();
    let read = tokio::time::timeout(PATIENCE, async {
        let mut buffer = [0_u8; 512];
        loop {
            match tcp.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => answer.extend(&buffer[..n]),
            }
        }
    })
    .await;
    assert!(read.is_ok(), "the server neither answered nor closed");

    // Either the server closed without a word, or it sent a fatal alert. A
    // handshake record (content type 22) would be a ServerHello: a negotiation.
    assert_ne!(
        answer.first(),
        Some(&0x16),
        "the server began a handshake: {answer:02x?}"
    );
    if let Some(&content_type) = answer.first() {
        assert_eq!(
            content_type, 0x15,
            "expected an alert record: {answer:02x?}"
        );
        // record header (5 bytes), then level 2 (fatal) and a description.
        assert_eq!(
            answer.get(5),
            Some(&2),
            "the alert must be fatal: {answer:02x?}"
        );
    }
    assert_eq!(server.calls(), 0);
    let report = server.stop().await;
    assert_eq!(report.connections_cut_off, 0);
}

#[tokio::test]
async fn federated_trust_bundles_block_cross_domain_ca_impersonation() {
    use std::collections::BTreeMap;
    use std::time::Duration;
    use tatarus_core::{ManualClock, SpiffeId, TrustDomain, UnixMillis};
    use tatarus_devpki::{DevCa, LeafTemplate};
    use tatarus_net::WorkloadIdentity;

    let corp_td = TrustDomain::parse("corp.example").unwrap();
    let partner_td = TrustDomain::parse("partner.example").unwrap();
    let corp_ca = DevCa::generate(&corp_td).unwrap();
    let partner_ca = DevCa::generate(&partner_td).unwrap();
    let now = UnixMillis(1_795_478_400_000);
    let hour = Duration::from_secs(3600);

    let server_id = SpiffeId::parse("spiffe://corp.example/ns/core/sa/gateway").unwrap();
    let mut server_tmpl = LeafTemplate::workload(&server_id, None, hour, now);
    server_tmpl.dns_names = vec!["localhost".to_owned()];
    let server_cert = corp_ca.issue_unchecked(&server_tmpl).unwrap();

    let mut federated = BTreeMap::new();
    federated.insert(corp_td.clone(), corp_ca.bundle_pem().as_bytes().to_vec());
    federated.insert(
        partner_td.clone(),
        partner_ca.bundle_pem().as_bytes().to_vec(),
    );

    let server_identity = WorkloadIdentity::from_federated_pem(
        server_cert.cert_chain_pem().as_bytes(),
        server_cert.private_key_pem().as_bytes(),
        &federated,
    )
    .unwrap();
    let clock = Arc::new(ManualClock::new(now));
    let server_source = IdentitySource::fixed(server_identity, clock.clone());
    let server = server_config(
        server_source,
        tatarus_net::ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([corp_td.clone(), partner_td.clone()]),
            require_pod_uid: false,
        },
    )
    .unwrap();

    // 1. Legitimate `partner.example` SVID signed by `partner_ca` is ACCEPTED!
    let honest_partner_id =
        SpiffeId::parse("spiffe://partner.example/ns/ext/sa/connector").unwrap();
    let honest_partner_cert = partner_ca
        .issue_workload(&honest_partner_id, None, hour, now)
        .unwrap();
    let honest_res = handshake_rogue_client(
        rogue_client(corp_ca.bundle_pem(), Some(&honest_partner_cert)),
        &server,
    )
    .await;
    assert!(
        honest_res.established,
        "honest federated partner SVID signed by its own CA must be accepted: {:?}",
        honest_res.server
    );

    // 2. Rogue SVID claiming `spiffe://corp.example/ns/core/sa/admin` signed by `partner_ca`
    //    MUST BE REFUSED (`TG-AUD-007` cross-domain CA impersonation blocked)!
    let forged_corp_id = SpiffeId::parse("spiffe://corp.example/ns/core/sa/admin").unwrap();
    let forged_template = LeafTemplate::workload(&forged_corp_id, None, hour, now);
    let forged_by_partner_ca = partner_ca.issue_unchecked(&forged_template).unwrap();
    let attack_res = handshake_rogue_client(
        rogue_client(corp_ca.bundle_pem(), Some(&forged_by_partner_ca)),
        &server,
    )
    .await;
    assert!(
        !attack_res.established,
        "cross-domain SVID forged by partner CA must be rejected!"
    );
    assert!(matches!(
        attack_res.server,
        Err(HandshakeError::Certificate(_))
    ));
}

#[tokio::test]
async fn a_forwarded_actor_is_read_the_way_a_connection_from_it_would_be() {
    // The chain a gateway forwards and the certificate a workload connects with go through the
    // same extraction rules, so the two cannot be read as different workloads. The actor is
    // still a different type from the peer: only the connection signed a handshake.
    let pki = Pki::new();
    let agent_cert = pki.issue(&spiffe("agent"), Some(&pod(1)));
    let server_cert = pki.issue(&spiffe("backend"), Some(&pod(2)));

    let pair = handshake(
        &client_tls(&pki.source(&agent_cert), &spiffe("backend")),
        &server_tls(&pki.source(&server_cert), true),
    )
    .await;
    let peer = pair.server.unwrap();

    let chain = [rustls::pki_types::CertificateDer::from(
        agent_cert.certificate_der().to_vec(),
    )];
    let verifier = pki.identity(&server_cert);
    let proven = verifier
        .verify_forwarded_svid(&chain, &spiffe("agent"), &pod(1), NOW)
        .unwrap();
    let actor = proven.actor();
    assert_eq!(actor.spiffe_id(), peer.spiffe_id());
    assert_eq!(Some(actor.pod_uid()), peer.pod_uid());
    assert_eq!(
        actor.certificate_thumbprint(),
        peer.certificate_thumbprint()
    );
    assert_eq!(actor.not_before(), peer.not_before());
    assert_eq!(actor.not_after(), peer.not_after());
}

#[test]
fn a_forwarded_leaf_without_the_intermediate_that_signed_it_is_refused() {
    // SPIRE under an upstream authority signs an SVID through an intermediate, and the trust
    // bundle holds the upstream root alone. A forwarded chain that is the leaf only, which is all
    // that Envoy's ext_authz hands an enforcement point, cannot be built to the root, so the
    // service refuses it and does not guess an issuer. The same leaf with its intermediate is
    // accepted. Nothing in the bundle is loosened to make the short chain work.
    let ca = DevCa::generate_with_intermediate(&trust_domain()).unwrap();
    let service_cert = ca
        .issue_workload(&spiffe("token-service"), None, HOUR, NOW)
        .unwrap();
    let service = identity_trusting(&service_cert, ca.bundle_pem());
    let agent = spiffe("payments");
    let agent_pod = pod(7);
    let issued = ca
        .issue_workload(&agent, Some(&agent_pod), HOUR, NOW)
        .unwrap();
    // Read with a parser that is not the one under test.
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        x509_parser::pem::Pem::iter_from_buffer(issued.cert_chain_pem().as_bytes())
            .map(|block| rustls::pki_types::CertificateDer::from(block.unwrap().contents))
            .collect();
    assert_eq!(chain.len(), 2, "the leaf and its intermediate");

    assert!(
        service
            .verify_forwarded_svid(&chain[..1], &agent, &agent_pod, NOW)
            .is_err(),
        "a leaf whose intermediate the bundle does not hold was accepted"
    );
    // The intermediate alone says nothing about the agent.
    assert!(
        service
            .verify_forwarded_svid(&chain[1..], &agent, &agent_pod, NOW)
            .is_err()
    );
    let proven = service
        .verify_forwarded_svid(&chain, &agent, &agent_pod, NOW)
        .unwrap();
    assert_eq!(proven.actor().spiffe_id(), &agent);
    assert_eq!(proven.actor().pod_uid(), &agent_pod);
    assert_eq!(
        proven.thumbprint(),
        &tatarus_crypto::sha256(issued.certificate_der())
    );
}

#[test]
fn a_forwarded_svid_is_verified_against_the_own_domains_anchors_only() {
    // `CC-SWARM-003`: the Token Service's bundle holds the local root and a
    // partner root, given by domain. A leaf the partner authority signs with
    // a local SPIFFE ID and the victim's pod is refused as a forwarded SVID;
    // the same leaf from the local authority is accepted.
    let now = NOW;
    let local_td = trust_domain();
    let partner_td = tatarus_core::TrustDomain::parse("partner.example").unwrap();
    let local_ca = DevCa::generate(&local_td).unwrap();
    let partner_ca = DevCa::generate(&partner_td).unwrap();

    let service_id = spiffe("token-service");
    let service_cert = local_ca
        .issue_workload(&service_id, None, HOUR, now)
        .unwrap();
    let mut federated = std::collections::BTreeMap::new();
    federated.insert(local_td, local_ca.bundle_pem().as_bytes().to_vec());
    federated.insert(partner_td, partner_ca.bundle_pem().as_bytes().to_vec());
    let service = tatarus_net::WorkloadIdentity::from_federated_pem(
        service_cert.cert_chain_pem().as_bytes(),
        service_cert.private_key_pem().as_bytes(),
        &federated,
    )
    .unwrap();

    let victim = spiffe("payments");
    let victim_pod = pod(7);
    let forged = partner_ca
        .issue_unchecked(&tatarus_devpki::LeafTemplate::workload(
            &victim,
            Some(&victim_pod),
            HOUR,
            now,
        ))
        .unwrap();
    let forged_chain = [rustls::pki_types::CertificateDer::from(
        forged.certificate_der().to_vec(),
    )];
    assert!(
        service
            .verify_forwarded_svid(&forged_chain, &victim, &victim_pod, now)
            .is_err(),
        "a partner authority vouched for a local actor"
    );

    let honest = local_ca
        .issue_workload(&victim, Some(&victim_pod), HOUR, now)
        .unwrap();
    let honest_chain = [rustls::pki_types::CertificateDer::from(
        honest.certificate_der().to_vec(),
    )];
    let proven = service
        .verify_forwarded_svid(&honest_chain, &victim, &victim_pod, now)
        .unwrap();
    assert_eq!(
        proven.thumbprint(),
        &tatarus_crypto::sha256(honest.certificate_der())
    );
    // The actor is the workload the chain names: its SPIFFE ID, its pod instance and its
    // certificate. It is a `ForwardedActor` and not a `PeerIdentity`: no handshake was signed
    // with its key.
    assert_eq!(proven.actor().spiffe_id(), &victim);
    assert_eq!(proven.actor().pod_uid(), &victim_pod);
    assert_eq!(proven.actor().certificate_thumbprint(), proven.thumbprint());

    // An unpartitioned bundle that holds both roots cannot tell them apart,
    // and the own domain's SPIFFE ID in the leaf does not make the partner
    // root vouch for it either: the flat bundle is the own domain's anchors.
    // Both authorities' roots are in it, so the forged leaf validates by
    // issuer; what refuses it is nothing here, which is why federated roots
    // must be given by domain. The own authority alone still works.
    let local_only = tatarus_net::WorkloadIdentity::from_pem(
        service_cert.cert_chain_pem().as_bytes(),
        service_cert.private_key_pem().as_bytes(),
        local_ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    assert!(
        local_only
            .verify_forwarded_svid(&forged_chain, &victim, &victim_pod, now)
            .is_err()
    );
    assert!(
        local_only
            .verify_forwarded_svid(&honest_chain, &victim, &victim_pod, now)
            .is_ok()
    );
}
