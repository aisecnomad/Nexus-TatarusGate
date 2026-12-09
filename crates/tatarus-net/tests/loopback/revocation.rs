//! The certificate deny list (known limit N5): a certificate the embedder has
//! listed is refused once its chain has verified, on either side of a
//! handshake and on a connection the server already holds, always with the
//! same reason; a certificate it has not listed is accepted as before, and an
//! empty list changes nothing.

use rustls::CertificateError;
use rustls::pki_types::CertificateDer;
use tatarus_devpki::IssuedIdentity;
use tatarus_net::tls::{RevokedSerial, RevokedSerials};
use tatarus_net::{Client, HandshakeError};

use crate::common::{
    PATIENCE, Pki, TestServer, client_tls, destination, get, handshake, server_tls, spiffe,
};

/// The deny-list entry of an issued certificate.
fn entry(issued: &IssuedIdentity) -> RevokedSerial {
    RevokedSerial::of_certificate(&CertificateDer::from(issued.certificate_der().to_vec())).unwrap()
}

/// Whether a handshake was refused for the one reason a listed certificate
/// is refused for.
fn is_revoked(error: &HandshakeError) -> bool {
    matches!(
        error,
        HandshakeError::Certificate(rustls::Error::InvalidCertificate(CertificateError::Revoked))
    )
}

#[tokio::test]
async fn a_listed_client_certificate_is_refused_and_an_unlisted_one_is_accepted() {
    let pki = Pki::new();
    // Two certificates for the same workload: the deny list names a
    // certificate, not an identity.
    let listed = pki.issue(&spiffe("agent"), None);
    let unlisted = pki.issue(&spiffe("agent"), None);
    let server_source = pki.workload("backend", None);
    let server = server_tls(&server_source, false);
    server_source.revoked_serials().replace([entry(&listed)]);

    let refused = handshake(
        &client_tls(&pki.source(&listed), &spiffe("backend")),
        &server,
    )
    .await;
    assert!(!refused.established, "no byte reaches a listed client");
    let error = refused.server.unwrap_err();
    assert!(is_revoked(&error), "{error:?}");

    let accepted = handshake(
        &client_tls(&pki.source(&unlisted), &spiffe("backend")),
        &server,
    )
    .await;
    assert!(accepted.established);
    let peer = accepted.server.unwrap();
    assert_eq!(peer.spiffe_id(), &spiffe("agent"));
    assert_eq!(
        peer.certificate_thumbprint(),
        &tatarus_crypto::sha256(unlisted.certificate_der())
    );
}

#[tokio::test]
async fn a_listed_server_certificate_is_refused_by_the_client() {
    let pki = Pki::new();
    let listed = pki.issue(&spiffe("backend"), None);
    let server = server_tls(&pki.source(&listed), false);
    let client_source = pki.workload("agent", None);
    client_source.revoked_serials().replace([entry(&listed)]);

    let pair = handshake(&client_tls(&client_source, &spiffe("backend")), &server).await;
    assert!(!pair.established);
    let error = pair.client.unwrap_err();
    assert!(is_revoked(&error), "{error:?}");
    // The client refused before it sent anything of its own, so the server
    // learned no client identity either.
    assert!(pair.server.is_err());
}

#[tokio::test]
async fn a_replaced_list_takes_effect_at_the_next_handshake_both_ways() {
    let pki = Pki::new();
    let agent = pki.issue(&spiffe("agent"), None);
    let server_source = pki.workload("backend", None);
    let server = server_tls(&server_source, false);
    let client = client_tls(&pki.source(&agent), &spiffe("backend"));
    // The embedder keeps a handle of its own; it shares the source's list.
    let embedder: RevokedSerials = server_source.revoked_serials().clone();

    assert!(handshake(&client, &server).await.established);

    embedder.replace([entry(&agent)]);
    assert_eq!(server_source.revoked_serials().len(), 1);
    let pair = handshake(&client, &server).await;
    assert!(!pair.established);
    let error = pair.server.unwrap_err();
    assert!(is_revoked(&error), "{error:?}");

    // Taking the entry off again admits the certificate at the next
    // handshake: the list is the embedder's to keep.
    embedder.replace([]);
    let pair = handshake(&client, &server).await;
    assert!(pair.established);
    assert_eq!(pair.server.unwrap().spiffe_id(), &spiffe("agent"));
}

#[tokio::test]
async fn an_empty_list_and_entries_for_other_certificates_change_nothing() {
    let pki = Pki::new();
    let agent = pki.issue(&spiffe("agent"), None);
    let server_source = pki.workload("backend", None);
    let server = server_tls(&server_source, false);
    let client = client_tls(&pki.source(&agent), &spiffe("backend"));
    assert!(server_source.revoked_serials().is_empty());

    let before = handshake(&client, &server).await;
    assert!(before.established);
    let seen = before.server.unwrap();

    server_source.revoked_serials().replace([]);
    let empty = handshake(&client, &server).await;
    assert!(empty.established);
    assert_eq!(
        empty.server.unwrap().certificate_thumbprint(),
        seen.certificate_thumbprint()
    );

    // The same serial number under another issuer, and another certificate
    // of the same issuer, are other certificates.
    let own = entry(&agent);
    server_source.revoked_serials().replace([
        RevokedSerial::new(tatarus_crypto::sha256(b"another issuer"), own.serial()),
        entry(&pki.issue(&spiffe("agent"), None)),
    ]);
    let others = handshake(&client, &server).await;
    assert!(others.established);
    assert_eq!(
        others.server.unwrap().certificate_thumbprint(),
        seen.certificate_thumbprint()
    );
}

#[tokio::test]
async fn a_request_on_an_open_connection_is_refused_once_the_clients_certificate_is_listed() {
    // A killed workload that keeps an HTTP/2 connection open must not keep
    // its authority on it: the list is consulted at every request, not only
    // at the handshake.
    let pki = Pki::new();
    let server_source = pki.workload("backend", None);
    let server = TestServer::describing(server_tls(&server_source, false)).await;
    let agent = pki.issue(&spiffe("agent"), None);
    let client = Client::new(pki.source(&agent));
    let backend = destination(server.addr, &spiffe("backend"));

    let first = client.send(&backend, get("/one"), PATIENCE).await.unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(server.calls(), 1);

    server_source.revoked_serials().replace([entry(&agent)]);
    let second = client.send(&backend, get("/two"), PATIENCE).await.unwrap();
    assert_eq!(second.status(), 401);
    assert_eq!(server.calls(), 1, "the handler must not see the request");

    // The connection is closed after the refusal, and a new one is refused
    // at its handshake.
    assert!(
        client
            .send(&backend, get("/three"), PATIENCE)
            .await
            .is_err()
    );
    assert_eq!(server.calls(), 1);
    server.stop().await;
}
