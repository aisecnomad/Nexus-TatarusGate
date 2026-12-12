//! The browser-facing origin: TLS, the page, the headers, the same-origin
//! rule and the limits.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{RP_ID, T0, TICKET_ID, TestWorld, Transport, group_hold_wire, loopback};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tatarus_approval::RelyingParty;
use tatarus_approval_verifier::{
    DeskLimits, LocalDesk, OriginApp, OriginLimits, OriginTls, serve_origin,
};
use tatarus_crypto::Secret;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const RULE: &str = "finance::transfer_approval";

struct Origin {
    port: u16,
    client: rustls::ClientConfig,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<tatarus_approval_verifier::OriginReport>,
}

async fn serve(
    world: &TestWorld,
    transport: &Transport,
    limits: OriginLimits,
) -> (Origin, Arc<LocalDesk>) {
    let desk = Arc::new(LocalDesk::new(
        world.registry_with(|_| {}),
        RelyingParty::new(common::ORIGIN, RP_ID).unwrap(),
        Secret::new(&[7; 32]),
        transport.clock.clone(),
        DeskLimits::default(),
    ));
    let (chain, key) = transport.server_pem(RP_ID);
    let tls = OriginTls::from_pem(chain.as_bytes(), key.as_bytes()).unwrap();
    let app = Arc::new(OriginApp::new(desk.clone(), common::ORIGIN, &limits).unwrap());
    let (listener, port) = loopback().await;
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(serve_origin(listener, tls, limits, app, async {
        stopped.await.ok();
    }));
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(transport.ca.bundle_pem().as_bytes()) {
        roots.add(certificate.unwrap()).unwrap();
    }
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        Origin {
            port,
            client,
            stop,
            task,
        },
        desk,
    )
}

struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// One HTTP/1.1 request over TLS, as a browser would send it, read to the
/// end of the connection.
async fn request(
    origin: &Origin,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> Answer {
    let tcp = TcpStream::connect(("127.0.0.1", origin.port))
        .await
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(origin.client.clone()));
    let mut stream = connector
        .connect(ServerName::try_from(RP_ID).unwrap(), tcp)
        .await
        .unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {RP_ID}\r\nConnection: close\r\n");
    for (name, value) in extra_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .unwrap()
        .ok();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|line| line.split_once(": "))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    Answer {
        status,
        headers,
        body: body.to_owned(),
    }
}

fn intake(world: &TestWorld, desk: &LocalDesk) -> tatarus_approval_verifier::IntakeReceipt {
    desk.intake(world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    ))
    .unwrap()
    .0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_page_is_served_with_a_strict_policy_and_without_the_entry_code() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let (origin, desk) = serve(&world, &transport, OriginLimits::default()).await;
    let receipt = intake(&world, &desk);

    let page = request(&origin, "GET", &format!("/t/{TICKET_ID}"), &[], "").await;
    assert_eq!(page.status, 200);
    assert!(
        page.header("content-type")
            .unwrap()
            .starts_with("text/html")
    );
    let csp = page.header("content-security-policy").unwrap();
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("script-src 'sha256-"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(page.header("x-frame-options"), Some("DENY"));
    assert_eq!(page.header("cache-control"), Some("no-store"));
    assert_eq!(page.header("referrer-policy"), Some("no-referrer"));
    assert!(page.header("strict-transport-security").is_some());
    assert!(page.body.contains("transfer_funds"));
    assert!(page.body.contains(&format!("data-rp-id=\"{RP_ID}\"")));
    assert!(page.body.contains("id=\"entry-code\""));
    assert!(
        !page.body.contains(&receipt.notice.code),
        "the keyed code is never on the page"
    );

    let missing = request(
        &origin,
        "GET",
        "/t/apr-43434343-4343-4343-8343-434343434343",
        &[],
        "",
    )
    .await;
    assert_eq!(missing.status, 404);
    assert!(missing.body.contains("No such approval request"));
    let garbage = request(&origin, "GET", "/t/../../etc/passwd", &[], "").await;
    assert_eq!(garbage.status, 404);
    let elsewhere = request(&origin, "GET", "/", &[], "").await;
    assert_eq!(elsewhere.status, 404);
    let method = request(&origin, "DELETE", &format!("/t/{TICKET_ID}"), &[], "").await;
    assert_eq!(method.status, 405);

    origin.stop.send(()).ok();
    origin.task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_changing_requests_need_the_pages_own_origin() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let (origin, desk) = serve(&world, &transport, OriginLimits::default()).await;
    intake(&world, &desk);
    let path = format!("/t/{TICKET_ID}/challenge");
    let body = format!(r#"{{"rule":"{RULE}"}}"#);

    let no_origin = request(&origin, "POST", &path, &[], &body).await;
    assert_eq!(no_origin.status, 403);
    assert!(no_origin.body.contains("cross_origin"));
    let broker = request(
        &origin,
        "POST",
        &path,
        &[("Origin", "https://broker.eval.example")],
        &body,
    )
    .await;
    assert_eq!(broker.status, 403);
    let cross_site = request(
        &origin,
        "POST",
        &path,
        &[("Sec-Fetch-Site", "cross-site")],
        &body,
    )
    .await;
    assert_eq!(cross_site.status, 403);

    let own = request(&origin, "POST", &path, &[("Origin", common::ORIGIN)], &body).await;
    assert_eq!(own.status, 201, "{}", own.body);
    let challenge: tatarus_approval_verifier::IssuedChallenge =
        serde_json::from_str(&own.body).unwrap();
    assert_eq!(challenge.rp_id, RP_ID);
    assert_eq!(challenge.rule, RULE);
    for headers in [
        vec![("Sec-Fetch-Site", "same-origin")],
        vec![
            ("Origin", common::ORIGIN),
            ("Origin", "https://broker.eval.example"),
        ],
        vec![("Origin", common::ORIGIN), ("Origin", common::ORIGIN)],
        vec![("Origin", common::ORIGIN), ("Sec-Fetch-Site", "cross-site")],
    ] {
        let refused = request(&origin, "POST", &path, &headers, &body).await;
        assert_eq!(refused.status, 403);
        let refused = request(
            &origin,
            "POST",
            &format!("/t/{TICKET_ID}/assertions"),
            &headers,
            "{}",
        )
        .await;
        assert_eq!(refused.status, 403);
    }
    let same_origin = request(
        &origin,
        "POST",
        &path,
        &[
            ("Origin", common::ORIGIN),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        &body,
    )
    .await;
    assert_eq!(same_origin.status, 201);

    // A bad rule, a bad body and an oversized body are refused as such.
    let bad_rule = request(
        &origin,
        "POST",
        &path,
        &[("Origin", common::ORIGIN)],
        r#"{"rule":"no spaces allowed"}"#,
    )
    .await;
    assert_eq!(bad_rule.status, 400);
    let bad_json = request(&origin, "POST", &path, &[("Origin", common::ORIGIN)], "{").await;
    assert_eq!(bad_json.status, 400);
    let huge = request(
        &origin,
        "POST",
        &path,
        &[("Origin", common::ORIGIN)],
        &format!(r#"{{"rule":"{}"}}"#, "a".repeat(20_000)),
    )
    .await;
    assert_eq!(huge.status, 413);
    let garbage_assertion = request(
        &origin,
        "POST",
        &format!("/t/{TICKET_ID}/assertions"),
        &[("Origin", common::ORIGIN)],
        r#"{"rule":"x","decision":"approve","challenge_id":"!!","credential_id":"a","authenticator_data":"a","client_data_json":"a","signature":"a"}"#,
    )
    .await;
    assert_eq!(garbage_assertion.status, 400);

    origin.stop.send(()).ok();
    origin.task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_address_cannot_hold_more_than_its_share_of_connections() {
    let world = TestWorld::new();
    let transport = Transport::new();
    let limits = OriginLimits {
        max_connections_per_address: 2,
        ..OriginLimits::default()
    };
    let (origin, _desk) = serve(&world, &transport, limits).await;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(origin.client.clone()));
    let mut held = Vec::new();
    for _ in 0..2 {
        let tcp = TcpStream::connect(("127.0.0.1", origin.port))
            .await
            .unwrap();
        let stream = connector
            .connect(ServerName::try_from(RP_ID).unwrap(), tcp)
            .await
            .unwrap();
        held.push(stream);
    }
    // The third is accepted by the kernel and closed by the listener before
    // any handshake: the TLS connect fails.
    let tcp = TcpStream::connect(("127.0.0.1", origin.port))
        .await
        .unwrap();
    let third = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect(ServerName::try_from(RP_ID).unwrap(), tcp),
    )
    .await
    .unwrap();
    assert!(third.is_err());
    drop(held);
    // Once the slots are back, a new connection is served.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let answer = request(&origin, "GET", "/", &[], "").await;
    assert_eq!(answer.status, 404);
    origin.stop.send(()).ok();
    let report = origin.task.await.unwrap();
    assert_eq!(report.connections_refused, 1);
    assert_eq!(report.connections_accepted, 3);
}

#[tokio::test]
async fn the_origin_certificate_files_are_checked() {
    let transport = Transport::new();
    let (chain, key) = transport.server_pem(RP_ID);
    assert!(OriginTls::from_pem(chain.as_bytes(), key.as_bytes()).is_ok());
    assert!(OriginTls::from_pem(b"not pem", key.as_bytes()).is_err());
    assert!(OriginTls::from_pem(chain.as_bytes(), b"not pem").is_err());
    assert!(OriginTls::from_pem(b"", key.as_bytes()).is_err());
    let _ = T0;
}
