//! Stock Envoy in front of the gateway: `examples/gateway/envoy.yaml`, with
//! its file paths, ports and SPIFFE IDs pointed at loopback, is run by the
//! pinned Envoy binary named in `TATARUS_ENVOY`. A caller sends `tools/call`
//! over mutual TLS; Envoy calls the gateway through `ext_authz` and
//! `ext_proc`; the backend records what reaches it.
//!
//! Gates 2 and 7 are the platform's own Token Service, in process, as the
//! binary runs it (`support::tokens`): the caller presents its root token
//! and the backend receives the child token the Token Service mints. The
//! caller is named by what Envoy forwards of its client certificate
//! (`SANITIZE_SET` with `chain: true`), verified by `ForwardedChainVerifier`
//! against the gateway's own identity source; the catalog, revocation copy,
//! Engine and WAL are the scripted ones of `support`. Envoy's egress
//! certificate is the gateway's X.509-SVID, as the example deployment
//! requires, so the backend checks that the credential is bound to the
//! certificate Envoy presented it.
//!
//! What this checks is the wire: Envoy's own messages, metadata forwarding,
//! mutations and immediate responses; and what Envoy 1.40 forwards of the
//! caller's certificate. `source.certificate` is the leaf alone and the
//! header carries the chain the caller presented, leaf first, so the
//! gateway reads the caller's chain; a header the caller sets itself does
//! not reach the gateway, because Envoy replaces it; and the header does not
//! reach the backend.
//!
//! ```text
//! TATARUS_ENVOY=/path/to/envoy-1.40.2 \
//!   cargo test -p tatarus-gateway --test envoy -- --ignored --nocapture
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::let_underscore_must_use,
    clippy::print_stderr
)]

mod support;

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::pki_types::CertificateDer;
use support::tokens::TokenWorld;
use support::*;
use tatarus_core::{Sha256Digest, SpiffeId, SystemClock, TrustDomain};
use tatarus_crypto::sha256;
use tatarus_devpki::IssuedIdentity;
use tatarus_gateway::adapters::caller::ForwardedChainVerifier;
use tatarus_gateway::{Admission, Backends, CallerVerifier, ForwardClientCert, GatewaySettings};
use tatarus_net::{
    ExpectedServer, IdentitySource, PeerIdentity, RevokedSerial, ServerTlsPolicy, WorkloadIdentity,
    client_config, server_config,
};
use tatarus_token_service::Confirmation;
use tokio::net::{TcpListener, TcpStream};

const EXAMPLE: &str = include_str!("../../../examples/gateway/envoy.yaml");

fn backend_id() -> SpiffeId {
    spiffe("ns/finance/sa/payments-mcp")
}

/// What one request that reached the backend carried.
#[derive(Debug, Clone)]
struct Seen {
    /// The thumbprint of the client certificate Envoy presented.
    client: Sha256Digest,
    authorization: Option<String>,
    forwarded_for: Option<String>,
    forwarded_client_cert: Option<String>,
    operation: Option<String>,
    body: Bytes,
}

const ANSWER: &[u8] =
    br#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"refund queued"}]}}"#;

/// The MCP backend: mutual TLS, HTTP/1.1, records each request.
async fn backend(pki: &Pki, seen: Arc<Mutex<Vec<Seen>>>) -> u16 {
    let tls = server_config(
        pki.source(&backend_id()),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([TrustDomain::parse(DOMAIN).unwrap()]),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok((stream, peer)) = tls.accept(tcp).await else {
                continue;
            };
            let client = *peer.certificate_thumbprint();
            let seen = seen.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let header = |name: &str| {
                            request
                                .headers()
                                .get(name)
                                .map(|v| v.to_str().unwrap().to_owned())
                        };
                        let authorization = header("authorization");
                        let forwarded_for = header("x-forwarded-for");
                        let forwarded_client_cert = header("x-forwarded-client-cert");
                        let operation = header("x-tatarus-operation-id");
                        let body = request.into_body().collect().await.unwrap().to_bytes();
                        seen.lock().unwrap().push(Seen {
                            client,
                            authorization,
                            forwarded_for,
                            forwarded_client_cert,
                            operation,
                            body,
                        });
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(ANSWER)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    port
}

/// Envoy, stopped when the test ends however it ends.
struct EnvoyProcess(std::process::Child);

impl Drop for EnvoyProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Writes Envoy's files: its own X.509-SVID, for its listener and its
/// connections to the gateway; `egress`, the certificate it presents to
/// backends; and the trust bundle.
fn envoy_files(pki: &Pki, dir: &Path, egress: &IssuedIdentity) {
    let issued = pki.issue(&envoy_id(), None);
    std::fs::write(dir.join("svid.pem"), issued.cert_chain_pem()).unwrap();
    std::fs::write(dir.join("svid-key.pem"), issued.private_key_pem()).unwrap();
    std::fs::write(dir.join("egress.pem"), egress.cert_chain_pem()).unwrap();
    std::fs::write(dir.join("egress-key.pem"), egress.private_key_pem()).unwrap();
    std::fs::write(dir.join("bundle.pem"), pki.ca.bundle_pem()).unwrap();
}

/// The gateway's caller verifier, keeping each chain it was asked about.
struct Recording {
    inner: ForwardedChainVerifier,
    chains: Mutex<Vec<Vec<CertificateDer<'static>>>>,
}

impl CallerVerifier for Recording {
    fn verify(&self, chain: &[CertificateDer<'_>]) -> Option<PeerIdentity> {
        self.chains
            .lock()
            .unwrap()
            .push(chain.iter().map(|c| c.clone().into_owned()).collect());
        self.inner.verify(chain)
    }
}

impl Recording {
    /// Takes the chains recorded so far, asserting each is the caller's:
    /// `leaf` first.
    fn take_callers(&self, leaf: &IssuedIdentity) -> Vec<usize> {
        let chains = std::mem::take(&mut *self.chains.lock().unwrap());
        for chain in &chains {
            assert_eq!(
                chain.first().map(AsRef::as_ref),
                Some(leaf.certificate_der()),
                "the caller's leaf first"
            );
        }
        chains.iter().map(Vec::len).collect()
    }
}

/// The example configuration, pointed at this test's files and ports.
fn envoy_config(dir: &Path, listen: u16, gateway: u16, backend: u16) -> String {
    let path = |name: &str| dir.join(name).display().to_string();
    let replaced = EXAMPLE
        .replace("/run/tatarus/envoy/svid.pem", &path("svid.pem"))
        .replace("/run/tatarus/envoy/svid-key.pem", &path("svid-key.pem"))
        .replace("/run/tatarus/envoy/egress.pem", &path("egress.pem"))
        .replace("/run/tatarus/envoy/egress-key.pem", &path("egress-key.pem"))
        .replace("/run/tatarus/envoy/bundle.pem", &path("bundle.pem"))
        .replace("address: 0.0.0.0", "address: 127.0.0.1")
        .replace("port_value: 10443", &format!("port_value: {listen}"))
        .replace("port_value: 9443", &format!("port_value: {gateway}"))
        .replace("port_value: 8443", &format!("port_value: {backend}"));
    assert!(replaced.contains(gateway_id().as_str()));
    assert!(replaced.contains(backend_id().as_str()));
    replaced
}

/// One HTTP/1.1 request through Envoy from the caller whose identity is
/// `caller`, with `x-forwarded-client-cert: xfcc` when given.
async fn call(
    caller: &Arc<IdentitySource>,
    port: u16,
    token: Option<&str>,
    path: &str,
    body: Vec<u8>,
    xfcc: Option<&str>,
) -> Result<(StatusCode, http::HeaderMap, Bytes), String> {
    let client = client_config(Arc::clone(caller), ExpectedServer::Exact(envoy_id()))
        .map_err(|e| e.to_string())?;
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let (stream, _) = client.connect(tcp).await.map_err(|e| e.to_string())?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(connection);
    let mut request = Request::post(path)
        .header("host", "payments.internal")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", PROTOCOL)
        .header("mcp-session-id", "sess-7f3a9c01b2d4e6f8")
        .header("x-forwarded-for", "203.0.113.7")
        .header("content-length", body.len().to_string());
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    if let Some(xfcc) = xfcc {
        request = request.header("x-forwarded-client-cert", xfcc);
    }
    let response = sender
        .send_request(request.body(Full::new(Bytes::from(body))).unwrap())
        .await
        .map_err(|e| e.to_string())?;
    let (parts, body) = response.into_parts();
    let body = body.collect().await.map_err(|e| e.to_string())?.to_bytes();
    Ok((parts.status, parts.headers, body))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the pinned Envoy binary in TATARUS_ENVOY"]
async fn stock_envoy_allows_and_denies_through_the_gateway() {
    let envoy_bin =
        std::env::var_os("TATARUS_ENVOY").expect("TATARUS_ENVOY names the Envoy binary");
    let dir = tempfile::tempdir().unwrap();

    // One authority for every party. The gateway's X.509-SVID names its pod
    // and is Envoy's egress certificate, as start-up requires.
    let pki = Arc::new(Pki::new());
    let caller = pki.issue(&caller_id(), Some(&caller_pod()));
    let caller_source = pki.source_of(&caller);
    let own = pki.issue(&gateway_id(), Some(&gateway_pod()));
    let source = pki.source_of(&own);
    let gateway = source
        .verify_forwarded_peer(&[CertificateDer::from(own.certificate_der().to_vec())])
        .unwrap();
    envoy_files(&pki, dir.path(), &own);

    // The Token Service behind gates 2 and 7, and the caller's root token,
    // bound to the caller's certificate and pod.
    let tokens = TokenWorld::new();
    let mut service = tokens.service();
    let published = service.published_working_certificates().to_vec();
    let root = tokens.root(
        &mut service,
        &caller_pod(),
        &sha256(caller.certificate_der()),
    );
    let adapter = Arc::new(tokens.adapter(service, gateway.clone()));
    let recording = Arc::new(Recording {
        inner: ForwardedChainVerifier::new(Arc::clone(&source)),
        chains: Mutex::default(),
    });
    let scripted = Arc::new(Scripted::default());
    let backends = Backends {
        callers: recording.clone(),
        catalog: scripted.clone(),
        tokens: adapter.clone(),
        revocation: scripted.clone(),
        engine: scripted.clone(),
        intents: scripted,
        exchange: adapter,
        admission: Arc::new(Admission::new(64)),
    };
    let gateway_settings = GatewaySettings {
        sender_cnf_thumbprint: *gateway.certificate_thumbprint(),
        forward_client_cert: ForwardClientCert::SanitizeSet,
        ..settings()
    };
    let harness = Harness::start_with_source(
        backends,
        gateway_settings,
        Arc::clone(&pki),
        Arc::clone(&source),
    )
    .await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let backend_port = backend(&pki, seen.clone()).await;

    let listen = free_port();
    let config = envoy_config(dir.path(), listen, harness.addr.port(), backend_port);
    std::fs::write(dir.path().join("envoy.yaml"), &config).unwrap();
    let envoy = EnvoyProcess(
        std::process::Command::new(envoy_bin)
            .arg("-c")
            .arg(dir.path().join("envoy.yaml"))
            .args([
                "--disable-hot-restart",
                "--concurrency",
                "2",
                "--log-level",
                "warn",
            ])
            // `TATARUS_ENVOY_LOG=ext_authz:debug,ext_proc:debug` to see the wire.
            .args(
                std::env::var("TATARUS_ENVOY_LOG")
                    .map(|levels| vec!["--component-log-level".to_owned(), levels])
                    .unwrap_or_default(),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );

    // Envoy is ready once a path with no governed route is refused: the
    // route names no `tatarus_route`, so `ext_authz` refuses it (403
    // route_forbidden) before anything is routed, and the local reply
    // passes the `ext_proc` response path unchanged. With no JSON-RPC id
    // known yet the refusal is the status and headers alone.
    let started = Instant::now();
    loop {
        match call(
            &caller_source,
            listen,
            None,
            "/not-governed",
            Vec::new(),
            None,
        )
        .await
        {
            Ok((status, headers, body)) => {
                assert_eq!(status, StatusCode::FORBIDDEN, "{body:?}");
                assert!(body.is_empty());
                assert!(headers.get("x-tatarus-trace-id").is_some());
                break;
            }
            Err(error) => {
                assert!(
                    started.elapsed() < Duration::from_secs(20),
                    "Envoy did not start: {error}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    assert!(seen.lock().unwrap().is_empty());
    let _ = recording.take_callers(&caller);

    // Allowed: the backend gets the exact body and only the credential the
    // Token Service minted, bound to the certificate Envoy presented it.
    let body = tools_call(250);
    let (status, _, answer) = call(
        &caller_source,
        listen,
        Some(&root.compact_jws),
        "/mcp",
        body.clone(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK, "{answer:?}");
    assert_eq!(answer.as_ref(), ANSWER);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let first = &seen[0];
        assert_eq!(first.body.as_ref(), body.as_slice(), "the bound bytes");
        let credential = first
            .authorization
            .as_deref()
            .and_then(|value| value.strip_prefix("Bearer "))
            .expect("a bearer credential");
        assert_ne!(
            credential, root.compact_jws,
            "only the exchanged credential"
        );
        let verified = tokens.verify(credential, &published);
        let claims = verified.claims();
        assert_eq!(claims.aud.as_str(), AUDIENCE);
        assert_eq!(claims.cnf, Confirmation::SvidThumbprint(first.client));
        assert_eq!(&first.client, gateway.certificate_thumbprint());
        assert_eq!(claims.txn, root.claims.txn);
        assert_eq!(claims.pod_uid, caller_pod());
        assert_ne!(first.forwarded_for.as_deref(), Some("203.0.113.7"));
        assert!(first.forwarded_client_cert.is_none());
        assert!(first.operation.is_some());
    }
    // Verified at `ext_authz` and again at `ext_proc`, each time a chain
    // whose leaf is the caller's.
    let lengths = recording.take_callers(&caller);
    assert_eq!(lengths.len(), 2);
    eprintln!(
        "allowed: 200, backend saw the bound body and the Token Service's child token \
         bound to Envoy's egress certificate; forwarded chain lengths {lengths:?}"
    );

    // A header the caller sets itself, naming another certificate of the
    // same workload: Envoy replaces it, so the gateway reads the caller's
    // own chain and the call is allowed. Had Envoy passed it on or appended
    // to it, the gateway would have refused it as not the leaf's.
    let other = pki.issue(&caller_id(), Some(&caller_pod()));
    let forged = xfcc_element(&other, other.cert_chain_pem());
    let (status, _, answer) = call(
        &caller_source,
        listen,
        Some(&root.compact_jws),
        "/mcp",
        tools_call(250),
        Some(&forged),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK, "{answer:?}");
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert!(seen.lock().unwrap()[1].forwarded_client_cert.is_none());
    assert_eq!(recording.take_callers(&caller).len(), 2);
    eprintln!("caller-set x-forwarded-client-cert: replaced by Envoy, allowed as the caller");

    // The caller presenting its authority's certificate after its leaf:
    // `source.certificate` is still the leaf alone (the gateway refuses
    // anything else), and the header carries both certificates, as
    // presented.
    let chained = IdentitySource::fixed(
        WorkloadIdentity::from_pem(
            format!("{}{}", caller.cert_chain_pem(), pki.ca.bundle_pem()).as_bytes(),
            caller.private_key_pem().as_bytes(),
            pki.ca.bundle_pem().as_bytes(),
        )
        .unwrap(),
        Arc::new(SystemClock),
    );
    let (status, _, answer) = call(
        &chained,
        listen,
        Some(&root.compact_jws),
        "/mcp",
        tools_call(250),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK, "{answer:?}");
    assert_eq!(seen.lock().unwrap().len(), 3);
    assert_eq!(recording.take_callers(&caller), [2, 2]);
    eprintln!("a presented chain of two: leaf in source.certificate, both in the header");

    // Denied by policy: 403 with the JSON-RPC refusal, nothing forwarded.
    let (status, _, answer) = call(
        &caller_source,
        listen,
        Some(&root.compact_jws),
        "/mcp",
        tools_call(5_000),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    let reply: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(reply["error"]["code"], -31_080, "{reply}");
    assert_eq!(seen.lock().unwrap().len(), 3);
    eprintln!("denied: 403, JSON-RPC -31080, nothing forwarded");

    // No token: 401 at ext_authz, nothing forwarded.
    let (status, headers, _) = call(&caller_source, listen, None, "/mcp", tools_call(250), None)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.get("www-authenticate").is_some());
    assert_eq!(seen.lock().unwrap().len(), 3);
    eprintln!("no token: 401 with a challenge, nothing forwarded");

    // The caller's certificate on the gateway's deny list: 401 at
    // ext_authz, nothing forwarded.
    source
        .revoked_serials()
        .replace([RevokedSerial::of_certificate(&CertificateDer::from(
            caller.certificate_der().to_vec(),
        ))
        .unwrap()]);
    let (status, _, _) = call(
        &caller_source,
        listen,
        Some(&root.compact_jws),
        "/mcp",
        tools_call(250),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(seen.lock().unwrap().len(), 3);
    source.revoked_serials().replace([]);
    eprintln!("caller certificate on the deny list: 401, nothing forwarded");

    // The gateway down: Envoy fails closed with 503.
    harness.stop().await;
    let (status, _, _) = call(
        &caller_source,
        listen,
        Some(&root.compact_jws),
        "/mcp",
        tools_call(250),
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(seen.lock().unwrap().len(), 3);
    eprintln!("gateway down: 503, nothing forwarded");

    drop(envoy);
}
