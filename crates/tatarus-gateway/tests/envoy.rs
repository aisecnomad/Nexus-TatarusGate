//! Stock Envoy in front of the gateway: `examples/gateway/envoy.yaml`, with
//! its file paths, ports and SPIFFE IDs pointed at loopback, is run by the
//! pinned Envoy binary named in `TATARUS_ENVOY`. A caller sends `tools/call`
//! over mutual TLS; Envoy calls the gateway through `ext_authz` and
//! `ext_proc`; the backend records what reaches it.
//!
//! The gateway's ports are the scripted ones of `support` (the binary's
//! token exchange needs an API `tatarus-net` does not have yet; see
//! `docs/kernel/known-limits.md`). What this checks is the wire: Envoy's
//! own messages, metadata forwarding, mutations and immediate responses.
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
use support::*;
use tatarus_core::{SpiffeId, TrustDomain};
use tatarus_crypto::sha256;
use tatarus_net::{ExpectedServer, ServerTlsPolicy, client_config, server_config};
use tokio::net::{TcpListener, TcpStream};

const EXAMPLE: &str = include_str!("../../../examples/gateway/envoy.yaml");

fn backend_id() -> SpiffeId {
    spiffe("ns/finance/sa/payments-mcp")
}

/// What one request that reached the backend carried.
#[derive(Debug, Clone)]
struct Seen {
    authorization: Option<String>,
    forwarded_for: Option<String>,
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
            let Ok((stream, _peer)) = tls.accept(tcp).await else {
                continue;
            };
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
                        let operation = header("x-tatarus-operation-id");
                        let body = request.into_body().collect().await.unwrap().to_bytes();
                        seen.lock().unwrap().push(Seen {
                            authorization,
                            forwarded_for,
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

/// Writes Envoy's certificate files and returns its SHA-256 thumbprint.
fn envoy_files(pki: &Pki, dir: &Path) -> tatarus_core::Sha256Digest {
    let issued = pki
        .ca
        .issue_workload(
            &envoy_id(),
            None,
            Duration::from_secs(3_600),
            now().minus(Duration::from_secs(60)),
        )
        .unwrap();
    std::fs::write(dir.join("svid.pem"), issued.cert_chain_pem()).unwrap();
    std::fs::write(dir.join("svid-key.pem"), issued.private_key_pem()).unwrap();
    std::fs::write(dir.join("bundle.pem"), pki.ca.bundle_pem()).unwrap();
    sha256(issued.certificate_der())
}

/// The example configuration, pointed at this test's files and ports.
fn envoy_config(dir: &Path, listen: u16, gateway: u16, backend: u16) -> String {
    let path = |name: &str| dir.join(name).display().to_string();
    let replaced = EXAMPLE
        .replace("/run/tatarus/envoy/svid.pem", &path("svid.pem"))
        .replace("/run/tatarus/envoy/svid-key.pem", &path("svid-key.pem"))
        // One certificate stands for both of Envoy's identities here.
        .replace("/run/tatarus/envoy/egress.pem", &path("svid.pem"))
        .replace("/run/tatarus/envoy/egress-key.pem", &path("svid-key.pem"))
        .replace("/run/tatarus/envoy/bundle.pem", &path("bundle.pem"))
        .replace("address: 0.0.0.0", "address: 127.0.0.1")
        .replace("port_value: 10443", &format!("port_value: {listen}"))
        .replace("port_value: 9443", &format!("port_value: {gateway}"))
        .replace("port_value: 8443", &format!("port_value: {backend}"));
    assert!(replaced.contains(gateway_id().as_str()));
    assert!(replaced.contains(backend_id().as_str()));
    replaced
}

/// One HTTP/1.1 request from the caller through Envoy.
async fn call(
    pki: &Pki,
    port: u16,
    token: Option<&str>,
    path: &str,
    body: Vec<u8>,
) -> Result<(StatusCode, http::HeaderMap, Bytes), String> {
    let client = client_config(pki.source(&caller_id()), ExpectedServer::Exact(envoy_id()))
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
    let scripted = Arc::new(Scripted::default());
    let dir = tempfile::tempdir().unwrap();

    // The gateway's PKI is the one every party here uses.
    let mut gateway_settings = settings();
    let harness_pki = Arc::new(Pki::new());
    let egress = envoy_files(&harness_pki, dir.path());
    gateway_settings.sender_cnf_thumbprint = egress;
    let harness =
        Harness::start_with_pki(scripted_backends(&scripted), gateway_settings, harness_pki).await;
    let pki = harness.pki.clone();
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
        match call(&pki, listen, None, "/not-governed", Vec::new()).await {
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

    // Allowed: the backend gets the exact body and only the exchanged
    // credential.
    let body = tools_call(250);
    let (status, _, answer) = call(&pki, listen, Some(GOOD_TOKEN), "/mcp", body.clone())
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{answer:?}");
    assert_eq!(answer.as_ref(), ANSWER);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let first = &seen[0];
        assert_eq!(first.body.as_ref(), body.as_slice(), "the bound bytes");
        assert_eq!(
            first.authorization.as_deref(),
            Some(format!("Bearer {EXCHANGED}").as_str()),
            "only the exchanged credential"
        );
        assert_ne!(first.forwarded_for.as_deref(), Some("203.0.113.7"));
        assert!(first.operation.is_some());
    }
    eprintln!("allowed: 200, backend saw the bound body and the exchanged credential");

    // Denied by policy: 403 with the JSON-RPC refusal, nothing forwarded.
    let (status, _, answer) = call(&pki, listen, Some(GOOD_TOKEN), "/mcp", tools_call(5_000))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    let reply: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(reply["error"]["code"], -31_080, "{reply}");
    assert_eq!(seen.lock().unwrap().len(), 1);
    eprintln!("denied: 403, JSON-RPC -31080, nothing forwarded");

    // No token: 401 at ext_authz, nothing forwarded.
    let (status, headers, _) = call(&pki, listen, None, "/mcp", tools_call(250))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.get("www-authenticate").is_some());
    assert_eq!(seen.lock().unwrap().len(), 1);
    eprintln!("no token: 401 with a challenge, nothing forwarded");

    // The gateway down: Envoy fails closed with 503.
    harness.stop().await;
    let (status, _, _) = call(&pki, listen, Some(GOOD_TOKEN), "/mcp", tools_call(250))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(seen.lock().unwrap().len(), 1);
    eprintln!("gateway down: 503, nothing forwarded");

    drop(envoy);
}
