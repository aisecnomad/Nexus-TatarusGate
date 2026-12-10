//! What one governed call costs the gateway, measured on loopback.
//!
//! Two lines:
//!
//! - **decision**: from the moment Envoy's `ext_authz` `Check` is sent to the
//!   moment the `ext_proc` answer to the request body arrives, over one
//!   mutual-TLS HTTP/2 connection: gates 1 to 3 at `ext_authz`, then the
//!   request headers and the buffered body, gates 1 to 7, the dispatch
//!   intent and the exchange. The ports are the scripted, in-memory ones of
//!   `support`, so this is the gateway's own cost (framing, TLS, HTTP/2,
//!   protobuf, the handle, `tatarus-envoy` and `tatarus-pep`, and verifying
//!   the caller's forwarded certificate chain at both filters), not the
//!   Engine's, the Token Service's or the WAL's.
//! - **WAL intent append**: one signed dispatch intent through `WalClient`
//!   to a local replica that `fdatasync`s it before it acknowledges, as the
//!   binary does.
//!
//! ```text
//! cargo test --release -p tatarus-gateway --test latency -- --ignored --nocapture
//! ```
//!
//! `TATARUS_GATEWAY_ITERATIONS` sets the timed calls per line (default
//! 2000; the WAL line runs a quarter as many, each waits for the disk).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss,
    clippy::print_stderr
)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use support::wal::{NodePki, named, wal_log};
use support::*;
use tatarus_core::{Namespace, OperationId, Subject, TraceId, Txn};
use tatarus_crypto::sha256;
use tatarus_gateway::{IntentLog, IntentRecord, proto};
use tatarus_pep::{Caller, TokenFacts};

fn iterations() -> usize {
    std::env::var("TATARUS_GATEWAY_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000)
}

fn report(line: &str, mut samples: Vec<Duration>) {
    samples.sort_unstable();
    // The sample at `per_mille` of the sorted run, rounded down.
    let at = |per_mille: usize| {
        let i = (samples.len() - 1) * per_mille / 1_000;
        samples[i].as_secs_f64() * 1e6
    };
    let mean = samples.iter().map(Duration::as_secs_f64).sum::<f64>() / samples.len() as f64;
    eprintln!(
        "{line:<40} n={:>6} p50={:>9.1} µs p99={:>9.1} µs p99.9={:>9.1} µs mean={:>9.1} µs",
        samples.len(),
        at(500),
        at(990),
        at(999),
        mean * 1e6
    );
}

/// One call as Envoy makes it; returns the time to the body decision.
async fn one_call(
    envoy: &mut hyper::client::conn::http2::SendRequest<tatarus_gateway::grpc::GrpcBody>,
    body: &[u8],
) -> Duration {
    let started = Instant::now();
    let (status, response) = check(envoy, &check_request(Some(GOOD_TOKEN), ROUTE)).await;
    assert_eq!(status, Some(0));
    let handle = handle_of(&response.unwrap());
    let mut stream = ProcStream::open(envoy, None).await;
    stream
        .send(&request_headers(Some(&handle), body.len()))
        .await;
    stream.recv().await.unwrap();
    stream.send(&request_body(body, true)).await;
    let reply = stream.recv().await.unwrap();
    let elapsed = started.elapsed();
    assert!(request_body_reply(&reply).is_some(), "released: {reply:?}");
    // Gate 8, untimed: the stream ends as Envoy's would.
    stream.send(&response_headers("application/json")).await;
    stream.recv().await.unwrap();
    stream
        .send(&response_body(
            br#"{"jsonrpc":"2.0","id":7,"result":{"content":[]}}"#,
        ))
        .await;
    let reply = stream.recv().await.unwrap();
    assert!(matches!(
        reply.response,
        Some(proto::processing_response::Response::ResponseBody(_))
    ));
    elapsed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a timing run: cargo test --release ... -- --ignored --nocapture"]
async fn latency_of_a_full_decision_and_of_a_wal_intent_append() {
    let n = iterations();
    let scripted = Arc::new(Scripted::default());
    let harness = Harness::start(scripted_backends(&scripted), settings()).await;
    let mut envoy = harness.envoy().await;
    let body = tools_call(250);
    for _ in 0..n / 10 {
        one_call(&mut envoy, &body).await;
    }
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        samples.push(one_call(&mut envoy, &body).await);
    }
    harness.stop().await;
    report("ext_authz + ext_proc decision", samples);

    // The WAL line: the append runs on a blocking thread, as in a decision.
    let dir = tempfile::tempdir().unwrap();
    let log = wal_log(
        NodePki::new(&named("gateway")),
        dir.path(),
        Duration::from_secs(5),
    );
    let wal_n = (n / 4).max(50);
    let samples = tokio::task::spawn_blocking(move || {
        let route = route_facts();
        let tool = tatarus_gateway::ToolFacts {
            name: tatarus_core::ToolName::parse(TOOL).unwrap(),
            target: refund_target(),
            scope: tatarus_core::ScopeName::parse("payments:write").unwrap(),
            pin: sha256(b"issue_refund definition"),
        };
        assert_eq!(route.namespace, Namespace::parse("finance").unwrap());
        let caller = Caller::Workload {
            id: caller_id(),
            instance: None,
        };
        let token = TokenFacts::new(
            Txn::parse(TXN).unwrap(),
            Subject::parse("usr_7f3a9c01b2d4e6f8").unwrap(),
        );
        let trace = TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
        let digest = sha256(&tools_call(250));
        let mut samples = Vec::with_capacity(wal_n);
        for i in 0..wal_n + wal_n / 10 {
            let operation =
                OperationId::parse(&format!("op-00000000-0000-4000-8000-{i:012}")).unwrap();
            let started = Instant::now();
            log.record(&IntentRecord {
                operation: &operation,
                trace_id: &trace,
                route: &route,
                tool: &tool,
                caller: Some(&caller),
                token: Some(&token),
                body_digest: &digest,
            })
            .unwrap();
            if i >= wal_n / 10 {
                samples.push(started.elapsed());
            }
        }
        samples
    })
    .await
    .unwrap();
    report("WAL intent append (fdatasync)", samples);
}
