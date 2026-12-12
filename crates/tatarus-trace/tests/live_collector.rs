//! The exporter against a real OpenTelemetry Collector: what the collector
//! made of each span is read back from its own file exporter and compared
//! field by field with what was sent.
//!
//! Set `TATARUS_OTELCOL_BIN` to a collector with the OTLP receiver and file
//! exporter. The Linux amd64 core binary in archive v0.120.0 reports
//! version 0.120.1. Select the ignored tests with
//! `cargo test -p tatarus-trace --test live_collector -- --ignored`.

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Write as _;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{World, collector_id, config, settled, spiffe};
use tatarus_core::{Clock, Reason, Stage, SystemClock, UnixMillis, UserHandle};
use tatarus_trace::{
    Attributes, Origin, Span, SpanContext, SpanKind, SpanName, SpanStatus, exporter,
};

const USER: &str = "usr_3f9a1c2b7d4e5f60";

/// A collector process that is stopped when this is dropped.
struct Collector {
    child: Child,
    address: SocketAddr,
    output: PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn write(dir: &Path, name: &str, contents: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::File::create(&path)
        .unwrap()
        .write_all(contents.as_bytes())
        .unwrap();
    path
}

impl Collector {
    /// Starts the collector with an OTLP/HTTP receiver that proves the
    /// collector's SPIFFE ID and requires a client certificate of `world`,
    /// and a file exporter.
    fn start(world: &World, binary: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let issued = world
            .ca
            .issue_workload(
                &collector_id(),
                None,
                Duration::from_secs(3600),
                SystemClock.now(),
            )
            .unwrap();
        let cert = write(dir.path(), "collector.pem", issued.cert_chain_pem());
        let key = write(dir.path(), "collector.key", issued.private_key_pem());
        let bundle = write(dir.path(), "bundle.pem", world.ca.bundle_pem());
        let output = dir.path().join("spans.jsonl");
        let address = {
            let probe = TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap()
        };
        let config = write(
            dir.path(),
            "collector.yaml",
            &format!(
                r"receivers:
  otlp:
    protocols:
      http:
        endpoint: {address}
        tls:
          cert_file: {cert}
          key_file: {key}
          client_ca_file: {bundle}
exporters:
  file:
    path: {output}
    flush_interval: 50ms
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [file]
",
                cert = cert.display(),
                key = key.display(),
                bundle = bundle.display(),
                output = output.display(),
            ),
        );
        let child = Command::new(binary)
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let collector = Self {
            child,
            address,
            output,
            _dir: dir,
        };
        let give_up = Instant::now().checked_add(Duration::from_secs(30)).unwrap();
        while TcpStream::connect(address).is_err() {
            assert!(Instant::now() < give_up, "the collector did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        collector
    }

    /// The spans the collector wrote, once there are `count` of them.
    fn spans(&self, count: usize) -> Vec<serde_json::Value> {
        let give_up = Instant::now().checked_add(Duration::from_secs(20)).unwrap();
        loop {
            let text = std::fs::read_to_string(&self.output).unwrap_or_default();
            let spans: Vec<serde_json::Value> = text
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .flat_map(|request| {
                    let resource = &request["resourceSpans"][0];
                    assert_eq!(
                        resource["resource"]["attributes"][0],
                        serde_json::json!({"key": "service.name", "value": {"stringValue": "tatarus-gateway"}})
                    );
                    resource["scopeSpans"][0]["spans"]
                        .as_array()
                        .unwrap()
                        .clone()
                })
                .collect();
            if spans.len() >= count {
                return spans;
            }
            assert!(Instant::now() < give_up, "{} of {count} spans", spans.len());
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[test]
#[ignore = "needs an OpenTelemetry Collector binary in TATARUS_OTELCOL_BIN"]
fn a_real_collector_reads_every_field_as_it_was_meant() {
    let binary = std::env::var("TATARUS_OTELCOL_BIN").unwrap();
    let world = World::new();
    let collector = Collector::start(&world, &binary);

    let (sink, task) = exporter(config(collector.address), world.client()).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = world.spawn(task.run(async move {
        drop(stopped.await);
    }));

    let (gateway, origin) = SpanContext::accept(
        &[b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"],
        &[b"vendor=not-for-the-collector"],
    )
    .unwrap();
    assert_eq!(origin, Origin::Continued);
    let engine = gateway.child().unwrap();
    sink.record(
        Span::new(
            gateway.clone(),
            SpanName::GatewayRequest,
            SpanKind::Server,
            UnixMillis(1_765_000_000_000),
            UnixMillis(1_765_000_000_042),
        )
        .with_status(SpanStatus::Error)
        .with_attributes(Attributes {
            stage: Some(Stage::Authorize),
            reason: Some(Reason::PolicyDenied),
            http_status: Some(http::StatusCode::FORBIDDEN),
            workload: Some(spiffe("refund-bot")),
            user: Some(UserHandle::parse(USER).unwrap()),
            trace_origin: Some(origin),
            ..Attributes::default()
        }),
    );
    sink.record(
        Span::new(
            engine.clone(),
            SpanName::EngineDecision,
            SpanKind::Internal,
            UnixMillis(1_765_000_000_001),
            UnixMillis(1_765_000_000_002),
        )
        .with_status(SpanStatus::Ok),
    );
    let stats = settled(&sink, |stats| stats.exported + stats.failed == 2);
    assert_eq!(stats.exported, 2, "{stats:?}");

    let spans = collector.spans(2);
    assert_eq!(spans.len(), 2);
    let find = |id: String| {
        spans
            .iter()
            .find(|span| span["spanId"] == id.as_str())
            .unwrap()
            .clone()
    };
    let request = find(gateway.span_id().to_hex());
    eprintln!("as the collector wrote it: {request}");
    assert_eq!(request["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(request["parentSpanId"], "00f067aa0ba902b7");
    assert_eq!(request["name"], "tatarus.gateway.request");
    assert_eq!(request["kind"], 2);
    assert_eq!(request["startTimeUnixNano"], "1765000000000000000");
    assert_eq!(request["endTimeUnixNano"], "1765000000042000000");
    assert_eq!(request["status"]["code"], 2);
    assert_eq!(
        request["attributes"],
        serde_json::json!([
            {"key": "tatarus.stage", "value": {"stringValue": "gate5"}},
            {"key": "tatarus.reason", "value": {"stringValue": "policy_denied"}},
            {"key": "http.response.status_code", "value": {"intValue": "403"}},
            {"key": "tatarus.workload", "value": {"stringValue": "spiffe://dev.example/ns/tatarus-system/sa/refund-bot"}},
            {"key": "user.id", "value": {"stringValue": USER}},
            {"key": "tatarus.trace.origin", "value": {"stringValue": "continued"}},
        ])
    );
    // The caller's tracestate is not in the span.
    assert_eq!(request.get("traceState"), None);

    let decision = find(engine.span_id().to_hex());
    assert_eq!(decision["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(
        decision["parentSpanId"],
        gateway.span_id().to_hex().as_str()
    );
    assert_eq!(decision["name"], "tatarus.engine.decision");
    assert_eq!(decision["kind"], 1);
    assert_eq!(decision["status"]["code"], 1);

    let text = std::fs::read_to_string(&collector.output).unwrap();
    assert!(!text.contains("not-for-the-collector"));

    stop.send(()).unwrap();
    world.block_on(running).unwrap();
}

#[test]
#[ignore = "needs an OpenTelemetry Collector binary in TATARUS_OTELCOL_BIN"]
fn a_real_collector_that_stops_costs_spans_and_never_a_wait() {
    let binary = std::env::var("TATARUS_OTELCOL_BIN").unwrap();
    let world = World::new();
    let collector = Collector::start(&world, &binary);
    let address = collector.address;
    let (sink, task) = exporter(
        tatarus_trace::ExporterConfig {
            batch_spans: 1,
            ..config(address)
        },
        world.client(),
    )
    .unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = world.spawn(task.run(async move {
        drop(stopped.await);
    }));
    let context = || SpanContext::accept(&[], &[]).unwrap().0;
    let span = |context| {
        Span::new(
            context,
            SpanName::BackendCall,
            SpanKind::Client,
            UnixMillis(1_765_000_000_000),
            UnixMillis(1_765_000_000_001),
        )
    };
    sink.record(span(context()));
    settled(&sink, |stats| stats.exported == 1);

    drop(collector);
    let began = Instant::now();
    for _ in 0..3 {
        sink.record(span(context()));
    }
    assert!(began.elapsed() < Duration::from_millis(100));
    let stats = settled(&sink, |stats| stats.failed == 3);
    assert_eq!(stats.exported, 1);

    stop.send(()).unwrap();
    world.block_on(running).unwrap();
}
