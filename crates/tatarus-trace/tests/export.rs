//! The exporter against a stand-in for a collector behind mutual TLS: what a
//! span looks like on the wire (`RMP-014`, `OBS-003`, `OBS-120`), and that
//! nothing the collector does can block or fail a request (`LIFE-112`).

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
mod malformed;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::{FakeCollector, Script, World, collector_id, config, settled, spiffe};
use tatarus_core::{
    BackendName, Namespace, Outcome, Reason, RouteId, Stage, ToolName, UnixMillis, UserHandle,
};
use tatarus_devpki::DevCa;
use tatarus_net::ExpectedServer;
use tatarus_trace::{
    Attributes, BaggagePolicy, ExportStats, ExportTask, ExporterConfig, ExporterError, Hop, Origin,
    Span, SpanContext, SpanKind, SpanName, SpanSink, SpanStatus, exporter,
};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const START: UnixMillis = UnixMillis(1_765_000_000_000);
const END: UnixMillis = UnixMillis(1_765_000_000_042);
const USER: &str = "usr_3f9a1c2b7d4e5f60";

fn context() -> SpanContext {
    SpanContext::accept(&[], &[]).unwrap().0
}

fn span(context: SpanContext) -> Span {
    Span::new(
        context,
        SpanName::EngineDecision,
        SpanKind::Internal,
        START,
        END,
    )
}

/// An exporter whose task runs beside the test until [`Running::stop`].
struct Running {
    sink: SpanSink,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Running {
    fn start(world: &World, config: ExporterConfig) -> Self {
        let (sink, task) = exporter(config, world.client()).unwrap();
        Self::run(world, sink, task)
    }

    fn run(world: &World, sink: SpanSink, task: ExportTask) -> Self {
        let (stop, stopped) = oneshot::channel::<()>();
        let task = world.spawn(task.run(async move {
            drop(stopped.await);
        }));
        Self {
            sink,
            stop: Some(stop),
            task: Some(task),
        }
    }

    /// Asks the task to stop, waits for it, and says how long it took.
    fn stop(&mut self, world: &World) -> Duration {
        let began = Instant::now();
        if let Some(stop) = self.stop.take() {
            stop.send(()).ok();
        }
        if let Some(task) = self.task.take() {
            world.block_on(task).unwrap();
        }
        began.elapsed()
    }
}

/// A local address with nothing listening on it.
fn nobody(world: &World) -> SocketAddr {
    world.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    })
}

fn attribute<'a>(span: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    span["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|member| member["key"] == key)
        .map(|member| &member["value"])
}

#[test]
fn spans_reach_the_collector_as_otlp_json_in_their_trace_and_under_their_parent() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    let mut running = Running::start(&world, config(collector.address));

    let traceparent = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let (gateway, origin) = SpanContext::accept(&[traceparent], &[]).unwrap();
    let engine = gateway.child().unwrap();
    let backend = gateway.child().unwrap();
    running.sink.record(
        Span::new(
            gateway.clone(),
            SpanName::GatewayRequest,
            SpanKind::Server,
            START,
            END,
        )
        .with_status(SpanStatus::Error)
        .with_attributes(Attributes {
            stage: Some(Stage::Authorize),
            reason: Some(Reason::PolicyDenied),
            http_status: Some(http::StatusCode::FORBIDDEN),
            workload: Some(spiffe("refund-bot")),
            user: Some(UserHandle::parse(USER).unwrap()),
            tenant: Some(Namespace::parse("finance").unwrap()),
            route: Some(RouteId::parse("refunds").unwrap()),
            tool: Some(ToolName::parse("issue_refund").unwrap()),
            trace_origin: Some(origin),
            ..Attributes::default()
        }),
    );
    running
        .sink
        .record(span(engine.clone()).with_status(SpanStatus::Ok));
    running.sink.record(
        Span::new(
            backend.clone(),
            SpanName::BackendCall,
            SpanKind::Client,
            START,
            END,
        )
        .with_attributes(Attributes {
            outcome: Some(Outcome::Committed),
            backend: Some(BackendName::parse("billing").unwrap()),
            ..Attributes::default()
        }),
    );
    let stats = settled(&running.sink, |stats| stats.exported == 3);
    assert_eq!(
        stats,
        ExportStats {
            queued: 3,
            exported: 3,
            ..ExportStats::default()
        }
    );
    running.stop(&world);

    let exports = collector.exports();
    let first = exports.first().unwrap();
    assert_eq!(first.method, http::Method::POST);
    assert_eq!(first.path, "/v1/traces");
    assert_eq!(first.content_type.as_deref(), Some("application/json"));
    // The exporter proved the gateway's identity to the collector.
    assert_eq!(first.caller, spiffe("gateway"));

    let resource = &first.body["resourceSpans"][0];
    assert_eq!(
        resource["resource"]["attributes"],
        serde_json::json!([{"key": "service.name", "value": {"stringValue": "tatarus-gateway"}}])
    );
    assert_eq!(resource["scopeSpans"][0]["scope"]["name"], "tatarus-trace");

    let spans = collector.spans();
    assert_eq!(spans.len(), 3);
    let by_id = |id: String| {
        spans
            .iter()
            .find(|span| span["spanId"] == id.as_str())
            .unwrap()
            .clone()
    };
    let request = by_id(gateway.span_id().to_hex());
    assert_eq!(
        request,
        serde_json::json!({
            "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
            "spanId": gateway.span_id().to_hex(),
            "parentSpanId": "00f067aa0ba902b7",
            "name": "tatarus.gateway.request",
            "kind": 2,
            "startTimeUnixNano": "1765000000000000000",
            "endTimeUnixNano": "1765000000042000000",
            "attributes": [
                {"key": "tatarus.stage", "value": {"stringValue": "gate5"}},
                {"key": "tatarus.reason", "value": {"stringValue": "policy_denied"}},
                {"key": "http.response.status_code", "value": {"intValue": "403"}},
                {"key": "tatarus.workload", "value": {"stringValue": "spiffe://dev.example/ns/tatarus-system/sa/refund-bot"}},
                {"key": "user.id", "value": {"stringValue": USER}},
                {"key": "tatarus.tenant", "value": {"stringValue": "finance"}},
                {"key": "tatarus.route", "value": {"stringValue": "refunds"}},
                {"key": "tatarus.tool", "value": {"stringValue": "issue_refund"}},
                {"key": "tatarus.trace.origin", "value": {"stringValue": "continued"}},
            ],
            "status": {"code": 2},
        })
    );
    // The spans inside the gateway's are in its trace and under it.
    for (child, name, kind) in [
        (&engine, "tatarus.engine.decision", 1),
        (&backend, "tatarus.backend.call", 3),
    ] {
        let exported = by_id(child.span_id().to_hex());
        assert_eq!(exported["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(
            exported["parentSpanId"],
            gateway.span_id().to_hex().as_str()
        );
        assert_eq!(exported["name"], name);
        assert_eq!(exported["kind"], kind);
    }
    assert_eq!(
        by_id(engine.span_id().to_hex())["status"],
        serde_json::json!({"code": 1})
    );
    assert_eq!(
        by_id(engine.span_id().to_hex())["attributes"],
        serde_json::json!([])
    );
    let call = by_id(backend.span_id().to_hex());
    assert_eq!(call.get("status"), None);
    assert_eq!(
        attribute(&call, "tatarus.outcome"),
        Some(&serde_json::json!({"stringValue": "committed"}))
    );
    assert_eq!(
        attribute(&call, "tatarus.backend"),
        Some(&serde_json::json!({"stringValue": "billing"}))
    );
}

#[test]
fn nothing_the_caller_sent_beyond_the_trace_reaches_the_collector() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    let mut running = Running::start(&world, config(collector.address));

    // A continued trace, with a tracestate and baggage that are kept for the
    // next hop inside the boundary.
    let (continued, _) = SpanContext::accept(
        &[b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"],
        &[b"vendor=secret-tracestate-value"],
    )
    .unwrap();
    let baggage = BaggagePolicy::allow(["txn"])
        .unwrap()
        .accept(&[b"txn=secret-baggage-value,userId=alice@example.com"]);
    assert!(continued.outbound(Hop::Internal).tracestate.is_some());
    assert_eq!(baggage.get("txn"), Some("secret-baggage-value"));

    // A context that was refused: none of it may surface anywhere.
    let (started, origin) = SpanContext::accept(
        &[b"00-DEADBEEFDEADBEEFDEADBEEFDEADBEEF-cafecafecafecafe-01"],
        &[b"vendor=refused-tracestate-value"],
    )
    .unwrap();
    assert_eq!(origin, Origin::StartedInvalid);

    for context in [continued, started] {
        running
            .sink
            .record(span(context).with_attributes(Attributes {
                user: Some(UserHandle::parse(USER).unwrap()),
                trace_origin: Some(origin),
                ..Attributes::default()
            }));
    }
    settled(&running.sink, |stats| stats.exported == 2);
    running.stop(&world);

    let raw = String::from_utf8(
        collector
            .exports()
            .iter()
            .flat_map(|export| export.raw.clone())
            .collect(),
    )
    .unwrap();
    for absent in [
        "secret-tracestate-value",
        "secret-baggage-value",
        "alice",
        "userId",
        "refused-tracestate-value",
        "DEADBEEF",
        "deadbeef",
        "cafecafecafecafe",
        "tracestate",
        "baggage",
    ] {
        assert!(!raw.contains(absent), "{absent} reached the collector");
    }
    // The user is the opaque handle.
    for span in collector.spans() {
        assert_eq!(
            attribute(&span, "user.id"),
            Some(&serde_json::json!({"stringValue": USER}))
        );
    }
}

#[test]
fn no_part_of_a_refused_traceparent_reaches_the_collector() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    let mut running = Running::start(
        &world,
        ExporterConfig {
            batch_spans: 64,
            ..config(collector.address)
        },
    );
    // Each value that Gate 1 refuses, with a tracestate that would be kept
    // beside a good one.
    for value in malformed::NOT_A_TRACEPARENT {
        let (context, origin) =
            SpanContext::accept(&[value.as_bytes()], &[b"vendor=opaque-state"]).unwrap();
        assert_eq!(origin, Origin::StartedInvalid, "{value:?}");
        running
            .sink
            .record(span(context).with_attributes(Attributes {
                trace_origin: Some(origin),
                ..Attributes::default()
            }));
    }
    let count = u64::try_from(malformed::NOT_A_TRACEPARENT.len()).unwrap();
    settled(&running.sink, |stats| stats.exported == count);
    running.stop(&world);

    let raw = String::from_utf8(
        collector
            .exports()
            .iter()
            .flat_map(|export| export.raw.clone())
            .collect(),
    )
    .unwrap()
    .to_ascii_lowercase();
    for absent in [
        malformed::TRACE,
        &malformed::TRACE[..16],
        malformed::CALLER,
        "opaque-state",
        "tracestate",
    ] {
        assert!(!raw.contains(absent), "{absent} reached the collector");
    }
    // Every span is in a trace of the gateway's own, with no parent.
    let spans = collector.spans();
    assert_eq!(spans.len(), malformed::NOT_A_TRACEPARENT.len());
    for span in &spans {
        assert_eq!(span.get("parentSpanId"), None, "{span}");
        assert_eq!(
            attribute(span, "tatarus.trace.origin"),
            Some(&serde_json::json!({"stringValue": "started_invalid_inbound"}))
        );
    }
}

#[test]
fn a_full_queue_drops_and_counts_and_never_waits() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    let (sink, task) = exporter(
        ExporterConfig {
            queue_spans: 4,
            ..config(collector.address)
        },
        world.client(),
    )
    .unwrap();

    // Nothing takes spans off the queue yet.
    let context = context();
    let began = Instant::now();
    for _ in 0..10_000 {
        sink.record(span(context.clone()));
    }
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(
        sink.stats(),
        ExportStats {
            queued: 4,
            dropped: 9_996,
            ..ExportStats::default()
        }
    );

    // What was queued is sent once the task runs.
    let mut running = Running::run(&world, sink, task);
    settled(&running.sink, |stats| stats.exported == 4);
    running.stop(&world);
    assert_eq!(collector.spans().len(), 4);
}

#[test]
fn recording_does_not_wait_for_a_collector_that_does_not_answer() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    for _ in 0..4 {
        collector.next(Script::Silence(Duration::from_secs(3)));
    }
    let mut running = Running::start(
        &world,
        ExporterConfig {
            queue_spans: 8,
            batch_spans: 1,
            ..config(collector.address)
        },
    );
    running.sink.record(span(context()));
    // The first export is in flight and will not be answered in time.
    settled(&running.sink, |_| !collector.exports().is_empty());

    let began = Instant::now();
    for _ in 0..1_000 {
        running.sink.record(span(context()));
    }
    assert!(began.elapsed() < Duration::from_secs(1));
    let stats = running.sink.stats();
    assert_eq!(stats.queued.saturating_add(stats.dropped), 1_001);
    assert!(stats.dropped >= 1_001 - 9, "{stats:?}");
    running.stop(&world);
}

#[test]
fn a_collector_that_refuses_or_is_late_costs_only_those_batches() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    collector.next(Script::Answer(500, r#"{"code":13,"message":"internal"}"#));
    collector.next(Script::Answer(503, ""));
    collector.next(Script::Answer(429, ""));
    collector.next(Script::Answer(400, r#"{"code":3}"#));
    collector.next(Script::Answer(204, ""));
    // Longer than the export deadline of 500 ms.
    collector.next(Script::Silence(Duration::from_secs(2)));
    let mut running = Running::start(
        &world,
        ExporterConfig {
            batch_spans: 1,
            ..config(collector.address)
        },
    );
    for _ in 0..9 {
        running.sink.record(span(context()));
    }
    let stats = settled(&running.sink, |stats| {
        stats.failed.saturating_add(stats.exported) == 9
    });
    assert_eq!(
        stats,
        ExportStats {
            queued: 9,
            failed: 6,
            exported: 3,
            ..ExportStats::default()
        }
    );
    // Each batch was sent once: a refused batch is not sent again.
    assert_eq!(collector.exports().len(), 9);
    running.stop(&world);
}

#[test]
fn a_collector_that_is_not_there_costs_its_spans_and_nothing_else() {
    let world = World::new();
    let mut running = Running::start(
        &world,
        ExporterConfig {
            batch_spans: 2,
            ..config(nobody(&world))
        },
    );
    for _ in 0..5 {
        running.sink.record(span(context()));
    }
    let stats = settled(&running.sink, |stats| stats.failed == 5);
    assert_eq!(stats.exported, 0);
    assert_eq!(stats.dropped, 0);
    assert!(running.stop(&world) < Duration::from_secs(2));
}

#[test]
fn a_server_that_cannot_prove_the_collectors_identity_is_sent_nothing() {
    let world = World::new();

    // A workload of the same authority under another name.
    let other = FakeCollector::start_as(&world, &world.ca, &spiffe("not-the-collector"));
    // The right name from another authority.
    let elsewhere =
        DevCa::generate(&tatarus_core::TrustDomain::parse(common::DOMAIN).unwrap()).unwrap();
    let forged = FakeCollector::start_as(&world, &elsewhere, &collector_id());

    for server in [&other, &forged] {
        let mut running = Running::start(&world, config(server.address));
        running.sink.record(span(context()));
        let stats = settled(&running.sink, |stats| stats.failed == 1);
        assert_eq!(stats.exported, 0);
        running.stop(&world);
        assert!(server.exports().is_empty());
    }
}

#[test]
fn spans_are_sent_in_batches_by_size_and_by_interval() {
    let world = World::new();
    let collector = FakeCollector::start(&world);

    // By size: the interval is too long to matter here.
    let mut running = Running::start(
        &world,
        ExporterConfig {
            batch_spans: 3,
            batch_interval: Duration::from_secs(60),
            ..config(collector.address)
        },
    );
    for _ in 0..6 {
        running.sink.record(span(context()));
    }
    settled(&running.sink, |stats| stats.exported == 6);
    let sizes: Vec<usize> = collector
        .exports()
        .iter()
        .map(|export| export.spans().len())
        .collect();
    assert_eq!(sizes, [3, 3]);
    running.stop(&world);

    // By interval: a batch that does not fill is sent when its first span
    // has waited the interval.
    let collector = FakeCollector::start(&world);
    let mut running = Running::start(
        &world,
        ExporterConfig {
            batch_spans: 100,
            batch_interval: Duration::from_millis(200),
            ..config(collector.address)
        },
    );
    let began = Instant::now();
    running.sink.record(span(context()));
    running.sink.record(span(context()));
    settled(&running.sink, |stats| stats.exported == 2);
    let waited = began.elapsed();
    assert!(waited >= Duration::from_millis(190), "{waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    assert_eq!(collector.exports().len(), 1);
    running.stop(&world);
}

#[test]
fn shutdown_sends_what_is_queued_and_later_spans_are_counted_as_dropped() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    let (sink, task) = exporter(
        ExporterConfig {
            batch_spans: 4,
            batch_interval: Duration::from_secs(60),
            ..config(collector.address)
        },
        world.client(),
    )
    .unwrap();
    for _ in 0..10 {
        sink.record(span(context()));
    }
    // The task is told to stop before it has sent anything.
    let (stop, stopped) = oneshot::channel::<()>();
    stop.send(()).unwrap();
    world.block_on(task.run(async move {
        drop(stopped.await);
    }));
    assert_eq!(
        sink.stats(),
        ExportStats {
            queued: 10,
            exported: 10,
            ..ExportStats::default()
        }
    );
    assert_eq!(collector.spans().len(), 10);

    sink.record(span(context()));
    assert_eq!(sink.stats().dropped, 1);
}

#[test]
fn shutdown_gives_a_silent_collector_one_export_deadline_and_no_more() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    for _ in 0..10 {
        collector.next(Script::Silence(Duration::from_secs(5)));
    }
    let (sink, task) = exporter(
        ExporterConfig {
            batch_spans: 1,
            batch_interval: Duration::from_secs(60),
            ..config(collector.address)
        },
        world.client(),
    )
    .unwrap();
    for _ in 0..10 {
        sink.record(span(context()));
    }
    let (stop, stopped) = oneshot::channel::<()>();
    stop.send(()).unwrap();
    let began = Instant::now();
    world.block_on(task.run(async move {
        drop(stopped.await);
    }));
    let took = began.elapsed();
    // One deadline of 500 ms, and some room for a slow machine; never a
    // second deadline, and never the ten that sending each queued batch
    // would take.
    assert!(took < Duration::from_millis(900), "{took:?}");
    let stats = sink.stats();
    assert_eq!(stats.exported, 0);
    assert_eq!(stats.dropped, 0, "{stats:?}");
    assert_eq!(
        stats.failed.saturating_add(stats.abandoned),
        10,
        "{stats:?}"
    );
    assert!(stats.failed <= 2, "{stats:?}");
}

#[test]
fn shutdown_during_an_export_ends_one_deadline_after_the_signal() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    for _ in 0..3 {
        collector.next(Script::Silence(Duration::from_secs(5)));
    }
    let (sink, task) = exporter(
        ExporterConfig {
            batch_spans: 1,
            export_deadline: Duration::from_secs(1),
            ..config(collector.address)
        },
        world.client(),
    )
    .unwrap();
    for _ in 0..3 {
        sink.record(span(context()));
    }
    let mut running = Running::run(&world, sink, task);
    // The first batch is in flight when the task is told to stop.
    let waiting = Instant::now();
    while collector.exports().is_empty() {
        assert!(waiting.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(100));
    let took = running.stop(&world);
    // The batch in flight ends at its own deadline, which is earlier, and
    // the batches after it share one deadline from the signal: about a
    // second. Not that second and then a deadline of its own for the next
    // batch.
    assert!(took < Duration::from_millis(1_500), "{took:?}");
    let stats = running.sink.stats();
    assert_eq!(stats.queued, 3);
    assert_eq!(stats.exported, 0);
    assert_eq!(stats.failed.saturating_add(stats.abandoned), 3, "{stats:?}");
}

#[test]
fn a_task_that_is_dropped_counts_what_it_held_as_abandoned() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    collector.next(Script::Silence(Duration::from_secs(5)));
    let (sink, task) = exporter(
        ExporterConfig {
            batch_spans: 2,
            ..config(collector.address)
        },
        world.client(),
    )
    .unwrap();
    for _ in 0..5 {
        sink.record(span(context()));
    }
    // A timeout around the task cuts it off while its first batch is in
    // flight: two spans in flight and three queued.
    world.block_on(async {
        let cut = tokio::time::timeout(
            Duration::from_millis(300),
            task.run(std::future::pending::<()>()),
        )
        .await;
        assert!(cut.is_err());
    });
    assert_eq!(collector.exports().len(), 1);
    assert_eq!(
        sink.stats(),
        ExportStats {
            queued: 5,
            abandoned: 5,
            ..ExportStats::default()
        }
    );
    // A span recorded after is refused at once.
    sink.record(span(context()));
    assert_eq!(sink.stats().dropped, 1);

    // A task that never ran counts what was queued.
    let (sink, task) = exporter(config(collector.address), world.client()).unwrap();
    sink.record(span(context()));
    drop(task);
    assert_eq!(
        sink.stats(),
        ExportStats {
            queued: 1,
            abandoned: 1,
            ..ExportStats::default()
        }
    );
}

#[test]
fn the_task_ends_when_every_sink_is_gone() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    let (sink, task) = exporter(config(collector.address), world.client()).unwrap();
    let copy = sink.clone();
    copy.record(span(context()));
    drop(copy);
    let stats = sink.stats();
    assert_eq!(stats.queued, 1);
    drop(sink);
    // The shutdown signal never comes.
    world.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(10),
            task.run(std::future::pending::<()>()),
        )
        .await
        .unwrap();
    });
    assert_eq!(collector.spans().len(), 1);
}

#[test]
fn a_partial_success_is_counted_as_rejected() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    let answers = [
        (
            r#"{"partialSuccess":{"rejectedSpans":"2","errorMessage":"too old"}}"#,
            2,
        ),
        (r#"{"partialSuccess":{"rejectedSpans":1}}"#, 1),
        // More than the batch held: never more than the batch.
        (r#"{"partialSuccess":{"rejectedSpans":"99"}}"#, 4),
        // A 200 that says nothing about rejection accepted every span.
        (r"{}", 0),
        ("", 0),
        ("not json", 0),
        (r#"{"partialSuccess":{"rejectedSpans":"-1"}}"#, 0),
        (r#"{"partialSuccess":{"rejectedSpans":null}}"#, 0),
    ];
    for (body, _) in answers {
        collector.next(Script::Answer(200, body));
    }
    let mut running = Running::start(
        &world,
        ExporterConfig {
            batch_spans: 4,
            batch_interval: Duration::from_secs(60),
            ..config(collector.address)
        },
    );
    let mut rejected = 0;
    for (count, (_, expected)) in answers.iter().enumerate() {
        for _ in 0..4 {
            running.sink.record(span(context()));
        }
        rejected += expected;
        let sent = u64::try_from(count + 1).unwrap() * 4;
        let stats = settled(&running.sink, |stats| {
            stats.exported.saturating_add(stats.rejected) == sent
        });
        assert_eq!(stats.rejected, rejected, "{}", answers[count].0);
    }
    running.stop(&world);
}

#[test]
fn a_configuration_outside_its_limits_is_refused() {
    let world = World::new();
    let base = config(nobody(&world));
    let refused = [
        (
            ExporterConfig {
                queue_spans: 0,
                ..base.clone()
            },
            ExporterError::Queue,
        ),
        (
            ExporterConfig {
                queue_spans: 65_537,
                ..base.clone()
            },
            ExporterError::Queue,
        ),
        (
            ExporterConfig {
                batch_spans: 0,
                ..base.clone()
            },
            ExporterError::Batch,
        ),
        (
            ExporterConfig {
                batch_spans: 1025,
                ..base.clone()
            },
            ExporterError::Batch,
        ),
        (
            ExporterConfig {
                batch_interval: Duration::from_millis(9),
                ..base.clone()
            },
            ExporterError::Interval,
        ),
        (
            ExporterConfig {
                batch_interval: Duration::from_millis(60_001),
                ..base.clone()
            },
            ExporterError::Interval,
        ),
        (
            ExporterConfig {
                export_deadline: Duration::from_millis(99),
                ..base.clone()
            },
            ExporterError::Deadline,
        ),
        (
            ExporterConfig {
                export_deadline: Duration::from_millis(30_001),
                ..base.clone()
            },
            ExporterError::Deadline,
        ),
    ];
    for (config, error) in refused {
        assert_eq!(exporter(config, world.client()).err(), Some(error));
    }
    // A collector that is to prove one of no SPIFFE IDs could never be sent
    // a span.
    let mut nobody_at_all = base.clone();
    nobody_at_all.collector.expected = ExpectedServer::AnyOf(BTreeSet::new());
    assert_eq!(
        exporter(nobody_at_all, world.client()).err(),
        Some(ExporterError::Collector)
    );
    let mut one_of_one = base.clone();
    one_of_one.collector.expected = ExpectedServer::AnyOf(BTreeSet::from([collector_id()]));
    assert!(exporter(one_of_one, world.client()).is_ok());
    for config in [
        ExporterConfig {
            queue_spans: 65_536,
            batch_spans: 1024,
            batch_interval: Duration::from_secs(60),
            export_deadline: Duration::from_secs(30),
            ..base.clone()
        },
        ExporterConfig {
            queue_spans: 1,
            batch_spans: 1,
            batch_interval: Duration::from_millis(10),
            export_deadline: Duration::from_millis(100),
            ..base
        },
    ] {
        assert!(exporter(config, world.client()).is_ok());
    }
}

#[test]
fn vendor_state_stays_on_the_request_and_out_of_finished_spans() {
    let (context, _) = SpanContext::accept(
        &[b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"],
        &[b"vendor=propagation-only"],
    )
    .unwrap();
    let finished = span(context.clone());
    assert_eq!(
        context.outbound(Hop::Internal).tracestate.as_deref(),
        Some("vendor=propagation-only")
    );
    assert!(!format!("{finished:?}").contains("propagation-only"));
}

#[test]
fn shutdown_shares_one_deadline_across_queued_batches() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    // Each response fits a fresh deadline. Only the first fits the shared one.
    for _ in 0..2 {
        collector.next(Script::Silence(Duration::from_millis(650)));
    }
    let (sink, task) = exporter(
        ExporterConfig {
            batch_spans: 1,
            export_deadline: Duration::from_secs(1),
            ..config(collector.address)
        },
        world.client(),
    )
    .unwrap();
    for _ in 0..3 {
        sink.record(span(context()));
    }
    world.block_on(task.run(std::future::ready(())));
    assert_eq!(
        sink.stats(),
        ExportStats {
            queued: 3,
            exported: 1,
            failed: 1,
            dropped: 0,
            rejected: 0,
            abandoned: 1,
        }
    );
    assert_eq!(collector.exports().len(), 2);
}

#[test]
fn shutdown_closes_the_queue_before_finishing_a_partial_or_in_flight_batch() {
    for batch_spans in [4, 1] {
        let world = World::new();
        let collector = FakeCollector::start(&world);
        collector.next(Script::Silence(Duration::from_millis(100)));
        let (sink, task) = exporter(
            ExporterConfig {
                batch_spans,
                batch_interval: Duration::from_secs(60),
                ..config(collector.address)
            },
            world.client(),
        )
        .unwrap();
        let (stop, stopped) = oneshot::channel();
        sink.record(span(context()));
        world.block_on(async {
            let mut run = std::pin::pin!(task.run(async { stopped.await.unwrap() }));
            // Poll until waiting for a second span or the first response.
            tokio::select! {
                biased;
                () = &mut run => panic!("exporter stopped before shutdown"),
                () = std::future::ready(()) => {}
            }
            sink.record(span(context()));
            stop.send(()).unwrap();
            // Deliver shutdown while the first batch is still pending.
            let finished = tokio::select! {
                biased;
                () = &mut run => true,
                () = std::future::ready(()) => false,
            };
            sink.record(span(context()));
            if !finished {
                run.await;
            }
        });
        assert_eq!(
            sink.stats(),
            ExportStats {
                queued: 2,
                exported: 2,
                dropped: 1,
                ..ExportStats::default()
            }
        );
        assert_eq!(collector.spans().len(), 2);
    }
}

#[test]
fn dropping_the_last_sink_also_limits_the_backlog_to_one_deadline() {
    let world = World::new();
    let collector = FakeCollector::start(&world);
    collector.next(Script::Silence(Duration::from_secs(3)));
    let (sink, task) = exporter(
        ExporterConfig {
            batch_spans: 1,
            ..config(collector.address)
        },
        world.client(),
    )
    .unwrap();
    for _ in 0..4 {
        sink.record(span(context()));
    }
    drop(sink);
    let began = Instant::now();
    world.block_on(task.run(std::future::pending()));
    // One deadline of 500 ms from the moment the last sink went, and room
    // for a slow machine: not one deadline for each queued batch.
    let took = began.elapsed();
    assert!(took < Duration::from_millis(900), "{took:?}");
    assert_eq!(collector.exports().len(), 1);
}
