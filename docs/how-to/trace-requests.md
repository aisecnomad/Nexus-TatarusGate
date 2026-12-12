# Trace requests

`tatarus-trace` is the gateway's own part of tracing (`RMP-014`, `PRIN-120`): Gate 1's check of
the trace headers a request arrives with, the headers the next hop gets, a span type that cannot
carry request content, and an exporter that sends spans to an OpenTelemetry Collector over mutual
TLS without ever making a request wait. It is a library. No binary calls it yet, so no request
through a deployed gateway is traced today ([known limits](../kernel/known-limits.md#tatarus-trace),
TR1).

## What it does with a request's headers

| Header | Accepted | Not accepted |
| --- | --- | --- |
| `traceparent` | Exactly one value, version `00`, lower-case hex, neither ID all zeros. The trace is continued and the gateway's span becomes the parent of the next hop. | Anything else, including two values or a later version. A new trace is started and none of the received bytes is kept, logged in a span or sent on. The span says `tatarus.trace.origin = started_invalid_inbound`. |
| `tracestate` | Only beside an accepted `traceparent`: at most 512 bytes and 32 members, every key distinct, every member in the W3C grammar. Several header lines are one list. | Dropped whole; the trace still continues. |
| `baggage` | Only the keys you allow, matched exactly. Properties are dropped. | A list that is malformed, over 8192 bytes or 180 members, has a member over 4096 bytes, or names an allowed key twice is dropped whole. |

The caller's sampled flag is not obeyed: every request is traced and the flag sent on is `01`.
Sample at the collector if you need to.

`tracestate` and baggage go only to a hop you mark `Hop::Internal`. For `Hop::External` (an
external model provider, a third-party API) only `traceparent` is sent (`OBS-126`). The library
does not know which destinations are external: the caller says so, from the route's class.

## Wiring it into a service

```rust
use tatarus_trace::{
    Attributes, BaggagePolicy, ExporterConfig, Hop, ServiceName, Span, SpanContext, SpanKind,
    SpanName, exporter,
};

// At start: the exporter, and the task that sends what it holds.
let config = ExporterConfig::new(collector, ServiceName::parse("tatarus-gateway")?);
let (sink, task) = exporter(config, client)?;
tokio::spawn(task.run(shutdown));
let baggage_policy = BaggagePolicy::allow(["txn"])?;

// Gate 1: decide the trace before anything uses it.
let (context, origin) = SpanContext::accept(&traceparent_lines, &tracestate_lines)?;
let baggage = baggage_policy.accept(&baggage_lines);

// Toward the backend: replace whatever trace headers the request carried.
let outbound = context.outbound(Hop::Internal);
// set `traceparent` to outbound.traceparent, `tracestate` to outbound.tracestate if Some,
// and `baggage` to baggage.outbound(Hop::Internal) if Some; remove them otherwise.

// Gate 8: one span for the request, and one for each piece of work inside it.
sink.record(
    Span::new(context, SpanName::GatewayRequest, SpanKind::Server, start, clock.now())
        .with_attributes(Attributes { trace_origin: Some(origin), ..Attributes::default() }),
);
```

`collector` is a `tatarus_net::Destination`: the collector's address and the SPIFFE ID it must
prove. `client` is a `tatarus_net::Client` with the workload's identity. A collector that cannot
prove that SPIFFE ID is sent nothing.

`record` never waits. It puts the span in a bounded queue (2048 spans by default) or, when the
queue is full, drops it and counts it. `sink.stats()` gives the counts of spans queued, dropped,
exported, rejected by the collector and failed. Watch `dropped` and `failed`: spans are best
effort and are not sent again. On shutdown, queued batches share one
export deadline. An HTTP 200 with an unreadable body contributes zero
reported rejections, so `exported` alone cannot establish durable receipt.
Check the collector too.

A span has a fixed name and a closed set of typed attributes (stage, reason, outcome, status
code, workload, user handle, tenant, route, backend, tool, trace origin). None takes free text,
so no header, argument, prompt or token claim can be written into one. The user is the opaque
handle (`user.id`), never an e-mail address or a name (`OBS-120`).

## The collector

The exporter speaks OTLP/HTTP with JSON bodies to `POST /v1/traces`. A receiver for it, with
mutual TLS against the workload trust bundle:

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
        tls:
          cert_file: /run/spire/collector.pem      # an SVID for the collector's SPIFFE ID
          key_file: /run/spire/collector.key
          client_ca_file: /run/spire/bundle.pem    # the trust bundle: clients must present an SVID
```

Who may read the collector's storage is the trace backend's concern, not the gateway's.

## Checking it against a real collector

The tests in `crates/tatarus-trace/tests/live_collector.rs` start a real collector with the
receiver above and a file exporter, export spans, and compare what the collector wrote with what
was sent, field by field. Select these ignored tests explicitly and point
`TATARUS_OTELCOL_BIN` at a collector with the OTLP receiver and file exporter. Both tests passed
locally with the Linux amd64 core distribution from the checksum-verified `v0.120.0` archive.
The binary in that archive reports `otelcol version 0.120.1`.

```bash
TATARUS_OTELCOL_BIN=/path/to/otelcol cargo test -p tatarus-trace --test live_collector -- --ignored
```

Run them against the collector you deploy before you upgrade it.
