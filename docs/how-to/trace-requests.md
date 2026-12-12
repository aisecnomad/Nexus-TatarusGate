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
| `tracestate` | Only beside an accepted `traceparent`: at most 512 bytes and 32 members, every key distinct, every member in the W3C grammar. Several header lines are one list. Empty and white-space-only members, which an empty header line also makes, are accepted and not sent on, as the W3C text requires; they count towards the 32. | Dropped whole; the trace still continues. |
| `baggage` | Only the keys you allow, matched exactly. Properties are dropped. Up to 8192 bytes, all header lines together, and 180 members, which is what the W3C grammar allows. | A list that is malformed, over a limit, or names an allowed key twice is dropped whole. The baggage grammar has no empty member, so an empty member or an empty header line drops the list too. |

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
queue is full, drops it and counts it. `sink.stats()` gives the counts of spans queued, dropped
(refused by a full queue, or after the task stopped), exported, rejected by the collector,
failed, and abandoned (queued and given up on when the task stopped). Every queued span ends in
one of the last four. Once the task and concurrent calls to `record` finish,
`queued` is their sum. Watch `dropped`,
`failed` and `abandoned`: spans are best effort and are not sent again.

The task stops when its shutdown signal completes or when every sink is dropped. From that
moment the batch in flight and what is still queued share one export deadline.
An attempt that times out counts as failed. Spans still waiting for an attempt at
the deadline count as abandoned. A task dropped early, for instance by a timeout around
`run`, counts what it held as abandoned; a batch that was in flight may still have reached the
collector. An HTTP 200 with an unreadable body contributes zero reported rejections, so
`exported` alone cannot establish durable receipt. Check the collector too.

A span has a fixed name and a closed set of typed attributes (stage, reason, outcome, status
code, workload, user handle, tenant, route, backend, tool, trace origin). None takes free text,
so no header, argument, prompt or token claim can be written into one as it is. The types check
shape and not origin: a tool name the registry did not match fits `ToolName` all the same. Set
attributes from what the gateway resolved, never from the request's own fields. The user is the
opaque handle (`user.id`), never an e-mail address or a name (`OBS-120`).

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

This receiver accepts any client with an SVID from the bundle, so any workload in the trust
domain can write spans, under any `service.name`, the gateway's included. A trace is not
evidence, and a span's `service.name` is not proof of who wrote it. To narrow who may write,
put a policy that admits only the exporting SPIFFE IDs in front of the receiver
([TR12](../kernel/known-limits.md#tatarus-trace)).

Who may read the collector's storage is the trace backend's concern, not the gateway's.

## Checking it against a real collector

The tests in `crates/tatarus-trace/tests/live_collector.rs` start a real collector with the
receiver above and a file exporter, export spans, and compare what the collector wrote with what
was sent, field by field. Select these ignored tests explicitly and point
`TATARUS_OTELCOL_BIN` at a collector with the OTLP receiver and file exporter. Both tests passed
locally with the Linux amd64 core distribution from the checksum-verified `v0.120.0` archive.
The [Linux FIPS candidate](release-2-capability-pack.md) pins that archive.
Its binary reports `otelcol version 0.120.1`.

```bash
TATARUS_OTELCOL_BIN=/path/to/otelcol cargo test -p tatarus-trace --test live_collector -- --ignored
```

Run them against the collector you deploy before you upgrade it.
