//! Tracing for the gateway (`RMP-014`, `PRIN-120`).
//!
//! A request is traced in OpenTelemetry form, and the identity of its trace
//! travels from hop to hop as W3C Trace Context. This crate is the pieces of
//! that which are the gateway's own, as a library:
//!
//! - [`context`]: Gate 1's validation of the trace headers of an inbound
//!   request (`LIFE-016`, `OBS-115`). A context that is well formed is
//!   continued. One that is not is not repaired and not kept: the request
//!   gets a trace of its own.
//! - [`baggage`]: baggage held to an allowlist (`OBS-116`) and never handed
//!   to a destination outside the boundary (`OBS-126`).
//! - [`span`]: a span whose name is one of a fixed list and whose attributes
//!   are a closed set of typed values, none of them free text (`OBS-003`,
//!   `OBS-120`). The types check shape and not origin: which values go in
//!   is the caller's choice.
//! - [`otlp`] and [`export`]: the OTLP/HTTP JSON encoding, and an exporter
//!   with a bounded queue that never blocks or fails a request
//!   (`LIFE-112`).
//!
//! # What a trace is not
//!
//! A trace ID is chosen by whoever started the trace, which can be the
//! caller. Spans are best effort: they are dropped when the queue is full
//! or the collector is down. Neither is evidence of a decision. The signed
//! receipt is, and it records the trace ID so that the two can be joined.
//!
//! # From a request to its spans
//!
//! ```no_run
//! # use tatarus_core::{Clock, SystemClock};
//! # use tatarus_trace::{Attributes, BaggagePolicy, Hop, Span, SpanContext, SpanKind, SpanName};
//! # fn run(sink: &tatarus_trace::SpanSink, traceparent: &[&[u8]], tracestate: &[&[u8]], baggage: &[&[u8]]) -> Result<(), Box<dyn std::error::Error>> {
//! let clock = SystemClock;
//! let start = clock.now();
//!
//! // Gate 1: decide the trace before anything uses it.
//! let (context, origin) = SpanContext::accept(traceparent, tracestate)?;
//! let kept = BaggagePolicy::allow(["txn"])?.accept(baggage);
//!
//! // The headers of the request that goes on to the backend.
//! let outbound = context.outbound(Hop::Internal);
//! let _traceparent = outbound.traceparent;
//! let _baggage = kept.outbound(Hop::Internal);
//!
//! // Gate 8: the span of the call.
//! sink.record(
//!     Span::new(context, SpanName::GatewayRequest, SpanKind::Server, start, clock.now())
//!         .with_attributes(Attributes { trace_origin: Some(origin), ..Attributes::default() }),
//! );
//! # Ok(()) }
//! ```

pub mod baggage;
pub mod context;
pub mod export;
pub mod otlp;
pub mod span;

pub use baggage::{
    Baggage, BaggagePolicy, InvalidBaggageKey, MAX_BAGGAGE_BYTES, MAX_BAGGAGE_KEY_BYTES,
    MAX_BAGGAGE_MEMBERS,
};
pub use context::{
    Hop, InvalidTraceParent, MAX_TRACESTATE_BYTES, MAX_TRACESTATE_MEMBERS, Origin, OutboundTrace,
    SpanContext, SpanId, TraceParent, TraceState, new_trace_id,
};
pub use export::{
    ExportStats, ExportTask, ExporterConfig, ExporterError, MAX_BATCH_SPANS, MAX_QUEUE_SPANS,
    SpanSink, exporter,
};
pub use otlp::{
    InvalidServiceName, MAX_ANSWER_BYTES, ServiceName, TRACES_PATH, export_request, rejected_spans,
};
pub use span::{Attributes, Span, SpanKind, SpanName, SpanStatus};
