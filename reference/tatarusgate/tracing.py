"""W3C correlation and opt-in OpenTelemetry spans for the two HTTP listeners."""

import secrets
from contextlib import contextmanager

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.id_generator import IdGenerator
from opentelemetry.sdk.trace.sampling import ALWAYS_OFF, ALWAYS_ON
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

W3C = TraceContextTextMapPropagator()


class SecureIds(IdGenerator):
    def generate_trace_id(self):
        return 1 + secrets.randbelow((1 << 128) - 1)

    def generate_span_id(self):
        return 1 + secrets.randbelow((1 << 64) - 1)

    def is_trace_id_random(self):
        return True


def remote_parent(headers):
    values = headers.get_all("traceparent", []) if headers is not None else []
    # The reference and the Rust MCP kernel accept version 00. Pass only
    # this single fixed-width field to the standard W3C validator.
    if len(values) == 1 and len(values[0]) == 55 and values[0].startswith("00-"):
        return W3C.extract({"traceparent": values[0]}, context=Context())
    return Context()


def remote_trace_id(headers):
    parent = trace.get_current_span(remote_parent(headers)).get_span_context()
    return trace.format_trace_id(parent.trace_id) if parent.is_valid else None


def traceparent():
    carrier = {}
    W3C.inject(carrier)
    return carrier["traceparent"]


class Tracing:
    def __init__(self, service_name, exporter=None):
        self.ids = SecureIds()
        self.provider = TracerProvider(
            resource=Resource({"service.name": service_name}),
            sampler=ALWAYS_OFF if exporter is None else ALWAYS_ON,
            id_generator=self.ids, shutdown_on_exit=False,
        )
        if exporter is not None:
            self.provider.add_span_processor(BatchSpanProcessor(
                exporter, max_queue_size=256, max_export_batch_size=32, schedule_delay_millis=250,
            ))
        self.tracer = self.provider.get_tracer("tatarusgate.reference")

    @contextmanager
    def http_span(self, kind, headers=None, *, start_time=None):
        # A server without an authenticated parent starts at a fresh root,
        # even when its caller already has an active in-process span.
        context = remote_parent(headers) if kind == trace.SpanKind.SERVER else None
        if isinstance(self.tracer, trace.NoOpTracer):
            # OTEL_SDK_DISABLED disables recording. Receipts and outgoing
            # requests still need valid IDs and a distinct parent per hop.
            parent = trace.get_current_span(context).get_span_context()
            span = trace.NonRecordingSpan(trace.SpanContext(
                trace_id=parent.trace_id if parent.is_valid else self.ids.generate_trace_id(),
                span_id=self.ids.generate_span_id(), is_remote=False,
                trace_flags=trace.TraceFlags(0),
            ))
        else:
            span = self.tracer.start_span("POST", context=context, kind=kind, start_time=start_time,
                                          attributes={"http.request.method": "POST"})
        with trace.use_span(span, end_on_exit=True, record_exception=False, set_status_on_exception=False):
            try:
                yield span
            except Exception:
                # No diagnostic text or traceback crosses the export boundary.
                span.set_status(trace.StatusCode.ERROR)
                raise


def http_status(span, status):
    span.set_attribute("http.response.status_code", status)
    if status >= 500:
        span.set_status(trace.StatusCode.ERROR)
