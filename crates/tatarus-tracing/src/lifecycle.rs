//! The request lifecycle span: a parent that covers all eight gates for one
//! call, plus optional GenAI context.
//!
//! [`RequestSpan`] is created at the start of a request and dropped when the
//! request ends. Every [`GateSpan`](crate::GateSpan) entered while a
//! `RequestSpan` is current becomes a child of it, giving a single tree per
//! call in the trace.
//!
//! The builder carries the values known at creation time — trace ID, route,
//! enforcement mode — and optional GenAI attributes that an adapter fills in
//! once gate 4 has parsed the request.

use tatarus_core::{EnforcementMode, RouteId, SpiffeId, TraceId, Txn};

use crate::attrs;
use crate::gate::Decision;

/// A `tracing` span that covers the full eight-gate lifecycle of one call.
///
/// Create it once per request. All [`GateSpan`](crate::GateSpan) instances
/// entered while this span is current are nested under it. When the request
/// ends, record the final decision with [`complete`] and drop the span.
///
/// [`complete`]: RequestSpan::complete
#[must_use = "a request span must be completed when the request ends"]
pub struct RequestSpan {
    _entered: tracing::span::EnteredSpan,
}

impl RequestSpan {
    /// Opens the lifecycle span with the values known at the start of a
    /// request. GenAI attributes can be added later with
    /// [`record_gen_ai`](RequestSpan::record_gen_ai).
    pub fn enter(args: &RequestArgs<'_>) -> Self {
        let span = tracing::info_span!(
            "tatarus.request",
            { attrs::TATARUS_TRACE_ID } = %args.trace_id,
            { attrs::TATARUS_ROUTE } = %args.route,
            { attrs::TATARUS_MODE } = mode_str(args.mode),
            { attrs::TATARUS_TXN } = tracing::field::Empty,
            { attrs::TATARUS_CALLER } = tracing::field::Empty,
            { attrs::TATARUS_DECISION } = tracing::field::Empty,
            { attrs::TATARUS_FORWARDED } = tracing::field::Empty,
            { attrs::GEN_AI_SYSTEM } = tracing::field::Empty,
            { attrs::GEN_AI_REQUEST_MODEL } = tracing::field::Empty,
            { attrs::GEN_AI_OPERATION_NAME } = tracing::field::Empty,
        );
        let entered = span.entered();
        Self { _entered: entered }
    }

    /// Records the calling workload's SPIFFE ID, once gate 1 has
    /// authenticated it.
    pub fn record_caller(&self, caller: &SpiffeId) {
        tracing::Span::current().record(attrs::TATARUS_CALLER, tracing::field::display(caller));
    }

    /// Records the delegation tree, once gate 2 has verified the token.
    pub fn record_txn(&self, txn: &Txn) {
        tracing::Span::current().record(attrs::TATARUS_TXN, tracing::field::display(txn));
    }

    /// Records the GenAI attributes that become known once the request body
    /// has been parsed (typically at gate 4).
    pub fn record_gen_ai(&self, gen_ai: &GenAiContext<'_>) {
        let span = tracing::Span::current();
        span.record(attrs::GEN_AI_SYSTEM, gen_ai.system);
        span.record(attrs::GEN_AI_REQUEST_MODEL, gen_ai.model);
        span.record(attrs::GEN_AI_OPERATION_NAME, gen_ai.operation);
    }

    /// Records the final decision and whether the call was forwarded.
    pub fn complete(self, decision: Decision, forwarded: bool) {
        let span = tracing::Span::current();
        span.record(attrs::TATARUS_DECISION, decision.as_str());
        span.record(attrs::TATARUS_FORWARDED, forwarded);
        // `self._entered` is dropped here, exiting the span.
    }
}

/// The values known at the start of a request, before any gate runs.
pub struct RequestArgs<'a> {
    /// The trace ID from the caller's distributed-trace header.
    pub trace_id: &'a TraceId,
    /// The route the call matched.
    pub route: &'a RouteId,
    /// The enforcement mode this request is handled in.
    pub mode: EnforcementMode,
}

/// GenAI attributes that become known once the request body is parsed.
pub struct GenAiContext<'a> {
    /// The model provider (e.g. `"openai"`, `"anthropic"`).
    pub system: &'a str,
    /// The model name (e.g. `"gpt-4o"`, `"claude-sonnet-4-20250514"`).
    pub model: &'a str,
    /// The semantic operation (e.g. `"chat"`, `"tool_call"`).
    pub operation: &'a str,
}

/// The `tracing` field value for an enforcement mode.
///
/// Delegates to [`EnforcementMode::as_str`] so the telemetry value and the
/// receipt value are always the same string.
const fn mode_str(mode: EnforcementMode) -> &'static str {
    mode.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace_id() -> TraceId {
        TraceId::parse("0af7651916cd43dd8448eb211c80319c").unwrap()
    }

    fn route_id() -> RouteId {
        RouteId::parse("default-route").unwrap()
    }

    #[test]
    fn request_span_enter_and_complete() {
        let args = RequestArgs {
            trace_id: &trace_id(),
            route: &route_id(),
            mode: EnforcementMode::Gateway,
        };
        let span = RequestSpan::enter(&args);
        span.complete(Decision::Allow, true);
    }

    #[test]
    fn request_span_records_gen_ai_context() {
        let args = RequestArgs {
            trace_id: &trace_id(),
            route: &route_id(),
            mode: EnforcementMode::BoundarySidecar,
        };
        let span = RequestSpan::enter(&args);
        span.record_gen_ai(&GenAiContext {
            system: "anthropic",
            model: "claude-sonnet-4-20250514",
            operation: "tool_call",
        });
        span.complete(Decision::Allow, true);
    }

    #[test]
    fn request_span_records_caller_and_txn() {
        let args = RequestArgs {
            trace_id: &trace_id(),
            route: &route_id(),
            mode: EnforcementMode::Middleware,
        };
        let span = RequestSpan::enter(&args);

        let caller = SpiffeId::parse("spiffe://example.org/agent/chat-bot").unwrap();
        span.record_caller(&caller);

        let txn = Txn::parse("del-99481a0c-3e12-4b77-88c1-0029a8f71c44").unwrap();
        span.record_txn(&txn);

        span.complete(Decision::Deny, false);
    }

    #[test]
    fn request_span_deny_without_forward() {
        let args = RequestArgs {
            trace_id: &trace_id(),
            route: &route_id(),
            mode: EnforcementMode::ToolHook,
        };
        let span = RequestSpan::enter(&args);
        span.complete(Decision::Deny, false);
    }

    #[test]
    fn mode_str_covers_all_variants() {
        for mode in [
            EnforcementMode::Gateway,
            EnforcementMode::BoundarySidecar,
            EnforcementMode::CooperativeSidecar,
            EnforcementMode::Middleware,
            EnforcementMode::ToolHook,
        ] {
            let s = mode_str(mode);
            assert!(!s.is_empty());
            assert_eq!(s, s.to_ascii_lowercase());
        }
    }
}
