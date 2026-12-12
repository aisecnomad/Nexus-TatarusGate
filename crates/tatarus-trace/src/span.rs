//! A span: one timed piece of work on one request, with a closed set of
//! typed attributes.
//!
//! # What a span can say
//!
//! By default no trace carries raw personal data out of the boundary
//! (`OBS-003`). A span here cannot carry any: its name is one of a fixed
//! list, and each attribute is a value of a type whose constructor checked
//! it. There is no attribute that takes a string, so no header, argument,
//! prompt, token claim, baggage member or `tracestate` can be written into
//! one. The user is the opaque handle and nothing else (`OBS-120`).

use tatarus_core::{
    BackendName, Namespace, Outcome, Reason, RouteId, SpiffeId, Stage, ToolName, UnixMillis,
    UserHandle,
};

use crate::context::{Origin, SpanContext};

/// What a span is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanName {
    /// The request as the enforcement point handled it, from Gate 1 to the
    /// answer.
    GatewayRequest,
    /// The Engine's decision on the call.
    EngineDecision,
    /// The call to the backend.
    BackendCall,
}

impl SpanName {
    /// The name in the trace.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GatewayRequest => "tatarus.gateway.request",
            Self::EngineDecision => "tatarus.engine.decision",
            Self::BackendCall => "tatarus.backend.call",
        }
    }
}

/// The role of a span in its trace, as OpenTelemetry names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanKind {
    /// Work inside one process.
    Internal,
    /// The handling of a request that was received.
    Server,
    /// A request that was sent.
    Client,
}

/// How the work ended, as OpenTelemetry names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpanStatus {
    /// Nothing is said.
    #[default]
    Unset,
    /// It completed.
    Ok,
    /// It failed. A request that was refused by a decision is not a failure
    /// of the gateway: say that with [`Attributes::reason`].
    Error,
}

/// What a span says beyond its name and its times. Every member is optional
/// and none is free text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attributes {
    /// The stage that produced the result (`tatarus.stage`).
    pub stage: Option<Stage>,
    /// Why a request was refused or held (`tatarus.reason`).
    pub reason: Option<Reason>,
    /// How a dispatched call ended (`tatarus.outcome`).
    pub outcome: Option<Outcome>,
    /// The status of the answer (`http.response.status_code`).
    pub http_status: Option<http::StatusCode>,
    /// The calling workload (`tatarus.workload`).
    pub workload: Option<SpiffeId>,
    /// The user, as the opaque handle (`user.id`).
    pub user: Option<UserHandle>,
    /// The tenant (`tatarus.tenant`).
    pub tenant: Option<Namespace>,
    /// The route (`tatarus.route`).
    pub route: Option<RouteId>,
    /// The backend (`tatarus.backend`).
    pub backend: Option<BackendName>,
    /// The tool, once it was matched against the registry (`tatarus.tool`).
    pub tool: Option<ToolName>,
    /// Whether the trace was continued or started here
    /// (`tatarus.trace.origin`).
    pub trace_origin: Option<Origin>,
}

/// One finished span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub(crate) context: SpanContext,
    pub(crate) name: SpanName,
    pub(crate) kind: SpanKind,
    pub(crate) start: UnixMillis,
    pub(crate) end: UnixMillis,
    pub(crate) status: SpanStatus,
    pub(crate) attributes: Attributes,
}

impl Span {
    /// A span of `context` that ran from `start` to `end`. An `end` before
    /// `start` is read as `start`.
    #[must_use]
    pub fn new(
        context: SpanContext,
        name: SpanName,
        kind: SpanKind,
        start: UnixMillis,
        end: UnixMillis,
    ) -> Self {
        Self {
            context: context.without_state(),
            name,
            kind,
            start,
            end: end.max(start),
            status: SpanStatus::Unset,
            attributes: Attributes::default(),
        }
    }

    /// The span with this status.
    #[must_use]
    pub const fn with_status(mut self, status: SpanStatus) -> Self {
        self.status = status;
        self
    }

    /// The span with these attributes.
    #[must_use]
    pub fn with_attributes(mut self, attributes: Attributes) -> Self {
        self.attributes = attributes;
        self
    }

    /// The trace and span this is.
    #[must_use]
    pub const fn context(&self) -> &SpanContext {
        &self.context
    }
}
