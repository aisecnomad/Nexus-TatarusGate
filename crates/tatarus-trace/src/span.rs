//! A span: one timed piece of work on one request, with a closed set of
//! typed attributes.
//!
//! # What a span can say
//!
//! By default no trace carries raw personal data out of the boundary
//! (`OBS-003`). A span here takes no free text: its name is one of a fixed
//! list, and each attribute is a value of a type whose constructor checked
//! it. There is no attribute that takes free text, so no header, argument,
//! prompt or token claim can be written into one as it is, and a span has
//! no place for baggage or a `tracestate` at all. The user is the opaque
//! handle and nothing else (`OBS-120`).
//!
//! The types check shape, not origin. A tool name, a SPIFFE ID or a label
//! is checked for its characters and its length, and a string a caller
//! chose that fits them, such as a tool name the registry did not match or
//! data written in those characters, is exported as it is. Set attributes
//! from what the gateway resolved (the registry's tool, the verified
//! workload), never from the request's own fields.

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
    /// The tool the registry matched (`tatarus.tool`). Nothing here checks
    /// that it was matched: set it from the registry entry, not from the
    /// name the request gave.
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
