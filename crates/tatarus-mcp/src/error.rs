//! Why a client's request was refused at gate 4, in words that carry nothing
//! from the request.
//!
//! Every variant has a fixed message. None holds text the client sent, so an
//! error can be logged and returned as it is. [`RequestError::reason`] says
//! which [`Reason`] a caller is told.

use tatarus_core::{Reason, Refusal, Stage, TraceId};

use crate::jsonrpc::RequestId;
use crate::reply::{HttpReply, refusal_reply};

/// A header that mirrors something in the body (or, for the approval ticket,
/// something the gateway reads from both).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MirroredHeader {
    /// `MCP-Protocol-Version`.
    ProtocolVersion,
    /// `Mcp-Method`.
    Method,
    /// `Mcp-Name`.
    Name,
    /// An `Mcp-Param-*` header named by a pinned `x-mcp-header` annotation.
    Param,
    /// `X-Tatarus-Approval-Ticket`.
    ApprovalTicket,
}

impl MirroredHeader {
    const fn label(self) -> &'static str {
        match self {
            Self::ProtocolVersion => "MCP-Protocol-Version",
            Self::Method => "Mcp-Method",
            Self::Name => "Mcp-Name",
            Self::Param => "an Mcp-Param header",
            Self::ApprovalTicket => "X-Tatarus-Approval-Ticket",
        }
    }
}

/// What is wrong with a mirrored header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderFault {
    /// A header that the body requires is missing.
    Missing,
    /// The header occurs more than once. Two components that pick different
    /// instances of a repeated header would read two different requests.
    Duplicate,
    /// The value has characters a header may not carry, or is a `=?base64?`
    /// value that is not canonical base64 of UTF-8 text.
    Invalid,
    /// The value, once decoded, is not what the body says.
    Differs,
    /// The header is present although the body has nothing for it to mirror.
    Unexpected,
    /// The value is longer than this crate reads.
    TooLong,
}

impl HeaderFault {
    const fn label(self) -> &'static str {
        match self {
            Self::Missing => "is missing",
            Self::Duplicate => "occurs more than once",
            Self::Invalid => "is not a valid value",
            Self::Differs => "does not match the body",
            Self::Unexpected => "is present without a body value to mirror",
            Self::TooLong => "is too long",
        }
    }
}

/// The reason a request was refused at gate 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    /// The body is over the request size limit.
    #[error("the request body is over the size limit")]
    TooLarge,
    /// The body is not strict JSON: invalid UTF-8, a byte order mark, a
    /// duplicate member name at any depth, an integer a double cannot hold,
    /// nesting or size beyond the limits, or trailing data.
    #[error("the request body is not strict JSON")]
    NotStrictJson,
    /// The body is a JSON array. One request object per HTTP request.
    #[error("the request is a batch")]
    Batch,
    /// The body is JSON but not an object.
    #[error("the request is not a JSON object")]
    NotAnObject,
    /// `jsonrpc` is missing or is not the string "2.0".
    #[error("the jsonrpc member is not \"2.0\"")]
    JsonRpcVersion,
    /// `id` is null, a number that is not an integer (`1.5`), outside the safe
    /// integer range, a string that is too long, or of another type. A number
    /// that denotes an integer is read as that integer, whatever its spelling.
    #[error("the id is not a string or an integer in the safe range")]
    BadId,
    /// A method that is a request has no `id`.
    #[error("the request has no id")]
    MissingId,
    /// A notification has an `id`.
    #[error("the notification has an id")]
    UnexpectedId,
    /// `method` is missing or is not a string.
    #[error("the method is missing or not a string")]
    BadMethod,
    /// `params` is not an object, a required member of it is missing or has
    /// the wrong type, or it has a member that this crate does not accept.
    #[error("the params are not acceptable")]
    BadParams,
    /// The message has a top-level member other than `jsonrpc`, `id`,
    /// `method` and `params`.
    #[error("the message has a member that is not allowed")]
    UnknownMember,
    /// The message is a JSON-RPC response sent by the client.
    #[error("the message is a response, not a request")]
    ClientResponse,
    /// A legacy request other than `initialize` has no session header. The
    /// gateway always mints a session identifier, so a client that lacks one
    /// has skipped the handshake.
    #[error("the request has no session")]
    MissingSession,
    /// The session header occurs more than once or is not a valid identifier.
    #[error("the session header is not valid")]
    BadSession,
    /// An `initialize` request names a session. The gateway mints the session
    /// in its reply to `initialize`, so a client that names one has none to
    /// name, and an identifier a client chose must not become the one the
    /// gateway keeps.
    #[error("the initialize request names a session")]
    SessionOnInitialize,
    /// The request carries an `Origin` header. The specification refuses such
    /// a request unless the route lists the origin, which closes DNS
    /// rebinding from a browser. A route has no list yet, so every origin is
    /// one that is not listed. A client that is not a browser does not send
    /// the header.
    #[error("the request carries an Origin header")]
    OriginNotListed,
    /// A legacy request other than `initialize` has no `MCP-Protocol-Version`
    /// header. The revision it is in cannot be told, and the specification's
    /// default for such a request (2025-03-26) is not supported.
    #[error("the request does not name its protocol revision")]
    MissingProtocolVersion,
    /// The method is not on the allowlist of the era the request is in.
    #[error("the method is not mediated")]
    UnsupportedMethod,
    /// A protocol revision named in a header or in per-request metadata is
    /// not one this crate supports.
    #[error("the protocol revision is not supported")]
    UnsupportedRevision,
    /// The request carries signs of both eras, such as a session header and
    /// per-request metadata.
    #[error("the request mixes the two protocol eras")]
    EraConflict,
    /// The request carries no sign of either era.
    #[error("the request does not belong to a supported protocol era")]
    EraUnknown,
    /// A modern request lacks the per-request `_meta` members that revision
    /// 2026-07-28 requires.
    #[error("the per-request metadata is missing")]
    MissingMeta,
    /// A `_meta` member has the wrong shape: a trace context that does not
    /// follow the W3C formats, a client description that is not a name and a
    /// version, an approval ticket that is not a ticket.
    #[error("the metadata is malformed")]
    BadMeta,
    /// The tool name is outside the alphabet of tool names, so no such tool
    /// can be registered.
    #[error("the tool name is not a valid tool name")]
    BadToolName,
    /// A mirrored header is missing, malformed or disagrees with the body.
    #[error("the header {} {}", .header.label(), .fault.label())]
    Header {
        /// Which header.
        header: MirroredHeader,
        /// What is wrong with it.
        fault: HeaderFault,
    },
}

impl RequestError {
    /// The reason a caller is told.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        match self {
            Self::TooLarge => Reason::TooLarge,
            Self::NotStrictJson
            | Self::Batch
            | Self::NotAnObject
            | Self::JsonRpcVersion
            | Self::BadId
            | Self::MissingId
            | Self::UnexpectedId
            | Self::BadMethod
            | Self::BadParams
            | Self::UnknownMember
            | Self::EraConflict
            | Self::EraUnknown
            | Self::MissingSession
            | Self::BadSession
            | Self::SessionOnInitialize
            | Self::MissingProtocolVersion
            | Self::MissingMeta
            | Self::BadMeta => Reason::MalformedRequest,
            Self::ClientResponse | Self::UnsupportedMethod | Self::UnsupportedRevision => {
                Reason::UnsupportedOperation
            }
            Self::BadToolName => Reason::ToolUnavailable,
            Self::OriginNotListed => Reason::RouteForbidden,
            Self::Header { fault, .. } => match fault {
                HeaderFault::TooLong => Reason::TooLarge,
                HeaderFault::Missing
                | HeaderFault::Duplicate
                | HeaderFault::Invalid
                | HeaderFault::Differs
                | HeaderFault::Unexpected => Reason::HeaderBodyMismatch,
            },
        }
    }

    /// The gate that refuses: every error here is a gate 4 error.
    #[must_use]
    pub const fn stage(&self) -> Stage {
        Stage::Validate
    }
}

/// A request that was refused, with the request id when one could be read.
///
/// The id is present only when the body parsed as strict JSON and its `id`
/// member was valid. Without one there is no JSON-RPC reply to build, only an
/// HTTP status.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{error}")]
pub struct Rejected {
    id: Option<RequestId>,
    error: RequestError,
}

impl Rejected {
    pub(crate) const fn new(error: RequestError, id: Option<RequestId>) -> Self {
        Self { id, error }
    }

    /// Why the request was refused.
    #[must_use]
    pub const fn error(&self) -> &RequestError {
        &self.error
    }

    /// The id of the refused request, when it could be read.
    #[must_use]
    pub const fn id(&self) -> Option<&RequestId> {
        self.id.as_ref()
    }

    /// The reason a caller is told.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        self.error.reason()
    }

    /// The refusal to hand to the caller, with the trace ID when there is one.
    #[must_use]
    pub fn refusal(&self, trace_id: Option<TraceId>) -> Refusal {
        let refusal = Refusal::new(self.error.reason(), self.error.stage());
        match trace_id {
            Some(trace_id) => refusal.with_trace(trace_id),
            None => refusal,
        }
    }

    /// The HTTP reply for this refusal.
    #[must_use]
    pub fn reply(&self, trace_id: Option<TraceId>) -> HttpReply {
        refusal_reply(self.id.as_ref(), &self.refusal(trace_id))
    }
}
