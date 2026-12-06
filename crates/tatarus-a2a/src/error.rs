//! Why an A2A request was refused, in words that carry nothing from the
//! request.
//!
//! Every variant has a fixed message. The two that name a member
//! ([`RequestError::MissingMember`] and [`RequestError::BadMember`]) name it
//! from a list written in this crate, never from what the client sent. So an
//! error can be logged and returned as it is, and an attacker cannot put text
//! of their choosing into a log line or a refusal through it.
//! [`RequestError::reason`] says which [`Reason`] a caller is told.

use tatarus_core::{Reason, Refusal, Stage, TraceId};
use tatarus_mcp::{HttpReply, RequestId, refusal_reply};

/// The reason an A2A request was refused at gate 4.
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
    /// `id` is null, a fraction, outside the safe integer range, too long, or
    /// of another type.
    #[error("the id is not a string or an integer in the safe range")]
    BadId,
    /// The request has no `id`. An A2A operation always gets an answer, so a
    /// notification is not one.
    #[error("the request has no id")]
    MissingId,
    /// `method` is missing or is not a string.
    #[error("the method is missing or not a string")]
    BadMethod,
    /// The method is none of the operations this gateway mediates, in
    /// either spelling.
    #[error("the method is not mediated")]
    UnknownMethod,
    /// The message has a top-level member other than `jsonrpc`, `id`,
    /// `method` and `params`.
    #[error("the message has a member that is not allowed")]
    UnknownMember,
    /// The message is a JSON-RPC response sent by the client.
    #[error("the message is a response, not a request")]
    ClientResponse,
    /// `params` is missing or is not an object, where the operation needs it.
    #[error("the params are missing or not an object")]
    BadParams,
    /// A member the operation needs is missing.
    #[error("the member {0} is missing")]
    MissingMember(&'static str),
    /// A member has the wrong type, is out of its range, is not one of the
    /// values the specification lists, or is too long.
    #[error("the member {0} is not acceptable")]
    BadMember(&'static str),
    /// The params, a message, a part or a file has a member that the
    /// specification does not give it. The protocol libraries behind a
    /// gateway read some of these as aliases of other members (`task_id` for
    /// `taskId`) and ignore the rest, so a gateway that read them differently
    /// could authorise one request and forward another.
    #[error("the request has a member that is not allowed")]
    UnexpectedMember,
    /// A part carries a file as bytes inside the request. Attachments travel
    /// as registered resource URIs (LIFE-184).
    #[error("the request carries an attachment inline")]
    InlineAttachment,
    /// A part names a file by a URI that is not in the one canonical form of
    /// a resource URI, so it cannot be a registered one.
    #[error("an attachment is not named by a canonical resource URI")]
    BadAttachmentUri,
    /// A webhook URL is not in the one canonical form of a resource URI, so it
    /// is not one the Registry can know.
    #[error("a webhook URL is not a canonical resource URI")]
    BadWebhookUrl,
    /// The `A2A-Version` header occurs more than once. Two components that
    /// pick different instances of a repeated header would read two
    /// different requests.
    #[error("the A2A-Version header occurs more than once")]
    DuplicateVersionHeader,
    /// The `A2A-Version` header is not a version this gateway mediates.
    #[error("the A2A-Version header is not a version this gateway mediates")]
    UnsupportedVersion,
    /// The `A2A-Version` header and the method name disagree on the form of
    /// the protocol: a 1.0 method with no header or a 0.3 header, or a 0.3
    /// method with a 1.0 header.
    #[error("the A2A-Version header does not match the method")]
    VersionMismatch,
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
            | Self::BadMethod
            | Self::UnknownMember
            | Self::BadParams
            | Self::MissingMember(_)
            | Self::BadMember(_)
            | Self::UnexpectedMember => Reason::MalformedRequest,
            Self::UnknownMethod
            | Self::ClientResponse
            | Self::InlineAttachment
            | Self::UnsupportedVersion => Reason::UnsupportedOperation,
            Self::BadAttachmentUri | Self::BadWebhookUrl => Reason::InvalidTarget,
            Self::DuplicateVersionHeader | Self::VersionMismatch => Reason::HeaderBodyMismatch,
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

    /// The HTTP reply for this refusal. It is the same JSON-RPC reply that
    /// MCP refusals use: one code, one `data` shape, one set of messages.
    #[must_use]
    pub fn reply(&self, trace_id: Option<TraceId>) -> HttpReply {
        refusal_reply(self.id.as_ref(), &self.refusal(trace_id))
    }
}
