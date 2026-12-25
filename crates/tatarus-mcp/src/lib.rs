//! Model Context Protocol mediation in Nexus TatarusGate: the protocol
//! knowledge that gate 4 and gate 8 need, with no I/O.
//!
//! This crate reads what an MCP client sends, reads what a tool server
//! answers, and writes what the gateway says on its own behalf. It opens no
//! socket, reads no clock and draws no random number: the caller owns all of
//! that. Every function is a pure function of its arguments, and every input
//! it reads is untrusted and bounded.
//!
//! # Two eras, never translated
//!
//! MCP has two wire shapes, and this crate serves both and converts neither
//! into the other.
//!
//! | | Legacy ([`Era::Legacy`]) | Modern ([`Era::Modern`]) |
//! |---|---|---|
//! | Revisions | 2025-06-18, 2025-11-25 | 2026-07-28 |
//! | Opening | `initialize`, then a session id | none: each request stands alone |
//! | Per request | session header and version header | `_meta` with version and capabilities, and mirrored headers |
//! | Server prompts | requests on an event stream | an `input_required` result |
//!
//! [`classify`] decides the era of a request from the request alone, and
//! refuses a request that shows signs of both. The revisions this crate knows
//! are listed in one place, [`Revision::SUPPORTED`].
//!
//! # The path of a call
//!
//! 1. [`classify_for_route`] first refuses an `Origin` header that is not on
//!    the route's [`AllowedOrigins`] ([`classify`] does the same on a route
//!    that lists none). It then reads the body (strict JSON-RPC, one object,
//!    no batch), decides the era, checks the method against that era's
//!    allowlist, reads the parameters of the method, and checks the headers
//!    that mirror the body: `MCP-Protocol-Version`, `Mcp-Method` and
//!    `Mcp-Name`.
//! 2. For a `tools/call` in the modern era the caller looks up the tool's
//!    pinned input schema, builds [`HeaderBindings`] from it, and calls
//!    [`ToolsCall::verify_headers`]. Only the [`VerifiedToolsCall`] it
//!    returns can be turned into a request for the tool server.
//! 3. [`forward_tools_call`] (and its siblings) rebuild the request as
//!    canonical JSON from the parsed values.
//! 4. [`parse_response`] reads the tool server's answer, drops and counts
//!    what is not a response, and [`classify_tool_call_result`] sorts it into
//!    a completed call, a tool's own failure (`isError`), or a JSON-RPC error.
//! 5. [`filter_tools_list`] rebuilds a tool list for the caller.
//! 6. [`refusal_reply`], [`pause_reply`], [`outcome_unknown_reply`] and the
//!    other builders in [`reply`] produce what the client is told.
//!
//! The decisions that a request is allowed, that its arguments match a
//! schema, or that a caller may see a tool are made elsewhere. This crate
//! only makes sure the request means the same thing to every component that
//! reads it.
//!
//! # What a caller is never told
//!
//! A refusal has a fixed message for its reason and the data members
//! `reason`, `stage`, `trace_id`, `retry_after_secs` and `operation_id`
//! (see [`reply`]). No builder takes free text, so policy text, rule names
//! and findings cannot reach a client through this crate: the type system has
//! no parameter for them. Every error type here has fixed messages and holds
//! no text from the input it describes.
//!
//! # The refusal code and the reserved range
//!
//! The gateway's JSON-RPC code for a refusal, a pending group approval and an
//! unknown outcome is `-32080` (`tatarus_core::JSONRPC_REFUSAL`). MCP
//! revision 2026-07-28 reserves `-32020..=-32099` for the specification and
//! says implementations must not use the range for their own errors.
//! `-32080` is inside it. The specification defines only `-32020`, `-32021`
//! and `-32022` today, and the gateway uses `-32020` for its meaning
//! (a header that disagrees with the body), so nothing collides now. A later
//! revision may allocate `-32080`. A client tells a gateway refusal from a
//! specification error by `error.data.reason`, which a specification error
//! does not carry. This is a known conflict, recorded here and in the report
//! of the work, and not hidden by a different number: the number is chosen
//! in `tatarus-core` and is part of the published interface.
//!
//! `-32042` is used only toward a client in revision 2025-11-25 that
//! declared URL elicitation. Revision 2026-07-28 forbids emitting it.
//!
//! # Example
//!
//! ```
//! use http::{HeaderMap, HeaderValue};
//! use tatarus_mcp::{Era, Request, classify};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut headers = HeaderMap::new();
//! headers.insert("mcp-protocol-version", HeaderValue::from_static("2026-07-28"));
//! headers.insert("mcp-method", HeaderValue::from_static("tools/list"));
//! let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{
//!   "io.modelcontextprotocol/protocolVersion":"2026-07-28",
//!   "io.modelcontextprotocol/clientCapabilities":{}}}}"#;
//!
//! let classified = classify(&headers, body)?;
//! assert_eq!(classified.era(), Era::Modern);
//! assert!(matches!(classified.request(), Request::ToolsList(_)));
//!
//! // A header that disagrees with the body is refused, and the refusal is
//! // already a complete HTTP reply.
//! headers.insert("mcp-method", HeaderValue::from_static("tools/call"));
//! let refused = classify(&headers, body).unwrap_err();
//! assert_eq!(refused.reply(None).status(), 400);
//! # Ok(())
//! # }
//! ```

mod error;
mod forward;
mod handshake;
mod header;
mod jsonrpc;
pub mod limits;
mod meta;
mod method;
mod origin;
pub mod reply;
mod request;
mod response;
mod revision;
mod session;
mod sse;
mod toollist;
mod trace;
mod wire;

pub use error::{HeaderFault, MirroredHeader, Rejected, RequestError};
pub use forward::{
    ForwardError, ForwardRequest, Upstream, forward_cancelled, forward_initialize,
    forward_initialized, forward_tools_call, forward_tools_list, matches_forwarded_tools_call,
};
pub use handshake::{
    ClientInitialize, HandshakeError, ServerInitialize, VerifiedInstructions,
    compute_instructions_digest, filter_client_initialize, filter_server_initialize,
};
pub use header::{
    APPROVAL_TICKET_HEADER, BindingError, HeaderBinding, HeaderBindings, METHOD_HEADER,
    NAME_HEADER, PARAM_PREFIX, PROTOCOL_VERSION_HEADER, ParamKind,
};
pub use jsonrpc::{RequestId, RequestIdError};
pub use meta::{Cursor, Implementation, ImplementationError, ModernMeta, TraceContext};
pub use method::Method;
pub use origin::{AllowedOrigins, OriginListError};
pub use reply::{
    ApprovalLink, ApprovalLinkError, HttpReply, Pause, UrlElicitationSupport, accepted_reply,
    discover_reply, initialize_reply, outcome_unknown_reply, pause_reply, ping_reply,
    refusal_reply, result_reply, session_not_found_reply, tool_result_reply,
};
pub use request::{
    CancelledNotification, Classified, Continuation, DiscoverRequest, InitializeRequest, Request,
    ToolsCall, ToolsListRequest, VerifiedToolsCall, classify, classify_for_route,
};
pub use response::{
    DroppedMessages, JsonRpcResponse, ParsedResponse, ResponseError, ResponseLimits, RpcError,
    ToolCallOutcome, classify_tool_call_result, parse_response,
};
pub use revision::{Era, Revision};
pub use session::{SESSION_HEADER, SessionId, SessionIdError, validate_session_id};
pub use sse::{SseError, SseEvent, SseParser};
pub use toollist::{
    FilteredToolsList, SERVED_TOOL_MEMBERS, ToolsListError, empty_tools_result, filter_tools_list,
};
