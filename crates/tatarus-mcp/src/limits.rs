//! Bounds this crate applies to untrusted input.
//!
//! The request and response size limits come from `tatarus_core::limits::size`
//! and are not repeated here. The values below are this implementation's own
//! choices: the architecture specification does not state them. Each exists so
//! that no loop in the crate runs for longer than a number chosen in advance,
//! and so that nothing an attacker controls is copied into a refusal, a log
//! line or a header without a length.

/// Longest string `id` of a JSON-RPC request, in bytes. The id is echoed in
/// every reply, so it must not be able to inflate one.
pub const MAX_REQUEST_ID_BYTES: usize = 256;

/// Longest pagination cursor, in bytes. A cursor is opaque to the gateway and
/// is passed on as it came.
pub const MAX_CURSOR_BYTES: usize = 4096;

/// Longest session identifier, in bytes. Large enough for a sealed identifier
/// that carries a pod endpoint, tenant, user, client and expiry.
pub const MAX_SESSION_ID_BYTES: usize = 1024;

/// Longest value of a mirrored header, in bytes, before decoding.
pub const MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;

/// Most `Mcp-Param-*` headers that are passed on without being recognised.
pub const MAX_PASSTHROUGH_PARAM_HEADERS: usize = 32;

/// Most `x-mcp-header` annotations one tool schema may carry.
pub const MAX_HEADER_BINDINGS: usize = 64;

/// Deepest chain of `properties` keys that an `x-mcp-header` may sit under.
pub const MAX_BINDING_DEPTH: usize = 16;

/// Most schema values visited while looking for `x-mcp-header` annotations.
pub const MAX_SCHEMA_NODES: usize = 200_000;

/// Longest `name`, `title` or `version` of an implementation description, in
/// bytes.
pub const MAX_IMPLEMENTATION_FIELD_BYTES: usize = 256;

/// Longest `instructions` text a tool server may return, in bytes.
pub const MAX_INSTRUCTIONS_BYTES: usize = 32 * 1024;

/// Longest protocol version string a client may offer in `initialize`.
pub const MAX_VERSION_STRING_BYTES: usize = 32;

/// Most server-sent events read from one response.
pub const MAX_SSE_EVENTS: usize = 10_000;

/// Longest SSE `event` field, in bytes.
pub const MAX_SSE_EVENT_TYPE_BYTES: usize = 64;

/// Most distinct method names kept when dropped messages are counted. Others
/// are counted together, so the count cannot grow with what a server sends.
pub const MAX_DROPPED_METHOD_KEYS: usize = 32;

/// Longest method name kept as a key when dropped messages are counted.
pub const MAX_DROPPED_METHOD_BYTES: usize = 64;

/// Most values in one JSON document of a response. The request default is
/// 200,000 values per MiB; a response may be four times as large.
pub const RESPONSE_MAX_NODES: usize = 800_000;

/// Longest `tracestate` value, in bytes (W3C Trace Context asks receivers to
/// propagate at least 512).
pub const MAX_TRACESTATE_BYTES: usize = 512;

/// Most members of a `tracestate` list (W3C Trace Context).
pub const MAX_TRACESTATE_MEMBERS: usize = 32;

/// Longest `baggage` value, in bytes (W3C Baggage).
pub const MAX_BAGGAGE_BYTES: usize = 8192;

/// Most members of a `baggage` list (W3C Baggage).
pub const MAX_BAGGAGE_MEMBERS: usize = 180;

/// The longest `ttlMs` the gateway advertises for a tool list it has
/// filtered: it never claims a list is fresh for longer than it trusts the
/// verified list itself (`tatarus_core::limits::pin::MAX_AGE`).
pub const MAX_TOOLS_LIST_TTL_MS: u64 = 5 * 60 * 1000;
