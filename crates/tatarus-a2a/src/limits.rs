//! Bounds this crate applies to what an A2A client sends.
//!
//! The size of a whole request comes from `tatarus_core::limits::size`
//! (`A2A_REQUEST_MAX`, 2 MiB) and is not repeated here. The values below are
//! this implementation's own choices: the A2A specification gives no maximum
//! for any of them. Each exists so that nothing a client controls is copied
//! into a log line, a key or a directory entry without a length, and so that
//! no loop in the crate runs for longer than a number chosen in advance.

/// Longest task ID, context ID, message ID, push-notification configuration
/// ID and tenant, in bytes. Agents mint UUIDs or similar; this is far above
/// any of those.
pub const MAX_IDENTIFIER_BYTES: usize = 256;

/// Most parts in one message.
pub const MAX_PARTS: usize = 256;

/// Most task IDs a message may refer to.
pub const MAX_REFERENCE_TASK_IDS: usize = 32;

/// Most extension URIs a message may name.
pub const MAX_EXTENSIONS: usize = 32;

/// Most media types a request may list as accepted output modes.
pub const MAX_OUTPUT_MODES: usize = 32;

/// Longest media type, in bytes: two names of 127 characters and the slash
/// (RFC 6838, section 4.2), with room for parameters.
pub const MAX_MEDIA_TYPE_BYTES: usize = 255;

/// Longest file name, in bytes.
pub const MAX_FILENAME_BYTES: usize = 255;

/// Longest extension URI, in bytes.
pub const MAX_EXTENSION_BYTES: usize = 2048;

/// Longest webhook URL, in bytes. The same as the longest resource URI.
pub const MAX_PUSH_URL_BYTES: usize = 2048;

/// Longest webhook token, in bytes. The token is echoed to the webhook as a
/// header, so it is held to what a header can carry.
pub const MAX_PUSH_TOKEN_BYTES: usize = 4096;

/// Longest webhook authentication scheme name, in bytes.
pub const MAX_PUSH_SCHEME_BYTES: usize = 64;

/// Longest webhook authentication credential, in bytes.
pub const MAX_PUSH_CREDENTIALS_BYTES: usize = 8192;

/// Largest page of tasks or configurations a request may ask for. The
/// specification's range for `pageSize` is 1 to 100.
pub const MAX_PAGE_SIZE: i64 = 100;

/// Longest page token, in bytes. A token is opaque to the gateway and is
/// passed on as it came.
pub const MAX_PAGE_TOKEN_BYTES: usize = 4096;

/// Most messages of history a request may ask for.
pub const MAX_HISTORY_LENGTH: i64 = 1000;

/// Longest timestamp, in bytes (RFC 3339 with nanoseconds and an offset is 35).
pub const MAX_TIMESTAMP_BYTES: usize = 40;

/// Deepest nesting of arrays and objects in a request body. The same as for
/// MCP (`tatarus_core::limits::implementation::JSON_MAX_DEPTH`).
pub const MAX_JSON_DEPTH: usize = tatarus_core::limits::implementation::JSON_MAX_DEPTH;

/// Most JSON values in a request body: 200,000 for each MiB of the size
/// limit, as for MCP.
pub const MAX_JSON_NODES: usize = tatarus_core::limits::implementation::JSON_MAX_NODES * 2;
