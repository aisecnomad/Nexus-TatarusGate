//! Tool, prompt and server-instruction pinning (spec: *Tool, MCP, A2A and
//! model mediation*, Pinning).
//!
//! The model must only ever see the Registry-approved definition of a tool,
//! and a tool may be called only while the definition its server currently
//! advertises still matches the approved digest. A server that changes a
//! description after approval ("rug pull") changes the digest, and only that
//! item is hidden and denied.
//!
//! The tool digest scheme is `rfc8785-jcs-v2`, identical to Nexus-Symbiote's
//! `hash_tool_definition`, so an AgentBOM tool digest produced in CI verifies
//! here byte for byte. The replay test in `tests/symbiote_vectors.rs` proves it.

mod catalog;
mod scheme;

pub use catalog::{
    ApprovedItem, CallRefusal, DEFAULT_PIN_MAX_AGE_SECS, ItemKey, ItemKind, ListReport,
    MAX_UPGRADE_OVERLAP_SECS, PinVerifier,
};
pub use scheme::{
    INSTRUCTIONS_SCHEME, PROMPT_SCHEME, PinError, TOOL_FIELDS, TOOL_SCHEME, ToolPin,
    instructions_pin, prompt_pin, tool_pin, tool_pin_from_bytes,
};
