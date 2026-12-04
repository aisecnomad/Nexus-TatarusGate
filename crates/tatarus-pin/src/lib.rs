//! Tool, prompt and server-instruction pinning (spec: *Tool, MCP, A2A and
//! model mediation*, Pinning).
//!
//! The model must only ever see the Registry-approved definition of a tool,
//! and a tool may be called only while the definition its server currently
//! advertises still matches the approved digest. A server that changes a
//! description after approval ("rug pull") changes the digest, and only that
//! item is hidden and denied.
//!
//! The tool digest scheme is `rfc8785-jcs-v2`, Nexus-Symbiote's. Admission
//! uses [`tool_pin`], which refuses a present `description: null`, so such a
//! tool is never served. [`inventory_fingerprint`] hashes it as Symbiote does,
//! so every AgentBOM digest made in CI is reproduced byte for byte (V10
//! `Split` in #1). The replay tests in `tests/symbiote_vectors.rs` and
//! `tests/inventory.rs` prove both.

mod catalog;
mod scheme;

pub use catalog::{
    ApprovedItem, CallRefusal, DEFAULT_PIN_MAX_AGE_SECS, ItemKey, ItemKind, ListReport,
    MAX_UPGRADE_OVERLAP_SECS, PinVerifier,
};
pub use scheme::{
    INSTRUCTIONS_SCHEME, InventoryFingerprint, PROMPT_SCHEME, PinError, TOOL_FIELDS, TOOL_SCHEME,
    ToolPin, instructions_pin, inventory_fingerprint, prompt_pin, tool_pin, tool_pin_from_bytes,
};
