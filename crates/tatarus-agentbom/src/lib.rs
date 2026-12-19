//! AgentBOM compiler for Nexus TatarusGate.
//!
//! An AgentBOM is a CycloneDX 1.7 JSON document inside a DSSE-wrapped
//! in-toto statement that lists an agent's models, MCP servers, tools,
//! skills and prompts with their digests.
//!
//! # Design invariants
//!
//! 1. **Facts vs requests.** Every field is classified. Digests,
//!    provenance and declared identities are facts. Trust tier, autonomy
//!    level, data zone, egress and budgets are requests. A request has no
//!    effect until a signed grant covers it.
//! 2. **Requests never compile straight into policy.** The compiler never
//!    turns a requested field directly into configuration. This prevents
//!    a team from awarding itself a trust tier.
//! 3. **Most-restrictive wins.** When both a request and a grant exist,
//!    the gateway applies whichever is more restrictive.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

mod component;
mod envelope;
mod field;
mod manifest;

pub use component::{AgentComponent, ComponentKind};
pub use envelope::{
    CYCLONEDX_PREDICATE_TYPE, Envelope, EnvelopeError, EnvelopeSignature, INTOTO_PAYLOAD_TYPE,
};
pub use field::{FIELD_TABLE, FieldClass, FieldEntry};
pub use manifest::{
    AgentManifest, CompiledConfig, Grant, ManifestError, PLATFORM_HOP_CEILING, ToolPin,
};
