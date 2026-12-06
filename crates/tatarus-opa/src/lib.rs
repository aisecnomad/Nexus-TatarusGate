//! Restrict-only OPA advisor for Nexus TatarusGate.
//!
//! OPA policies evaluate *after* Cedar and can only restrict: they can deny a
//! request, require human approval, or raise taint flags on the delegation
//! tree. They can never grant permission that Cedar denied.
//!
//! # Architecture
//!
//! ```text
//!  Request → Cedar ──allow──→ OPA advisor ──allow──→ proceed
//!              │                   │
//!              deny                deny / require_approval / raise_taint
//!              │                   │
//!              ↓                   ↓
//!            refuse             restrict
//! ```
//!
//! [`RestrictOnlyFilter`] enforces the invariant at the call boundary.
//! [`AdvisorChain`] evaluates multiple OPA policies in order, applying the
//! most restrictive verdict.
//!
//! # No I/O
//!
//! This crate defines the trait and types. Transport adapters (REST, gRPC,
//! Wasm) implement [`OpaAdvisor`] in a separate crate and are injected by
//! the adapter.

pub mod advisor;
pub mod error;
pub mod query;
pub mod verdict;

pub use advisor::{AdvisorChain, InMemoryOpa, OpaAdvisor, RestrictOnlyFilter};
pub use error::OpaError;
pub use query::{ActionClass, OpaQuery, OpaResponse, OpaResult};
pub use verdict::{CedarDecision, CombinedDecision, OpaVerdict};
