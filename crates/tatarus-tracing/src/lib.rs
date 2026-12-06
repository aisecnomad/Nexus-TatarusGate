//! OpenTelemetry-compatible tracing for Nexus TatarusGate's eight-gate
//! enforcement lifecycle.
//!
//! This crate instruments the enforcement point with `tracing` spans that an
//! OpenTelemetry subscriber will export. It follows two sets of conventions:
//!
//! * **OpenTelemetry GenAI semantic conventions** (v1.29.0+) for the model
//!   provider, model name and operation type.
//! * **TatarusGate attributes** (`tatarus.*`) for gate number, decision,
//!   reason code, transaction ID, route, enforcement mode and caller identity.
//!
//! # Architecture
//!
//! ```text
//!   RequestSpan  (parent — covers the full 8-gate lifecycle)
//!     ├── GateSpan  gate 1: authenticate
//!     ├── GateSpan  gate 2: verify_token
//!     ├── GateSpan  gate 3: admit
//!     ├── GateSpan  gate 4: validate
//!     ├── GateSpan  gate 5: authorize
//!     ├── GateSpan  gate 6: inspect_request
//!     ├── GateSpan  gate 7: approve_dispatch
//!     └── GateSpan  gate 8: inspect_record_response
//! ```
//!
//! [`RequestSpan`] is the parent. It records the trace ID, route,
//! enforcement mode and optional GenAI context. Each [`GateSpan`] is a child
//! that records the gate's outcome.
//!
//! # Rules the crate keeps
//!
//! * **No I/O.** This crate opens no socket, reads no file and writes no
//!   file. The `tracing` subscriber controls export.
//! * **No clock.** Duration is measured by the subscriber, not by this crate.
//! * **No ambient authority.** Every value is passed in explicitly by the
//!   adapter or the PEP pipeline.
//! * **Fail open for instrumentation.** A missing or disabled subscriber does
//!   not block enforcement. Spans are created unconditionally; a no-op
//!   subscriber discards them.

pub mod attrs;
pub mod gate;
pub mod lifecycle;

pub use gate::{Decision, GateSpan};
pub use lifecycle::{GenAiContext, RequestArgs, RequestSpan};
