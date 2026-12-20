//! Sandbox domain types and decision logic for Nexus TatarusGate.
//!
//! This crate models the sandbox subsystem at the library level: profiles
//! that configure how a tool server's pod is provisioned, egress rules that
//! govern which destinations a sandboxed server may reach, operation
//! templates that constrain the shape of outbound requests, and the pod
//! lifecycle state machine.
//!
//! # Design principles
//!
//! 1. **Sandbox is the boundary.** Confinement rests on the sandbox alone.
//!    Parsing, static scans and model audits are advisory (SBX-005).
//! 2. **No ambient authority.** This crate opens no socket, reads no file,
//!    and holds no credentials. It is pure decision logic.
//! 3. **Default-deny.** An empty egress rule set denies everything. A
//!    request that matches no operation template for a high-impact tool is
//!    refused.
//! 4. **No restart.** A terminated sandbox is gone. The lifecycle is linear:
//!    `Pending` → `Running` → `Terminated`.
//!
//! # What this crate does not do
//!
//! It does not provision pods (that is the sandbox controller), enforce
//! egress rules at the network layer (that is the egress proxy sidecar),
//! manage call handles (that is `tatarus-vault`), or run the HTTP shim
//! that replaces stdio (that is the shim binary). It provides the domain
//! types those components share and the validation and matching logic they
//! call.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

pub mod egress;
pub mod lifecycle;
pub mod profile;
pub mod template;

pub use egress::{EgressDestination, EgressRuleError, EgressRuleSet, EgressVerdict};
pub use lifecycle::{PodState, TerminationReason, TransitionError};
pub use profile::{
    CodeOrigin, DEFAULT_PROFILE, ProfileError, PropagationMode, ResourceQuota, RuntimeClass,
    SandboxProfile,
};
pub use template::{HttpMethod, OperationTemplate, TemplateError, TemplateSet, TemplateVerdict};
