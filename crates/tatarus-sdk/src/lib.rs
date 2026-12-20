//! Client SDK for Nexus TatarusGate.
//!
//! The SDK is the integration surface for agent frameworks (LangChain,
//! CrewAI, Semantic Kernel, etc.) to interact with TatarusGate. It
//! provides:
//!
//! - **Refusal vs outage distinction**: callers can tell "you are not
//!   allowed" from "the gateway is down", so they never retry a refusal
//!   and never give up on a transient outage.
//! - **Token exchange helpers**: wraps the on-behalf-of pattern that
//!   narrows scope at every hop.
//! - **Logical agent declaration**: multi-tenant agents in a shared
//!   runtime declare sub-identities to the gateway.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

mod agent;
mod error;
mod request;

pub use agent::{AgentDeclaration, LogicalAgent};
pub use error::{GatewayError, GatewayErrorKind, classify_status};
pub use request::{GatewayRequest, GatewayResponse, ResponseStatus, interpret_http_response};
