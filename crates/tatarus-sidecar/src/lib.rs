//! Boundary sidecar enforcement point for Nexus TatarusGate.
//!
//! The sidecar is one of four enforcement point modes. It runs in a
//! separate container in the agent's pod, as a user the agent cannot become,
//! and is the agent's only way to the network. When three conditions are
//! met, it qualifies as a **boundary** enforcement point (cannot be
//! bypassed):
//!
//! 1. The sidecar runs in a separate container with its own identity.
//! 2. Network policy ensures the agent can only reach the sidecar.
//! 3. The sidecar holds the only credentials that reach external services.
//!
//! The crate has four parts.
//!
//! - [`Proxy`]: the explicit forward proxy the agent is pointed at, on
//!   loopback. It serves `CONNECT` tunnels and plain `http://` requests,
//!   decides each with the compiled allowlist ([`EgressVerdict`]) and then
//!   an [`Authority`], records every decision through a [`Recorder`], and
//!   fails closed: a refusal is `403`, an outage is `503`, and nothing is
//!   connected in either case. A stream that stays open is put to the
//!   authority again every minute by default, and a refusal or an outage cuts
//!   it.
//! - [`render_ruleset`]: the deterministic nftables ruleset an init container
//!   applies so that the agent's user can reach the proxy and nothing else.
//!   The proxy is user space; the ruleset is what the kernel enforces.
//! - [`check_runtime`]: the three boundary conditions as the process can
//!   observe them, which `serve` runs before it listens.
//! - [`SidecarSpec`]: the configuration file the binary reads.

mod authority;
mod boundary;
mod config;
pub mod head;
mod netfilter;
mod proxy;
mod recorder;
mod ruleset;
mod spec;

pub use authority::{
    AUTHORIZE_PATH, Authority, AuthorityError, Decision, DenyAllAuthority, EgressRequest,
    MAX_REASON_BYTES, MAX_RESPONSE_BYTES, PROTOCOL_VERSION, RequestKind, UdsAuthority,
};
pub use boundary::{
    BoundaryCondition, BoundaryFailure, BoundaryProbe, BoundaryReport, BoundaryVerdict,
    MAX_RULESET_BYTES, check_boundary_conditions, check_runtime,
};
pub use config::{SIDECAR_DEFAULT_LISTEN_PORT, SidecarConfig, SidecarConfigError};
pub use netfilter::{EgressRule, EgressVerdict};
pub use proxy::{
    DEFAULT_MAX_CONNECTIONS, DEFAULT_REAUTHORIZE_INTERVAL, MAX_HEADERS, MAX_HOST_BYTES, Proxy,
    ProxyLimits, ShutdownReport, is_allowed_internal, is_public,
};
pub use recorder::{DecisionRecord, MemoryRecorder, Outcome, Recorder, TracingRecorder};
pub use ruleset::{
    RulesetError, RulesetSpec, TABLE_NAME, digest as ruleset_digest, render as render_ruleset,
};
pub use spec::{
    MAX_REAUTHORIZE_INTERVAL_MS, MAX_SPEC_BYTES, MIN_REAUTHORIZE_INTERVAL_MS, SidecarSpec,
    SpecError,
};
