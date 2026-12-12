//! Boundary sidecar enforcement point for Nexus TatarusGate.
//!
//! The sidecar is one of four enforcement point modes. It runs in a
//! separate container in the agent's pod and intercepts all network
//! traffic through iptables rules. When three conditions are met, it
//! qualifies as a **boundary** enforcement point (cannot be bypassed):
//!
//! 1. The sidecar runs in a separate container with its own identity.
//! 2. Network policy ensures the agent can only reach the sidecar.
//! 3. The sidecar holds the only credentials that reach external services.

mod boundary;
mod config;
mod netfilter;

pub use boundary::{BoundaryCondition, BoundaryVerdict, check_boundary_conditions};
pub use config::{SIDECAR_DEFAULT_LISTEN_PORT, SidecarConfig, SidecarConfigError};
pub use netfilter::{EgressRule, EgressVerdict};
