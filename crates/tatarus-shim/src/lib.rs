//! Sandbox credential shim for Nexus TatarusGate.
//!
//! The pod uses the admission, handle and pool state machines below. Its
//! operator must supply the stdio or HTTP transport, enforce one open call
//! per proxy-shim pod and close its sockets between calls. The pod never
//! receives an upstream credential.
//!
//! On Unix, `egress::ApprovedEgress` belongs on the separate enforcement
//! point. It checks approved HTTPS operations and durably reserves each use
//! before handing the exact request to the trusted credential adapter.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

mod config;
mod handle;
mod pool;
mod verdict;

pub use config::{DEFAULT_CONFIG_VALUES, ShimConfig, ShimConfigError};
pub use handle::{CallHandle, HandleState};
pub use pool::{PoolFlushRecord, PoolState};
pub use verdict::{ShimDenyReason, ShimVerdict, check_admission};

#[cfg(unix)]
pub mod egress;
