//! Sandbox credential shim for Nexus TatarusGate.
//!
//! The shim sits inside a Kata or gVisor sandbox pod alongside an MCP
//! tool server. It converts stdio-based tool servers to Streamable HTTP
//! and attaches a per-call handle to outbound requests via
//! `Proxy-Authorization`. The connection pool is flushed between calls
//! so two users' calls never share an upstream connection.
//!
//! # Design principles
//!
//! 1. **One call at a time.** Under `ProxyShim` propagation mode (the
//!    default), the shim enforces serial execution: every outbound
//!    request from the pod belongs to exactly one call.
//! 2. **No credentials inside the sandbox.** The shim injects
//!    credentials at the egress boundary. The tool server never sees a
//!    real secret.
//! 3. **Connection pool isolation.** The pool is flushed at call
//!    boundaries so a leaked connection cannot carry a previous call's
//!    credentials.
//! 4. **Deadline enforcement.** A call is killed when the deadline
//!    expires, regardless of what the tool server does.

mod config;
mod handle;
mod pool;
mod verdict;

pub use config::{ShimConfig, ShimConfigError, DEFAULT_CONFIG_VALUES};
pub use handle::{CallHandle, HandleState};
pub use pool::{PoolFlushRecord, PoolState};
pub use verdict::{check_admission, ShimVerdict, ShimDenyReason};
