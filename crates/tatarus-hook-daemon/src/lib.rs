//! Hook daemon for Nexus TatarusGate.
//!
//! The hook daemon is the administrator-owned local enforcement point
//! for coding agents. SDK agents (Claude Code, Codex CLI, and others)
//! connect to it over a local Unix socket. The daemon runs the
//! TatarusGate engine on pre-tool and post-tool hooks, issuing
//! allow, deny, ask, or modify verdicts.
//!
//! # Design principles
//!
//! 1. **Administrator-owned.** The developer cannot change the hook
//!    configuration or the policy bundle. The daemon process runs under
//!    an administrator account or a system service.
//! 2. **Peer-authenticated.** The daemon verifies the caller's identity
//!    via `SO_PEERCRED` on Linux, refusing connections from unexpected
//!    processes.
//! 3. **Fail-closed.** When the policy bundle is stale (> 15 minutes),
//!    the daemon requires independent signed offline authority for
//!    eligible local work. A tool request by itself cannot authorize
//!    offline use. When the daemon is unreachable, the hook must deny.
//! 4. **Lower-assurance receipts.** Hook verdicts are cooperative — the
//!    OS sandbox is the real boundary — so receipts are marked
//!    accordingly.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

mod bundle;
#[cfg(target_os = "linux")]
pub mod managed;
mod peer;
mod session;
mod verdict;

pub use bundle::{BundleStaleness, BundleState, DEFAULT_PULL_INTERVAL_MS, STALENESS_LIMIT_MS};
pub use peer::{PeerCredential, PeerVerifyError, verify_peer};
pub use session::{SessionConfig, SessionState};
pub use verdict::{
    HookDenyReason, HookVerdict, OfflineAuthority, OfflineContext, ToolPhase, ToolRequest,
    resolve_headless, resolve_managed_offline, resolve_offline,
};
