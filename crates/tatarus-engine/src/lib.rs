//! TatarusGate Engine: gates 4–8, the caller-facing error taxonomy and
//! dispatch ordering (spec: *Request lifecycle*).
//!
//! The Engine is a library. Each enforcement point (gateway, boundary
//! sidecar, middleware daemon, hook daemon) embeds it and wires the
//! [`Ports`]: fast-path inspection, the audit WAL, the Token Service, the
//! backend connection and the policy advisor. Gates 1–3 (authentication,
//! token verification, admission) run in the enforcement point before the
//! Engine is called.

mod engine;
mod error;
mod ports;
mod registry;
mod spend;
mod wal;

pub use engine::{
    Answer, ApprovalEvidence, Caller, Engine, EngineConfig, Handled, HoldRequest, Ports,
    RULE_EFFECT_DESTRUCTIVE, RULE_INSPECTION_UNSURE, RULE_TAINT_EXFILTRATION, RULE_TAINT_MUTATION,
    SecurityState, ToolCall,
};
pub use error::{
    CallerError, DEFAULT_RETRY_AFTER_SECS, FailureKind, JSONRPC_HEADER_MISMATCH,
    JSONRPC_INVALID_REQUEST, JSONRPC_PARSE_ERROR, JSONRPC_REFUSAL, JSONRPC_UNAVAILABLE, Reason,
    Stage,
};
pub use ports::{
    AuditWal, Backend, BackendAnswer, CallHandle, Direction, FastPath, FastVerdict, MintAnswer,
    MintApproval, TokenService, WalUnavailable,
};
pub use registry::{Registry, ToolEntry, class_name};
pub use spend::{MAX_MINOR_DIGITS, SpendError, SpendRule, SpendRuleError, Spending};
pub use tatarus_dataflow::Autonomy;
pub use tatarus_revocation::FreshnessLevel;
pub use wal::ChainWal;
