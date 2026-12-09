//! Phase 2 Local Decision Engine (`engine` component):
//!
//! - **Gate 4**: Strict RFC 8785 canonical JSON parsing, `tatarus-schema`
//!   argument validation, and exact typed Cedar projection (`RMP-048`).
//! - **Gate 5**: Platform floor + team Cedar and JSON rules via
//!   `tatarus-policy` ("One library evaluates"), restrict-only external policy
//!   advisor port ([`PolicyAdvisorPort`]), fail-closed errors-deny, and
//!   action-class receipt recording (`RMP-048`, `RMP-050`, `RMP-062`).
//! - **Identity-Keyed Multi-Tenant Budgets**: Per-identity & per-tenant spend
//!   caps, 200-call delegation-tree caps, reservation release on rejection,
//!   Gate 8 exact settlement, streaming budget cut, Valkey outage per-node cap
//!   shares, and asymmetric node vs Token-Service signing authority (`RMP-053`,
//!   `LIFE-147`, `LIFE-199`, `MED-166`, `MED-167`, `DEP-031`, `DEP-154`,
//!   `DEP-246`, `KEY-101`, `KEY-102`, `KEY-106`, `KEY-114`, `THR-176`).

pub mod advisor;
pub mod budget;
pub mod circuit_breaker;
pub mod degraded;
pub mod engine;
pub mod state_verification;
pub mod metrics;
pub mod route_exemptions;

pub use advisor::{AdvisorFailure, AdvisorHold, AdvisorVerdict, NoOpAdvisor, PolicyAdvisorPort};
pub use budget::{
    BudgetDenyReason, BudgetKey, BudgetLedger, BudgetPolicy, BudgetStateError,
    DEFAULT_TXN_CALL_CAP, MAX_CONSUME_FUTURE_SKEW_MS, OutageShare, PERMISSIVE_RESET_DOMAIN,
    RESTRICTIVE_CONSUME_DOMAIN, SignedConsumeEvent, SignedWindowResetEvent, StreamBudgetVerdict,
    sign_consume_event, sign_consume_event_with_id, sign_window_reset_event,
};
pub use engine::{
    DecisionEngine, EngineAllowed, EngineCallRequest, EngineDecision, EngineDecisionRecord,
    EvaluationOutput, RecordedOutcome, derive_arg_zones,
};
pub use metrics::DecisionMetrics;
pub use route_exemptions::{ExemptionError, RouteExemption, RouteExemptionIndex};
pub use state_verification::{
    EngineStateInvariant, EngineStateVerifier, InvariantViolation, OperationPhase,
    StateTransition, TransitionError,
};
