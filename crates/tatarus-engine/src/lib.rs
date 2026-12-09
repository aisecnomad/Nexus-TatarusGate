//! Phase 2 Local Decision Engine (`engine` component):
//!
//! - **Gate 4**: Strict RFC 8785 canonical JSON parsing, `tatarus-schema`
//!   argument validation, exact typed Cedar projection (`RMP-048`), and
//!   argument-zone derivation from the tree's `ArgZoneIndex`: the Engine
//!   derives `context.arg_zones` itself on every call, a caller may only
//!   narrow a zone, and a top-level argument the schema does not declare is
//!   refused (`CR-08`). Every declared argument carries a per-value
//!   [`tatarus_core::provenance::Provenance`] label; the label-based sink check
//!   and the opt-in that lets a tree recover from coarse taint are in
//!   [`provenance`] (`CR-20`).
//! - **Gate 5**: Platform floor + team Cedar and JSON rules via
//!   `tatarus-policy` ("One library evaluates"), restrict-only external OPA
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
pub mod engine;
pub mod provenance;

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
pub use provenance::{
    CoarseTaintCheck, ProvenanceRecord, ProvenanceRules, SINK_DENIAL_REASON, SinkDenial,
    target_sinks, tool_sinks,
};
