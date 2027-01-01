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
//! - **Behaviour detection**: fixed-threshold anomaly checks from
//!   `tatarus-behaviour-detector` on every otherwise-allowed call, per
//!   delegation tree ([`BehaviourMonitor`]): step budget, call frequency, tool
//!   repetition, identical-call loops and concurrency. Restrict-only, always on,
//!   errors deny, counters advance on a deny, bounded per-tree state (`THR-050`,
//!   `OBS-144`, `OBS-145`).
//! - **Egress authority** ([`egress`]): the Engine's side of the boundary
//!   sidecar's `/v1/egress/authorize` question. A pure, deterministic
//!   [`EgressAuthority`] decides from a bounded destination table, the
//!   delegation tree's revocation and taint state through [`EgressState`],
//!   the shared freshness ladder, and the static taint floor; unknown
//!   destinations, unknown agents and killed trees are denied.
//!
//! Gate order inside [`DecisionEngine::evaluate_call`]: Gate 4 (parse, schema,
//! projection, zones, Registry route, request bytes and operation id), signed
//! task authority and record checks, Gate 5a (Cedar), Gate 5b (advisor), holds,
//! Gate 5c (budget reservation), permit coverage, Gate 5d (behaviour detector),
//! Gate 5e (registered tree limits), durable grant debit, then `Allow`.
//! A post-detector grant denial releases the budget and in-flight slot while
//! preserving detector history.
//!
//! The gates up to the advisor read only the rules in force. The ones from the
//! budget on change the engine. [`SharedEngine`] uses that split so that the
//! calls of a gateway wait for the advisor side by side, and are counted one
//! at a time.

mod accounting;
pub mod advisor;
mod arg_zones;
pub mod behaviour;
pub mod budget;
pub mod circuit_breaker;
mod decision;
pub mod degraded;
pub mod egress;
pub mod engine;
pub mod envelope;
mod grant;
pub mod metrics;
pub mod route_exemptions;
pub mod shared;
pub mod state_verification;
pub mod task_grant;

pub use accounting::AccountingError;
pub use advisor::{AdvisorFailure, AdvisorHold, AdvisorVerdict, NoOpAdvisor, PolicyAdvisorPort};
pub use behaviour::{
    BehaviourMonitor, BehaviourMonitorError, DEFAULT_TREE_IDLE, MAX_TRACKED_TREES, anomaly_reason,
    anomaly_retry_after_secs, call_signature, tree_identity,
};
pub use budget::{
    BudgetDenyReason, BudgetKey, BudgetLedger, BudgetPolicy, BudgetStateError,
    DEFAULT_TXN_CALL_CAP, MAX_CONSUME_FUTURE_SKEW_MS, OutageShare, PERMISSIVE_RESET_DOMAIN,
    RESTRICTIVE_CONSUME_DOMAIN, SignedConsumeEvent, SignedWindowResetEvent, StreamBudgetVerdict,
    sign_consume_event, sign_consume_event_with_id, sign_window_reset_event,
};
pub use egress::{
    DestinationClass, DestinationRule, DestinationTable, DestinationTableError, EgressAuthority,
    EgressDecision, EgressDecisionRecord, EgressKind, EgressQuery, EgressState, Evaluated,
    MAX_DESTINATIONS, MAX_HOST_BYTES, MAX_REASON_BYTES, ReasonCode, TreeState, Verdict,
    bounded_reason, freshness_label,
};
pub use engine::{
    ApprovalAssessment, DecisionEngine, EngineAllowed, EngineCallRequest, EngineDecision,
    EngineDecisionRecord, EvaluationOutput, PolicyReloadError, PolicyStoreSwap, RecordedOutcome,
    derive_arg_zones,
};
pub use envelope::{
    AuthorizedDispatch, DispatchSeal, EnvelopeError, MAX_ENVELOPE_REPLAY_ENTRIES,
    OPERATION_ENVELOPE_PAYLOAD_TYPE, OperationEnvelope, OperationEnvelopeReplayCache,
    VerifiedOperationEnvelope,
};
pub use grant::{GrantCounter, GrantDebit, GrantJournal, RecordCheck};
pub use metrics::DecisionMetrics;
pub use route_exemptions::{ExemptionError, RouteExemption, RouteExemptionIndex};
pub use shared::{EnginePoisoned, SharedEngine};
pub use state_verification::{
    EngineStateInvariant, EngineStateVerifier, InvariantViolation, OperationPhase, StateTransition,
    TransitionError,
};
pub use task_grant::{
    AmountCap, MAX_ALLOWLIST_ENTRIES, MAX_ID_BYTES, MAX_PINNED_ARGUMENTS, MAX_TRACKED_GRANTS,
    TASK_GRANT_PAYLOAD_TYPE, TaskGrant, TaskGrantDenyReason, TaskGrantError, TaskGrantReservation,
    TaskGrantTracker, VerifiedTaskGrant, verify_task_grant,
};
