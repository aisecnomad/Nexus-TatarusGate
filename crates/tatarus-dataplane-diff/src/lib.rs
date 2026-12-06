//! Phase 2 Cross-Data-Plane Conformance, Pin-Drift Gate & Cedar Scenarios
//! (`RMP-056`, `RMP-063`, `RMP-064`, `RMP-066`).
//!
//! The workspace CI suite exercises four Phase 2 requirements through this crate.
//!
//! 1. **Differential Replay & Two-Row Data-Plane Conformance Matrix** ([`replay`], `RMP-056`,
//!    `RMP-064`): Replays identical recorded MCP (`tools/list`, `tools/call`), A2A, and model
//!    traffic vectors across both the synchronous `agentgateway` fork hook ([`tatarus_pep::decide`])
//!    and a model of the Envoy 1.40+ split-filter (`ext_authz` + `ext_proc`) pipeline, reporting
//!    every field-level divergence and failing deterministically whenever any single-plane
//!    difference is introduced or any supported data plane lacks a passing conformance row.
//! 2. **Changed Tool Definition Gateway Gate** ([`pin_gate`], `RMP-063`): Wires
//!    [`tatarus_registry::Registry::check_tools_list`] (`rfc8785-jcs-v2` pin verification) into
//!    [`tatarus_mcp::filter_tools_list`] and `tools/call` pre-dispatch validation so any
//!    field mutation on a pinned tool at the MCP server is caught, hidden from `tools/list`, and
//!    refused on `tools/call`.
//! 3. **Phase 2 Cedar Conformance Scenario Runner** ([`cedar_scenarios`], `RMP-066`): Exercises the
//!    platform floor, team Cedar bundles, compiled JSON rules, `@effect("require_approval")` holds
//!    and verified approvals, canonical `Permit::covers` request binding, taint floors, and
//!    fail-closed error-to-deny evaluation in CI on every change.

pub mod cedar_scenarios;
pub mod pin_gate;
pub mod replay;

pub use cedar_scenarios::{
    CedarScenarioOutcome, CedarScenarioResult, Phase2CedarSuiteReport, run_phase2_cedar_scenarios,
};
pub use pin_gate::{
    DriftFinding, DriftKind, MediatedToolsList, PinGateError, mediate_tool_call, mediate_tools_list,
};
pub use replay::{
    ConformanceMatrixReport, DataPlaneObservation, DataPlaneRow, DecisionDivergence,
    DifferentialFailure, DivergenceField, EnvoyBodyMode, EnvoyFilterSettings,
    ObservedBudgetOutcome, ObservedVerdictKind, PlainEnvoyFaultInjection, RecordedBackendOutcome,
    RecordedEngineDecision, RecordedTrafficVector, SUPPORTED_DATA_PLANES, SupportedDataPlane,
    TrafficProtocol, evaluate_conformance_matrix, run_differential_replay, run_fork_dataplane,
    run_plain_envoy_dataplane,
};
