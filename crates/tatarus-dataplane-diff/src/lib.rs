//! Phase 2 Cross-Data-Plane Conformance, Pin-Drift Gate & Cedar Scenarios
//! (`RMP-056`, `RMP-063`, `RMP-064`, `RMP-066`).
//!
//! The workspace CI suite exercises the following in-process models. It compares
//! `tatarus-pep` with itself in Envoy filter order. It does not run the stock
//! Envoy binary. `examples/envoy-baseline` rehearses that binary's request path
//! only and is not this matrix (`TG-AUD-077`). Acceptance for
//! `RMP-054`, `RMP-056`, `RMP-063` and `RMP-064` still requires runs through the tested fork
//! and plain Envoy image listeners with independent backend observations of credentials and bytes.
//!
//! 1. **Differential Replay & Two-Row Data-Plane Conformance Matrix** ([`replay`], `RMP-056`,
//!    `RMP-064`): Replays scripted MCP (`tools/list`, `tools/call`), A2A, and model
//!    scenarios through [`tatarus_pep::decide`] and the same PEP in the order of Envoy's
//!    `ext_authz` and `ext_proc` filters, reporting
//!    every field-level divergence and failing deterministically whenever any single-plane
//!    difference is introduced or any supported data plane lacks a passing conformance row.
//! 2. **Changed Tool Definition Gateway Gate** ([`pin_gate`], `RMP-063`): Wires
//!    [`tatarus_registry::Registry::check_tools_list_at`] (`rfc8785-jcs-v2` pin verification and
//!    the review quarantine) into [`tatarus_mcp::filter_tools_list`] and `tools/call`
//!    pre-dispatch validation so any field mutation on a pinned tool at the MCP server is caught,
//!    hidden from `tools/list`, and refused on `tools/call`, and so a backend whose review has
//!    lapsed serves and runs nothing.
//! 3. **Phase 2 Cedar Conformance Scenario Runner** ([`cedar_scenarios`], `RMP-066`): Exercises the
//!    platform floor, team Cedar bundles, compiled JSON rules, `@effect("require_approval")` holds
//!    and verified approvals, canonical `Permit::covers` request binding, taint floors, and
//!    fail-closed error-to-deny evaluation in CI on every change.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

pub mod cedar_scenarios;
pub mod pin_gate;
pub mod replay;

pub use cedar_scenarios::{
    CedarScenarioOutcome, CedarScenarioResult, Phase2CedarSuiteReport, run_phase2_cedar_scenarios,
};
pub use pin_gate::{
    DriftFinding, DriftKind, MediatedToolsList, PinGateError, PinGateTarget, mediate_tool_call,
    mediate_tools_list,
};
pub use replay::{
    ConformanceMatrixReport, DataPlaneObservation, DataPlaneRow, DecisionDivergence,
    DifferentialFailure, DivergenceField, EnvoyBodyMode, EnvoyFilterSettings, Gate7ExchangeBinding,
    ObservedBudgetOutcome, ObservedVerdictKind, PlainEnvoyFaultInjection, RecordedBackendOutcome,
    RecordedEngineDecision, RecordedTrafficVector, SUPPORTED_DATA_PLANES, SupportedDataPlane,
    TrafficProtocol, evaluate_conformance_matrix, run_differential_replay, run_fork_dataplane,
    run_plain_envoy_dataplane,
};
