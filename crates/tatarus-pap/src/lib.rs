//! Policy Administration Point (PAP) and restrict-only external policy advisor
//! for Nexus TatarusGate (`pap`, `policy-advisor`).
//!
//! This crate builds on `tatarus-policy` ("One library evaluates"),
//! `tatarus-schema`, and `tatarus-trust` to deliver the Phase 2 policy
//! lifecycle and external OPA advisor integration:
//!
//! - [`schema_gen`]: generates a strict Cedar [`tatarus_policy::PolicySchema`]
//!   from approved tool `inputSchema`s while preserving `record_in_task_scope`
//!   (`POL-021`, `POL-130`).
//! - [`bundle`]: signs DSSE policy bundles (`payload_type::POLICY_BUNDLE`),
//!   enforces two-person [`tatarus_trust::Role::PolicySigner`] verification on
//!   the platform floor (`POL-131`), implements `tatarusctl policy rollback` by
//!   re-signing the last good bundle under a strictly higher version
//!   (`POL-139`), and enforces Engine-side anti-rollback monotonicity
//!   (`POL-140`).
//! - [`shadow`]: runs publish-time linting (`POL-136` unmatchable rules,
//!   `POL-137` permits always overridden by forbids) and replays recorded
//!   requests through active vs candidate `PolicyStore`s (`POL-138`) without
//!   recording tokens or argument payloads.
//! - [`rollout`]: staged rollout controller requiring a passing canary before
//!   publication (`POL-141`), triggering automatic rollback on denial/error
//!   jumps (`POL-135`), and tracking rollout-window Engine convergence
//!   (`POL-142`).
//! - [`advisor`]: restrict-only external policy advisor port (`POL-009`,
//!   `POL-015`, `POL-018`, `POL-020`, `POL-023`, `POL-028..033`) with 5 ms
//!   local / <= 50 ms remote deadlines, exact `DecisionInput` contract, and
//!   fail-closed HTTP `503` + `Retry-After` on outage. No Rego evaluator is
//!   embedded in this crate (`POL-028`).

#![forbid(unsafe_code)]

pub mod advisor;
pub mod bundle;
pub mod rollout;
pub mod schema_gen;
pub mod shadow;

pub use advisor::{
    ADVISOR_CONTRACT_VERSION, AdvisorConfigError, AdvisorContext, AdvisorError, AdvisorHold,
    AdvisorOutage, AdvisorPlacement, AdvisorPrincipal, AdvisorReply, AdvisorRequest, AdvisorTool,
    AdvisorVerdict, ComposedDecision, DEFAULT_ADVISOR_RETRY_AFTER_SECS, DenySource,
    LOCAL_ADVISOR_DEADLINE, MAX_REMOTE_ADVISOR_DEADLINE, PolicyAdvisorPort, compose_with_advisor,
};
pub use bundle::{
    BundleLoadError, BundleOwnerDoc, BundleSignError, DEFAULT_TEAM_REQUIRED_SIGNERS,
    EngineBundleLoader, LoadedPolicy, PLATFORM_REQUIRED_SIGNERS, POLICY_BUNDLE_SCHEMA_VERSION,
    PolicyBundleDocument, VerifiedPolicyBundle, rollback_policy_bundle, sign_policy_bundle,
};
pub use rollout::{
    CanaryObservation, CanaryThresholds, ConvergenceStatus, ConvergenceTracker, RollbackCause,
    RolloutError, RolloutStage, StagedRollout, TrafficMetrics,
};
pub use schema_gen::{
    GeneratedSchema, SchemaGenError, ToolOpaqueProperty, ToolSchemaSpec, generate_policy_schema,
    schema_digest,
};
pub use shadow::{
    DecisionOutcomeClass, OverriddenPermit, PublishLintReport, ShadowCase, ShadowChange,
    ShadowDecision, ShadowReport, lint_for_publish, run_shadow_evaluation, team_owner,
};
