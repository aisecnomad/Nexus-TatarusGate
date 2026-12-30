//! Policy Administration Point (`pap`) and restrict-only External Policy Advisor
//! (`policy-advisor`) for Nexus TatarusGate.
//!
//! # Security Invariants
//!
//! 1. **One library evaluates (`POL-053`, `RMP-049`)**: Every publish-time proof,
//!    static lint check, shadow evaluation, and rollback verification links and
//!    runs [`tatarus_policy`] directly. A property proved before signing holds on
//!    every running Engine.
//! 2. **Three mandatory signing proofs (`POL-060..065`)**: Before any policy
//!    bundle is signed, [`proofs`] proves:
//!    - **Team confinement (`POL-061`)**: Every team `permit` is confined to that
//!      team's own principals and resources; any permit that can match a foreign
//!      team's agent or tool is refused with a concrete counterexample verified
//!      through [`tatarus_policy::evaluate`].
//!    - **Floor monotonicity (`POL-062`)**: Every request that the previous
//!      platform floor denied or held is still denied or held with at least equal
//!      strength by the candidate floor, unless two distinct [`tatarus_trust::Role::PolicySigner`]
//!      signers explicitly declare the rule identifier in `floor_exceptions`.
//!    - **Non-skippable guarded forbids (`POL-055`, `POL-056`, `POL-063`)**: Every
//!      restricting rule guards every optional attribute it reads without `||`
//!      short-circuit bypasses, pairs unqualified `amount` comparisons with an
//!      ISO 4217 check on the `currency` attribute beside the amount, in the same
//!      `context.input` record (`POL-070`), and pairs financial per-call
//!      thresholds with Registry velocity limits (`POL-123`). Both look for the
//!      amount anywhere in the operands of a comparison, a `decimal` ordering
//!      method or `contains`, `containsAll` or `containsAny`, so wrapping it in
//!      arithmetic, an `if` or a set does not hide it, and refuse an attribute
//!      read from a record the proof cannot name.
//! 3. **Two-signer DSSE bundles & anti-rollback (`POL-131`, `POL-139`, `POL-140`,
//!    `MODE-153..159`)**: Platform bundles require at least two distinct human
//!    signers holding [`tatarus_trust::Role::PolicySigner`] over canonical RFC 8785
//!    JSON inside DSSE (`application/vnd.tatarusgate.policy-bundle.v1+json`).
//!    [`EngineBundleLoader`] enforces monotonic versions via
//!    [`tatarus_trust::VersionGuard`] and retains the last good bundle on any error.
//!    Rollbacks re-sign the last good bundle content under a strictly higher
//!    version (`tatarusctl policy rollback`).
//! 4. **Staged rollout, shadow diff & freshness window (`POL-134..142`,
//!    `MODE-162..170`, `RMP-052`)**: Candidate bundles advance strictly through
//!    `Lint -> Proofs -> Scenarios -> Shadow -> Canary -> Published`, roll back
//!    automatically on canary denial/error jumps, require fleet-wide
//!    `annotationSemantics` support before publication, and enforce the 15-minute
//!    rollout freshness window (7.5-minute lag alert, 15-minute `503` high-impact
//!    and new-delegation restriction).
//! 5. **Restrict-only External Policy Advisor (`POL-009`, `POL-020`, `POL-023`,
//!    `POL-029..036`, `POL-043`, `POL-044`, `POL-047`, `RMP-048`)**: Runs third,
//!    never on a Cedar `Deny`, enforces a `5 ms` same-host / `<= 50 ms` remote
//!    deadline (`503` + `Retry-After` on timeout vs `403` `policy_error` on
//!    malformed or rule-less `require_approval`), and can never mint a
//!    [`tatarus_policy::Permit`] or weaken a Cedar `Deny` or `RequireApproval`.

pub mod advisor;
pub mod bundle;
pub mod floor;
pub mod proofs;
pub mod rollout;
pub mod schema_gen;

pub use advisor::{
    ADVISOR_REQUEST_SCHEMA, ADVISOR_RESPONSE_SCHEMA, AdvisorConfig, AdvisorConfigError,
    AdvisorFault, AdvisorHoldSpec, AdvisorPlacement, AdvisorPort, AdvisorRequest,
    AdvisorTransportError, AdvisorVerdict, ComposedDecision, ComposedOutcome, HeldCall,
    MAX_ADVISOR_RESPONSE_BYTES, MAX_REMOTE_DEADLINE_MS, SAME_HOST_DEADLINE_MS,
    evaluate_with_advisor, parse_advisor_response,
};
pub use bundle::{
    ActiveBundle, BundleLoadError, BundleSignError, CosignRollbackRequest, EngineBundleLoader,
    FloorPublication, MIN_PLATFORM_SIGNERS, MIN_TEAM_SIGNERS, PLATFORM_VERSION_SCOPE,
    POLICY_BUNDLE_SCHEMA, POLICY_VERSION_KIND, PolicyBundleDocument, PolicyBundleKind,
    SignedFloorPublication, TeamBundleEntry, compile_team_json_rules, rollback_platform_bundle,
    rollback_platform_bundle_with_inventory, sign_platform_bundle, sign_team_bundle,
    team_version_scope, verify_policy_bundle_envelope,
};
pub use floor::RELEASE_1A_FLOOR;
pub use proofs::{
    ConfinementAxis, ConfinementCounterexample, FloorCheck, FloorCounterexample, OutcomeSummary,
    PapLintFinding, PapLintKind, ProofError, ProofReport, TeamInventory, lint_bundle,
    prove_platform_bundle, prove_team_bundle,
};
pub use rollout::{
    CanaryOutcome, CanaryThresholds, DecisionDiff, EngineBundleFreshness, EngineNodeStatus,
    FreshnessTimestampBundle, MAX_FRESHNESS_FUTURE_SKEW_MS, MAX_FRESHNESS_STATEMENT_AGE_MS,
    PublishedBundleRecord, ROLLOUT_ALERT_HALF_WINDOW_MS, ROLLOUT_WINDOW_MS, RecordedRequest,
    RolloutError, RolloutPipeline, RolloutStage, ShadowReport, TrafficWindow,
    check_engine_bundle_freshness, check_fleet_rollout_lag, shadow_evaluate,
};
pub use schema_gen::{
    CedarAttrType, DeclaredToolArgument, SchemaGenError, generate_policy_schema,
    generate_policy_schema_from_backends,
};
