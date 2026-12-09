//! Policy Administration Point (`pap`) and restrict-only External Policy Advisor
//! (`policy-advisor`) for Nexus TatarusGate.
//!
//! # Security Invariants
//!
//! 1. **One library evaluates (`POL-053`, `RMP-049`)**: Every publish-time proof,
//!    static lint check, shadow evaluation, and rollback verification links and
//!    runs [`tatarus_policy`] directly, so a request evaluated before signing gets
//!    the decision a running Engine gives it. The publish-time proofs are
//!    conservative static checks and evaluated probes, not formal proofs: what
//!    they accept holds on every Engine only as far as they are right (see
//!    [`proofs`]).
//! 2. **Three mandatory signing proofs (`POL-060..065`)**: Before any policy
//!    bundle is signed, [`proofs`] checks:
//!    - **Team confinement (`POL-061`)**: Every team `permit` is confined to that
//!      team's own principals and resources; any permit that can match a foreign
//!      team's agent or tool is refused with a concrete counterexample verified
//!      through [`tatarus_policy::evaluate`].
//!    - **Floor monotonicity (`POL-062`)**: Every rule of the previous platform
//!      floor is matched by a candidate rule that, reading each condition as true
//!      or false, matches at least the requests it matched and denies or holds
//!      them at least as strongly (a conservative syntactic check, with probes
//!      evaluated on both floors), unless two distinct
//!      [`tatarus_trust::Role::PolicySigner`] signers explicitly declare the rule
//!      identifier in `floor_exceptions`. The candidate schema may not retype,
//!      remove, make optional or newly declare an attribute that a previous floor
//!      rule reads, unless that exception names every previous floor rule that
//!      reads it (a rule that only tests it with `has` is not concerned by a
//!      change of its type alone); an attribute that no previous floor rule reads
//!      may change. Because an evaluation error denies and Cedar evaluates
//!      conditions in order, a previous floor rule must be kept exactly as it was
//!      or excepted when any construct in its conditions is not on a list known
//!      to be free of evaluation errors ([`FallibleConstruct`]): literals,
//!      variables and attribute paths from them, the boolean, comparison, set,
//!      `in`, `has`, `hasTag`, `like`, `is` and `if` forms, `Long` arithmetic on
//!      literals that does not overflow, and `decimal` and `ip` on a string
//!      literal with their methods. Anything else holds the rule, such as `Long`
//!      arithmetic on anything but literals, an attribute of an entity the rule
//!      names, `getTag`, or a `datetime` or `duration` operation. So, for a
//!      request valid under both schemas, what the previous floor's non-excepted
//!      rules deny or hold, the candidate floor denies or holds at least as
//!      strongly, as far as the check's patterns and that list are right.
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
//! 5. **Restrict-only External OPA Policy Advisor (`POL-009`, `POL-020`, `POL-023`,
//!    `POL-029..036`, `POL-043`, `POL-044`, `POL-047`, `RMP-048`)**: Runs third,
//!    never on a Cedar `Deny`, enforces a `5 ms` same-host / `<= 50 ms` remote
//!    deadline (`503` + `Retry-After` on timeout vs `403` `policy_error` on
//!    malformed or rule-less `require_approval`), and can never mint a
//!    [`tatarus_policy::Permit`] or weaken a Cedar `Deny` or `RequireApproval`.

pub mod advisor;
pub mod bundle;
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
    ActiveBundle, BundleLoadError, BundleSignError, EngineBundleLoader, MIN_PLATFORM_SIGNERS,
    MIN_TEAM_SIGNERS, PLATFORM_VERSION_SCOPE, POLICY_BUNDLE_SCHEMA, POLICY_VERSION_KIND,
    PolicyBundleDocument, PolicyBundleKind, TeamBundleEntry, compile_team_json_rules,
    rollback_platform_bundle, rollback_platform_bundle_with_inventory, sign_platform_bundle,
    sign_team_bundle, team_version_scope, verify_policy_bundle_envelope,
};
pub use proofs::{
    AttributeRedeclaration, ConfinementAxis, ConfinementCounterexample, FallibleConstruct,
    FloorCounterexample, OutcomeSummary, PapLintFinding, PapLintKind, ProofError, ProofReport,
    TeamInventory, lint_bundle, prove_platform_bundle, prove_team_bundle,
};
pub use rollout::{
    CanaryOutcome, CanaryThresholds, DecisionDiff, EngineBundleFreshness, EngineNodeStatus,
    FreshnessTimestampBundle, PublishedBundleRecord, ROLLOUT_ALERT_HALF_WINDOW_MS,
    ROLLOUT_WINDOW_MS, RecordedRequest, RolloutError, RolloutPipeline, RolloutStage, ShadowReport,
    TrafficWindow, check_engine_bundle_freshness, check_fleet_rollout_lag, shadow_evaluate,
};
pub use schema_gen::{
    CedarAttrType, DeclaredToolArgument, SchemaGenError, generate_policy_schema,
    generate_policy_schema_from_backends,
};
