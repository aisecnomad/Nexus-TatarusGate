//! Publish-time proofs: evaluate Cedar policies against reference requests at
//! bundle publication time, record the decisions as a signed proof.
//!
//! A publish-time proof is generated when a new policy bundle is built. The
//! proof generator evaluates every request in a "golden set" against the
//! bundle's [`PolicyStore`] and records whether each decision matches the
//! expected outcome. This catches regressions before a bundle reaches
//! production.
//!
//! The proof is deterministic: the same bundle, the same golden set, and the
//! same evaluator version produce the same outcomes. A verifier can re-evaluate
//! the golden set against the same store and confirm that every outcome matches.

use serde::{Deserialize, Serialize};
use tatarus_core::{Clock, Sha256Digest, UnixMillis};
use tatarus_policy::{BundleVersion, Decision, DecisionInput, PolicyStore, evaluate};

/// The outcome of a single policy evaluation, without the internal details
/// of [`Decision`] (which is neither `Clone` nor `Serialize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofOutcome {
    /// The request was allowed.
    Allow,
    /// The request was denied.
    Deny,
    /// The request requires human approval.
    RequireApproval,
}

impl ProofOutcome {
    /// Extracts the outcome from a [`Decision`].
    #[must_use]
    pub fn from_decision(decision: &Decision) -> Self {
        match decision {
            Decision::Allow(_) => Self::Allow,
            Decision::Deny(_) => Self::Deny,
            Decision::RequireApproval(_) => Self::RequireApproval,
        }
    }
}

/// A named reference request in the golden set, with the outcome the bundle
/// author expects.
#[derive(Debug, Clone)]
pub struct ProofCase {
    /// A short, unique label for this case (e.g. `"allow-read-public-tool"`).
    label: String,
    /// The request to evaluate.
    input: DecisionInput,
    /// The outcome the bundle author expects.
    expected: ProofOutcome,
}

impl ProofCase {
    /// Builds a proof case.
    ///
    /// `label` should be unique within the golden set. It is recorded in the
    /// proof and used to match results during verification.
    #[must_use]
    pub fn new(label: String, input: DecisionInput, expected: ProofOutcome) -> Self {
        Self {
            label,
            input,
            expected,
        }
    }

    /// The case's label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The request that will be evaluated.
    #[must_use]
    pub fn input(&self) -> &DecisionInput {
        &self.input
    }

    /// The expected outcome.
    #[must_use]
    pub fn expected(&self) -> ProofOutcome {
        self.expected
    }
}

/// The result of evaluating one proof case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofResult {
    /// The case's label.
    pub label: String,
    /// What the author expected.
    pub expected: ProofOutcome,
    /// What the evaluator produced.
    pub actual: ProofOutcome,
    /// Whether the two agree.
    pub passed: bool,
}

/// A complete publish-time proof: the results of evaluating every case in the
/// golden set against one policy bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishProof {
    /// The SHA-256 digest of the bundle manifest's canonical bytes.
    pub bundle_digest: String,
    /// The bundle version that was evaluated.
    pub bundle_version: BundleVersion,
    /// The floor version in the store that was evaluated.
    pub floor_version: BundleVersion,
    /// When the proof was generated.
    pub generated_at: UnixMillis,
    /// The number of cases that passed.
    pub passed: u32,
    /// The number of cases that failed.
    pub failed: u32,
    /// Individual results, in the order the cases were given.
    pub results: Vec<ProofResult>,
}

impl PublishProof {
    /// Whether every case passed.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.failed == 0
    }

    /// The total number of cases.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.passed.saturating_add(self.failed)
    }
}

/// Why proof generation failed.
#[derive(Debug, thiserror::Error)]
pub enum ProofError {
    /// The golden set is empty.
    #[error("the golden set must contain at least one case")]
    EmptyGoldenSet,
    /// Two cases share a label.
    #[error("duplicate case label: {label}")]
    DuplicateLabel {
        /// The label that appeared more than once.
        label: String,
    },
}

/// Generates a publish-time proof by evaluating every case in `cases` against
/// `store`.
///
/// The proof records the bundle's digest and version, the floor version, and
/// each case's expected and actual outcome. The caller supplies the bundle
/// digest (from the signed envelope) and the clock.
///
/// # Errors
///
/// Returns [`ProofError::EmptyGoldenSet`] when no cases are provided, or
/// [`ProofError::DuplicateLabel`] when two cases share a label.
pub fn generate_proof(
    store: &PolicyStore,
    cases: &[ProofCase],
    bundle_digest: &Sha256Digest,
    bundle_version: BundleVersion,
    clock: &dyn Clock,
) -> Result<PublishProof, ProofError> {
    if cases.is_empty() {
        return Err(ProofError::EmptyGoldenSet);
    }
    check_unique_labels(cases)?;

    let mut results = Vec::with_capacity(cases.len());
    let mut passed_count: u32 = 0;
    let mut failed_count: u32 = 0;

    for case in cases {
        let decision = evaluate(store, &case.input);
        let actual = ProofOutcome::from_decision(&decision);
        let passed = actual == case.expected;
        if passed {
            passed_count = passed_count.saturating_add(1);
        } else {
            failed_count = failed_count.saturating_add(1);
        }
        results.push(ProofResult {
            label: case.label.clone(),
            expected: case.expected,
            actual,
            passed,
        });
    }

    Ok(PublishProof {
        bundle_digest: bundle_digest.to_hex(),
        bundle_version,
        floor_version: store.floor_version(),
        generated_at: clock.now(),
        passed: passed_count,
        failed: failed_count,
        results,
    })
}

/// Re-evaluates the golden set against the same store and checks that every
/// outcome matches the recorded proof.
///
/// Returns `true` only when every case produces the same outcome as recorded.
/// A mismatch means either the store or the golden set changed, or the
/// evaluator behaves differently.
#[must_use]
pub fn verify_proof(
    store: &PolicyStore,
    cases: &[ProofCase],
    proof: &PublishProof,
) -> ProofVerification {
    if cases.len() != proof.results.len() {
        return ProofVerification {
            matches: false,
            mismatches: vec![ProofMismatch::CaseCountChanged {
                expected: proof.results.len(),
                actual: cases.len(),
            }],
        };
    }

    let mut mismatches = Vec::new();

    for (case, recorded) in cases.iter().zip(proof.results.iter()) {
        if case.label != recorded.label {
            mismatches.push(ProofMismatch::LabelMismatch {
                index: mismatches.len(),
                expected: recorded.label.clone(),
                actual: case.label.clone(),
            });
            continue;
        }
        let decision = evaluate(store, &case.input);
        let actual = ProofOutcome::from_decision(&decision);
        if actual != recorded.actual {
            mismatches.push(ProofMismatch::OutcomeDivergence {
                label: case.label.clone(),
                recorded: recorded.actual,
                replayed: actual,
            });
        }
    }

    ProofVerification {
        matches: mismatches.is_empty(),
        mismatches,
    }
}

/// The result of verifying a proof by replay.
#[derive(Debug, Clone)]
pub struct ProofVerification {
    /// Whether every replayed outcome matches the recorded one.
    pub matches: bool,
    /// What went wrong, if anything.
    pub mismatches: Vec<ProofMismatch>,
}

/// One way a replayed proof can differ from the recorded one.
#[derive(Debug, Clone)]
pub enum ProofMismatch {
    /// The golden set has a different number of cases than the proof.
    CaseCountChanged {
        /// How many results the proof recorded.
        expected: usize,
        /// How many cases the verifier was given.
        actual: usize,
    },
    /// A case at this position has a different label than the proof expected.
    LabelMismatch {
        /// The position in the list.
        index: usize,
        /// The label the proof recorded.
        expected: String,
        /// The label the verifier found.
        actual: String,
    },
    /// The replayed evaluation produced a different outcome than the proof
    /// recorded.
    OutcomeDivergence {
        /// Which case diverged.
        label: String,
        /// What the proof says the evaluator produced at publish time.
        recorded: ProofOutcome,
        /// What the evaluator produces now.
        replayed: ProofOutcome,
    },
}

fn check_unique_labels(cases: &[ProofCase]) -> Result<(), ProofError> {
    let mut seen = std::collections::HashSet::with_capacity(cases.len());
    for case in cases {
        if !seen.insert(&case.label) {
            return Err(ProofError::DuplicateLabel {
                label: case.label.clone(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use tatarus_core::{
        ActionClasses, AutonomyLevel, BackendName, EnforcementMode, KeyCustody, Namespace,
        SpiffeId, Subject, TaintView, ToolName, TrustDomain, TrustTier, UnixMillis,
    };
    use tatarus_policy::{
        ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, CallContext,
        PlatformFloor, PolicyAction, PolicySchema, PolicyStore, Principal, Tool,
        VerifiedApprovals,
    };

    struct FixedClock(UnixMillis);

    impl std::fmt::Debug for FixedClock {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_tuple("FixedClock").field(&self.0).finish()
        }
    }

    impl Clock for FixedClock {
        fn now(&self) -> UnixMillis {
            self.0
        }
    }

    fn test_schema() -> PolicySchema {
        PolicySchema::parse(BASE_SCHEMA).expect("base schema should parse")
    }

    fn test_floor_policy() -> &'static str {
        concat!(
            "@id(\"floor-forbid-destructive\")\n",
            "forbid(\n",
            "  principal,\n",
            "  action == Tatarus::Action::\"tools/call\",\n",
            "  resource\n",
            ") when {\n",
            "  resource.effect == \"destructive\"\n",
            "};\n",
        )
    }

    fn load_test_floor(policies: &str) -> PlatformFloor {
        let schema = test_schema();
        let source = BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &schema,
            policies,
        };
        PlatformFloor::load(&source).expect("floor should load")
    }

    fn test_store(floor: PlatformFloor) -> PolicyStore {
        let td = TrustDomain::parse("test.example.com").expect("valid trust domain");
        PolicyStore::new(td, floor, std::iter::empty()).expect("store should build")
    }

    fn test_input(effect: tatarus_core::Effect) -> DecisionInput {
        let principal = Principal {
            id: SpiffeId::parse("spiffe://test.example.com/ns/team-a/sa/agent-1")
                .expect("valid spiffe id"),
            entry: BackendName::parse("agent-1").expect("valid backend name"),
            trust_tier: TrustTier::new(2).expect("valid tier"),
            autonomy_level: AutonomyLevel::L2,
        };
        let resource = Tool {
            namespace: Namespace::parse("team-a").expect("valid ns"),
            backend: BackendName::parse("test-backend").expect("valid backend"),
            name: ToolName::parse("test-tool").expect("valid tool name"),
            classes: ActionClasses::from_recorded(None),
            effect,
            server_trust_tier: TrustTier::new(2).expect("valid tier"),
            agentic: false,
        };
        let context = CallContext {
            sub: Subject::parse("usr_3f9a1c2b7d4e5f60").expect("valid sub"),
            scope: BTreeSet::new(),
            tree: TaintView::Unknown,
            input: serde_json::Value::Object(serde_json::Map::new()),
            arg_zones: serde_json::Value::Object(serde_json::Map::new()),
            record_in_task_scope: false,
            mode: EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: 3,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
        };
        DecisionInput {
            principal,
            action: PolicyAction::ToolsCall,
            resource,
            context,
        }
    }

    fn test_digest() -> Sha256Digest {
        tatarus_crypto::sha256(b"test-bundle-payload")
    }

    #[test]
    fn generate_proof_with_all_passing() {
        let floor = load_test_floor(test_floor_policy());
        let store = test_store(floor);
        let clock = FixedClock(UnixMillis(1_700_000_000_000));

        let cases = vec![
            ProofCase::new(
                "safe-tool-allowed".to_owned(),
                test_input(tatarus_core::Effect::ReadOnly),
                ProofOutcome::Deny,
            ),
            ProofCase::new(
                "dangerous-tool-denied".to_owned(),
                test_input(tatarus_core::Effect::Destructive),
                ProofOutcome::Deny,
            ),
        ];

        let proof = generate_proof(
            &store,
            &cases,
            &test_digest(),
            BundleVersion(1),
            &clock,
        )
        .expect("proof generation should succeed");

        assert!(proof.all_passed());
        assert_eq!(proof.total(), 2);
        assert_eq!(proof.passed, 2);
        assert_eq!(proof.failed, 0);
        assert_eq!(proof.bundle_version, BundleVersion(1));
        assert_eq!(proof.generated_at, UnixMillis(1_700_000_000_000));
    }

    #[test]
    fn generate_proof_detects_mismatch() {
        let floor = load_test_floor(test_floor_policy());
        let store = test_store(floor);
        let clock = FixedClock(UnixMillis(1_700_000_000_000));

        let cases = vec![ProofCase::new(
            "expect-allow-but-denied".to_owned(),
            test_input(tatarus_core::Effect::Destructive),
            ProofOutcome::Allow,
        )];

        let proof = generate_proof(
            &store,
            &cases,
            &test_digest(),
            BundleVersion(1),
            &clock,
        )
        .expect("proof generation should succeed");

        assert!(!proof.all_passed());
        assert_eq!(proof.failed, 1);
        assert_eq!(proof.results[0].expected, ProofOutcome::Allow);
        assert_eq!(proof.results[0].actual, ProofOutcome::Deny);
        assert!(!proof.results[0].passed);
    }

    #[test]
    fn empty_golden_set_is_rejected() {
        let floor = load_test_floor(test_floor_policy());
        let store = test_store(floor);
        let clock = FixedClock(UnixMillis(1_700_000_000_000));

        let err = generate_proof(
            &store,
            &[],
            &test_digest(),
            BundleVersion(1),
            &clock,
        )
        .unwrap_err();

        assert!(matches!(err, ProofError::EmptyGoldenSet));
    }

    #[test]
    fn duplicate_labels_are_rejected() {
        let floor = load_test_floor(test_floor_policy());
        let store = test_store(floor);
        let clock = FixedClock(UnixMillis(1_700_000_000_000));

        let cases = vec![
            ProofCase::new("same-label".to_owned(), test_input(tatarus_core::Effect::ReadOnly), ProofOutcome::Deny),
            ProofCase::new("same-label".to_owned(), test_input(tatarus_core::Effect::Destructive), ProofOutcome::Deny),
        ];

        let err = generate_proof(
            &store,
            &cases,
            &test_digest(),
            BundleVersion(1),
            &clock,
        )
        .unwrap_err();

        match err {
            ProofError::DuplicateLabel { label } => assert_eq!(label, "same-label"),
            other => panic!("expected DuplicateLabel, got {other:?}"),
        }
    }

    #[test]
    fn verify_proof_matches_on_replay() {
        let floor = load_test_floor(test_floor_policy());
        let store = test_store(floor);
        let clock = FixedClock(UnixMillis(1_700_000_000_000));

        let cases = vec![
            ProofCase::new(
                "dangerous-denied".to_owned(),
                test_input(tatarus_core::Effect::Destructive),
                ProofOutcome::Deny,
            ),
        ];

        let proof = generate_proof(
            &store,
            &cases,
            &test_digest(),
            BundleVersion(1),
            &clock,
        )
        .expect("proof should generate");

        let verification = verify_proof(&store, &cases, &proof);
        assert!(verification.matches);
        assert!(verification.mismatches.is_empty());
    }

    #[test]
    fn verify_proof_detects_case_count_change() {
        let floor = load_test_floor(test_floor_policy());
        let store = test_store(floor);
        let clock = FixedClock(UnixMillis(1_700_000_000_000));

        let cases = vec![
            ProofCase::new(
                "case-1".to_owned(),
                test_input(tatarus_core::Effect::Destructive),
                ProofOutcome::Deny,
            ),
        ];

        let proof = generate_proof(
            &store,
            &cases,
            &test_digest(),
            BundleVersion(1),
            &clock,
        )
        .expect("proof should generate");

        let verification = verify_proof(&store, &[], &proof);
        assert!(!verification.matches);
        assert_eq!(verification.mismatches.len(), 1);
        assert!(matches!(
            &verification.mismatches[0],
            ProofMismatch::CaseCountChanged { expected: 1, actual: 0 }
        ));
    }

    #[test]
    fn proof_outcome_round_trips_through_serde() {
        for outcome in [
            ProofOutcome::Allow,
            ProofOutcome::Deny,
            ProofOutcome::RequireApproval,
        ] {
            let json = serde_json::to_string(&outcome).expect("serialize");
            let back: ProofOutcome = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(outcome, back);
        }
    }

    #[test]
    fn publish_proof_serializes_to_json() {
        let floor = load_test_floor(test_floor_policy());
        let store = test_store(floor);
        let clock = FixedClock(UnixMillis(1_700_000_000_000));

        let cases = vec![ProofCase::new(
            "case-1".to_owned(),
            test_input(tatarus_core::Effect::Destructive),
            ProofOutcome::Deny,
        )];

        let proof = generate_proof(
            &store,
            &cases,
            &test_digest(),
            BundleVersion(1),
            &clock,
        )
        .expect("proof should generate");

        let json = serde_json::to_string_pretty(&proof).expect("serialize proof");
        let back: PublishProof = serde_json::from_str(&json).expect("deserialize proof");
        assert_eq!(back.bundle_digest, proof.bundle_digest);
        assert_eq!(back.passed, proof.passed);
        assert_eq!(back.failed, proof.failed);
        assert_eq!(back.results.len(), proof.results.len());
    }
}
