//! Signed policy bundles, Engine bundle loading with [`VersionGuard`] anti-rollback,
//! and higher-version rollback re-signing (`POL-051..052`, `POL-131`, `POL-139..140`,
//! `MODE-153..159`, `MODE-170`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Namespace, PersonId, RuleId, Sha256Digest, TrustDomain, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleOwner, BundleSource, BundleVersion, LoadError, PlatformFloor,
    PolicySchema, PolicyStore, RuleSetError, SchemaError, StoreError, TeamPolicy, compile_rules,
};
use tatarus_trust::{
    MAX_STATEMENT_BYTES, MAX_VERSION, Role, RollbackError, StatementError, StatementSigner,
    TrustRoots, VerifiedStatement, VersionGuard, payload_type, sign_statement, verify_and_parse,
};

use crate::proofs::{
    PlatformProofInput, ProofError, ProofReport, TeamInventory, prove_platform_bundle,
    prove_team_bundle,
};

/// Schema identifier of a signed policy bundle JSON payload.
pub const POLICY_BUNDLE_SCHEMA: &str = "tatarusgate/policy-bundle/v1";

/// `VersionGuard` kind string for policy bundles.
pub const POLICY_VERSION_KIND: &str = "policy-bundle";

/// `VersionGuard` scope string for platform/deployment policy bundles.
pub const PLATFORM_VERSION_SCOPE: &str = "platform";

/// Minimum distinct human [`Role::PolicySigner`] signers required on a platform bundle (`POL-131`, `MODE-157`).
pub const MIN_PLATFORM_SIGNERS: usize = 2;

/// Minimum distinct human [`Role::PolicySigner`] signers required on a standalone team bundle.
pub const MIN_TEAM_SIGNERS: usize = 1;

const ENVELOPE_LIMITS: Limits = Limits::new(MAX_STATEMENT_BYTES, 64, 1_000_000);

/// Returns the `VersionGuard` scope string for a standalone team bundle (`"team:<namespace>"`).
#[must_use]
pub fn team_version_scope(namespace: &Namespace) -> String {
    format!("team:{namespace}")
}

/// One team's policy text inside an atomic platform bundle, ordered canonically by `namespace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamBundleEntry {
    /// Owning team namespace.
    pub namespace: Namespace,
    /// Validated Cedar policy text for this team.
    pub cedar: String,
}

/// Payload body distinguishing an atomic platform bundle from a standalone team bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "bundle_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyBundleKind {
    /// Atomic platform floor + team policy bundle requiring at least 2 distinct signers (`POL-131`).
    Platform {
        /// Platform floor Cedar text (forbids and approval holds only, `POL-039`).
        floor_cedar: String,
        /// Sorted team bundles evaluated alongside `floor_cedar`.
        teams: Vec<TeamBundleEntry>,
        /// Sorted floor rule exceptions explicitly co-signed by both signers (`POL-062`).
        floor_exceptions: Vec<RuleId>,
    },
    /// Standalone team policy bundle confined to `namespace`.
    Team {
        /// Owning team namespace.
        namespace: Namespace,
        /// Team Cedar policy text.
        cedar: String,
    },
}

/// Canonical JSON document carried inside a DSSE [`payload_type::POLICY_BUNDLE`] envelope.
///
/// Contains zero optional fields so that every accepted value has strictly one
/// canonical RFC 8785 byte representation, and forbids unknown fields (`MODE-159` —
/// watch-list material can never be embedded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleDocument {
    /// Fixed schema identifier (`"tatarusgate/policy-bundle/v1"`).
    pub schema: String,
    /// Deployment trust domain governed by this bundle.
    pub trust_domain: TrustDomain,
    /// Monotonic bundle version (`1..=MAX_VERSION`).
    pub version: u64,
    /// Annotation semantics version required on every Engine (`POL-051`).
    pub annotation_semantics: u32,
    /// Strict Cedar `.cedarschema` text against which every rule was proved.
    pub policy_schema: String,
    /// `true` when produced by `rollback_platform_bundle` (`POL-139`, `MODE-158`, `MODE-170`).
    pub is_rollback: bool,
    /// Platform or standalone team bundle content.
    pub kind: PolicyBundleKind,
}

impl PolicyBundleDocument {
    fn check_trust_domain(&self, expected: &TrustDomain) -> Result<(), BundleLoadError> {
        if &self.trust_domain != expected {
            return Err(BundleLoadError::TrustDomainMismatch {
                expected: expected.clone(),
                found: self.trust_domain.clone(),
            });
        }
        Ok(())
    }
}

/// Compiles JSON v1 team rules to Cedar text (`POL-022`, `POL-025`, `POL-026`) ready for
/// [`prove_team_bundle`] or [`sign_platform_bundle`].
///
/// # Errors
/// Returns [`RuleSetError`] reported by [`tatarus_policy::compile_rules`].
pub fn compile_team_json_rules(
    namespace: &Namespace,
    json_rules: &str,
) -> Result<String, RuleSetError> {
    compile_rules(&BundleOwner::Team(namespace.clone()), json_rules)
}

/// Why signing a policy bundle failed.
#[derive(Debug, thiserror::Error)]
pub enum BundleSignError {
    /// Version is zero or exceeds [`MAX_VERSION`].
    #[error("bundle version {0} is outside valid range 1..={MAX_VERSION}")]
    InvalidVersion(u64),
    /// Duplicate team namespaces in `teams`.
    #[error("duplicate team namespace `{0}` in platform bundle")]
    DuplicateTeam(Namespace),
    /// Cedar schema text failed [`PolicySchema::parse`].
    #[error("invalid policy schema: {0}")]
    Schema(#[from] SchemaError),
    /// Publish-time proofs (`POL-060..064`, `POL-070`, `POL-123`) failed.
    #[error("publish-time proof failed: {0}")]
    Proof(#[from] ProofError),
    /// Canonical JSON encoding or round-trip verification failed.
    #[error("canonical encoding failed: {0}")]
    Canonical(String),
    /// DSSE signing or [`TrustRoots`] signer/role threshold check failed (`POL-131`, `MODE-157`).
    #[error("signature verification failed: {0}")]
    Statement(#[from] StatementError),
    /// Rollback target version is not strictly higher than both `last_good` and `current_version`.
    #[error("rollback version {requested} must exceed highest known version {highest}")]
    RollbackVersionNotHigher {
        /// Requested target version.
        requested: u64,
        /// Highest known version (`max(last_good, current)`).
        highest: u64,
    },
    /// Attempted to roll back a non-platform bundle or mismatched trust domain.
    #[error("invalid rollback source bundle: {0}")]
    InvalidRollbackSource(&'static str),
}

/// Parameters for signing a platform policy bundle.
pub struct SignPlatformRequest<'a> {
    /// Deployment trust domain.
    pub trust_domain: TrustDomain,
    /// Monotonic version (`>= 1`).
    pub version: BundleVersion,
    /// Validated Cedar [`PolicySchema`].
    pub schema: &'a PolicySchema,
    /// Platform floor Cedar text.
    pub floor_cedar: String,
    /// Team bundles included in this platform bundle.
    pub teams: Vec<TeamBundleEntry>,
    /// Previous `(floor_cedar, floor_schema)` when updating an existing floor (`POL-062`).
    pub previous_floor: Option<(&'a str, &'a PolicySchema)>,
    /// Floor rule exceptions explicitly co-signed by both signers (`POL-062`).
    pub floor_exceptions: Vec<RuleId>,
    /// Optional Registry-backed team inventory for backend confinement and velocity checks.
    pub inventory: &'a TeamInventory,
    /// Optional recorded request corpus for floor monotonicity replay.
    pub recorded_corpus: &'a [tatarus_policy::DecisionInput],
    /// Pinned [`TrustRoots`] against which signer roles and person count (`>= 2`) are verified.
    pub roots: &'a TrustRoots,
    /// Human [`Role::PolicySigner`] signers (`>= 2` distinct people).
    pub signers: &'a [&'a dyn Signer],
    /// Verification timestamp for key expiry checks.
    pub as_of: UnixMillis,
}

/// Proves and signs an atomic platform policy bundle (`POL-060..064`, `POL-131`, `MODE-157`).
///
/// Refuses to sign unless all three proofs pass AND at least two distinct human
/// [`Role::PolicySigner`] principals in `roots` sign the canonical DSSE envelope.
///
/// # Errors
/// Returns [`BundleSignError`] on invalid version, duplicate teams, proof failure,
/// or fewer than two distinct [`Role::PolicySigner`] signers.
pub fn sign_platform_bundle(
    mut req: SignPlatformRequest<'_>,
) -> Result<(Envelope, ProofReport, Vec<StatementSigner>), BundleSignError> {
    validate_version(req.version.0)?;

    // Sort and deduplicate teams and exceptions deterministically for canonical representation.
    req.teams.sort_by(|a, b| a.namespace.cmp(&b.namespace));
    let mut seen_ns = BTreeSet::new();
    for entry in &req.teams {
        if !seen_ns.insert(entry.namespace.clone()) {
            return Err(BundleSignError::DuplicateTeam(entry.namespace.clone()));
        }
    }
    let exception_set: BTreeSet<RuleId> = req.floor_exceptions.into_iter().collect();
    let sorted_exceptions: Vec<RuleId> = exception_set.into_iter().collect();

    // Count distinct `Role::PolicySigner` people BEFORE running floor-exception proof,
    // and verify the signed envelope through `verify_and_parse` right after signing.
    let distinct_people = count_distinct_policy_signers(req.roots, req.signers, req.as_of);

    let team_pairs: Vec<(Namespace, String)> = req
        .teams
        .iter()
        .map(|t| (t.namespace.clone(), t.cedar.clone()))
        .collect();

    let (_, proof_report) = prove_platform_bundle(&PlatformProofInput {
        trust_domain: &req.trust_domain,
        version: req.version,
        schema: req.schema,
        floor_cedar: &req.floor_cedar,
        teams: &team_pairs,
        previous_floor: req.previous_floor,
        floor_exceptions: &sorted_exceptions,
        distinct_signer_count: distinct_people,
        inventory: req.inventory,
        recorded_corpus: req.recorded_corpus,
    })?;

    let doc = PolicyBundleDocument {
        schema: POLICY_BUNDLE_SCHEMA.to_owned(),
        trust_domain: req.trust_domain,
        version: req.version.0,
        annotation_semantics: ANNOTATION_SEMANTICS,
        policy_schema: req.schema.text().to_owned(),
        is_rollback: false,
        kind: PolicyBundleKind::Platform {
            floor_cedar: req.floor_cedar,
            teams: req.teams,
            floor_exceptions: sorted_exceptions,
        },
    };

    let (envelope, verified) = sign_and_self_verify(
        &doc,
        req.roots,
        req.signers,
        MIN_PLATFORM_SIGNERS,
        req.as_of,
    )?;

    Ok((envelope, proof_report, verified.signers().to_vec()))
}

/// Proves and signs a standalone team policy bundle (`POL-061`, `POL-063`, `POL-064`).
///
/// # Errors
/// Returns [`BundleSignError`] on invalid version, confinement/forbid proof failure,
/// or unauthorized signer.
#[expect(
    clippy::too_many_arguments,
    reason = "standalone team bundle signing takes domain, namespace, version, schema, cedar, inventory, roots, signers, and time"
)]
pub fn sign_team_bundle(
    trust_domain: TrustDomain,
    namespace: Namespace,
    version: BundleVersion,
    schema: &PolicySchema,
    cedar: String,
    inventory: &TeamInventory,
    roots: &TrustRoots,
    signers: &[&dyn Signer],
    as_of: UnixMillis,
) -> Result<(Envelope, ProofReport, Vec<StatementSigner>), BundleSignError> {
    validate_version(version.0)?;
    let (_, report) = prove_team_bundle(
        &trust_domain,
        &namespace,
        version,
        schema,
        &cedar,
        inventory,
    )?;

    let doc = PolicyBundleDocument {
        schema: POLICY_BUNDLE_SCHEMA.to_owned(),
        trust_domain,
        version: version.0,
        annotation_semantics: ANNOTATION_SEMANTICS,
        policy_schema: schema.text().to_owned(),
        is_rollback: false,
        kind: PolicyBundleKind::Team { namespace, cedar },
    };

    let (envelope, verified) = sign_and_self_verify(&doc, roots, signers, MIN_TEAM_SIGNERS, as_of)?;
    Ok((envelope, report, verified.signers().to_vec()))
}

/// Re-signs a verified `last_good` platform bundle's exact policy content under a strictly
/// higher version (`POL-139`, `MODE-158`, `MODE-170`).
///
/// Never produces a lower version number than `last_good` or `current_bad` (when supplied).
/// Marks `is_rollback = true` so the rollout pipeline publishes it immediately upon
/// verification without waiting for a canary (`MODE-170`).
///
/// # Errors
/// Returns [`BundleSignError`] if `last_good_envelope` (or `current_envelope`) fails
/// two-signer verification, if `new_version` is not strictly higher than both, if
/// proofs fail on `last_good`, or if fewer than two distinct [`Role::PolicySigner`]s sign.
pub fn rollback_platform_bundle(
    last_good_envelope: &Envelope,
    current_envelope: Option<&Envelope>,
    new_version: Option<BundleVersion>,
    roots: &TrustRoots,
    signers: &[&dyn Signer],
    as_of: UnixMillis,
) -> Result<(Envelope, PolicyBundleDocument, Vec<StatementSigner>), BundleSignError> {
    rollback_platform_bundle_with_inventory(
        last_good_envelope,
        current_envelope,
        new_version,
        &TeamInventory::default(),
        roots,
        signers,
        as_of,
    )
}

/// Re-signs a verified `last_good` platform bundle's exact policy content under a strictly
/// higher version with an explicit Registry [`TeamInventory`] (`POL-139`, `MODE-158`,
/// `MODE-170`, `Grok-4`, `TG-AUD-016`, `F105-1,6`, `NTG-SWARM-018`).
///
/// - When `current_envelope` parses cleanly as a platform floor, computes the complete
///   co-signed `rollback_exceptions` covering BOTH removed and weakened floor rules and
///   proves `last_good` against `current_envelope`'s floor (`POL-062`).
/// - When `current_envelope` has a corrupt/unloadable schema or floor (`NTG-SWARM-018`),
///   still verifies `current_envelope`'s DSSE signatures, trust domain, and version so
///   emergency rollback is never trapped by a broken active bundle!
///
/// # Errors
/// Returns [`BundleSignError`] on signature, trust-domain, version, or proof failure.
pub fn rollback_platform_bundle_with_inventory(
    last_good_envelope: &Envelope,
    current_envelope: Option<&Envelope>,
    new_version: Option<BundleVersion>,
    inventory: &TeamInventory,
    roots: &TrustRoots,
    signers: &[&dyn Signer],
    as_of: UnixMillis,
) -> Result<(Envelope, PolicyBundleDocument, Vec<StatementSigner>), BundleSignError> {
    let (good_doc, _) = verify_policy_bundle_envelope(last_good_envelope, roots, as_of)?;
    let PolicyBundleKind::Platform {
        floor_cedar,
        teams,
        floor_exceptions: _,
    } = good_doc.kind
    else {
        return Err(BundleSignError::InvalidRollbackSource(
            "expected a platform policy bundle",
        ));
    };

    let good_schema = PolicySchema::parse(&good_doc.policy_schema)?;
    let mut highest = good_doc.version;
    let mut rollback_exceptions = Vec::new();
    let mut parsed_current_floor: Option<(String, PolicySchema)> = None;

    if let Some(cur_env) = current_envelope {
        let (cur_doc, _) = verify_policy_bundle_envelope(cur_env, roots, as_of)?;
        if cur_doc.trust_domain != good_doc.trust_domain {
            return Err(BundleSignError::InvalidRollbackSource(
                "current bundle belongs to another trust domain",
            ));
        }
        highest = highest.max(cur_doc.version);
        if let PolicyBundleKind::Platform {
            floor_cedar: cur_floor_cedar,
            ..
        } = &cur_doc.kind
        {
            // NTG-SWARM-018 + Grok-4 / TG-AUD-016: If the bad current bundle's schema and
            // floor still load cleanly, compute exceptions for BOTH removed AND weakened
            // floor rules and run full floor monotonicity proof. If the current bundle is
            // corrupt/unloadable, fall back cleanly to standalone proof of `last_good`.
            if let Ok(cur_schema) = PolicySchema::parse(&cur_doc.policy_schema)
                && PlatformFloor::load(&BundleSource {
                    annotation_semantics: cur_doc.annotation_semantics,
                    version: BundleVersion(cur_doc.version),
                    schema: &cur_schema,
                    policies: cur_floor_cedar,
                })
                .is_ok()
                && let Ok(exceptions) = crate::proofs::compute_weakened_or_removed_floor_rules(
                    cur_floor_cedar,
                    &cur_schema,
                    &floor_cedar,
                    &good_schema,
                )
            {
                rollback_exceptions = exceptions;
                parsed_current_floor = Some((cur_floor_cedar.clone(), cur_schema));
            }
        }
    }

    let target_version = match new_version {
        Some(v) => {
            if v.0 <= highest {
                return Err(BundleSignError::RollbackVersionNotHigher {
                    requested: v.0,
                    highest,
                });
            }
            v.0
        }
        None => highest
            .checked_add(1)
            .ok_or(BundleSignError::InvalidVersion(u64::MAX))?,
    };
    validate_version(target_version)?;

    let team_pairs: Vec<(Namespace, String)> = teams
        .iter()
        .map(|t| (t.namespace.clone(), t.cedar.clone()))
        .collect();
    let distinct_people = count_distinct_policy_signers(roots, signers, as_of);
    if distinct_people < MIN_PLATFORM_SIGNERS {
        return Err(BundleSignError::Statement(
            StatementError::InsufficientSigners {
                required: MIN_PLATFORM_SIGNERS,
                found: distinct_people,
            },
        ));
    }

    let prev_floor_ref = parsed_current_floor
        .as_ref()
        .map(|(cedar, cur_schema)| (cedar.as_str(), cur_schema));
    let effective_exceptions: &[RuleId] = if prev_floor_ref.is_some() {
        &rollback_exceptions
    } else {
        &[]
    };

    // Re-verify confinement, floor monotonicity (against valid `current_envelope` with
    // two-signer co-signed rollback exceptions), and non-skippable forbid proofs.
    prove_platform_bundle(&PlatformProofInput {
        trust_domain: &good_doc.trust_domain,
        version: BundleVersion(target_version),
        schema: &good_schema,
        floor_cedar: &floor_cedar,
        teams: &team_pairs,
        previous_floor: prev_floor_ref,
        floor_exceptions: effective_exceptions,
        distinct_signer_count: distinct_people,
        inventory,
        recorded_corpus: &[],
    })?;

    let rollback_doc = PolicyBundleDocument {
        schema: POLICY_BUNDLE_SCHEMA.to_owned(),
        trust_domain: good_doc.trust_domain,
        version: target_version,
        annotation_semantics: good_doc.annotation_semantics,
        policy_schema: good_doc.policy_schema,
        is_rollback: true,
        kind: PolicyBundleKind::Platform {
            floor_cedar,
            teams,
            floor_exceptions: rollback_exceptions,
        },
    };

    let (envelope, verified) =
        sign_and_self_verify(&rollback_doc, roots, signers, MIN_PLATFORM_SIGNERS, as_of)?;

    Ok((envelope, rollback_doc, verified.signers().to_vec()))
}

/// Verifies a DSSE [`Envelope`] carrying a [`PolicyBundleDocument`] against `roots` (`POL-131`, `MODE-153`, `MODE-157`).
///
/// Enforces `MIN_PLATFORM_SIGNERS` (`2`) when the payload is a `Platform` bundle and
/// `MIN_TEAM_SIGNERS` (`1`) when it is a standalone `Team` bundle, plus exact canonical
/// round-trip byte equality and the trust domain pinned by the roots.
///
/// # Errors
/// Returns [`BundleLoadError`] if signatures, signer thresholds, schema tag, version,
/// or canonical JSON form fail verification.
pub fn verify_policy_bundle_envelope(
    envelope: &Envelope,
    roots: &TrustRoots,
    as_of: UnixMillis,
) -> Result<(PolicyBundleDocument, VerifiedStatement), BundleLoadError> {
    let (doc, verified): (PolicyBundleDocument, VerifiedStatement) = verify_and_parse(
        envelope,
        roots,
        payload_type::POLICY_BUNDLE,
        Role::PolicySigner,
        MIN_TEAM_SIGNERS,
        as_of,
    )?;

    doc.check_trust_domain(roots.trust_domain())?;
    if doc.schema != POLICY_BUNDLE_SCHEMA {
        return Err(BundleLoadError::UnknownBundleSchema(doc.schema));
    }
    if doc.version == 0 || doc.version > MAX_VERSION {
        return Err(BundleLoadError::InvalidVersion(doc.version));
    }

    // Re-serialize `doc` to canonical bytes and verify exact byte identity with the signed payload.
    let reencoded =
        canonical_bytes_of(&doc).map_err(|e| BundleLoadError::CanonicalRoundTrip(e.to_string()))?;
    if reencoded != verified.payload() {
        return Err(BundleLoadError::CanonicalRoundTrip(
            "decoded bundle does not re-encode to the exact signed canonical bytes".to_owned(),
        ));
    }

    if matches!(doc.kind, PolicyBundleKind::Platform { .. })
        && verified.signers().len() < MIN_PLATFORM_SIGNERS
    {
        return Err(BundleLoadError::Statement(
            StatementError::InsufficientSigners {
                required: MIN_PLATFORM_SIGNERS,
                found: verified.signers().len(),
            },
        ));
    }

    // CC-SWARM-022: Never accept a standalone Team bundle whose Cedar rules escape
    // its own namespace (`POL-061` confinement) even if signed directly bypassing PAP.
    if let PolicyBundleKind::Team {
        ref namespace,
        ref cedar,
    } = doc.kind
    {
        let parsed_schema = PolicySchema::parse(&doc.policy_schema)?;
        let empty_inventory = TeamInventory::default();
        let _ = prove_team_bundle(
            &doc.trust_domain,
            namespace,
            BundleVersion(doc.version),
            &parsed_schema,
            cedar,
            &empty_inventory,
        )?;
    }

    Ok((doc, verified))
}

/// Verifies a standalone [`PolicyBundleKind::Team`] envelope for a specific `expected_namespace`,
/// enforcing Proof 1 confinement (`POL-061`) AND verifying that at least one verifying signer
/// is explicitly authorized for `expected_namespace` (`CC-SWARM-022`).
///
/// # Errors
/// Returns [`BundleLoadError::UnauthorizedTeamSigner`] if the bundle is not a standalone
/// `Team` bundle for `expected_namespace` or none of its verified signers appear in
/// `authorized_signers`, or any underlying [`BundleLoadError`].
pub fn verify_team_bundle_envelope_for_namespace(
    envelope: &Envelope,
    roots: &TrustRoots,
    expected_namespace: &Namespace,
    authorized_signers: &BTreeSet<PersonId>,
    as_of: UnixMillis,
) -> Result<(PolicyBundleDocument, VerifiedStatement), BundleLoadError> {
    let (doc, verified) = verify_policy_bundle_envelope(envelope, roots, as_of)?;
    match &doc.kind {
        PolicyBundleKind::Team { namespace, .. } if namespace == expected_namespace => {}
        PolicyBundleKind::Team { .. } | PolicyBundleKind::Platform { .. } => {
            return Err(BundleLoadError::UnauthorizedTeamSigner {
                namespace: expected_namespace.clone(),
            });
        }
    }
    if !verified
        .signers()
        .iter()
        .any(|signer| authorized_signers.contains(&signer.subject))
    {
        return Err(BundleLoadError::UnauthorizedTeamSigner {
            namespace: expected_namespace.clone(),
        });
    }
    Ok((doc, verified))
}

impl From<BundleLoadError> for BundleSignError {
    fn from(err: BundleLoadError) -> Self {
        match err {
            BundleLoadError::Statement(s) => Self::Statement(s),
            BundleLoadError::Schema(s) => Self::Schema(s),
            BundleLoadError::InvalidVersion(v) => Self::InvalidVersion(v),
            BundleLoadError::FloorMonotonicity(p) => Self::Proof(p),
            other @ (BundleLoadError::EnvelopeJson(_)
            | BundleLoadError::UnknownBundleSchema(_)
            | BundleLoadError::CanonicalRoundTrip(_)
            | BundleLoadError::TrustDomainMismatch { .. }
            | BundleLoadError::UnsupportedAnnotationSemantics { .. }
            | BundleLoadError::ExpectedPlatformBundle
            | BundleLoadError::UnauthorizedTeamSigner { .. }
            | BundleLoadError::PolicyLoad { .. }
            | BundleLoadError::Store(_)
            | BundleLoadError::PersistedFloorState(_)
            | BundleLoadError::Rollback(_)) => Self::Canonical(other.to_string()),
        }
    }
}

/// Why an Engine refused to load a candidate policy bundle (`POL-052`, `POL-131`, `POL-140`, `MODE-153..157`).
#[derive(Debug, thiserror::Error)]
pub enum BundleLoadError {
    /// Envelope JSON exceeds [`MAX_STATEMENT_BYTES`] or is not strict JSON.
    #[error("invalid DSSE envelope JSON: {0}")]
    EnvelopeJson(String),
    /// DSSE signature or signer threshold verification failed (`MODE-153`, `MODE-157`).
    #[error("signature verification failed: {0}")]
    Statement(#[from] StatementError),
    /// Payload `schema` tag is unknown.
    #[error("unsupported policy bundle schema `{0}`")]
    UnknownBundleSchema(String),
    /// Version is zero or above [`MAX_VERSION`].
    #[error("bundle version {0} is out of range")]
    InvalidVersion(u64),
    /// Signed document did not re-encode identically to the signed bytes.
    #[error("canonical round-trip mismatch: {0}")]
    CanonicalRoundTrip(String),
    /// Bundle belongs to a different trust domain than the one configured.
    #[error("bundle trust domain `{found}` does not match expected trust domain `{expected}`")]
    TrustDomainMismatch {
        /// Expected trust domain.
        expected: TrustDomain,
        /// Bundle's trust domain.
        found: TrustDomain,
    },
    /// `POL-052`: Bundle requires an `annotationSemantics` version this Engine does not implement.
    #[error(
        "bundle requires annotationSemantics {found}; engine implements {ANNOTATION_SEMANTICS}"
    )]
    UnsupportedAnnotationSemantics {
        /// Semantics version named by the bundle.
        found: u32,
    },
    /// Engine expected a `Platform` bundle and received a standalone `Team` bundle.
    #[error("engine loader expects a platform bundle")]
    ExpectedPlatformBundle,
    /// `CC-SWARM-022`: Standalone team bundle signer is not authorized for `namespace` (or namespace mismatch).
    #[error("no verified signer is authorized for team namespace `{namespace}`")]
    UnauthorizedTeamSigner {
        /// Target team namespace.
        namespace: Namespace,
    },
    /// Cedar schema failed [`PolicySchema::parse`].
    #[error("policy schema rejected: {0}")]
    Schema(#[from] SchemaError),
    /// Cedar floor or team policy failed [`tatarus_policy`] load.
    #[error("policy load failed for `{owner}`: {error}")]
    PolicyLoad {
        /// Owner whose policy failed load.
        owner: String,
        /// Underlying load error.
        error: LoadError,
    },
    /// Assembling [`PolicyStore`] failed.
    #[error("policy store assembly failed: {0}")]
    Store(#[from] StoreError),
    /// `POL-062` / `TG-AUD-054`: Candidate bundle silently weakened the active platform floor
    /// without listing the loosened rule in two-signer `floor_exceptions` (or team confinement failed).
    #[error("policy proof check failed: {0}")]
    FloorMonotonicity(#[from] ProofError),
    /// `CCA-039`: Persisted active floor state file is missing, unreadable, or mismatched with [`VersionGuard`].
    #[error("persisted active floor state error: {0}")]
    PersistedFloorState(String),
    /// `POL-140` / `MODE-154`: [`VersionGuard`] rejected a rollback or conflicting digest.
    #[error("anti-rollback check failed: {0}")]
    Rollback(#[from] RollbackError),
}

const FLOOR_SNAPSHOT_SCHEMA: &str = "tatarusgate/active-floor-snapshot/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedFloorSnapshot {
    schema: String,
    version: u64,
    payload_digest_hex: String,
    policy_schema: String,
    floor_cedar: String,
}

#[derive(Debug, Clone)]
struct BaselineFloor {
    version: BundleVersion,
    floor_cedar: String,
    policy_schema: PolicySchema,
}

/// Snapshot of the verified policy bundle currently active in an [`EngineBundleLoader`].
#[derive(Debug)]
pub struct ActiveBundle {
    store: PolicyStore,
    floor_cedar: String,
    policy_schema: PolicySchema,
    version: BundleVersion,
    payload_digest: Sha256Digest,
    annotation_semantics: u32,
    is_rollback: bool,
    signers: Vec<StatementSigner>,
}

impl ActiveBundle {
    /// Active [`PolicyStore`] used to evaluate requests.
    #[must_use]
    pub const fn store(&self) -> &PolicyStore {
        &self.store
    }

    /// Currently running [`BundleVersion`] (`MODE-156`).
    #[must_use]
    pub const fn version(&self) -> BundleVersion {
        self.version
    }

    /// SHA-256 digest of the signed canonical bundle payload.
    #[must_use]
    pub const fn payload_digest(&self) -> Sha256Digest {
        self.payload_digest
    }

    /// `annotationSemantics` version of the active bundle.
    #[must_use]
    pub const fn annotation_semantics(&self) -> u32 {
        self.annotation_semantics
    }

    /// Whether this active bundle was created via `rollback_platform_bundle`.
    #[must_use]
    pub const fn is_rollback(&self) -> bool {
        self.is_rollback
    }

    /// Distinct [`Role::PolicySigner`] principals who signed the active bundle.
    #[must_use]
    pub fn signers(&self) -> &[StatementSigner] {
        &self.signers
    }
}

/// Stateful Engine policy bundle loader enforcing signature verification (`MODE-153`, `MODE-157`),
/// `annotationSemantics` compatibility (`POL-052`), durable monotonic versions (`POL-140`,
/// `MODE-154`), durable floor monotonicity across restarts (`CCA-039`), and last-good bundle
/// retention (`MODE-155`).
#[derive(Debug)]
pub struct EngineBundleLoader {
    trust_domain: TrustDomain,
    roots: TrustRoots,
    version_guard: VersionGuard,
    floor_state_path: Option<PathBuf>,
    persisted_baseline: Option<BaselineFloor>,
    active: Option<ActiveBundle>,
    rejected_attempts: u64,
}

impl EngineBundleLoader {
    /// Creates a new [`EngineBundleLoader`] with no active bundle yet loaded.
    #[must_use]
    pub const fn new(
        trust_domain: TrustDomain,
        roots: TrustRoots,
        version_guard: VersionGuard,
    ) -> Self {
        Self {
            trust_domain,
            roots,
            version_guard,
            floor_state_path: None,
            persisted_baseline: None,
            active: None,
            rejected_attempts: 0,
        }
    }

    /// Attaches a durable floor-snapshot file paired with [`VersionGuard`] so the Engine
    /// reloads its previous active floor across process restarts and enforces floor
    /// monotonicity on the very first post-restart bundle load (`CCA-039`).
    ///
    /// Fails closed if [`VersionGuard`] already records an accepted platform bundle version
    /// while the floor snapshot file is absent or mismatches the guard's `(version, digest)`.
    ///
    /// # Errors
    /// Returns [`BundleLoadError::PersistedFloorState`], [`BundleLoadError::Rollback`],
    /// or [`BundleLoadError::Schema`].
    pub fn with_floor_state_path(mut self, path: PathBuf) -> Result<Self, BundleLoadError> {
        let guard_highest = self
            .version_guard
            .highest(POLICY_VERSION_KIND, PLATFORM_VERSION_SCOPE)?;
        if path.exists() {
            let bytes = std::fs::read(&path).map_err(|e| {
                BundleLoadError::PersistedFloorState(format!(
                    "failed to read persisted floor snapshot: {e}"
                ))
            })?;
            if bytes.len() > MAX_STATEMENT_BYTES {
                return Err(BundleLoadError::PersistedFloorState(
                    "persisted floor snapshot exceeds maximum statement size".to_owned(),
                ));
            }
            let snap: PersistedFloorSnapshot = parse_as(&bytes, &ENVELOPE_LIMITS)
                .map_err(|e| BundleLoadError::PersistedFloorState(e.to_string()))?;
            if snap.schema != FLOOR_SNAPSHOT_SCHEMA {
                return Err(BundleLoadError::PersistedFloorState(
                    "unknown persisted floor snapshot schema".to_owned(),
                ));
            }
            let Some((guard_ver, guard_digest)) = guard_highest else {
                return Err(BundleLoadError::PersistedFloorState(
                    "persisted floor snapshot exists without matching VersionGuard state"
                        .to_owned(),
                ));
            };
            if snap.version != guard_ver || snap.payload_digest_hex != guard_digest.to_hex() {
                return Err(BundleLoadError::PersistedFloorState(
                    "persisted floor snapshot does not match VersionGuard highest version/digest"
                        .to_owned(),
                ));
            }
            let parsed_schema = PolicySchema::parse(&snap.policy_schema)?;
            self.persisted_baseline = Some(BaselineFloor {
                version: BundleVersion(snap.version),
                floor_cedar: snap.floor_cedar,
                policy_schema: parsed_schema,
            });
        } else if guard_highest.is_some() {
            return Err(BundleLoadError::PersistedFloorState(
                "VersionGuard records an active platform bundle but persisted floor snapshot is missing"
                    .to_owned(),
            ));
        }
        self.floor_state_path = Some(path);
        Ok(self)
    }

    /// Currently active verified bundle, if one has been loaded (`MODE-155`).
    #[must_use]
    pub const fn active(&self) -> Option<&ActiveBundle> {
        self.active.as_ref()
    }

    /// Version of the bundle currently running on this Engine (`MODE-156`).
    #[must_use]
    pub fn running_version(&self) -> Option<BundleVersion> {
        self.active.as_ref().map(ActiveBundle::version)
    }

    /// `annotationSemantics` version implemented by this Engine (`MODE-169`).
    #[must_use]
    pub const fn supported_annotation_semantics(&self) -> u32 {
        ANNOTATION_SEMANTICS
    }

    /// Count of candidate bundles rejected by this Engine (preserved for operator audit).
    #[must_use]
    pub const fn rejected_attempts(&self) -> u64 {
        self.rejected_attempts
    }

    /// Applies an ordered chain of intermediate platform bundle envelopes so an Engine
    /// catching up across skipped versions verifies every hop's `floor_exceptions`
    /// cumulatively (`CCA-039`).
    ///
    /// # Errors
    /// Returns [`BundleLoadError`] on the first envelope that fails verification; the
    /// last good bundle applied prior to failure remains active.
    pub fn apply_envelope_chain(
        &mut self,
        envelopes: &[&Envelope],
        as_of: UnixMillis,
    ) -> Result<Option<BundleVersion>, BundleLoadError> {
        let mut last = None;
        for env in envelopes {
            last = Some(self.apply_envelope(env, as_of)?);
        }
        Ok(last)
    }

    /// Parses, verifies, loads, and activates a DSSE policy bundle from raw JSON bytes.
    ///
    /// On ANY error (tampered signature, single signer, unknown `annotationSemantics`,
    /// lower version rollback, or invalid policy), `self.active` remains untouched so
    /// the Engine keeps deciding under its last good bundle (`MODE-155`).
    ///
    /// # Errors
    /// Returns [`BundleLoadError`] if any verification, schema/policy load, or
    /// [`VersionGuard`] check fails.
    pub fn apply_envelope_bytes(
        &mut self,
        envelope_bytes: &[u8],
        as_of: UnixMillis,
    ) -> Result<BundleVersion, BundleLoadError> {
        if envelope_bytes.len() > MAX_STATEMENT_BYTES {
            self.rejected_attempts = self.rejected_attempts.saturating_add(1);
            return Err(BundleLoadError::EnvelopeJson(
                "envelope exceeds maximum statement size".to_owned(),
            ));
        }
        let envelope: Envelope = match parse_as(envelope_bytes, &ENVELOPE_LIMITS) {
            Ok(env) => env,
            Err(err) => {
                self.rejected_attempts = self.rejected_attempts.saturating_add(1);
                return Err(BundleLoadError::EnvelopeJson(err.to_string()));
            }
        };
        self.apply_envelope(&envelope, as_of)
    }

    /// Verifies, loads, and activates a parsed DSSE [`Envelope`].
    ///
    /// # Errors
    /// Returns [`BundleLoadError`] and retains the previous active bundle on any failure.
    pub fn apply_envelope(
        &mut self,
        envelope: &Envelope,
        as_of: UnixMillis,
    ) -> Result<BundleVersion, BundleLoadError> {
        match self.try_load_candidate(envelope, as_of) {
            Ok(candidate) => {
                let version = candidate.version;
                self.persisted_baseline = Some(BaselineFloor {
                    version,
                    floor_cedar: candidate.floor_cedar.clone(),
                    policy_schema: candidate.policy_schema.clone(),
                });
                self.active = Some(candidate);
                Ok(version)
            }
            Err(err) => {
                self.rejected_attempts = self.rejected_attempts.saturating_add(1);
                Err(err)
            }
        }
    }

    fn try_load_candidate(
        &self,
        envelope: &Envelope,
        as_of: UnixMillis,
    ) -> Result<ActiveBundle, BundleLoadError> {
        let (doc, verified) = verify_policy_bundle_envelope(envelope, &self.roots, as_of)?;

        doc.check_trust_domain(&self.trust_domain)?;
        if doc.annotation_semantics != ANNOTATION_SEMANTICS {
            return Err(BundleLoadError::UnsupportedAnnotationSemantics {
                found: doc.annotation_semantics,
            });
        }

        let PolicyBundleKind::Platform {
            floor_cedar,
            teams,
            floor_exceptions,
        } = doc.kind
        else {
            return Err(BundleLoadError::ExpectedPlatformBundle);
        };

        let version = BundleVersion(doc.version);
        let schema = PolicySchema::parse(&doc.policy_schema)?;
        let floor = PlatformFloor::load(&BundleSource {
            annotation_semantics: doc.annotation_semantics,
            version,
            schema: &schema,
            policies: &floor_cedar,
        })
        .map_err(|error| BundleLoadError::PolicyLoad {
            owner: RuleId::PLATFORM.to_owned(),
            error,
        })?;

        // TG-AUD-054 & CCA-039: Verify floor monotonicity on Engine hot-reload transitions
        // AND across process restarts (via `persisted_baseline`) whenever transitioning to a
        // higher platform bundle version, ensuring no higher-version bundle can silently drop
        // or weaken an active floor rule without explicit two-signer `floor_exceptions`!
        let baseline = self
            .active
            .as_ref()
            .map(|a| (a.version, a.floor_cedar.as_str(), &a.policy_schema))
            .or_else(|| {
                self.persisted_baseline
                    .as_ref()
                    .map(|b| (b.version, b.floor_cedar.as_str(), &b.policy_schema))
            });
        if let Some((prev_version, prev_floor_cedar, prev_policy_schema)) = baseline
            && version > prev_version
        {
            crate::proofs::prove_floor_monotonicity(
                &self.trust_domain,
                prev_floor_cedar,
                prev_policy_schema,
                &floor_cedar,
                &schema,
                &floor_exceptions,
                verified.signers().len(),
                &[],
            )?;
        }

        let mut loaded_teams = Vec::with_capacity(teams.len());
        for team_entry in teams {
            let loaded = TeamPolicy::load(
                team_entry.namespace.clone(),
                &BundleSource {
                    annotation_semantics: doc.annotation_semantics,
                    version,
                    schema: &schema,
                    policies: &team_entry.cedar,
                },
            )
            .map_err(|error| BundleLoadError::PolicyLoad {
                owner: team_entry.namespace.as_str().to_owned(),
                error,
            })?;
            loaded_teams.push(loaded);
        }

        let store = PolicyStore::new(self.trust_domain.clone(), floor, loaded_teams)?;

        // Record in `VersionGuard` ONLY after the candidate `PolicyStore` has completely built,
        // so a broken candidate never advances the persisted version counter!
        let digest = verified.payload_digest();
        let _accepted = self.version_guard.accept(
            POLICY_VERSION_KIND,
            PLATFORM_VERSION_SCOPE,
            doc.version,
            &digest,
        )?;

        if let Some(ref floor_path) = self.floor_state_path {
            persist_floor_snapshot(
                floor_path,
                &PersistedFloorSnapshot {
                    schema: FLOOR_SNAPSHOT_SCHEMA.to_owned(),
                    version: doc.version,
                    payload_digest_hex: digest.to_hex(),
                    policy_schema: doc.policy_schema,
                    floor_cedar: floor_cedar.clone(),
                },
            )?;
        }

        Ok(ActiveBundle {
            store,
            floor_cedar,
            policy_schema: schema,
            version,
            payload_digest: digest,
            annotation_semantics: doc.annotation_semantics,
            is_rollback: doc.is_rollback,
            signers: verified.signers().to_vec(),
        })
    }
}

fn persist_floor_snapshot(
    path: &std::path::Path,
    snapshot: &PersistedFloorSnapshot,
) -> Result<(), BundleLoadError> {
    let bytes = canonical_bytes_of(snapshot)
        .map_err(|e| BundleLoadError::PersistedFloorState(e.to_string()))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let nonce = u64::from_be_bytes(
        tatarus_crypto::random::random_array::<8>()
            .map_err(|e| BundleLoadError::PersistedFloorState(e.to_string()))?,
    );
    let tmp_path = parent.join(format!(
        ".floor-snapshot-{}-{nonce:016x}.tmp",
        std::process::id()
    ));
    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        if let Ok(dir) = std::fs::File::open(parent) {
            drop(dir.sync_all());
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        drop(std::fs::remove_file(&tmp_path));
        return Err(BundleLoadError::PersistedFloorState(format!(
            "failed to atomically persist active floor snapshot: {err}"
        )));
    }
    Ok(())
}

fn validate_version(version: u64) -> Result<(), BundleSignError> {
    if version == 0 || version > MAX_VERSION {
        return Err(BundleSignError::InvalidVersion(version));
    }
    Ok(())
}

fn count_distinct_policy_signers(
    roots: &TrustRoots,
    signers: &[&dyn Signer],
    as_of: UnixMillis,
) -> usize {
    let mut people = BTreeSet::new();
    for signer in signers {
        if let Some(entry) = roots.signer_by_key(&signer.key_id(), as_of)
            && entry.has_role(Role::PolicySigner)
        {
            people.insert(entry.subject.clone());
        }
    }
    people.len()
}

fn sign_and_self_verify(
    doc: &PolicyBundleDocument,
    roots: &TrustRoots,
    signers: &[&dyn Signer],
    min_signers: usize,
    as_of: UnixMillis,
) -> Result<(Envelope, VerifiedStatement), BundleSignError> {
    doc.check_trust_domain(roots.trust_domain())?;
    let canonical_bytes =
        canonical_bytes_of(doc).map_err(|e| BundleSignError::Canonical(e.to_string()))?;
    let roundtrip: PolicyBundleDocument = parse_as(&canonical_bytes, &ENVELOPE_LIMITS)
        .map_err(|e| BundleSignError::Canonical(e.to_string()))?;
    if &roundtrip != doc {
        return Err(BundleSignError::Canonical(
            "bundle document did not round-trip through strict canonical parser".to_owned(),
        ));
    }

    let envelope = sign_statement(payload_type::POLICY_BUNDLE, &canonical_bytes, signers)?;
    let (_, verified) = verify_and_parse::<PolicyBundleDocument>(
        &envelope,
        roots,
        payload_type::POLICY_BUNDLE,
        Role::PolicySigner,
        min_signers,
        as_of,
    )?;
    Ok((envelope, verified))
}
