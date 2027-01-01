//! Signed policy bundles, Engine bundle loading with [`VersionGuard`] anti-rollback,
//! and higher-version rollback re-signing (`POL-051..052`, `POL-131`, `POL-139..140`,
//! `MODE-153..159`, `MODE-170`).

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, open};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Namespace, RuleId, Sha256Digest, TrustDomain, UnixMillis};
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

mod publication;
pub use publication::{FloorPublication, SignedFloorPublication};

/// Schema identifier of a signed policy bundle JSON payload.
pub const POLICY_BUNDLE_SCHEMA: &str = "tatarusgate/policy-bundle/v1";

/// `VersionGuard` kind string for policy bundles.
pub const POLICY_VERSION_KIND: &str = "policy-bundle";

/// `VersionGuard` scope string for platform/deployment policy bundles.
pub const PLATFORM_VERSION_SCOPE: &str = "platform";

/// Minimum distinct human [`Role::PolicySigner`] signers required on a platform bundle (`POL-131`, `MODE-157`).
pub const MIN_PLATFORM_SIGNERS: usize = 2;

/// Minimum distinct human [`Role::PolicySigner`] signers required on a standalone team bundle.
///
/// The same as [`MIN_PLATFORM_SIGNERS`]. The trust roots give a person
/// [`Role::PolicySigner`] for the whole platform policy, not for one namespace,
/// so nothing says which signers speak for a team. A team bundle therefore
/// needs the authority the platform bundle needs, which can already carry any
/// team's policy. One signer must not be able to sign for a team alone, or
/// advance its anti-rollback watermark (`CC-SWARM-022`).
pub const MIN_TEAM_SIGNERS: usize = MIN_PLATFORM_SIGNERS;

const ENVELOPE_LIMITS: Limits = Limits::new(MAX_STATEMENT_BYTES, 64, 1_000_000);

/// Added to the name of an [`EngineBundleLoader`]'s [`VersionGuard`] state file to
/// name its floor record, which sits beside it (`CCA-039`).
pub const FLOOR_RECORD_SUFFIX: &str = ".floor";

/// The most bytes a floor record may have: the record is a verified bundle
/// payload, which is at most [`MAX_STATEMENT_BYTES`].
const MAX_FLOOR_RECORD_BYTES: usize = MAX_STATEMENT_BYTES;

/// Returns the path of the floor record an [`EngineBundleLoader`] keeps beside the
/// [`VersionGuard`] state file at `version_state` (`<file name>.floor`), or `None`
/// when the path has no file name (`CCA-039`).
#[must_use]
pub fn engine_floor_record_path(version_state: &Path) -> Option<PathBuf> {
    let mut name = version_state.file_name()?.to_owned();
    name.push(FLOOR_RECORD_SUFFIX);
    Some(version_state.with_file_name(name))
}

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
    /// An ordinary floor update needs a current, exception-free platform and a replay corpus.
    #[error("invalid floor publication: {0}")]
    InvalidFloorPublication(&'static str),
    /// The supplied proposal or successor differs from the independently derived publication.
    #[error("signed floor publication differs from the expected successor")]
    FloorPublicationMismatch,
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
    /// The proposal a co-signer was given is not the rollback their own copies of the last
    /// good and current bundles give at the proposal's version.
    #[error(
        "the proposal is not the rollback of these bundles: check that your own copies of \
         the last good and the current bundle are the ones the fleet runs, and refuse the \
         proposal if they are"
    )]
    RollbackProposalMismatch,
    /// The proposal carries a version other than the one the co-signer's inputs give.
    #[error(
        "the proposal is at version {proposed} and this rollback is at version {expected}: \
         a version above the next one is not signed unless the co-signer names it"
    )]
    RollbackProposalVersion {
        /// The version in the proposal.
        proposed: u64,
        /// The version the co-signer's own inputs give: the one they named, or one above
        /// the highest of their two bundles.
        expected: u64,
    },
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
/// [`sign_rollback_platform_bundle`] does the same and also says whether the
/// exceptions were computed.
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
    let signed = sign_rollback_platform_bundle(
        last_good_envelope,
        current_envelope,
        new_version,
        inventory,
        roots,
        signers,
        as_of,
    )?;
    Ok((signed.envelope, signed.document, signed.signers))
}

/// A rollback bundle signed by [`sign_rollback_platform_bundle`] (`CCA-040`).
#[derive(Debug)]
pub struct SignedRollback {
    /// The signed DSSE envelope.
    pub envelope: Envelope,
    /// The signed rollback document (`is_rollback = true`).
    pub document: PolicyBundleDocument,
    /// The distinct [`Role::PolicySigner`] principals who signed it.
    pub signers: Vec<StatementSigner>,
    /// Whether `floor_exceptions` were computed against the floor of the current
    /// bundle. `false` when no current bundle was given, or when it is not a
    /// platform bundle whose schema and floor load. The document's
    /// `floor_exceptions` are then empty, and an Engine whose active floor is
    /// stricter than the rolled-back floor refuses the bundle with
    /// [`BundleLoadError::FloorMonotonicity`].
    pub floor_exceptions_computed: bool,
}

/// The rollback document for `last_good_envelope` over `current_envelope`, proven, and
/// whether its `floor_exceptions` were computed against the current floor.
///
/// The document is a function of its inputs alone: two people who hold the same bundles,
/// trust roots and target version build the same bytes. That is what lets a second signer
/// check a proposal by building it again ([`cosign_rollback_platform_bundle`]).
fn rollback_document(
    last_good_envelope: &Envelope,
    current_envelope: Option<&Envelope>,
    new_version: Option<BundleVersion>,
    inventory: &TeamInventory,
    roots: &TrustRoots,
    as_of: UnixMillis,
) -> Result<(PolicyBundleDocument, bool), BundleSignError> {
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

    let prev_floor_ref = parsed_current_floor
        .as_ref()
        .map(|(cedar, cur_schema)| (cedar.as_str(), cur_schema));
    let effective_exceptions: &[RuleId] = if prev_floor_ref.is_some() {
        &rollback_exceptions
    } else {
        &[]
    };

    // Re-verify confinement, floor monotonicity (against valid `current_envelope` with
    // two-signer co-signed rollback exceptions), and non-skippable forbid proofs. The proof
    // is of the document as it will be when it has the two signers it needs: every caller
    // refuses to return an envelope that fewer than two distinct policy signers signed, and
    // no Engine loads one.
    prove_platform_bundle(&PlatformProofInput {
        trust_domain: &good_doc.trust_domain,
        version: BundleVersion(target_version),
        schema: &good_schema,
        floor_cedar: &floor_cedar,
        teams: &team_pairs,
        previous_floor: prev_floor_ref,
        floor_exceptions: effective_exceptions,
        distinct_signer_count: MIN_PLATFORM_SIGNERS,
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

    Ok((rollback_doc, prev_floor_ref.is_some()))
}

fn require_two_policy_signers(
    roots: &TrustRoots,
    signers: &[&dyn Signer],
    as_of: UnixMillis,
) -> Result<(), BundleSignError> {
    let found = count_distinct_policy_signers(roots, signers, as_of);
    if found < MIN_PLATFORM_SIGNERS {
        return Err(BundleSignError::Statement(
            StatementError::InsufficientSigners {
                required: MIN_PLATFORM_SIGNERS,
                found,
            },
        ));
    }
    Ok(())
}

/// [`rollback_platform_bundle_with_inventory`], reporting in
/// [`SignedRollback::floor_exceptions_computed`] whether the co-signed
/// `floor_exceptions` were computed against `current_envelope`'s floor (`CCA-040`).
///
/// Both signers' keys are in this one call, so both are on one host under one account. Two
/// people who each keep their own key use [`propose_rollback_platform_bundle`] and
/// [`cosign_rollback_platform_bundle`] instead.
///
/// # Errors
/// Returns [`BundleSignError`] on signature, trust-domain, version, or proof failure.
pub fn sign_rollback_platform_bundle(
    last_good_envelope: &Envelope,
    current_envelope: Option<&Envelope>,
    new_version: Option<BundleVersion>,
    inventory: &TeamInventory,
    roots: &TrustRoots,
    signers: &[&dyn Signer],
    as_of: UnixMillis,
) -> Result<SignedRollback, BundleSignError> {
    // Before the proofs, as it was: who may sign is the cheaper answer and the clearer one.
    verify_policy_bundle_envelope(last_good_envelope, roots, as_of)?;
    require_two_policy_signers(roots, signers, as_of)?;
    let (rollback_doc, floor_exceptions_computed) = rollback_document(
        last_good_envelope,
        current_envelope,
        new_version,
        inventory,
        roots,
        as_of,
    )?;
    let (envelope, verified) =
        sign_and_self_verify(&rollback_doc, roots, signers, MIN_PLATFORM_SIGNERS, as_of)?;

    Ok(SignedRollback {
        envelope,
        document: rollback_doc,
        signers: verified.signers().to_vec(),
        floor_exceptions_computed,
    })
}

/// A rollback one policy signer has proposed and signed, for a second to check and co-sign
/// ([`cosign_rollback_platform_bundle`]).
#[derive(Debug)]
pub struct RollbackProposal {
    /// The DSSE envelope with the proposer's signature alone. No Engine loads it: a platform
    /// bundle needs two distinct policy signers.
    pub envelope: Envelope,
    /// The rollback document (`is_rollback = true`).
    pub document: PolicyBundleDocument,
    /// The proposer.
    pub signers: Vec<StatementSigner>,
    /// As [`SignedRollback::floor_exceptions_computed`].
    pub floor_exceptions_computed: bool,
}

/// The first half of a rollback by two people who each keep their own key: builds and
/// proves the rollback document as [`sign_rollback_platform_bundle`] does, and signs it with
/// `proposer` alone (`POL-139`, `MODE-158`).
///
/// # Errors
/// Returns [`BundleSignError`] when `proposer` is not a policy signer in `roots`, and on
/// signature, trust-domain, version, or proof failure.
pub fn propose_rollback_platform_bundle(
    last_good_envelope: &Envelope,
    current_envelope: Option<&Envelope>,
    new_version: Option<BundleVersion>,
    inventory: &TeamInventory,
    roots: &TrustRoots,
    proposer: &dyn Signer,
    as_of: UnixMillis,
) -> Result<RollbackProposal, BundleSignError> {
    let (document, floor_exceptions_computed) = rollback_document(
        last_good_envelope,
        current_envelope,
        new_version,
        inventory,
        roots,
        as_of,
    )?;
    let (envelope, verified) = sign_and_self_verify(&document, roots, &[proposer], 1, as_of)?;
    Ok(RollbackProposal {
        envelope,
        document,
        signers: verified.signers().to_vec(),
        floor_exceptions_computed,
    })
}

/// What a co-signer brings to [`cosign_rollback_platform_bundle`]: the proposal, and their
/// own account of everything the rollback is built from.
#[derive(Clone, Copy)]
pub struct CosignRollbackRequest<'a> {
    /// The proposal, signed by the first policy signer.
    pub proposal: &'a Envelope,
    /// The co-signer's own copy of the last good platform bundle.
    pub last_good: &'a Envelope,
    /// The co-signer's own copy of the bundle being rolled back, when there is one.
    pub current: Option<&'a Envelope>,
    /// The version the co-signer names. `None` is one above the highest of their two
    /// bundles. It is never read from the proposal.
    pub new_version: Option<BundleVersion>,
    /// The team inventory the rollback is proved against.
    pub inventory: &'a TeamInventory,
}

/// The second half: checks a proposal and adds `cosigner`'s signature to it.
///
/// The co-signer does not sign what the proposer sent. They build the rollback document
/// again from their own copies of the last good and the current bundle, run the same proofs,
/// and sign only if the bytes are the proposal's bytes. The version is theirs too: one above
/// the highest of their two bundles, or `new_version` when they name it, and never the
/// proposal's own. A version is the one field a proposer could otherwise choose alone, and
/// the highest one a bundle may carry would leave no later bundle able to replace it. A
/// proposal that differs in one rule, one team or one exception is refused, so a second
/// signature means a second person derived the same rollback and not that they approved a
/// file they were handed.
///
/// # Errors
/// Returns [`BundleSignError::RollbackProposalMismatch`] when the proposal is not the
/// rollback these inputs give, [`BundleSignError::RollbackProposalVersion`] when only its
/// version differs, [`BundleSignError::Statement`] when the proposal is not signed
/// by a policy signer or `cosigner` is not a second, different one, and the errors of
/// [`sign_rollback_platform_bundle`] otherwise.
pub fn cosign_rollback_platform_bundle(
    request: &CosignRollbackRequest<'_>,
    roots: &TrustRoots,
    cosigner: &dyn Signer,
    as_of: UnixMillis,
) -> Result<SignedRollback, BundleSignError> {
    let CosignRollbackRequest {
        proposal,
        last_good: last_good_envelope,
        current: current_envelope,
        new_version,
        inventory,
    } = *request;
    let (proposed, _): (PolicyBundleDocument, VerifiedStatement) = verify_and_parse(
        proposal,
        roots,
        payload_type::POLICY_BUNDLE,
        Role::PolicySigner,
        1,
        as_of,
    )?;
    if !proposed.is_rollback {
        return Err(BundleSignError::RollbackProposalMismatch);
    }
    let (document, floor_exceptions_computed) = rollback_document(
        last_good_envelope,
        current_envelope,
        new_version,
        inventory,
        roots,
        as_of,
    )?;
    if document.version != proposed.version {
        return Err(BundleSignError::RollbackProposalVersion {
            proposed: proposed.version,
            expected: document.version,
        });
    }
    let canonical_bytes =
        canonical_bytes_of(&document).map_err(|e| BundleSignError::Canonical(e.to_string()))?;
    if canonical_bytes != proposal.payload || document != proposed {
        return Err(BundleSignError::RollbackProposalMismatch);
    }

    let added = sign_statement(payload_type::POLICY_BUNDLE, &canonical_bytes, &[cosigner])?;
    let mut envelope = proposal.clone();
    envelope.signatures.extend(added.signatures);
    // Two distinct people, as the trust roots name them: the proposer's key twice, or two
    // keys of one person, is one signer and is refused here.
    let (_, verified) = verify_and_parse::<PolicyBundleDocument>(
        &envelope,
        roots,
        payload_type::POLICY_BUNDLE,
        Role::PolicySigner,
        MIN_PLATFORM_SIGNERS,
        as_of,
    )?;
    Ok(SignedRollback {
        envelope,
        document,
        signers: verified.signers().to_vec(),
        floor_exceptions_computed,
    })
}

/// Verifies a DSSE [`Envelope`] carrying a [`PolicyBundleDocument`] against `roots` (`POL-131`, `MODE-153`, `MODE-157`).
///
/// Enforces [`MIN_PLATFORM_SIGNERS`] when the payload is a `Platform` bundle and
/// [`MIN_TEAM_SIGNERS`] when it is a standalone `Team` bundle, both two distinct people,
/// plus exact canonical round-trip byte equality and the trust domain pinned by the roots.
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
        MIN_PLATFORM_SIGNERS.min(MIN_TEAM_SIGNERS),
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

    let required = match doc.kind {
        PolicyBundleKind::Platform { .. } => MIN_PLATFORM_SIGNERS,
        PolicyBundleKind::Team { .. } => MIN_TEAM_SIGNERS,
    };
    if verified.signers().len() < required {
        return Err(BundleLoadError::Statement(
            StatementError::InsufficientSigners {
                required,
                found: verified.signers().len(),
            },
        ));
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
            | BundleLoadError::PolicyLoad { .. }
            | BundleLoadError::Store(_)
            | BundleLoadError::Rollback(_)
            | BundleLoadError::FloorRecordCorrupt { .. }
            | BundleLoadError::FloorRecordIo { .. }
            | BundleLoadError::FloorRecordMismatch { .. }) => Self::Canonical(other.to_string()),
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
    /// without listing the loosened rule in two-signer `floor_exceptions`.
    ///
    /// `floor_exceptions` name rules of the floor the publisher replaced, not of
    /// this Engine's floor. The Engine ignores an exception that names no rule of
    /// its own floor, which licenses nothing there. An Engine that missed an
    /// intermediate bundle that dropped a rule gets this error too, and keeps its
    /// active bundle. It must be given the bundles it missed, in order (`CCA-039`).
    #[error(
        "floor monotonicity check against the Engine's active floor failed: {0} (floor_exceptions name rules of the publisher's previous floor; an Engine that missed a bundle must load it first)"
    )]
    FloorMonotonicity(#[from] ProofError),
    /// `POL-140` / `MODE-154`: [`VersionGuard`] rejected a rollback or conflicting digest.
    #[error("anti-rollback check failed: {0}")]
    Rollback(#[from] RollbackError),
    /// `CCA-039`: The floor record beside the [`VersionGuard`] state is not the
    /// canonical payload of a platform bundle. The loader does not guess: it refuses
    /// to open, and a person decides.
    #[error("the engine floor record is corrupt: {reason}")]
    FloorRecordCorrupt {
        /// What is wrong, as fixed text.
        reason: &'static str,
    },
    /// `CCA-039`: The floor record could not be read or written. When the write
    /// fails, the [`VersionGuard`] has already accepted the bundle; the bundle is not
    /// activated, and only that bundle may load until the record is written.
    #[error("the engine floor record could not be accessed ({what}): {source}")]
    FloorRecordIo {
        /// Which step failed, as fixed text.
        what: &'static str,
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
    /// `CCA-039`: The floor record does not name the platform bundle the
    /// [`VersionGuard`] accepted last: it is missing, older (a crash between the
    /// accept and the record write), or from other state. A new bundle cannot be
    /// checked against the active floor, so only the bundle the guard accepted last
    /// may load; loading it writes the record again.
    #[error(
        "the engine floor record (version {recorded:?}) does not match the platform bundle the version guard accepted last (version {accepted:?}); load that exact bundle first, or, if the guard has none, have a person remove the stray floor record"
    )]
    FloorRecordMismatch {
        /// Version the [`VersionGuard`] accepted last for the platform scope, if any.
        accepted: Option<u64>,
        /// Version named by the floor record, if there is one.
        recorded: Option<u64>,
    },
}

/// Snapshot of the verified policy bundle currently active in an [`EngineBundleLoader`].
#[derive(Debug)]
pub struct ActiveBundle {
    store: PolicyStore,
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

/// The floor an [`EngineBundleLoader`] keeps every later platform bundle to, and the
/// bundle it came from (`CCA-039`).
#[derive(Debug)]
struct FloorAnchor {
    version: u64,
    payload_digest: Sha256Digest,
    floor_cedar: String,
    policy_schema: PolicySchema,
}

fn floor_io(what: &'static str) -> impl FnOnce(io::Error) -> BundleLoadError {
    move |source| BundleLoadError::FloorRecordIo { what, source }
}

const fn floor_corrupt(reason: &'static str) -> BundleLoadError {
    BundleLoadError::FloorRecordCorrupt { reason }
}

/// Reads the floor record at `path`. A record that is not there is `None`.
/// Anything else that is not the canonical payload of a platform bundle is an
/// error. The digest is computed here from the bytes read, never taken from the
/// file, so a record names a bundle only by being that bundle's payload.
fn read_floor_record(path: &Path) -> Result<Option<FloorAnchor>, BundleLoadError> {
    // A link or a device at this path is somebody's decision to point the
    // loader elsewhere. The path is opened without following a link and
    // without waiting on a FIFO, and the opened file is what gets checked, so
    // nothing can be swapped in between a check and the open.
    let file = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(descriptor) => File::from(descriptor),
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(floor_corrupt("the path is not a regular file")),
        Err(errno) => return Err(floor_io("floor record")(errno.into())),
    };
    if !file.metadata().map_err(floor_io("floor record"))?.is_file() {
        return Err(floor_corrupt("the path is not a regular file"));
    }
    let mut bytes = Vec::new();
    let read_limit = u64::try_from(MAX_FLOOR_RECORD_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(floor_io("floor record"))?;
    if bytes.len() > MAX_FLOOR_RECORD_BYTES {
        return Err(floor_corrupt("the file is too large"));
    }
    let doc: PolicyBundleDocument = parse_as(&bytes, &ENVELOPE_LIMITS)
        .map_err(|_| floor_corrupt("the file is not a policy bundle payload"))?;
    if canonical_bytes_of(&doc).ok().as_deref() != Some(bytes.as_slice()) {
        return Err(floor_corrupt("the file is not canonical"));
    }
    if doc.schema != POLICY_BUNDLE_SCHEMA {
        return Err(floor_corrupt("the bundle schema is unknown"));
    }
    if doc.version == 0 || doc.version > MAX_VERSION {
        return Err(floor_corrupt("the version is impossible"));
    }
    let PolicyBundleKind::Platform { floor_cedar, .. } = doc.kind else {
        return Err(floor_corrupt("the payload is not a platform bundle"));
    };
    let policy_schema = PolicySchema::parse(&doc.policy_schema)
        .map_err(|_| floor_corrupt("the policy schema does not parse"))?;
    Ok(Some(FloorAnchor {
        version: doc.version,
        payload_digest: tatarus_crypto::sha256(&bytes),
        floor_cedar,
        policy_schema,
    }))
}

/// Stateful Engine policy bundle loader enforcing signature verification (`MODE-153`, `MODE-157`),
/// `annotationSemantics` compatibility (`POL-052`), durable monotonic versions (`POL-140`,
/// `MODE-154`), floor monotonicity across restarts (`TG-AUD-054`, `CCA-039`), and last-good
/// bundle retention (`MODE-155`).
///
/// # The floor record
///
/// Beside its [`VersionGuard`] state file the loader keeps a floor record
/// (`<state file>.floor`, [`engine_floor_record_path`]): the verified payload of the
/// platform bundle it accepted last, byte for byte. [`Self::open`] reads it and hashes
/// it, so the first bundle after a restart is checked against the floor that was active
/// before it, like every other bundle. The record carries no version or digest of its
/// own: it names a bundle only by being that bundle's payload, so a record edited in any
/// way no longer matches the digest the guard recorded.
///
/// - The record is written after the [`VersionGuard`] accepts the bundle, as a temporary
///   file that is flushed, renamed over the record, and followed by a flush of the
///   directory, the way the guard writes its own state.
/// - A bundle is checked against the record only when the record names the version and
///   digest the guard accepted last for the platform scope. If it does not (no record,
///   an older record after a crash between the accept and the write, or a record from
///   other state), [`Self::apply_envelope`] refuses every bundle with
///   [`BundleLoadError::FloorRecordMismatch`], except the exact bundle the guard accepted
///   last: that bundle's floor is the floor that was active, and loading it writes the
///   record again. The check is never skipped for a new bundle.
/// - A fresh install, where the guard has accepted no platform bundle and there is no
///   record, loads its first bundle without a floor check: there is no floor to keep.
/// - A record that is not the canonical payload of a platform bundle stops
///   [`Self::open`] ([`BundleLoadError::FloorRecordCorrupt`]). Neither file is signed:
///   whoever can replace both the guard's state and the record can reset the Engine,
///   but the record alone cannot change the floor.
///
/// # Bundles must arrive in order
///
/// `floor_exceptions` name rules of the floor the publisher replaced, and the loader
/// checks them against its own floor. An Engine that missed an intermediate bundle
/// refuses the next one with [`BundleLoadError::FloorMonotonicity`] and keeps its active
/// bundle; it never accepts the skip silently. It must be given the bundles it missed,
/// in order.
#[derive(Debug)]
pub struct EngineBundleLoader {
    trust_domain: TrustDomain,
    roots: TrustRoots,
    version_guard: VersionGuard,
    floor_record: PathBuf,
    floor_temporary: PathBuf,
    floor_directory: PathBuf,
    floor_anchor: Option<FloorAnchor>,
    active: Option<ActiveBundle>,
    rejected_attempts: u64,
}

impl EngineBundleLoader {
    /// Opens a loader over the [`VersionGuard`] state file at `version_state` and the
    /// floor record beside it, with no active bundle yet loaded (`CCA-039`).
    ///
    /// The directory must exist. A missing state file is a first start, and a missing
    /// floor record is read as no record: see the type's documentation for when the
    /// loader then refuses a bundle.
    ///
    /// # Errors
    /// Returns [`BundleLoadError::Rollback`] when the [`VersionGuard`] cannot be opened,
    /// [`BundleLoadError::FloorRecordCorrupt`] when the floor record is not one this
    /// loader wrote, and [`BundleLoadError::FloorRecordIo`] when it cannot be read.
    pub fn open(
        trust_domain: TrustDomain,
        roots: TrustRoots,
        version_state: &Path,
    ) -> Result<Self, BundleLoadError> {
        let version_guard = VersionGuard::open(version_state)?;
        let floor_record = engine_floor_record_path(version_state)
            .ok_or(BundleLoadError::Rollback(RollbackError::InvalidPath))?;
        let mut temporary_name = floor_record
            .file_name()
            .ok_or(BundleLoadError::Rollback(RollbackError::InvalidPath))?
            .to_owned();
        temporary_name.push(".tmp");
        let floor_temporary = floor_record.with_file_name(temporary_name);
        let floor_directory = match version_state.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
            Some(_) | None => PathBuf::from("."),
        };
        let floor_anchor = read_floor_record(&floor_record)?;
        Ok(Self {
            trust_domain,
            roots,
            version_guard,
            floor_record,
            floor_temporary,
            floor_directory,
            floor_anchor,
            active: None,
            rejected_attempts: 0,
        })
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
        let roots = self.roots.clone();
        self.apply_envelope_with_roots(envelope, &roots, as_of)
    }

    /// Verifies, loads, and activates a parsed DSSE [`Envelope`] under rotated
    /// [`TrustRoots`], updating the loader's stored roots only after full
    /// verification, floor-monotonicity, and version-guard persistence succeed.
    ///
    /// On ANY error, `self.roots`, `self.floor_anchor`, and `self.active` remain
    /// untouched so the Engine keeps deciding under its last good bundle (`MODE-155`).
    ///
    /// # Errors
    /// Returns [`BundleLoadError`] and retains the previous active bundle and roots on any failure.
    pub fn apply_envelope_with_roots(
        &mut self,
        envelope: &Envelope,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<BundleVersion, BundleLoadError> {
        match self.try_load_candidate_with_roots(envelope, roots, as_of) {
            Ok((candidate, written_anchor)) => {
                let version = candidate.version;
                self.roots = roots.clone();
                if let Some(anchor) = written_anchor {
                    self.floor_anchor = Some(anchor);
                }
                self.active = Some(candidate);
                Ok(version)
            }
            Err(err) => {
                self.rejected_attempts = self.rejected_attempts.saturating_add(1);
                Err(err)
            }
        }
    }

    /// The floor a candidate of `version` with payload `digest` must keep, once the floor
    /// record is known to name the platform bundle the [`VersionGuard`] accepted last
    /// (`CCA-039`).
    fn floor_baseline(
        &self,
        version: u64,
        digest: &Sha256Digest,
    ) -> Result<Option<&FloorAnchor>, BundleLoadError> {
        let accepted = self
            .version_guard
            .highest(POLICY_VERSION_KIND, PLATFORM_VERSION_SCOPE)?;
        match (accepted, &self.floor_anchor) {
            // A fresh install: nothing accepted, so no floor to keep.
            (None, None) => Ok(None),
            (Some((accepted_version, accepted_digest)), Some(anchor))
                if anchor.version == accepted_version
                    && anchor.payload_digest == accepted_digest =>
            {
                Ok(Some(anchor))
            }
            // The record is missing or names another bundle. The bundle the guard
            // accepted last carries the floor that was active; loading it again
            // writes the record.
            (Some((accepted_version, accepted_digest)), _)
                if accepted_version == version && accepted_digest == *digest =>
            {
                Ok(None)
            }
            (accepted, anchor) => Err(BundleLoadError::FloorRecordMismatch {
                accepted: accepted.map(|(accepted_version, _)| accepted_version),
                recorded: anchor.as_ref().map(|anchor| anchor.version),
            }),
        }
    }

    /// Writes the verified `payload` of the bundle about to be accepted to the
    /// temporary floor record, flushed to disk (`CCA-039`). It runs before the
    /// guard accepts the bundle, so a failed write leaves the guard and the record
    /// as they were. [`Self::commit_floor_record`] renames it over the record.
    fn stage_floor_record(&self, payload: &[u8]) -> Result<(), BundleLoadError> {
        // A leftover from an earlier crash is removed, and the new file is created
        // exclusively, so a link planted at this name is not followed.
        match fs::remove_file(&self.floor_temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(floor_io("temporary floor record")(error)),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.floor_temporary)
            .map_err(floor_io("temporary floor record"))?;
        file.write_all(payload)
            .map_err(floor_io("temporary floor record"))?;
        file.sync_all().map_err(floor_io("temporary floor record"))
    }

    /// Renames the staged floor record over the record, once the guard has
    /// accepted its bundle, and flushes the directory (`CCA-039`). A crash before
    /// the rename leaves the old record, which then no longer names the bundle the
    /// guard accepted last.
    fn commit_floor_record(&self) -> Result<(), BundleLoadError> {
        fs::rename(&self.floor_temporary, &self.floor_record)
            .map_err(floor_io("floor record rename"))?;
        File::open(&self.floor_directory)
            .and_then(|directory| directory.sync_all())
            .map_err(floor_io("floor record directory"))
    }

    fn try_load_candidate_with_roots(
        &self,
        envelope: &Envelope,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<(ActiveBundle, Option<FloorAnchor>), BundleLoadError> {
        let (doc, verified) = verify_policy_bundle_envelope(envelope, roots, as_of)?;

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
        let digest = verified.payload_digest();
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

        // TG-AUD-054 / CCA-039: Verify floor monotonicity whenever transitioning to a
        // higher-version platform bundle, against the floor record that names the
        // bundle the `VersionGuard` accepted last, so no higher-version bundle can
        // silently drop or weaken an active floor rule without an explicit two-signer
        // `floor_exceptions` declaration, including the first bundle after a restart.
        if let Some(anchor) = self.floor_baseline(doc.version, &digest)?
            && doc.version > anchor.version
        {
            // An exception licenses dropping or weakening one rule of the floor the
            // publisher replaced. If that rule is not in this Engine's floor, the
            // exception refers to a bundle this Engine never loaded, such as a bad
            // version that a rollback replaces, and licenses nothing here. Leaving it
            // out only makes the check stricter, and lets an Engine that skipped the
            // bad version load the rollback.
            let held = crate::proofs::floor_rule_ids(&anchor.floor_cedar, &anchor.policy_schema)?;
            let applicable: Vec<RuleId> = floor_exceptions
                .into_iter()
                .filter(|rule| held.contains(rule))
                .collect();
            crate::proofs::prove_floor_monotonicity(
                &self.trust_domain,
                &anchor.floor_cedar,
                &anchor.policy_schema,
                &floor_cedar,
                &schema,
                &applicable,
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

        // CCA-039: The floor record follows the guard. Its new content is written
        // and flushed first, so a write that fails leaves both as they were. A crash
        // after the guard accepts and before the rename leaves a record that no
        // longer names the accepted bundle, which `floor_baseline` refuses for every
        // bundle but that one.
        let record_current = self
            .floor_anchor
            .as_ref()
            .is_some_and(|anchor| anchor.version == doc.version && anchor.payload_digest == digest);
        if !record_current {
            self.stage_floor_record(verified.payload())?;
        }

        // Record in `VersionGuard` ONLY after the candidate `PolicyStore` has completely built,
        // so a broken candidate never advances the persisted version counter!
        if let Err(error) = self.version_guard.accept(
            POLICY_VERSION_KIND,
            PLATFORM_VERSION_SCOPE,
            doc.version,
            &digest,
        ) {
            if !record_current {
                // Best effort: the next write removes a leftover in any case.
                let _ignored = fs::remove_file(&self.floor_temporary);
            }
            return Err(error.into());
        }

        let written_anchor = if record_current {
            None
        } else {
            self.commit_floor_record()?;
            Some(FloorAnchor {
                version: doc.version,
                payload_digest: digest,
                floor_cedar,
                policy_schema: schema,
            })
        };

        Ok((
            ActiveBundle {
                store,
                version,
                payload_digest: digest,
                annotation_semantics: doc.annotation_semantics,
                is_rollback: doc.is_rollback,
                signers: verified.signers().to_vec(),
            },
            written_anchor,
        ))
    }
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
