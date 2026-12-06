//! Signed DSSE policy bundles, two-person quorum verification, monotonic
//! anti-rollback loading and re-signed rollback (`POL-022`, `POL-025..027`,
//! `POL-131`, `POL-139`, `POL-140`).
//!
//! Every policy bundle is serialized as RFC 8785 canonical JSON inside a DSSE
//! envelope with payload type [`payload_type::POLICY_BUNDLE`]. Verification
//! runs in strict fail-closed order:
//!
//! 1. Envelope size and DSSE signature verification by distinct people holding
//!    [`Role::PolicySigner`] (`POL-131`: at least 2 distinct people for the
//!    platform floor).
//! 2. Schema version, trust domain, owner and `schema_digest` binding checks.
//! 3. Full policy compilation/validation via `tatarus-policy` (`PlatformFloor::load`
//!    or `TeamPolicy::load` — "One library evaluates").
//! 4. Monotonic anti-rollback version check (`POL-140`): an Engine never accepts
//!    a version older than its active version, nor a conflicting digest at the
//!    same version. Rollback (`POL-139`) re-signs the last good bundle's content
//!    under a strictly higher version number.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Namespace, Sha256Digest, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleOwner, BundleSource, BundleVersion, LoadError, PlatformFloor,
    PolicySchema, TeamPolicy,
};
use tatarus_trust::{
    Role, StatementError, StatementSigner, TrustRoots, payload_type, sign_statement,
    verify_and_parse,
};
use thiserror::Error;

use crate::schema_gen::schema_digest;

/// Document schema version for [`PolicyBundleDocument`].
pub const POLICY_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Minimum distinct [`Role::PolicySigner`] people required on a platform floor
/// bundle (`POL-131`).
pub const PLATFORM_REQUIRED_SIGNERS: usize = 2;

/// Minimum distinct [`Role::PolicySigner`] people required on a team bundle by
/// default.
pub const DEFAULT_TEAM_REQUIRED_SIGNERS: usize = 2;

/// Serializable owner descriptor inside [`PolicyBundleDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BundleOwnerDoc {
    /// Platform floor (`platform::*`).
    Platform,
    /// One team namespace (`<namespace>::*`).
    Team {
        /// Team namespace.
        namespace: Namespace,
    },
}

impl BundleOwnerDoc {
    /// Converts to `tatarus-policy`'s [`BundleOwner`].
    #[must_use]
    pub fn to_policy_owner(&self) -> BundleOwner {
        match self {
            Self::Platform => BundleOwner::Platform,
            Self::Team { namespace } => BundleOwner::Team(namespace.clone()),
        }
    }

    /// Stable anti-rollback scope key for this bundle owner.
    #[must_use]
    pub fn scope_key(&self) -> String {
        match self {
            Self::Platform => "platform".to_owned(),
            Self::Team { namespace } => format!("team:{}", namespace.as_str()),
        }
    }
}

/// The canonical signed document carried inside a [`payload_type::POLICY_BUNDLE`]
/// DSSE envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleDocument {
    /// Document format version (must equal [`POLICY_BUNDLE_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Trust domain this bundle belongs to.
    pub trust_domain: String,
    /// Platform floor or team namespace owner.
    pub owner: BundleOwnerDoc,
    /// Strictly monotonic bundle version (`>= 1`).
    pub version: BundleVersion,
    /// Annotation semantics version (`ANNOTATION_SEMANTICS == 1`).
    pub annotation_semantics: u32,
    /// SHA-256 digest of the Cedar [`PolicySchema`] text this bundle was
    /// validated against.
    pub schema_digest: Sha256Digest,
    /// Cedar policy text (hand-written and/or compiled from JSON/YAML rules).
    pub policies: String,
    /// When produced by `tatarusctl policy rollback` (`POL-139`), records the
    /// earlier version whose content was re-signed under this higher version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback_of: Option<BundleVersion>,
}

/// Errors returned when signing or rolling back a policy bundle.
#[derive(Debug, Error)]
pub enum BundleSignError {
    /// Version `0` is reserved and invalid.
    #[error("policy bundle version must be at least 1")]
    ZeroVersion,
    /// Rollback version must be strictly greater than the current version (`POL-139`).
    #[error("rollback version {requested} must exceed current version {current}")]
    RollbackVersionNotHigher {
        /// Highest version already seen.
        current: BundleVersion,
        /// Requested rollback version.
        requested: BundleVersion,
    },
    /// Trust domain was empty.
    #[error("trust_domain must be non-empty")]
    EmptyTrustDomain,
    /// Policy bundle failed `tatarus-policy` validation before signing.
    #[error("policy bundle failed validation before signing: {0}")]
    InvalidPolicy(#[from] LoadError),
    /// Canonical JSON encoding failed.
    #[error("canonical serialization failed: {0}")]
    Canonical(String),
    /// DSSE signing failed.
    #[error(transparent)]
    Statement(#[from] StatementError),
}

/// Errors returned when verifying or loading a signed policy bundle.
#[derive(Debug, Error)]
pub enum BundleLoadError {
    /// Signature, role, threshold, payload type or canonical JSON check failed.
    #[error(transparent)]
    Statement(#[from] StatementError),
    /// Unsupported document schema version.
    #[error("unsupported policy bundle schema_version {found}; expected {expected}")]
    UnsupportedSchemaVersion {
        /// Version found in the document.
        found: u32,
        /// Version supported by this verifier.
        expected: u32,
    },
    /// Bundle trust domain did not match the Engine's trust domain.
    #[error("bundle trust domain `{found}` does not match expected `{expected}`")]
    TrustDomainMismatch {
        /// Trust domain in bundle.
        found: String,
        /// Expected trust domain.
        expected: String,
    },
    /// Bundle owner did not match what the loader expected (e.g. team bundle
    /// presented as platform floor).
    #[error("bundle owner `{found}` does not match expected `{expected}`")]
    OwnerMismatch {
        /// Owner in bundle.
        found: String,
        /// Expected owner.
        expected: String,
    },
    /// Bundle `schema_digest` does not match the active [`PolicySchema`].
    #[error("bundle schema_digest does not match active PolicySchema")]
    SchemaDigestMismatch,
    /// Version `0` is invalid.
    #[error("policy bundle version must be at least 1")]
    ZeroVersion,
    /// Engine refused an older version (`POL-140`).
    #[error(
        "rollback refused for `{scope}`: presented version {presented} < active version {active}"
    )]
    Rollback {
        /// Owner scope (`platform` or `team:<ns>`).
        scope: String,
        /// Currently active version on the Engine.
        active: BundleVersion,
        /// Older version presented.
        presented: BundleVersion,
    },
    /// Same version number presented with different payload bytes (`POL-140`).
    #[error("conflicting digest for `{scope}` at version {version}")]
    ConflictingDigest {
        /// Owner scope.
        scope: String,
        /// Version number that collided.
        version: BundleVersion,
    },
    /// Policy validation failed inside `tatarus-policy`.
    #[error("policy bundle failed validation: {0}")]
    InvalidPolicy(#[from] LoadError),
}

/// A verified, loaded platform or team policy bundle.
#[derive(Debug)]
pub enum LoadedPolicy {
    /// Verified platform floor.
    Platform(PlatformFloor),
    /// Verified team policy.
    Team(TeamPolicy),
}

/// Result of verifying and loading a signed policy bundle.
#[derive(Debug)]
pub struct VerifiedPolicyBundle {
    /// Verified document metadata and Cedar policy text.
    pub document: PolicyBundleDocument,
    /// SHA-256 digest of the canonical signed payload bytes.
    pub payload_digest: Sha256Digest,
    /// Distinct [`Role::PolicySigner`] people whose signatures counted.
    pub signers: Vec<StatementSigner>,
    /// Loaded `tatarus-policy` object ready for a `PolicyStore`.
    pub loaded: LoadedPolicy,
}

/// Validates a policy bundle with `tatarus-policy` and signs it as a canonical
/// DSSE envelope of type [`payload_type::POLICY_BUNDLE`].
///
/// # Errors
/// Returns [`BundleSignError`] if the version is zero, policy validation fails,
/// or signing fails.
pub fn sign_policy_bundle(
    document: &PolicyBundleDocument,
    schema: &PolicySchema,
    schema_text: &str,
    signers: &[&dyn Signer],
) -> Result<Envelope, BundleSignError> {
    if document.version.0 == 0 {
        return Err(BundleSignError::ZeroVersion);
    }
    if document.trust_domain.trim().is_empty() {
        return Err(BundleSignError::EmptyTrustDomain);
    }
    let expected_schema_digest = schema_digest(schema_text);
    if document.schema_digest != expected_schema_digest {
        return Err(BundleSignError::Canonical(
            "document.schema_digest does not match schema_text".to_owned(),
        ));
    }

    // Validate through the exact `tatarus-policy` loader before signing
    // ("One library evaluates").
    let source = BundleSource {
        annotation_semantics: document.annotation_semantics,
        version: document.version,
        schema,
        policies: &document.policies,
    };
    match &document.owner {
        BundleOwnerDoc::Platform => {
            let _ = PlatformFloor::load(&source)?;
        }
        BundleOwnerDoc::Team { namespace } => {
            let _ = TeamPolicy::load(namespace.clone(), &source)?;
        }
    }

    let bytes =
        canonical_bytes_of(document).map_err(|e| BundleSignError::Canonical(e.to_string()))?;
    Ok(sign_statement(
        payload_type::POLICY_BUNDLE,
        &bytes,
        signers,
    )?)
}

/// Creates a rollback policy bundle (`POL-139`: `tatarusctl policy rollback`)
/// by copying the last good bundle's exact policy content and signing it under
/// a strictly higher version number.
///
/// # Errors
/// Returns [`BundleSignError::RollbackVersionNotHigher`] if `new_version <= current_version`,
/// or any signing/validation error.
pub fn rollback_policy_bundle(
    last_good: &PolicyBundleDocument,
    current_version: BundleVersion,
    new_version: BundleVersion,
    schema: &PolicySchema,
    schema_text: &str,
    signers: &[&dyn Signer],
) -> Result<(PolicyBundleDocument, Envelope), BundleSignError> {
    if new_version <= current_version || new_version <= last_good.version {
        return Err(BundleSignError::RollbackVersionNotHigher {
            current: current_version.max(last_good.version),
            requested: new_version,
        });
    }

    let doc = PolicyBundleDocument {
        schema_version: POLICY_BUNDLE_SCHEMA_VERSION,
        trust_domain: last_good.trust_domain.clone(),
        owner: last_good.owner.clone(),
        version: new_version,
        annotation_semantics: ANNOTATION_SEMANTICS,
        schema_digest: last_good.schema_digest,
        policies: last_good.policies.clone(),
        rollback_of: Some(last_good.version),
    };
    let envelope = sign_policy_bundle(&doc, schema, schema_text, signers)?;
    Ok((doc, envelope))
}

/// Stateful Engine-side bundle verifier enforcing signature thresholds
/// (`POL-131`), schema binding, `tatarus-policy` validation and strict
/// anti-rollback version monotonicity (`POL-140`).
#[derive(Debug, Clone)]
pub struct EngineBundleLoader {
    trust_domain: String,
    team_required_signers: usize,
    active_versions: BTreeMap<String, (BundleVersion, Sha256Digest)>,
}

impl EngineBundleLoader {
    /// Creates a new bundle loader for `trust_domain`.
    ///
    /// Platform floor bundles ALWAYS require at least
    /// [`PLATFORM_REQUIRED_SIGNERS`] (2) distinct [`Role::PolicySigner`] people
    /// (`POL-131`). Team bundles require at least `team_required_signers.max(1)`.
    #[must_use]
    pub fn new(trust_domain: impl Into<String>, team_required_signers: usize) -> Self {
        Self {
            trust_domain: trust_domain.into(),
            team_required_signers: team_required_signers.max(1),
            active_versions: BTreeMap::new(),
        }
    }

    /// Returns the currently active version for `owner`, if any bundle has been
    /// loaded for it.
    #[must_use]
    pub fn active_version(&self, owner: &BundleOwnerDoc) -> Option<BundleVersion> {
        self.active_versions
            .get(&owner.scope_key())
            .map(|(v, _)| *v)
    }

    /// Verifies and loads a signed DSSE policy bundle (`POL-131`, `POL-140`).
    ///
    /// Re-loading the exact same bytes at the active version is idempotent
    /// (supports restart recovery); loading a different digest at the same
    /// version or any lower version is refused.
    ///
    /// # Errors
    /// Returns [`BundleLoadError`] on signature/quorum failure, wrong payload
    /// type, trust-domain/owner/schema mismatch, policy lint error, or version
    /// rollback.
    pub fn load_envelope(
        &mut self,
        envelope: &Envelope,
        roots: &TrustRoots,
        expected_owner: &BundleOwnerDoc,
        schema: &PolicySchema,
        schema_text: &str,
        as_of: UnixMillis,
    ) -> Result<VerifiedPolicyBundle, BundleLoadError> {
        let min_signers = match expected_owner {
            BundleOwnerDoc::Platform => PLATFORM_REQUIRED_SIGNERS,
            BundleOwnerDoc::Team { .. } => self.team_required_signers,
        };

        let (document, verified) = verify_and_parse::<PolicyBundleDocument>(
            envelope,
            roots,
            payload_type::POLICY_BUNDLE,
            Role::PolicySigner,
            min_signers,
            as_of,
        )?;

        if document.schema_version != POLICY_BUNDLE_SCHEMA_VERSION {
            return Err(BundleLoadError::UnsupportedSchemaVersion {
                found: document.schema_version,
                expected: POLICY_BUNDLE_SCHEMA_VERSION,
            });
        }
        if document.trust_domain != self.trust_domain {
            return Err(BundleLoadError::TrustDomainMismatch {
                found: document.trust_domain,
                expected: self.trust_domain.clone(),
            });
        }
        if &document.owner != expected_owner {
            return Err(BundleLoadError::OwnerMismatch {
                found: document.owner.scope_key(),
                expected: expected_owner.scope_key(),
            });
        }
        if document.version.0 == 0 {
            return Err(BundleLoadError::ZeroVersion);
        }
        if document.schema_digest != schema_digest(schema_text) {
            return Err(BundleLoadError::SchemaDigestMismatch);
        }

        let scope = document.owner.scope_key();
        let digest = verified.payload_digest();

        // Check anti-rollback BEFORE advancing state (`POL-140`).
        if let Some((active_ver, active_digest)) = self.active_versions.get(&scope) {
            if document.version < *active_ver {
                return Err(BundleLoadError::Rollback {
                    scope,
                    active: *active_ver,
                    presented: document.version,
                });
            }
            if document.version == *active_ver && digest != *active_digest {
                return Err(BundleLoadError::ConflictingDigest {
                    scope,
                    version: document.version,
                });
            }
        }

        // Validate and load via `tatarus-policy` BEFORE advancing active version.
        let source = BundleSource {
            annotation_semantics: document.annotation_semantics,
            version: document.version,
            schema,
            policies: &document.policies,
        };
        let loaded = match &document.owner {
            BundleOwnerDoc::Platform => LoadedPolicy::Platform(PlatformFloor::load(&source)?),
            BundleOwnerDoc::Team { namespace } => {
                LoadedPolicy::Team(TeamPolicy::load(namespace.clone(), &source)?)
            }
        };

        // Only advance the active version after EVERY check succeeds.
        self.active_versions
            .insert(scope, (document.version, digest));

        Ok(VerifiedPolicyBundle {
            document,
            payload_digest: digest,
            signers: verified.signers().to_vec(),
            loaded,
        })
    }
}
