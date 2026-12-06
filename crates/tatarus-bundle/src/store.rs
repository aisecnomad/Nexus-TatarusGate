//! Loading verified, signed policy bundles into a [`PolicyStore`].
//!
//! A [`BundleStore`] takes DSSE envelopes, verifies signatures against the
//! trust roots (requiring two distinct `policy_signer` people), parses the
//! canonical JSON manifest, loads the Cedar text through `tatarus-policy`,
//! and assembles a [`PolicyStore`].
//!
//! No unverified policy text ever reaches the Cedar engine.

use std::collections::BTreeMap;

use tatarus_core::{Namespace, Sha256Digest, TrustDomain, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_policy::{
    BundleSource, BundleVersion, PlatformFloor, PolicySchema, PolicyStore, StoreError, TeamPolicy,
};
use tatarus_trust::{Role, StatementError, TrustRoots, VerifiedStatement, payload_type, verify_and_parse};

use crate::manifest::BundleManifest;

/// The minimum number of distinct `policy_signer` people required on every
/// bundle. Architecture specification: "two signers to change" the platform
/// floor and team policies.
const MIN_SIGNERS: usize = 2;

/// Why a bundle could not be loaded from a signed envelope.
#[derive(Debug, thiserror::Error)]
pub enum BundleLoadError {
    /// Signature verification or signer-count check failed.
    #[error("statement verification failed: {0}")]
    Statement(#[from] StatementError),
    /// The manifest's owner field is not a valid namespace.
    #[error("the manifest's owner is not a valid namespace: {owner}")]
    InvalidOwner {
        /// The owner string that was found.
        owner: String,
    },
    /// The Cedar policy text failed to load.
    #[error("Cedar bundle refused: {0}")]
    Cedar(#[from] tatarus_policy::LoadError),
    /// The bundle's annotation semantics version is not supported.
    #[error("unsupported annotation semantics version {0}")]
    UnsupportedSemantics(u32),
}

/// A verified floor bundle, ready for a [`PolicyStore`].
#[derive(Debug)]
pub struct VerifiedFloor {
    /// The loaded floor.
    pub floor: PlatformFloor,
    /// The statement metadata (signers, payload digest).
    pub statement: VerifiedStatement,
    /// The bundle's payload digest.
    pub digest: Sha256Digest,
}

/// A verified team bundle, ready for a [`PolicyStore`].
#[derive(Debug)]
pub struct VerifiedTeam {
    /// The loaded team policy.
    pub team: TeamPolicy,
    /// The statement metadata.
    pub statement: VerifiedStatement,
    /// The bundle's payload digest.
    pub digest: Sha256Digest,
}

/// Verifies and loads a platform floor from a signed DSSE envelope.
///
/// The envelope must carry payload type
/// [`POLICY_BUNDLE`](tatarus_trust::payload_type::POLICY_BUNDLE), be signed
/// by at least two distinct `policy_signer` people, contain canonical JSON
/// with owner `"platform"`, and pass every Cedar lint check.
///
/// # Errors
/// Returns [`BundleLoadError`] on any verification or loading failure.
pub fn load_floor(
    envelope: &Envelope,
    roots: &TrustRoots,
    schema: &PolicySchema,
    as_of: UnixMillis,
) -> Result<VerifiedFloor, BundleLoadError> {
    let (manifest, statement): (BundleManifest, VerifiedStatement) = verify_and_parse(
        envelope,
        roots,
        payload_type::POLICY_BUNDLE,
        Role::PolicySigner,
        MIN_SIGNERS,
        as_of,
    )?;
    if manifest.owner != "platform" {
        return Err(BundleLoadError::InvalidOwner {
            owner: manifest.owner,
        });
    }
    let source = BundleSource {
        annotation_semantics: manifest.annotation_semantics,
        version: manifest.version,
        schema,
        policies: &manifest.policies,
    };
    let floor = PlatformFloor::load(&source)?;
    let digest = statement.payload_digest();
    Ok(VerifiedFloor {
        floor,
        statement,
        digest,
    })
}

/// Verifies and loads a team policy from a signed DSSE envelope.
///
/// The owner field in the manifest determines the namespace. It must not be
/// `"platform"` (use [`load_floor`] for that).
///
/// # Errors
/// Returns [`BundleLoadError`] on any verification or loading failure.
pub fn load_team(
    envelope: &Envelope,
    roots: &TrustRoots,
    schema: &PolicySchema,
    as_of: UnixMillis,
) -> Result<VerifiedTeam, BundleLoadError> {
    let (manifest, statement): (BundleManifest, VerifiedStatement) = verify_and_parse(
        envelope,
        roots,
        payload_type::POLICY_BUNDLE,
        Role::PolicySigner,
        MIN_SIGNERS,
        as_of,
    )?;
    let namespace = Namespace::parse(&manifest.owner).map_err(|_| BundleLoadError::InvalidOwner {
        owner: manifest.owner.clone(),
    })?;
    let source = BundleSource {
        annotation_semantics: manifest.annotation_semantics,
        version: manifest.version,
        schema,
        policies: &manifest.policies,
    };
    let team = TeamPolicy::load(namespace, &source)?;
    let digest = statement.payload_digest();
    Ok(VerifiedTeam {
        team,
        statement,
        digest,
    })
}

/// A collection of verified bundles that can be assembled into a
/// [`PolicyStore`].
///
/// Build one by loading a floor and zero or more team bundles, then call
/// [`assemble`](BundleStore::assemble) to get the store.
#[derive(Debug)]
pub struct BundleStore {
    trust_domain: TrustDomain,
    floor: VerifiedFloor,
    teams: BTreeMap<String, VerifiedTeam>,
}

impl BundleStore {
    /// Starts a new store with the given trust domain and verified floor.
    #[must_use]
    pub fn new(trust_domain: TrustDomain, floor: VerifiedFloor) -> Self {
        Self {
            trust_domain,
            floor,
            teams: BTreeMap::new(),
        }
    }

    /// Adds a verified team bundle. Returns `Err` if a bundle for the same
    /// namespace was already added.
    ///
    /// # Errors
    /// Returns the team back (boxed) if its namespace is already present.
    pub fn add_team(&mut self, team: VerifiedTeam) -> Result<(), Box<VerifiedTeam>> {
        let ns = team.team.namespace().as_str().to_owned();
        if self.teams.contains_key(&ns) {
            return Err(Box::new(team));
        }
        let _prev = self.teams.insert(ns, team);
        Ok(())
    }

    /// The floor version.
    #[must_use]
    pub fn floor_version(&self) -> BundleVersion {
        self.floor.floor.version()
    }

    /// The floor's payload digest.
    #[must_use]
    pub fn floor_digest(&self) -> &Sha256Digest {
        &self.floor.digest
    }

    /// The team version for a namespace, if present.
    #[must_use]
    pub fn team_version(&self, namespace: &str) -> Option<BundleVersion> {
        self.teams.get(namespace).map(|t| t.team.version())
    }

    /// Assembles a [`PolicyStore`] from the verified bundles.
    ///
    /// # Errors
    /// Returns [`StoreError`] if two bundles share a namespace or use
    /// different schemas.
    pub fn assemble(self) -> Result<PolicyStore, StoreError> {
        PolicyStore::new(
            self.trust_domain,
            self.floor.floor,
            self.teams.into_values().map(|t| t.team),
        )
    }
}
