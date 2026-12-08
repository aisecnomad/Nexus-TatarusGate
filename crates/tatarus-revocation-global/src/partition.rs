//! Two-person signed partition mode and post-incident review tracking
//! (`RMP-059`, `OBS-161`, `OPS-121`, `OPS-026`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{PersonId, UnixMillis};
use tatarus_crypto::{PublicKey, SignError, Signer, frame_fields};
use thiserror::Error;

/// Minimum distinct human signers required to declare partition mode (`OBS-161`).
pub const MIN_PARTITION_SIGNERS: usize = 2;

/// Maximum bounded validity duration for a single partition-mode declaration (4 hours).
pub const MAX_PARTITION_MODE_TTL: Duration = Duration::from_secs(4 * 3_600);

/// Explicit domain separator for two-person partition-mode declarations (`OBS-161`).
pub const PARTITION_DECLARATION_DOMAIN: &[u8] = b"tatarus.revocation.partition.mode.v1";

/// Explicit domain separator for signed post-incident partition-mode reviews (`OPS-121`).
pub const PARTITION_REVIEW_DOMAIN: &[u8] = b"tatarus.revocation.partition.review.v1";

/// Errors returned when validating or activating partition mode (`OBS-161`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PartitionModeError {
    /// Underlying signing failure.
    #[error("partition declaration signing failed: {0}")]
    Sign(#[from] SignError),
    /// Cluster ID, incident ID or reason was empty.
    #[error("partition declaration metadata is empty or invalid")]
    MalformedDeclaration,
    /// Declaration timestamps are inverted, already expired, or exceed 4-hour ceiling.
    #[error("partition declaration validity window is invalid or expired")]
    InvalidValidityWindow,
    /// Fewer than 2 distinct authorized people signed the declaration (`OBS-161`).
    #[error("declaring partition mode requires at least 2 distinct authorized signers (OBS-161)")]
    InsufficientDistinctSigners {
        /// Number of distinct valid signers verified.
        verified: usize,
    },
    /// A signature belonged to an unknown person or failed cryptographic verification.
    #[error("partition declaration signature failed verification")]
    InvalidSignature,
    /// Review record was not found.
    #[error("partition review record not found")]
    UnknownIncident,
    /// An unexpired partition-mode declaration is already active for this cluster (`NTG-SWARM-032`).
    #[error("an unexpired partition-mode declaration is already active for this cluster")]
    PartitionAlreadyActive,
    /// An incident ID was already activated and cannot be overwritten (`OPS-121`).
    #[error("partition incident ID already exists and cannot be overwritten")]
    DuplicateIncident,
    /// Incident commander and security reviewer must be distinct people (`OPS-121`).
    #[error("incident commander and security reviewer must be distinct identities")]
    SelfReviewDisallowed,
    /// Post-incident review was already recorded and is immutable (`OPS-121`).
    #[error("partition post-use review has already been recorded")]
    ReviewAlreadyRecorded,
}

/// Partition-mode declaration signed by two distinct authorized operators (`OBS-161`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionDeclaration {
    /// Incident identifier tracked for post-incident review (`OPS-121`).
    pub incident_id: String,
    /// Cluster entering partition mode.
    pub cluster_id: String,
    /// Human-readable operational justification.
    pub reason: String,
    /// Declaration timestamp.
    pub declared_at: UnixMillis,
    /// Automatic expiry timestamp (`<= declared_at + 4 hours`).
    pub expires_at: UnixMillis,
}

impl PartitionDeclaration {
    /// Canonical length-framed transcript signed by each operator.
    #[must_use]
    pub fn signing_transcript(&self) -> Vec<u8> {
        frame_fields(&[
            PARTITION_DECLARATION_DOMAIN,
            self.incident_id.as_bytes(),
            self.cluster_id.as_bytes(),
            self.reason.as_bytes(),
            &self.declared_at.0.to_be_bytes(),
            &self.expires_at.0.to_be_bytes(),
        ])
    }
}

/// One operator's signature over a [`PartitionDeclaration`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionSignature {
    /// Distinct human identity (`PersonId`).
    pub person: PersonId,
    /// Raw signature bytes over `PartitionDeclaration::signing_transcript`.
    pub signature: Vec<u8>,
}

/// Signs a [`PartitionDeclaration`] on behalf of `person`.
///
/// # Errors
/// Returns [`PartitionModeError::Sign`] if cryptographic signing fails.
pub fn sign_partition_declaration(
    person: PersonId,
    signer: &dyn Signer,
    declaration: &PartitionDeclaration,
) -> Result<PartitionSignature, PartitionModeError> {
    let transcript = declaration.signing_transcript();
    let signature = signer.sign(&transcript)?;
    Ok(PartitionSignature { person, signature })
}

/// Cryptographic signature over a post-incident partition-mode review sign-off (`OPS-121`, `AG-AUD-071`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionReviewSignature {
    /// Authorized human reviewer (`PersonId`).
    pub person: PersonId,
    /// Reviewer role (`"incident_commander"` or `"security_reviewer"`).
    pub role: String,
    /// Authenticated timestamp of the sign-off.
    pub reviewed_at: UnixMillis,
    /// Raw signature bytes over [`post_use_review_transcript`].
    pub signature: Vec<u8>,
}

/// Canonical length-framed transcript signed by an incident commander or security reviewer (`OPS-121`).
#[must_use]
pub fn post_use_review_transcript(
    incident_id: &str,
    role: &str,
    person: &PersonId,
    reviewed_at: UnixMillis,
) -> Vec<u8> {
    frame_fields(&[
        PARTITION_REVIEW_DOMAIN,
        incident_id.as_bytes(),
        role.as_bytes(),
        person.as_str().as_bytes(),
        &reviewed_at.0.to_be_bytes(),
    ])
}

/// Signs a post-incident partition-mode review sign-off (`OPS-121`).
///
/// # Errors
/// Returns [`PartitionModeError::Sign`] if cryptographic signing fails.
pub fn sign_post_use_review(
    person: PersonId,
    role: impl Into<String>,
    reviewed_at: UnixMillis,
    signer: &dyn Signer,
    incident_id: &str,
) -> Result<PartitionReviewSignature, PartitionModeError> {
    let role = role.into();
    let transcript = post_use_review_transcript(incident_id, &role, &person, reviewed_at);
    let signature = signer.sign(&transcript)?;
    Ok(PartitionReviewSignature {
        person,
        role,
        reviewed_at,
        signature,
    })
}

/// Mandatory post-incident review record created for every partition-mode use (`OPS-121`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionReviewRecord {
    /// Incident identifier from the declaration.
    pub incident_id: String,
    /// Cluster that entered partition mode.
    pub cluster_id: String,
    /// Distinct operators who authorized entry.
    pub declared_by: Vec<PersonId>,
    /// Activation timestamp.
    pub activated_at: UnixMillis,
    /// Expiry timestamp.
    pub expires_at: UnixMillis,
    /// Whether the incident commander has signed off post-incident review (`OPS-121`).
    pub incident_commander_reviewed: Option<PersonId>,
    /// Whether security has signed off post-incident review (`OPS-121`).
    pub security_reviewed: Option<PersonId>,
}

impl PartitionReviewRecord {
    /// Returns `true` only once BOTH incident commander AND security have reviewed (`OPS-121`).
    #[must_use]
    pub const fn is_review_complete(&self) -> bool {
        self.incident_commander_reviewed.is_some() && self.security_reviewed.is_some()
    }
}

/// Partition-mode controller enforcing two-person entry (`OBS-161`) and mandatory
/// incident-commander + security post-use review (`OPS-121`).
#[derive(Debug, Default)]
pub struct PartitionModeController {
    authorized_operators: BTreeMap<PersonId, PublicKey>,
    active_partitions: BTreeMap<String, PartitionDeclaration>,
    review_log: BTreeMap<String, PartitionReviewRecord>,
}

impl PartitionModeController {
    /// Creates an empty [`PartitionModeController`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an authorized human operator's public key.
    pub fn register_operator(&mut self, person: PersonId, key: PublicKey) {
        self.authorized_operators.insert(person, key);
    }

    /// Activates partition mode for `declaration.cluster_id` strictly after
    /// verifying at least 2 distinct authorized human signers (`OBS-161`).
    ///
    /// # Errors
    /// Returns [`PartitionModeError`] if metadata/TTL is invalid, any signature
    /// fails verification, or fewer than 2 distinct `PersonId`s signed.
    pub fn activate_partition_mode(
        &mut self,
        declaration: PartitionDeclaration,
        signatures: &[PartitionSignature],
        now: UnixMillis,
    ) -> Result<(), PartitionModeError> {
        if declaration.incident_id.trim().is_empty()
            || declaration.cluster_id.trim().is_empty()
            || declaration.reason.trim().is_empty()
        {
            return Err(PartitionModeError::MalformedDeclaration);
        }
        if declaration.declared_at.0 > now.0
            || declaration.expires_at.0 <= declaration.declared_at.0
            || declaration.expires_at.0 <= now.0
            || declaration.expires_at.since(declaration.declared_at) > MAX_PARTITION_MODE_TTL
        {
            return Err(PartitionModeError::InvalidValidityWindow);
        }

        let transcript = declaration.signing_transcript();
        let mut verified_people = BTreeSet::new();

        for sig in signatures {
            let Some(pk) = self.authorized_operators.get(&sig.person) else {
                return Err(PartitionModeError::InvalidSignature);
            };
            pk.verify(&transcript, &sig.signature)
                .map_err(|_| PartitionModeError::InvalidSignature)?;
            verified_people.insert(sig.person.clone());
        }

        if verified_people.len() < MIN_PARTITION_SIGNERS {
            return Err(PartitionModeError::InsufficientDistinctSigners {
                verified: verified_people.len(),
            });
        }

        if self.review_log.contains_key(&declaration.incident_id) {
            return Err(PartitionModeError::DuplicateIncident);
        }
        if self
            .active_partitions
            .get(&declaration.cluster_id)
            .is_some_and(|d| now.0 < d.expires_at.0)
        {
            return Err(PartitionModeError::PartitionAlreadyActive);
        }

        let record = PartitionReviewRecord {
            incident_id: declaration.incident_id.clone(),
            cluster_id: declaration.cluster_id.clone(),
            declared_by: verified_people.into_iter().collect(),
            activated_at: now,
            expires_at: declaration.expires_at,
            incident_commander_reviewed: None,
            security_reviewed: None,
        };
        self.review_log
            .insert(declaration.incident_id.clone(), record);
        self.active_partitions
            .insert(declaration.cluster_id.clone(), declaration);
        Ok(())
    }

    /// Returns `true` if `cluster_id` is currently inside an active, unexpired
    /// partition-mode window (`declared_at <= now < expires_at`).
    #[must_use]
    pub fn is_in_partition_mode(&self, cluster_id: &str, now: UnixMillis) -> bool {
        self.active_partitions
            .get(cluster_id)
            .is_some_and(|d| now.0 >= d.declared_at.0 && now.0 < d.expires_at.0)
    }

    /// Records cryptographically signed incident commander + security post-use review sign-off (`OPS-121`, `AG-AUD-071`).
    ///
    /// # Errors
    /// Returns [`PartitionModeError`] if roles/metadata are invalid, reviewers match each other
    /// or any operator who declared the incident, signatures fail verification under registered
    /// operators, review timestamps predate activation, `incident_id` is unknown, or review is complete.
    pub fn record_post_use_review(
        &mut self,
        incident_id: &str,
        incident_commander_sig: &PartitionReviewSignature,
        security_reviewer_sig: &PartitionReviewSignature,
    ) -> Result<&PartitionReviewRecord, PartitionModeError> {
        if incident_commander_sig.role != "incident_commander"
            || security_reviewer_sig.role != "security_reviewer"
        {
            return Err(PartitionModeError::MalformedDeclaration);
        }
        if incident_commander_sig.person == security_reviewer_sig.person {
            return Err(PartitionModeError::SelfReviewDisallowed);
        }

        for sig in [incident_commander_sig, security_reviewer_sig] {
            let Some(pk) = self.authorized_operators.get(&sig.person) else {
                return Err(PartitionModeError::InvalidSignature);
            };
            let transcript =
                post_use_review_transcript(incident_id, &sig.role, &sig.person, sig.reviewed_at);
            pk.verify(&transcript, &sig.signature)
                .map_err(|_| PartitionModeError::InvalidSignature)?;
        }

        let Some(rec) = self.review_log.get_mut(incident_id) else {
            return Err(PartitionModeError::UnknownIncident);
        };
        if rec.is_review_complete() {
            return Err(PartitionModeError::ReviewAlreadyRecorded);
        }
        if rec.declared_by.contains(&incident_commander_sig.person)
            || rec.declared_by.contains(&security_reviewer_sig.person)
        {
            return Err(PartitionModeError::SelfReviewDisallowed);
        }
        if incident_commander_sig.reviewed_at.0 < rec.activated_at.0
            || security_reviewer_sig.reviewed_at.0 < rec.activated_at.0
        {
            return Err(PartitionModeError::InvalidValidityWindow);
        }
        rec.incident_commander_reviewed = Some(incident_commander_sig.person.clone());
        rec.security_reviewed = Some(security_reviewer_sig.person.clone());
        Ok(rec)
    }

    /// All partition-mode review records (`OPS-121`).
    #[must_use]
    pub fn review_records(&self) -> Vec<&PartitionReviewRecord> {
        self.review_log.values().collect()
    }
}
