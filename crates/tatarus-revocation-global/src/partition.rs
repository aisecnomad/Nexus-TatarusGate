//! Two-person signed partition mode and post-incident review tracking
//! (`RMP-059`, `OBS-161`, `OPS-121`, `OPS-026`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{PersonId, Sha256Digest, UnixMillis};
use tatarus_crypto::{PublicKey, SignError, Signer, frame_fields};
use thiserror::Error;

/// Minimum distinct human signers required to declare partition mode (`OBS-161`).
pub const MIN_PARTITION_SIGNERS: usize = 2;

/// Maximum bounded validity duration for a single partition-mode declaration (4 hours).
pub const MAX_PARTITION_MODE_TTL: Duration = Duration::from_secs(4 * 3_600);

/// Explicit domain separator for two-person partition-mode declarations (`OBS-161`).
pub const PARTITION_DECLARATION_DOMAIN: &[u8] = b"tatarus.revocation.partition.mode.v1";

/// Explicit domain separator for signed post-incident partition-mode reviews (`OPS-121`, `CCA-022`).
pub const PARTITION_REVIEW_DOMAIN: &[u8] = b"tatarus.revocation.partition.review.v2";

/// Explicitly bound roles for partition-mode declaration and post-use review (`CCA-022`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionOperatorRole {
    /// Authorized to co-sign a two-person partition-mode declaration (`OBS-161`).
    Operator,
    /// Authorized to sign off post-incident review as Incident Commander (`OPS-121`).
    IncidentCommander,
    /// Authorized to sign off post-incident review as Security Reviewer (`OPS-121`).
    SecurityReviewer,
}

impl PartitionOperatorRole {
    /// Canonical wire string signed in post-use review transcripts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::IncidentCommander => "incident_commander",
            Self::SecurityReviewer => "security_reviewer",
        }
    }
}

/// Errors returned when validating or activating partition mode (`OBS-161`, `OPS-121`, `CCA-022`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PartitionModeError {
    /// Underlying signing failure.
    #[error("partition declaration signing failed: {0}")]
    Sign(#[from] SignError),
    /// Cluster ID, incident ID or reason was empty.
    #[error("partition declaration metadata is empty or invalid")]
    MalformedDeclaration,
    /// Declaration or review timestamps violate validity/post-expiry constraints.
    #[error("partition declaration or review validity window is invalid")]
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
    /// Signer does not hold the registered role required for this action (`CCA-022`).
    #[error("signer is not registered with the required partition governance role")]
    UnauthorizedRole,
    /// Incident commander and security reviewer signed different reconciliation reports (`CCA-022`).
    #[error("post-use reviewers must attest to the same reconciliation report digest")]
    ReconciliationDigestMismatch,
    /// A prior expired partition-mode incident has not completed its mandatory post-use review (`CCA-022`).
    #[error("cannot activate partition mode while a prior expired incident remains unreviewed")]
    UnreviewedPriorPartition,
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

/// Cryptographic signature over a post-incident partition-mode review sign-off
/// (`OPS-121`, `AG-AUD-071`, `CCA-022`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionReviewSignature {
    /// Authorized human reviewer (`PersonId`).
    pub person: PersonId,
    /// Reviewer role (`PartitionOperatorRole::IncidentCommander` or `SecurityReviewer`).
    pub role: PartitionOperatorRole,
    /// Authenticated timestamp of the sign-off (must be at or after partition end).
    pub reviewed_at: UnixMillis,
    /// SHA-256 digest of the post-partition reconciliation report reviewed (`OPS-121`, `CCA-022`).
    pub reconciliation_report_digest: Sha256Digest,
    /// Raw signature bytes over [`post_use_review_transcript`].
    pub signature: Vec<u8>,
}

/// Canonical length-framed transcript signed by an incident commander or security reviewer
/// (`OPS-121`, `CCA-022`).
#[must_use]
pub fn post_use_review_transcript(
    incident_id: &str,
    role: PartitionOperatorRole,
    person: &PersonId,
    reviewed_at: UnixMillis,
    reconciliation_report_digest: &Sha256Digest,
) -> Vec<u8> {
    frame_fields(&[
        PARTITION_REVIEW_DOMAIN,
        incident_id.as_bytes(),
        role.as_str().as_bytes(),
        person.as_str().as_bytes(),
        &reviewed_at.0.to_be_bytes(),
        reconciliation_report_digest.as_bytes(),
    ])
}

/// Signs a post-incident partition-mode review sign-off bound to `reconciliation_report_digest`
/// (`OPS-121`, `CCA-022`).
///
/// # Errors
/// Returns [`PartitionModeError::Sign`] if cryptographic signing fails.
pub fn sign_post_use_review(
    person: PersonId,
    role: PartitionOperatorRole,
    reviewed_at: UnixMillis,
    reconciliation_report_digest: Sha256Digest,
    signer: &dyn Signer,
    incident_id: &str,
) -> Result<PartitionReviewSignature, PartitionModeError> {
    let transcript = post_use_review_transcript(
        incident_id,
        role,
        &person,
        reviewed_at,
        &reconciliation_report_digest,
    );
    let signature = signer.sign(&transcript)?;
    Ok(PartitionReviewSignature {
        person,
        role,
        reviewed_at,
        reconciliation_report_digest,
        signature,
    })
}

/// Mandatory post-incident review record created for every partition-mode use (`OPS-121`, `CCA-022`).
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
    /// Declared automatic expiry timestamp.
    pub expires_at: UnixMillis,
    /// Actual end timestamp if ended early via [`PartitionModeController::end_partition_mode`].
    pub ended_at: Option<UnixMillis>,
    /// Whether the incident commander has signed off post-incident review (`OPS-121`).
    pub incident_commander_reviewed: Option<PersonId>,
    /// Whether security has signed off post-incident review (`OPS-121`).
    pub security_reviewed: Option<PersonId>,
    /// SHA-256 digest of the reconciliation report attested by both reviewers (`CCA-022`).
    pub reconciliation_report_digest: Option<Sha256Digest>,
}

impl PartitionReviewRecord {
    /// Effective timestamp when this partition-mode window ended (`ended_at` or `expires_at`).
    #[must_use]
    pub const fn effective_end(&self) -> UnixMillis {
        match self.ended_at {
            Some(ts) => ts,
            None => self.expires_at,
        }
    }

    /// Returns `true` only once BOTH incident commander AND security have reviewed and
    /// bound the reconciliation report (`OPS-121`, `CCA-022`).
    #[must_use]
    pub const fn is_review_complete(&self) -> bool {
        self.incident_commander_reviewed.is_some()
            && self.security_reviewed.is_some()
            && self.reconciliation_report_digest.is_some()
    }
}

#[derive(Debug, Clone)]
struct RegisteredOperator {
    key: PublicKey,
    roles: BTreeSet<PartitionOperatorRole>,
}

/// Partition-mode controller enforcing two-person entry (`OBS-161`) and mandatory
/// role-bound incident-commander + security post-use review (`OPS-121`, `CCA-022`).
#[derive(Debug, Default)]
pub struct PartitionModeController {
    authorized_operators: BTreeMap<PersonId, RegisteredOperator>,
    active_partitions: BTreeMap<String, PartitionDeclaration>,
    review_log: BTreeMap<String, PartitionReviewRecord>,
}

impl PartitionModeController {
    /// Creates an empty [`PartitionModeController`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an authorized human operator's public key with [`PartitionOperatorRole::Operator`].
    ///
    /// To grant post-use review authority (`IncidentCommander` / `SecurityReviewer`), use
    /// [`Self::register_operator_with_roles`] (`CCA-022`).
    pub fn register_operator(&mut self, person: PersonId, key: PublicKey) {
        self.register_operator_with_roles(
            person,
            key,
            BTreeSet::from([PartitionOperatorRole::Operator]),
        );
    }

    /// Registers an authorized human's public key bound to explicit governance roles (`CCA-022`).
    pub fn register_operator_with_roles(
        &mut self,
        person: PersonId,
        key: PublicKey,
        roles: BTreeSet<PartitionOperatorRole>,
    ) {
        self.authorized_operators
            .insert(person, RegisteredOperator { key, roles });
    }

    /// Activates partition mode for `declaration.cluster_id` strictly after verifying:
    /// - no prior expired partition incident remains unreviewed (`CCA-022`),
    /// - valid metadata and `<= 4h` validity window,
    /// - at least 2 distinct authorized [`PartitionOperatorRole::Operator`] signers (`OBS-161`).
    ///
    /// # Errors
    /// Returns [`PartitionModeError`] if an unreviewed expired prior incident exists,
    /// metadata/TTL is invalid, any signature or role check fails, or fewer than 2 distinct
    /// `PersonId`s signed.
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

        // `CCA-022`: Gate new activations on completing post-use review of any prior ended incident.
        if self
            .review_log
            .values()
            .any(|rec| !rec.is_review_complete() && now.0 >= rec.effective_end().0)
        {
            return Err(PartitionModeError::UnreviewedPriorPartition);
        }

        let transcript = declaration.signing_transcript();
        let mut verified_people = BTreeSet::new();

        for sig in signatures {
            let Some(op) = self.authorized_operators.get(&sig.person) else {
                return Err(PartitionModeError::InvalidSignature);
            };
            if !op.roles.contains(&PartitionOperatorRole::Operator) {
                return Err(PartitionModeError::UnauthorizedRole);
            }
            op.key
                .verify(&transcript, &sig.signature)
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
            ended_at: None,
            incident_commander_reviewed: None,
            security_reviewed: None,
            reconciliation_report_digest: None,
        };
        self.review_log
            .insert(declaration.incident_id.clone(), record);
        self.active_partitions
            .insert(declaration.cluster_id.clone(), declaration);
        Ok(())
    }

    /// Explicitly ends an active partition-mode window early at `now` (after connectivity and
    /// reconciliation complete) so post-use review can be recorded once `reviewed_at >= now`.
    ///
    /// # Errors
    /// Returns [`PartitionModeError::UnknownIncident`] if no active partition exists for `cluster_id`,
    /// or [`PartitionModeError::InvalidValidityWindow`] if `now` precedes activation.
    pub fn end_partition_mode(
        &mut self,
        cluster_id: &str,
        now: UnixMillis,
    ) -> Result<(), PartitionModeError> {
        let Some(active) = self.active_partitions.get_mut(cluster_id) else {
            return Err(PartitionModeError::UnknownIncident);
        };
        if now.0 < active.declared_at.0 {
            return Err(PartitionModeError::InvalidValidityWindow);
        }
        let incident_id = active.incident_id.clone();
        if now.0 < active.expires_at.0 {
            active.expires_at = now;
        }
        if let Some(rec) = self.review_log.get_mut(&incident_id) {
            rec.ended_at = Some(now.min(rec.expires_at));
        }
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

    /// Records cryptographically signed, role-verified incident commander + security post-use
    /// review sign-off bound to the reconciliation report digest (`OPS-121`, `AG-AUD-071`, `CCA-022`).
    ///
    /// # Errors
    /// Returns [`PartitionModeError`] if roles are wrong or unregistered, reconciliation digests
    /// differ, reviewers match each other or any declarer, signatures fail verification, review
    /// timestamps predate the partition end (`effective_end()`), `incident_id` is unknown, or
    /// review is already recorded.
    pub fn record_post_use_review(
        &mut self,
        incident_id: &str,
        incident_commander_sig: &PartitionReviewSignature,
        security_reviewer_sig: &PartitionReviewSignature,
    ) -> Result<&PartitionReviewRecord, PartitionModeError> {
        if incident_commander_sig.role != PartitionOperatorRole::IncidentCommander
            || security_reviewer_sig.role != PartitionOperatorRole::SecurityReviewer
        {
            return Err(PartitionModeError::MalformedDeclaration);
        }
        if incident_commander_sig.reconciliation_report_digest
            != security_reviewer_sig.reconciliation_report_digest
        {
            return Err(PartitionModeError::ReconciliationDigestMismatch);
        }
        if incident_commander_sig.person == security_reviewer_sig.person {
            return Err(PartitionModeError::SelfReviewDisallowed);
        }

        for sig in [incident_commander_sig, security_reviewer_sig] {
            let Some(op) = self.authorized_operators.get(&sig.person) else {
                return Err(PartitionModeError::InvalidSignature);
            };
            if !op.roles.contains(&sig.role) {
                return Err(PartitionModeError::UnauthorizedRole);
            }
            let transcript = post_use_review_transcript(
                incident_id,
                sig.role,
                &sig.person,
                sig.reviewed_at,
                &sig.reconciliation_report_digest,
            );
            op.key
                .verify(&transcript, &sig.signature)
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
        let min_review_ts = rec.effective_end();
        if incident_commander_sig.reviewed_at.0 < min_review_ts.0
            || security_reviewer_sig.reviewed_at.0 < min_review_ts.0
        {
            return Err(PartitionModeError::InvalidValidityWindow);
        }
        rec.incident_commander_reviewed = Some(incident_commander_sig.person.clone());
        rec.security_reviewed = Some(security_reviewer_sig.person.clone());
        rec.reconciliation_report_digest =
            Some(incident_commander_sig.reconciliation_report_digest);
        Ok(rec)
    }

    /// All partition-mode review records (`OPS-121`).
    #[must_use]
    pub fn review_records(&self) -> Vec<&PartitionReviewRecord> {
        self.review_log.values().collect()
    }
}
