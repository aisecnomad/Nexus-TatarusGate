//! Two-person signed partition mode and post-incident review tracking
//! (`RMP-059`, `OBS-161`, `OPS-121`, `OPS-026`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{KeyId, PersonId, Sha256Digest, UnixMillis};
use tatarus_crypto::{PublicKey, SignError, Signer, frame_fields};
use thiserror::Error;

/// Minimum distinct human signers required to declare partition mode (`OBS-161`).
pub const MIN_PARTITION_SIGNERS: usize = 2;

/// Maximum bounded validity duration for a single partition-mode declaration (4 hours).
pub const MAX_PARTITION_MODE_TTL: Duration = Duration::from_secs(4 * 3_600);

/// Explicit domain separator for two-person partition-mode declarations
/// (`OBS-161`). Version 2 binds the signer's `PersonId` into the transcript.
pub const PARTITION_DECLARATION_DOMAIN: &[u8] = b"tatarus.revocation.partition.mode.v2";

/// Explicit domain separator for signed post-incident partition-mode reviews
/// (`OPS-121`). Version 2 binds the reconciliation report's digest
/// (`CCA-022`).
pub const PARTITION_REVIEW_DOMAIN: &[u8] = b"tatarus.revocation.partition.review.v2";

/// A role in the post-incident review of a partition-mode use (`OPS-121`).
/// A reviewer signs in a role only if the controller granted it to them
/// (`CCA-022`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReviewRole {
    /// The incident commander.
    IncidentCommander,
    /// Security.
    SecurityReviewer,
}

impl ReviewRole {
    /// The role's name in a signed review (`"incident_commander"` or
    /// `"security_reviewer"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IncidentCommander => "incident_commander",
            Self::SecurityReviewer => "security_reviewer",
        }
    }
}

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
    /// The person is not a registered operator.
    #[error("not a registered operator")]
    UnknownOperator,
    /// A reviewer signed in a role the controller has not granted them
    /// (`CCA-022`).
    #[error("the reviewer has not been granted that review role")]
    ReviewRoleNotGranted,
    /// A review is dated before the partition mode it reviews ended, or after
    /// the time it is recorded (`OPS-121`, `CCA-022`).
    #[error("a partition review must be dated after the mode ended and not in the future")]
    ReviewNotAfterModeEnded,
    /// The two reviewers cite different reconciliation reports (`OPS-121`,
    /// `CCA-022`).
    #[error("the two review signatures cite different reconciliation reports")]
    ReconciliationReportMismatch,
    /// The cluster is not in partition mode, so there is nothing to end.
    #[error("the cluster is not in partition mode")]
    NotInPartitionMode,
    /// An earlier use of partition mode for this cluster has ended without a
    /// complete review, and the declaration does not renew the cluster's
    /// latest use: it is dated after that use expired, or contact ended that
    /// use (`OPS-121`, `CCA-022`).
    #[error("an earlier use of partition mode for this cluster has not been reviewed")]
    PriorReviewOutstanding,
    /// The end given for partition mode is earlier than its activation
    /// (`CCA-022`).
    #[error("partition mode cannot end before it was activated")]
    EndBeforeActivation,
    /// A review cites an all-zero digest, which names no reconciliation
    /// report (`OPS-121`, `CCA-022`).
    #[error("the review cites no reconciliation report")]
    MissingReconciliationReport,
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
    /// Canonical length-framed transcript `signer` signs. It names the
    /// signer, so one signature cannot be presented for another `PersonId`
    /// registered with the same key.
    #[must_use]
    pub fn signing_transcript(&self, signer: &PersonId) -> Vec<u8> {
        frame_fields(&[
            PARTITION_DECLARATION_DOMAIN,
            signer.as_str().as_bytes(),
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
    /// Raw signature bytes over `PartitionDeclaration::signing_transcript`
    /// for [`Self::person`].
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
    let transcript = declaration.signing_transcript(&person);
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
    /// Digest of the reconciliation report the review cites (`OPS-121`,
    /// `CCA-022`).
    pub reconciliation_report: Sha256Digest,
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
    reconciliation_report: &Sha256Digest,
) -> Vec<u8> {
    frame_fields(&[
        PARTITION_REVIEW_DOMAIN,
        incident_id.as_bytes(),
        role.as_bytes(),
        person.as_str().as_bytes(),
        &reviewed_at.0.to_be_bytes(),
        reconciliation_report.as_bytes(),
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
    reconciliation_report: Sha256Digest,
    signer: &dyn Signer,
    incident_id: &str,
) -> Result<PartitionReviewSignature, PartitionModeError> {
    let role = role.into();
    let transcript = post_use_review_transcript(
        incident_id,
        &role,
        &person,
        reviewed_at,
        &reconciliation_report,
    );
    let signature = signer.sign(&transcript)?;
    Ok(PartitionReviewSignature {
        person,
        role,
        reviewed_at,
        reconciliation_report,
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
    /// The keys (RFC 7638 thumbprints) their signatures verified under at
    /// activation. A reviewer may not hold one of them, even if the operator
    /// registry has changed since (`CCA-022`).
    pub declared_by_keys: Vec<KeyId>,
    /// Activation timestamp.
    pub activated_at: UnixMillis,
    /// Expiry timestamp.
    pub expires_at: UnixMillis,
    /// When the mode was ended early because contact returned, if it was
    /// ([`PartitionModeController::end_partition_mode`]).
    pub ended_at: Option<UnixMillis>,
    /// Whether the incident commander has signed off post-incident review (`OPS-121`).
    pub incident_commander_reviewed: Option<PersonId>,
    /// Whether security has signed off post-incident review (`OPS-121`).
    pub security_reviewed: Option<PersonId>,
    /// The reconciliation report both reviewers cited (`OPS-121`, `CCA-022`).
    pub reconciliation_report: Option<Sha256Digest>,
}

impl PartitionReviewRecord {
    /// When this use of partition mode ended: when contact returned, if it was
    /// ended then, otherwise at its expiry.
    #[must_use]
    pub fn mode_ended_at(&self) -> UnixMillis {
        self.ended_at.map_or(self.expires_at, |ended| {
            UnixMillis(ended.0.min(self.expires_at.0))
        })
    }

    /// Whether the mode was in force at `at`.
    fn was_in_force_at(&self, at: UnixMillis) -> bool {
        self.activated_at.0 <= at.0 && at.0 < self.mode_ended_at().0
    }

    /// Returns `true` only once BOTH incident commander AND security have reviewed (`OPS-121`).
    #[must_use]
    pub const fn is_review_complete(&self) -> bool {
        self.incident_commander_reviewed.is_some() && self.security_reviewed.is_some()
    }
}

/// Partition-mode controller enforcing two-person entry (`OBS-161`) and mandatory
/// incident-commander + security post-use review (`OPS-121`).
///
/// Two people means two keys: signatures are counted by distinct `PersonId`
/// and by distinct key, so one key registered under two names is one person.
///
/// Partition mode ends at its expiry, or as soon as contact returns
/// ([`Self::end_partition_mode`]). A cluster's admission also stops honouring
/// it on its own once the cluster has completed a full sync after the mode was
/// activated ([`crate::ClusterRevocationNode::admit`]).
///
/// A declaration dated at or before the cluster's latest use expired renews
/// that use: the mode is renewed during a long partition by a new
/// declaration, and the reconciliation report a review cites exists only once
/// contact has returned, so a renewal is never held back by a review. A
/// declaration dated after the latest use expired, or any declaration after
/// [`Self::end_partition_mode`] ended the latest use because contact
/// returned, starts a new use, and is refused while any earlier use for that
/// cluster has not been reviewed (`OPS-121`, `CCA-022`). A review is refused while the cluster is in
/// partition mode, under this declaration or a renewal, and outstanding
/// reviews are listed by [`Self::outstanding_reviews`] (`CCA-022`). That the
/// cited report exists and covers the use is for the caller to check: this
/// controller holds only its digest.
#[derive(Debug, Default)]
pub struct PartitionModeController {
    authorized_operators: BTreeMap<PersonId, PublicKey>,
    review_roles: BTreeMap<PersonId, BTreeSet<ReviewRole>>,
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

    /// Lets a registered operator sign post-incident reviews in `role`
    /// (`OPS-121`, `CCA-022`).
    ///
    /// # Errors
    /// Returns [`PartitionModeError::UnknownOperator`] if `person` is not a
    /// registered operator.
    pub fn grant_review_role(
        &mut self,
        person: &PersonId,
        role: ReviewRole,
    ) -> Result<(), PartitionModeError> {
        if !self.authorized_operators.contains_key(person) {
            return Err(PartitionModeError::UnknownOperator);
        }
        self.review_roles
            .entry(person.clone())
            .or_default()
            .insert(role);
        Ok(())
    }

    fn key_of(&self, person: &PersonId) -> Option<KeyId> {
        self.authorized_operators.get(person).map(PublicKey::key_id)
    }

    /// Activates partition mode for `declaration.cluster_id` strictly after
    /// verifying at least 2 distinct authorized human signers (`OBS-161`).
    ///
    /// # Errors
    /// Returns [`PartitionModeError`] if metadata/TTL is invalid, any signature
    /// fails verification, or fewer than 2 distinct `PersonId`s with distinct
    /// keys signed. Returns [`PartitionModeError::PriorReviewOutstanding`] if
    /// the declaration does not renew the cluster's latest use of partition
    /// mode (it is dated after that use expired, or that use was ended by
    /// [`Self::end_partition_mode`]) and an earlier use for the cluster has not
    /// been reviewed.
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

        let mut verified_people = BTreeSet::new();
        let mut verified_keys = BTreeSet::new();

        for sig in signatures {
            let Some(pk) = self.authorized_operators.get(&sig.person) else {
                return Err(PartitionModeError::InvalidSignature);
            };
            pk.verify(&declaration.signing_transcript(&sig.person), &sig.signature)
                .map_err(|_| PartitionModeError::InvalidSignature)?;
            verified_people.insert(sig.person.clone());
            verified_keys.insert(pk.key_id());
        }

        let verified = verified_people.len().min(verified_keys.len());
        if verified < MIN_PARTITION_SIGNERS {
            return Err(PartitionModeError::InsufficientDistinctSigners { verified });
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
        if self.starts_unreviewed_use(&declaration) {
            return Err(PartitionModeError::PriorReviewOutstanding);
        }

        let record = PartitionReviewRecord {
            incident_id: declaration.incident_id.clone(),
            cluster_id: declaration.cluster_id.clone(),
            declared_by: verified_people.into_iter().collect(),
            declared_by_keys: verified_keys.into_iter().collect(),
            activated_at: now,
            expires_at: declaration.expires_at,
            ended_at: None,
            incident_commander_reviewed: None,
            security_reviewed: None,
            reconciliation_report: None,
        };
        self.review_log
            .insert(declaration.incident_id.clone(), record);
        self.active_partitions
            .insert(declaration.cluster_id.clone(), declaration);
        Ok(())
    }

    /// Whether `declaration` starts a new use of partition mode for its
    /// cluster while an earlier use there has not been reviewed (`OPS-121`,
    /// `CCA-022`).
    ///
    /// Only the cluster's latest use can be renewed, and only while the
    /// partition lasts: a declaration renews it if it is dated at or before
    /// that use expired, and none of the uses it continues can be reviewed
    /// until contact returns. A use that [`Self::end_partition_mode`] ended
    /// ended because contact returned, so no declaration renews it, however it
    /// is dated: two signers cannot date a new cut back into it to pass as a
    /// renewal. Uses on one cluster never overlap
    /// ([`PartitionModeError::PartitionAlreadyActive`]), so the latest is the
    /// one activated last.
    fn starts_unreviewed_use(&self, declaration: &PartitionDeclaration) -> bool {
        let uses = || {
            self.review_log
                .values()
                .filter(|rec| rec.cluster_id == declaration.cluster_id)
        };
        let renews = uses()
            .max_by_key(|rec| rec.activated_at.0)
            .is_some_and(|latest| {
                latest.ended_at.is_none() && declaration.declared_at.0 <= latest.expires_at.0
            });
        !renews && uses().any(|rec| !rec.is_review_complete())
    }

    /// Ends `cluster_id`'s partition mode at `now` because contact with the
    /// global tier has returned. The record keeps `now` as the end, so the
    /// post-use review can follow. The next partition needs a new
    /// declaration, which is accepted once this use has been reviewed.
    ///
    /// # Errors
    /// Returns [`PartitionModeError::NotInPartitionMode`] if the cluster is not
    /// in partition mode at `now`, and
    /// [`PartitionModeError::EndBeforeActivation`] if `now` is earlier than
    /// the mode's activation: a declaration may be dated before it is
    /// activated, but a use cannot end before it began (`CCA-022`).
    pub fn end_partition_mode(
        &mut self,
        cluster_id: &str,
        now: UnixMillis,
    ) -> Result<(), PartitionModeError> {
        let Some(activated_at) = self.partition_active_since(cluster_id, now) else {
            return Err(PartitionModeError::NotInPartitionMode);
        };
        if now.0 < activated_at.0 {
            return Err(PartitionModeError::EndBeforeActivation);
        }
        let Some(declaration) = self.active_partitions.remove(cluster_id) else {
            return Err(PartitionModeError::NotInPartitionMode);
        };
        if let Some(rec) = self.review_log.get_mut(&declaration.incident_id) {
            rec.ended_at = Some(now);
        }
        Ok(())
    }

    /// When the partition mode `cluster_id` is in at `now` was activated, or
    /// `None` if it is not in partition mode.
    #[must_use]
    pub fn partition_active_since(&self, cluster_id: &str, now: UnixMillis) -> Option<UnixMillis> {
        if !self.is_in_partition_mode(cluster_id, now) {
            return None;
        }
        let declaration = self.active_partitions.get(cluster_id)?;
        self.review_log
            .get(&declaration.incident_id)
            .map(|rec| rec.activated_at)
    }

    /// Whether any declaration for `cluster_id` had partition mode in force at
    /// `at`.
    fn cluster_in_mode_at(&self, cluster_id: &str, at: UnixMillis) -> bool {
        self.review_log
            .values()
            .any(|rec| rec.cluster_id == cluster_id && rec.was_in_force_at(at))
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
    /// Each reviewer must hold the review role they sign in
    /// ([`Self::grant_review_role`]), both must be dated after the mode ended
    /// ([`PartitionReviewRecord::mode_ended_at`]), never before it was
    /// activated, and no later than `now`, the cluster must not have been in
    /// partition mode, under any declaration, at either review time or at
    /// `now`, and both must cite the same reconciliation report, which may not
    /// be the all-zero digest (`CCA-022`). A reviewer is a different person,
    /// with a different key, from the other reviewer and from every declarer.
    ///
    /// # Errors
    /// Returns [`PartitionModeError`] if roles/metadata are invalid, a role was not granted,
    /// reviewers match each other or any operator who declared the incident (by person or by
    /// key), signatures fail verification under registered operators, a review is dated before
    /// the mode ended or was activated or after `now`, the reports differ or the report digest
    /// is all zeros, `incident_id` is unknown, or review is complete.
    pub fn record_post_use_review(
        &mut self,
        incident_id: &str,
        incident_commander_sig: &PartitionReviewSignature,
        security_reviewer_sig: &PartitionReviewSignature,
        now: UnixMillis,
    ) -> Result<&PartitionReviewRecord, PartitionModeError> {
        if incident_commander_sig.role != ReviewRole::IncidentCommander.as_str()
            || security_reviewer_sig.role != ReviewRole::SecurityReviewer.as_str()
        {
            return Err(PartitionModeError::MalformedDeclaration);
        }
        let commander_key = self.key_of(&incident_commander_sig.person);
        let security_key = self.key_of(&security_reviewer_sig.person);
        if incident_commander_sig.person == security_reviewer_sig.person
            || (commander_key.is_some() && commander_key == security_key)
        {
            return Err(PartitionModeError::SelfReviewDisallowed);
        }

        for (sig, role) in [
            (incident_commander_sig, ReviewRole::IncidentCommander),
            (security_reviewer_sig, ReviewRole::SecurityReviewer),
        ] {
            let Some(pk) = self.authorized_operators.get(&sig.person) else {
                return Err(PartitionModeError::InvalidSignature);
            };
            let transcript = post_use_review_transcript(
                incident_id,
                &sig.role,
                &sig.person,
                sig.reviewed_at,
                &sig.reconciliation_report,
            );
            pk.verify(&transcript, &sig.signature)
                .map_err(|_| PartitionModeError::InvalidSignature)?;
            if !self
                .review_roles
                .get(&sig.person)
                .is_some_and(|roles| roles.contains(&role))
            {
                return Err(PartitionModeError::ReviewRoleNotGranted);
            }
        }
        if incident_commander_sig.reconciliation_report
            != security_reviewer_sig.reconciliation_report
        {
            return Err(PartitionModeError::ReconciliationReportMismatch);
        }
        if incident_commander_sig.reconciliation_report == Sha256Digest::from_bytes([0; 32]) {
            return Err(PartitionModeError::MissingReconciliationReport);
        }

        let Some(rec) = self.review_log.get(incident_id) else {
            return Err(PartitionModeError::UnknownIncident);
        };
        if rec.is_review_complete() {
            return Err(PartitionModeError::ReviewAlreadyRecorded);
        }
        for (sig, key) in [
            (incident_commander_sig, &commander_key),
            (security_reviewer_sig, &security_key),
        ] {
            if rec.declared_by.contains(&sig.person)
                || key
                    .as_ref()
                    .is_some_and(|key| rec.declared_by_keys.contains(key))
            {
                return Err(PartitionModeError::SelfReviewDisallowed);
            }
        }
        let ended = rec.mode_ended_at();
        for sig in [incident_commander_sig, security_reviewer_sig] {
            if sig.reviewed_at.0 < ended.0
                || sig.reviewed_at.0 < rec.activated_at.0
                || sig.reviewed_at.0 > now.0
                || self.cluster_in_mode_at(&rec.cluster_id, sig.reviewed_at)
            {
                return Err(PartitionModeError::ReviewNotAfterModeEnded);
            }
        }
        if self.cluster_in_mode_at(&rec.cluster_id, now) {
            return Err(PartitionModeError::ReviewNotAfterModeEnded);
        }

        let Some(rec) = self.review_log.get_mut(incident_id) else {
            return Err(PartitionModeError::UnknownIncident);
        };
        rec.incident_commander_reviewed = Some(incident_commander_sig.person.clone());
        rec.security_reviewed = Some(security_reviewer_sig.person.clone());
        rec.reconciliation_report = Some(incident_commander_sig.reconciliation_report);
        Ok(rec)
    }

    /// Partition-mode uses that have ended without a complete review
    /// (`OPS-121`, `CCA-022`): what operations must chase. Until a cluster's
    /// uses are reviewed, its next use can only be a renewal
    /// ([`Self::activate_partition_mode`]).
    #[must_use]
    pub fn outstanding_reviews(&self, now: UnixMillis) -> Vec<&PartitionReviewRecord> {
        self.review_log
            .values()
            .filter(|rec| rec.mode_ended_at().0 <= now.0 && !rec.is_review_complete())
            .collect()
    }

    /// All partition-mode review records (`OPS-121`).
    #[must_use]
    pub fn review_records(&self) -> Vec<&PartitionReviewRecord> {
        self.review_log.values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_crypto::{SignatureAlgorithm, SigningKey};

    const T0: UnixMillis = UnixMillis(1_800_000_000_000);
    const INCIDENT: &str = "INC-2026-400";
    const REPORT: Sha256Digest = Sha256Digest::from_bytes([0x5a; 32]);

    fn at(seconds: u64) -> UnixMillis {
        T0.plus(Duration::from_secs(seconds))
    }

    fn operator(ctrl: &mut PartitionModeController, name: &str) -> (PersonId, SigningKey) {
        let person = PersonId::parse(name).unwrap();
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        ctrl.register_operator(person.clone(), key.public_key().clone());
        (person, key)
    }

    /// A review dated before the activation is refused even for a record
    /// whose end precedes its activation. `end_partition_mode` refuses to
    /// write such an end, so the record is edited here directly.
    #[test]
    fn a_review_dated_before_the_activation_is_refused() {
        let mut ctrl = PartitionModeController::new();
        let alice = operator(&mut ctrl, "person_alice");
        let bob = operator(&mut ctrl, "person_bob");
        let ic = operator(&mut ctrl, "person_ic");
        let sec = operator(&mut ctrl, "person_security");
        ctrl.grant_review_role(&ic.0, ReviewRole::IncidentCommander)
            .unwrap();
        ctrl.grant_review_role(&sec.0, ReviewRole::SecurityReviewer)
            .unwrap();
        let declaration = PartitionDeclaration {
            incident_id: INCIDENT.to_owned(),
            cluster_id: "cluster-ap".to_owned(),
            reason: "Link to the global tier is down".to_owned(),
            declared_at: T0,
            expires_at: at(3_600),
        };
        let signatures = [
            sign_partition_declaration(alice.0, &alice.1, &declaration).unwrap(),
            sign_partition_declaration(bob.0, &bob.1, &declaration).unwrap(),
        ];
        ctrl.activate_partition_mode(declaration, &signatures, at(600))
            .unwrap();
        // As `end_partition_mode` leaves the controller, with an earlier end.
        ctrl.active_partitions.clear();
        ctrl.review_log.get_mut(INCIDENT).unwrap().ended_at = Some(at(60));

        let sign = |who: &(PersonId, SigningKey), role: ReviewRole, when: UnixMillis| {
            sign_post_use_review(who.0.clone(), role.as_str(), when, REPORT, &who.1, INCIDENT)
                .unwrap()
        };
        let early = at(120);
        assert_eq!(
            ctrl.record_post_use_review(
                INCIDENT,
                &sign(&ic, ReviewRole::IncidentCommander, early),
                &sign(&sec, ReviewRole::SecurityReviewer, early),
                early,
            ),
            Err(PartitionModeError::ReviewNotAfterModeEnded)
        );
        let activated = at(600);
        assert!(
            ctrl.record_post_use_review(
                INCIDENT,
                &sign(&ic, ReviewRole::IncidentCommander, activated),
                &sign(&sec, ReviewRole::SecurityReviewer, activated),
                activated,
            )
            .unwrap()
            .is_review_complete()
        );
    }
}
