//! Task-grant issuance and verification (ADR 0030).
//!
//! An owner signs a grant subject in its own WebAuthn ceremony. An ordinary
//! call approval cannot be reused as a grant. For a workflow, the record
//! system and the workflow sign the same full subject in distinct domains.
//! A workflow cannot substitute model output for the attested values.

use std::fmt;

use tatarus_canon::{Limits, canonical_bytes_of, parse, to_canonical_string};
use tatarus_core::{
    GrantBound, GrantClause, GrantIssuer, GrantProof, GrantSelector, PersonId, RuleId,
    Sha256Digest, SignedTaskGrant, SpiffeId, Subject, TaskGrant, TicketId, Txn, UnixMillis,
};
use tatarus_crypto::{Signer, random::random_array, sha256};
use tatarus_registry::{CredentialId, Registry};

use crate::{
    AssertionResponse, CHALLENGE_TTL, Ceremony, ChallengeId, MAX_DISPLAY_ARGUMENTS,
    MAX_DISPLAY_FIELD_CHARS, RelyingParty, SanitizedText, sanitize_display_text, verify_assertion,
};

const WORKFLOW: &[u8] = b"tatarusgate/task-grant/workflow/v1\0";
const RECORD: &[u8] = b"tatarusgate/task-grant/record/v1\0";

/// A failure to verify task authority. No argument or credential bytes are exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    /// The clock lies outside the validity or challenge interval.
    #[error("task grant or owner challenge is not current")]
    Time,
    /// The signed Registry differs or the agent is unknown.
    #[error("task grant does not belong to this Registry or agent")]
    Registry,
    /// A clause cannot be checked or shown without loss.
    #[error("invalid task grant subject")]
    Subject,
    /// Owner or workflow is not eligible.
    #[error("unregistered or ineligible task-grant issuer")]
    Issuer,
    /// A workflow field, mapping or record-system attestation is missing.
    #[error("unverified task-grant input provenance")]
    Provenance,
    /// A signature did not verify or the proof is for another kind of issuer.
    #[error("invalid task-grant proof")]
    Proof,
    /// Randomness or signing failed.
    #[error("task-grant cryptographic operation failed")]
    Crypto,
}

/// A verified statement. This type cannot be deserialized or assembled by
/// the requester. A caller still checks its scope on every proposed use.
#[derive(Clone)]
pub struct VerifiedTaskGrant {
    record: SignedTaskGrant,
    digest: Sha256Digest,
}

impl fmt::Debug for VerifiedTaskGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedTaskGrant")
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

impl VerifiedTaskGrant {
    /// Independently verify an issued statement against the local Registry.
    /// The relying party is trusted verifier configuration. At initial owner
    /// enrollment use [`OwnerGrantTicket::approve`] to check the live challenge
    /// and stored authenticator counter.
    ///
    /// # Errors
    /// Refuses invalid, ineligible, mismatched or expired statements.
    pub fn verify(
        record: SignedTaskGrant,
        registry: &Registry,
        rp: &RelyingParty,
        now: UnixMillis,
    ) -> Result<Self, GrantError> {
        match &record.proof {
            GrantProof::Owner { .. } => verify_owner(record, registry, rp, 0, now).map(|v| v.0),
            GrantProof::Workflow { .. } => Self::verify_workflow(record, registry, now),
        }
    }

    /// Verify both independent signatures and every approved field mapping.
    ///
    /// # Errors
    /// Refuses invalid grants and unregistered inputs.
    pub fn verify_workflow(
        record: SignedTaskGrant,
        registry: &Registry,
        now: UnixMillis,
    ) -> Result<Self, GrantError> {
        let GrantProof::Workflow {
            provenance,
            signature,
        } = &record.proof
        else {
            return Err(GrantError::Proof);
        };
        let (entry, digest) = check_provenance(&record.subject, registry, now, provenance)?;
        entry
            .public_key
            .verify(&message(WORKFLOW, &digest), signature)
            .map_err(|_| GrantError::Proof)?;
        Ok(Self { record, digest })
    }

    /// Exact issued statement for the Receipt WAL.
    #[must_use]
    pub const fn record(&self) -> &SignedTaskGrant {
        &self.record
    }

    /// Immutable signed grant.
    #[must_use]
    pub const fn subject(&self) -> &TaskGrant {
        &self.record.subject
    }

    /// SHA-256 of the RFC 8785 subject, including the ticket nonce.
    #[must_use]
    pub const fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// Signed Registry snapshot used at verification.
    #[must_use]
    pub const fn registry_digest(&self) -> Sha256Digest {
        self.subject().registry_digest
    }

    /// Exact delegation tree.
    #[must_use]
    pub const fn txn(&self) -> &Txn {
        &self.subject().txn
    }

    /// Inclusive start of the task grant.
    #[must_use]
    pub const fn issued_at(&self) -> UnixMillis {
        self.subject().issued_at
    }

    /// Exclusive deadline.
    #[must_use]
    pub const fn expires_at(&self) -> UnixMillis {
        self.subject().expires_at
    }

    /// Every matching clause restricts the proposed call.
    #[must_use]
    pub fn clauses(&self) -> &[GrantClause] {
        &self.subject().clauses
    }

    /// Check caller and time at use. The decision path also compares
    /// [`Self::registry_digest`] with its current snapshot.
    #[must_use]
    pub fn applies_to(&self, txn: &Txn, sub: &Subject, actor: &SpiffeId, now: UnixMillis) -> bool {
        self.txn() == txn
            && &self.subject().sub == sub
            && &self.subject().actor == actor
            && self.issued_at() <= now
            && now < self.expires_at()
    }
}

fn canonical_value(value: &str) -> bool {
    parse(value.as_bytes(), &Limits::DEFAULT)
        .is_ok_and(|parsed| to_canonical_string(&parsed) == value)
}

fn check_subject(
    grant: &TaskGrant,
    registry: &Registry,
    now: UnixMillis,
) -> Result<Sha256Digest, GrantError> {
    if grant.registry_digest != *registry.digest()
        || registry.agent_by_spiffe_id(&grant.actor).is_none()
    {
        return Err(GrantError::Registry);
    }
    // Bound grant lifetime so a compromised issuer or misconfigured ceremony
    // cannot mint an effectively immortal task grant.
    const MAX_TASK_GRANT_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1_000;
    let ttl_ms = grant
        .expires_at
        .as_millis()
        .checked_sub(grant.issued_at.as_millis())
        .ok_or(GrantError::Time)?;
    if grant.issued_at > now
        || now >= grant.expires_at
        || ttl_ms <= 0
        || ttl_ms > MAX_TASK_GRANT_TTL_MS
    {
        return Err(GrantError::Time);
    }
    if grant.clauses.len() > MAX_DISPLAY_ARGUMENTS {
        return Err(GrantError::Subject);
    }
    for clause in &grant.clauses {
        if clause.argument.is_empty()
            || clause.argument.len() > 256
            || !clause.argument.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(GrantError::Subject);
        }
        let valid = match &clause.bound {
            GrantBound::Equals(value) => canonical_value(value),
            GrantBound::OneOf(values) => {
                !values.is_empty() && values.iter().all(|v| canonical_value(v))
            }
            GrantBound::MaxMinorUnits { window_ms, .. } => *window_ms > 0,
            GrantBound::Unbounded => true,
        };
        if !valid {
            return Err(GrantError::Subject);
        }
        display_clause(clause)?;
    }
    Ok(sha256(
        &canonical_bytes_of(grant).map_err(|_| GrantError::Subject)?,
    ))
}

fn display_clause(clause: &GrantClause) -> Result<SanitizedText, GrantError> {
    let bytes = canonical_bytes_of(clause).map_err(|_| GrantError::Subject)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| GrantError::Subject)?;
    let view = sanitize_display_text(text, MAX_DISPLAY_FIELD_CHARS);
    if view.truncated() || view.replaced_dangerous_chars() > 0 {
        return Err(GrantError::Subject);
    }
    Ok(view)
}

fn owner(registry: &Registry, sub: &Subject) -> Result<PersonId, GrantError> {
    let approver = match sub {
        Subject::User(user) => registry
            .approvers()
            .iter()
            .find(|a| a.user.as_ref() == Some(user)),
        Subject::Service(id) => registry
            .agent_by_spiffe_id(id)
            .and_then(|agent| registry.approver_by_person(&agent.owner)),
    };
    approver
        .filter(|entry| !entry.revoked)
        .map(|entry| entry.person.clone())
        .ok_or(GrantError::Issuer)
}

/// A one-use owner approval ticket. The service supplies the authenticated
/// identities, time and Registry. Only the clauses are a model proposal.
pub struct OwnerGrantTicket {
    grant: TaskGrant,
    challenge: ChallengeId,
    digest: Sha256Digest,
}

impl OwnerGrantTicket {
    /// Bind the proposed clauses to the tree and resolve its owner independently.
    ///
    /// # Errors
    /// Refuses an unknown owner, invalid proposal, expired deadline or RNG failure.
    pub fn open(
        registry: &Registry,
        txn: Txn,
        sub: Subject,
        actor: SpiffeId,
        now: UnixMillis,
        expires_at: UnixMillis,
        clauses: Vec<GrantClause>,
    ) -> Result<Self, GrantError> {
        let grant = TaskGrant {
            txn,
            actor,
            issuer: GrantIssuer::Owner(owner(registry, &sub)?),
            sub,
            issued_at: now,
            expires_at,
            registry_digest: *registry.digest(),
            nonce: TicketId::from_random(random_array().map_err(|_| GrantError::Crypto)?),
            clauses,
        };
        let digest = check_subject(&grant, registry, now)?;
        let challenge = ChallengeId::from_bytes(random_array().map_err(|_| GrantError::Crypto)?);
        Ok(Self {
            grant,
            challenge,
            digest,
        })
    }

    /// Exact subject, including the deadline and caller, shown to the owner.
    #[must_use]
    pub const fn subject(&self) -> &TaskGrant {
        &self.grant
    }

    /// Render every proposed clause, explicitly marking all input as a
    /// proposal. No truncation or invisible formatting can change the view.
    ///
    /// # Errors
    /// Refuses a proposal that cannot be displayed in full.
    pub fn proposed_clauses(&self) -> Result<Vec<SanitizedText>, GrantError> {
        self.grant
            .clauses
            .iter()
            .map(|clause| {
                let text = display_clause(clause)?;
                Ok(sanitize_display_text(
                    &format!("Proposed by agent — {text}"),
                    MAX_DISPLAY_FIELD_CHARS.saturating_add(32),
                ))
            })
            .collect()
    }

    /// Server-generated challenge identifier and signed subject digest.
    #[must_use]
    pub const fn challenge(&self) -> (ChallengeId, Sha256Digest) {
        (self.challenge, self.digest)
    }

    /// Consume the challenge, returning the grant and new authenticator
    /// counter for storage on successful verification.
    ///
    /// # Errors
    /// Rejects an expired challenge, wrong owner, replayed counter or bad assertion.
    pub fn approve(
        self,
        registry: &Registry,
        rp: &RelyingParty,
        response: &AssertionResponse<'_>,
        stored_sign_count: u32,
        now: UnixMillis,
    ) -> Result<(VerifiedTaskGrant, u32), GrantError> {
        if now.since(self.grant.issued_at) > CHALLENGE_TTL {
            return Err(GrantError::Time);
        }
        let record = SignedTaskGrant {
            subject: self.grant,
            proof: GrantProof::Owner {
                challenge_id: *self.challenge.as_bytes(),
                credential_id: response.credential_id.to_owned(),
                authenticator_data: response.authenticator_data.to_vec(),
                client_data_json: response.client_data_json.to_vec(),
                signature: response.signature.to_vec(),
            },
        };
        verify_owner(record, registry, rp, stored_sign_count, now)
    }
}

fn verify_owner(
    record: SignedTaskGrant,
    registry: &Registry,
    rp: &RelyingParty,
    stored_sign_count: u32,
    now: UnixMillis,
) -> Result<(VerifiedTaskGrant, u32), GrantError> {
    let digest = check_subject(&record.subject, registry, now)?;
    let GrantProof::Owner {
        challenge_id,
        credential_id,
        authenticator_data,
        client_data_json,
        signature,
    } = &record.proof
    else {
        return Err(GrantError::Proof);
    };
    let expected = owner(registry, &record.subject.sub)?;
    let id = CredentialId::parse(credential_id).map_err(|_| GrantError::Issuer)?;
    let (entry, credential) = registry
        .approver_by_credential_id(&id)
        .ok_or(GrantError::Issuer)?;
    if entry.person != expected
        || record.subject.issuer != GrantIssuer::Owner(expected)
        || credential.enrolled_at > record.subject.issued_at
    {
        return Err(GrantError::Issuer);
    }
    let ceremony = Ceremony {
        challenge_id: ChallengeId::from_bytes(*challenge_id),
        h: &digest,
        rule_id: &RuleId::parse("platform::task-grant-owner").map_err(|_| GrantError::Subject)?,
    };
    let assertion = verify_assertion(
        rp,
        entry,
        credential,
        stored_sign_count,
        &ceremony,
        &AssertionResponse {
            credential_id,
            authenticator_data,
            client_data_json,
            signature,
        },
    )
    .map_err(|_| GrantError::Proof)?;
    Ok((VerifiedTaskGrant { record, digest }, assertion.sign_count()))
}

fn message(domain: &[u8], digest: &Sha256Digest) -> Vec<u8> {
    [domain, digest.as_bytes()].concat()
}

fn check_provenance<'a>(
    subject: &TaskGrant,
    registry: &'a Registry,
    now: UnixMillis,
    provenance: &[u8],
) -> Result<(&'a tatarus_registry::WorkflowEntry, Sha256Digest), GrantError> {
    let digest = check_subject(subject, registry, now)?;
    let GrantIssuer::Workflow {
        workflow,
        record,
        sources,
    } = &subject.issuer
    else {
        return Err(GrantError::Issuer);
    };
    let entry = registry.workflow(workflow).ok_or(GrantError::Issuer)?;
    if sources.len() != subject.clauses.len() || *record == Sha256Digest::from_bytes([0; 32]) {
        return Err(GrantError::Provenance);
    }
    for (clause, source) in subject.clauses.iter().zip(sources) {
        let GrantSelector::Tool { backend, tool } = &clause.selector else {
            return Err(GrantError::Provenance);
        };
        if clause.bound == GrantBound::Unbounded
            || !entry.may_issue_task_grants.iter().any(|mapping| {
                &mapping.backend == backend
                    && &mapping.tool == tool
                    && mapping.argument == clause.argument
                    && mapping.field == source.field
                    && mapping.origin == source.origin
            })
        {
            return Err(GrantError::Provenance);
        }
    }
    entry
        .provenance_key
        .verify(&message(RECORD, &digest), provenance)
        .map_err(|_| GrantError::Provenance)?;
    Ok((entry, digest))
}

/// Bytes the system of record signs after checking every mapping and value
/// against its own structured record. The workflow cannot sign for it.
///
/// # Errors
/// Returns an error for a subject that cannot be encoded exactly.
pub fn record_attestation_bytes(subject: &TaskGrant) -> Result<Vec<u8>, GrantError> {
    let canonical = canonical_bytes_of(subject).map_err(|_| GrantError::Subject)?;
    Ok(message(RECORD, &sha256(&canonical)))
}

/// Issue a reviewed workflow grant only after validating record provenance.
/// The signer stays in the workflow. The Engine verifies the returned record
/// with [`VerifiedTaskGrant::verify_workflow`] under its own trust roots.
///
/// # Errors
/// Rejects wrong keys, unauthorized field mappings and missing evidence.
pub fn issue_workflow_grant(
    subject: TaskGrant,
    provenance: Vec<u8>,
    signer: &dyn Signer,
    registry: &Registry,
    now: UnixMillis,
) -> Result<SignedTaskGrant, GrantError> {
    let (entry, digest) = check_provenance(&subject, registry, now, &provenance)?;
    if signer.key_id() != entry.public_key.key_id() {
        return Err(GrantError::Issuer);
    }
    let signature = signer
        .sign(&message(WORKFLOW, &digest))
        .map_err(|_| GrantError::Crypto)?;
    Ok(SignedTaskGrant {
        subject,
        proof: GrantProof::Workflow {
            provenance,
            signature,
        },
    })
}
