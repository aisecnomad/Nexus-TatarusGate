use serde::{Deserialize, Serialize};
use tatarus_approval::{
    ApprovalSubject, Approvers, ExclusionContext, PreviewBinding, RetryCaller, Ticket,
};
use tatarus_canon::{Limits, Value, canonical_bytes_of, parse};
use tatarus_core::{DataZone, Sha256Digest, Subject, TicketId, UnixMillis, UserHandle};
use tatarus_crypto::sha256;
use tatarus_registry::Registry;

use crate::{EntryKey, Error, MAX_ENTRY_BYTES, Owner, Provenance, Record, Session, Unavailable};

/// Registered tool whose approved invocation can promote reviewed memory.
const TOOL_NAME: &str = "memory.promote";

/// Approval metadata stored with the approved copy.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionProvenance {
    /// Scratchpad entry that was reviewed.
    pub source: EntryKey,
    /// SHA-256 of the exact authenticated source provenance.
    pub source_revision: Sha256Digest,
    /// Approval Verifier ticket for this promotion.
    pub ticket: TicketId,
    /// Canonical Approval Verifier subject commitment.
    pub approval_digest: Sha256Digest,
    /// Tenant-local owner or eligible group reviewer who signed the promotion.
    pub approver: UserHandle,
}

/// The binding recomputed from trusted source and destination data.
pub struct PromotionBinding {
    /// Exact arguments to display and sign in the Approval Verifier.
    pub arguments: Value,
    /// Commit-time preview hash for the exact original bytes.
    pub preview: PreviewBinding,
    revision: Sha256Digest,
}

impl PromotionBinding {
    /// Computes arguments and the preview binding from the stored record. The
    /// preview is canonical JSON with a single `text` field for the owner.
    ///
    /// # Errors
    /// Refuses malformed or unauthenticated record bytes.
    pub fn for_record(source: &Record, destination: &EntryKey) -> Result<Self, Error> {
        if source.text.len() > MAX_ENTRY_BYTES
            || source.text.is_empty()
            || sha256(source.text.as_bytes()) != source.provenance.digest
        {
            return Err(Error::Hidden);
        }
        #[derive(Serialize)]
        struct Arguments<'a> {
            source: &'a EntryKey,
            destination: &'a EntryKey,
            reviewed_revision: Sha256Digest,
            content_digest: Sha256Digest,
        }
        #[derive(Serialize)]
        struct Preview<'a> {
            text: &'a str,
        }
        let revision = sha256(&canonical_bytes_of(&source.provenance).map_err(|_| Unavailable)?);
        let arguments = canonical_bytes_of(&Arguments {
            source: &source.provenance.key,
            destination,
            reviewed_revision: revision,
            content_digest: source.provenance.digest,
        })
        .map_err(|_| Unavailable)?;
        let preview =
            canonical_bytes_of(&Preview { text: &source.text }).map_err(|_| Unavailable)?;
        Ok(Self {
            arguments: parse(&arguments, &Limits::new(4096, 16, 128)).map_err(|_| Unavailable)?,
            preview: PreviewBinding::Digest {
                digest: sha256(&preview),
                enforced_at_commit: true,
            },
            revision,
        })
    }
}

/// Exact source, destination and standing Approval Verifier inputs.
pub struct PromotionRequest<'a> {
    /// Scratchpad entry chosen by the request.
    pub source: &'a EntryKey,
    /// Exact curated destination chosen by the request.
    pub destination: &'a EntryKey,
    /// Subject recomputed by the trusted current route and policy adapter.
    pub subject: &'a ApprovalSubject,
    /// Authenticated ticket from the signed Approval Verifier workflow.
    pub ticket: &'a mut Ticket,
    /// Current trusted approval credential registry.
    pub registry: &'a Registry,
    /// Current trusted exclusions and revocation facts.
    pub exclusions: &'a ExclusionContext,
}

impl PromotionRequest<'_> {
    pub(crate) fn verify(
        &mut self,
        session: &Session<'_>,
        source: &Record,
        now: UnixMillis,
    ) -> Result<PromotionProvenance, Error> {
        let binding = PromotionBinding::for_record(source, self.destination)?;
        if self.ticket.tenant() != session.tenant
            || self.subject.tool.as_str() != TOOL_NAME
            || self.subject.backend != self.destination.partition.store
            || self.subject.arguments != binding.arguments
            || self.subject.preview != binding.preview
            || &self.subject.sub != session.subject
        {
            return Err(Error::Denied);
        }
        let caller = RetryCaller {
            sub: session.subject,
            actor: session.actor,
            txn: session.tree,
        };
        // The requester can use a different workload from the source writer.
        // Include both ends in the verifier's registry and quorum checks.
        let mut team_exclusions;
        let exclusions = if matches!(self.destination.partition.owner, Owner::Team(_)) {
            team_exclusions = self.exclusions.clone();
            team_exclusions
                .linked_actor_chains
                .push(source.provenance.actor.clone());
            match &source.provenance.writer {
                Subject::Service(service) => {
                    team_exclusions.linked_actor_chains.push(service.clone());
                }
                Subject::User(user) => {
                    team_exclusions.linked_subjects.insert(user.clone());
                }
            }
            &team_exclusions
        } else {
            self.exclusions
        };
        self.ticket
            .verify_for_engine(self.subject, caller, self.registry, exclusions, now)
            .map_err(|_| Error::Denied)?;
        // Standing, revocation, the signed digest, chain exclusions and
        // every required quorum were checked by verify_for_engine above.
        // A signature for an unrelated rule cannot authorize a team copy.
        let owner = &self.destination.partition.owner;
        let approver = self
            .ticket
            .approvals_by_rule()
            .iter()
            .find_map(|(rule, approvals)| {
                let hold = self.ticket.holds().get(rule)?;
                approvals.values().find_map(|approval| {
                    let person = self.registry.approver_by_person(&approval.person)?;
                    let user = person.user.as_ref().filter(|_| !person.revoked)?;
                    match (owner, &hold.approvers) {
                        (Owner::Personal(expected), _)
                            if user == expected && session.subject.as_user() == Some(expected) =>
                        {
                            Some(user.clone())
                        }
                        (Owner::Team(expected), Approvers::Group { group, .. })
                            if expected == group
                                && source.provenance.writer.as_user() != Some(user)
                                && session.subject.as_user() != Some(user) =>
                        {
                            Some(user.clone())
                        }
                        _ => None,
                    }
                })
            })
            .ok_or(Error::Denied)?;
        Ok(PromotionProvenance {
            source: self.source.clone(),
            source_revision: binding.revision,
            ticket: self.ticket.ticket_id().clone(),
            approval_digest: *self.ticket.h(),
            approver,
        })
    }
}

/// Verified input to the store's atomic promotion operation.
pub struct PromotionCommit<'a> {
    pub(crate) source: &'a Provenance,
    pub(crate) destination: &'a Record,
    pub(crate) valid_until: UnixMillis,
}

impl<'a> PromotionCommit<'a> {
    /// Exact source snapshot that must still be present.
    pub const fn source(&self) -> &'a Provenance {
        self.source
    }

    /// Approved Zone 2 copy to store.
    pub const fn destination(&self) -> &'a Record {
        self.destination
    }

    /// Exclusive deadline covering both source retention and the approval.
    pub const fn valid_until(&self) -> UnixMillis {
        self.valid_until
    }
}

pub(crate) const PROMOTED_ZONE: DataZone = DataZone::Zone2;
