//! Read one overdue receipt in custody under a separate, case-specific grant.
//! Hold administration itself grants no read access.

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Namespace, OperationId, PersonId, Sha256Digest, UnixMillis};
use tatarus_crypto::{PublicKey, dsse, sha256};

use super::holds::{Current, MAX_SIGNING_AGE};
use super::{Archive, ReceiptEnvelopePayload, Refused, Retention};

/// A signed custody request cannot be used as a hold order.
pub const READ_TYPE: &str = "application/vnd.tatarusgate.audit.custody-read.v1+json";
const LIMITS: Limits = Limits::new(8192, 12, 128);

/// One grant resolved independently for the authenticated person. Never
/// accept a grant, verification key or case entitlement from the request.
pub struct ReaderGrant {
    /// Unique enrolment, replaced on revocation or rotation.
    pub id: OperationId,
    /// Tenant of this specific case.
    pub tenant: Namespace,
    /// Sole authorized hold case.
    pub case: OperationId,
    /// Authenticated reader.
    pub person: PersonId,
    /// Enrolled request-signing key.
    pub key: PublicKey,
    /// Inclusive start of authorization.
    pub from: UnixMillis,
    /// Exclusive expiry.
    pub until: UnixMillis,
}

/// Signed, one-use request bound to one object and hold history.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Unique read operation for the recording transaction.
    pub operation: OperationId,
    /// Current reader enrolment.
    pub grant: OperationId,
    /// Authorized reader.
    pub person: PersonId,
    /// Owning tenant.
    pub tenant: Namespace,
    /// Active hold covering the exact object.
    pub case: OperationId,
    /// Required current hold head.
    pub head: Sha256Digest,
    /// Canonical countersigned checkpoint digest.
    pub checkpoint: Sha256Digest,
    /// Exact sequence under that checkpoint.
    pub sequence: u64,
    /// Beginning of the five-minute request window.
    pub issued_at: UnixMillis,
}

/// One read receipt. The storage transaction must verify the grant and hold
/// head are still current, reject reused operations and record before release.
pub struct ReadReceipt {
    /// Verified request carrying the exact authorization scope.
    pub request: Request,
    /// Digest of the signed read request.
    pub evidence: Sha256Digest,
    /// Content commitment of the verified receipt.
    pub receipt_hash: Sha256Digest,
    /// Trusted evaluation time.
    pub at: UnixMillis,
}

impl Archive<'_> {
    /// Release to the authenticated reader only after the read is durably
    /// recorded. A failed acknowledgement requires reconciling the operation.
    ///
    /// # Errors
    /// Refuses stale, misplaced, unauthenticated, out-of-case or unrecorded
    /// reads. An ordinary restore never invokes this path.
    pub fn read_held(
        &self,
        signed: &[u8],
        ciphertext: &[u8],
        grant: &ReaderGrant,
        current: &Current<'_>,
        record_once: impl FnOnce(&ReadReceipt) -> Result<(), Refused>,
    ) -> Result<ReceiptEnvelopePayload, Refused> {
        let envelope: dsse::Envelope = parse_as(signed, &LIMITS).map_err(|_| Refused)?;
        if envelope.payload_type != READ_TYPE || envelope.signatures.len() != 1 {
            return Err(Refused);
        }
        let proof = dsse::verify(
            &envelope,
            &|id| (*id == grant.key.key_id()).then(|| grant.key.clone()),
            4096,
        )
        .map_err(|_| Refused)?;
        let request: Request = parse_as(proof.payload(), &LIMITS).map_err(|_| Refused)?;
        if canonical_bytes_of(&request).map_err(|_| Refused)? != proof.payload()
            || request.tenant != self.replica.tenant
            || request.tenant != grant.tenant
            || request.case != grant.case
            || request.person != grant.person
            || request.grant != grant.id
            || request.checkpoint != self.anchor
            || Some(request.head) != current.journal.head
            || request.issued_at <= UnixMillis::EPOCH
            || request.issued_at < grant.from
            || request.issued_at > current.now
            || current.now >= grant.until
            || current.now >= request.issued_at.plus(MAX_SIGNING_AGE)
        {
            return Err(Refused);
        }
        let (receipt, status) = self.open(request.sequence, ciphertext, current)?;
        if status != Retention::Held
            || !current
                .journal
                .covers(&request.case, &receipt.body.sub, &receipt.body.txn)
        {
            return Err(Refused);
        }
        record_once(&ReadReceipt {
            request,
            evidence: sha256(signed),
            receipt_hash: receipt.receipt_hash,
            at: current.now,
        })?;
        Ok(receipt)
    }
}
