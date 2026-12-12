//! Expired watch-period key retirement, independent of the database reader.

use super::{
    Approver, BTreeMap, Clock, Custody, DB_DEADLINE, Deserialize, Future, KeyId, MAX_GRANT_LIFE,
    Namespace, OperationId, PeerIdentity, Period, Schedule, Serialize, Sha256Digest, SpiffeId,
    UnixMillis, WatchError, approved, enrollment, sha256, timeout,
};

/// A search approval is never a destruction approval.
pub const RETIRE_TYPE: &str = "application/vnd.tatarusgate.watch.retire.v1+json";

/// Sign the complete immutable period, including its two key purposes and cutoff.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// Idempotency key for the custody transaction.
    pub operation: OperationId,
    /// Authenticated operator service.
    pub operator: SpiffeId,
    /// Exact owner of the keys.
    pub tenant: Namespace,
    /// Exact control-room jurisdiction.
    pub jurisdiction: Namespace,
    /// Full approved period, never a caller-supplied free-form KMS locator.
    pub period: Period,
    /// Earliest allowed submission.
    pub issued_at: UnixMillis,
    /// Exclusive expiry for submitting the request.
    pub expires_at: UnixMillis,
}

/// An opaque reference to durable control-room evidence. No keys or subjects.
#[derive(Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Exact signed request the custody service processed.
    pub request: Sha256Digest,
    /// Digest of its independently retained destruction attestation.
    pub attestation: Sha256Digest,
}

/// Restricted capability of the retirement worker only. The service must
/// independently verify the signed approval and retention/hold state at commit,
/// bind operation to request, and durably audit *both* secret retirements.
/// Replaying a committed request returns its original receipt. Partial destruction,
/// pending replication or missing backup evidence must never return success.
pub trait RetirementCustody: Custody {
    /// Submit or resolve one exact transaction under the remaining grant lifetime.
    fn retire(
        &self,
        grant: &Grant,
        signed: &[u8],
    ) -> impl Future<Output = Result<Receipt, WatchError>> + Send;
}

/// Admin-owned policy and credentials, separate from event intake and searches.
pub struct Worker<K> {
    schedule: Schedule,
    operator: SpiffeId,
    roster: BTreeMap<KeyId, Approver>,
    custody: K,
}

impl<K: RetirementCustody> Worker<K> {
    /// Configure a separately enrolled retirement quorum.
    ///
    /// # Errors
    /// Rejects ambiguous or unbounded enrollments.
    pub fn new(
        schedule: Schedule,
        operator: SpiffeId,
        approvers: Vec<Approver>,
        custody: K,
    ) -> Result<Self, WatchError> {
        Ok(Self {
            schedule,
            operator,
            roster: enrollment(approvers)?,
            custody,
        })
    }

    /// Retire only a period due in the current immutable schedule. A timeout or
    /// failed read-back leaves an unknown outcome. Reconcile the same operation.
    ///
    /// # Errors
    /// Rejects invalid authority, mismatched receipts or still-resolvable keys.
    pub async fn retire(
        &self,
        peer: &PeerIdentity,
        clock: &dyn Clock,
        signed: &[u8],
    ) -> Result<Receipt, WatchError> {
        let grant: Grant = approved(&self.roster, signed, RETIRE_TYPE)?;
        let now = clock.now();
        if peer.is_expired_at(now)
            || peer.spiffe_id() != &self.operator
            || grant.operator != self.operator
            || grant.tenant != self.schedule.tenant
            || grant.jurisdiction != self.schedule.jurisdiction
            || grant.issued_at < grant.period.destroy_at
            || now < grant.issued_at
            || now >= grant.expires_at
            || grant.expires_at > grant.issued_at.plus(MAX_GRANT_LIFE)
            || !self
                .schedule
                .due_for_destruction(now)
                .any(|p| p == &grant.period)
        {
            return Err(WatchError::Denied);
        }
        timeout(DB_DEADLINE, async {
            let receipt = self.custody.retire(&grant, signed).await?;
            if receipt.request != sha256(signed)
                || self
                    .custody
                    .period(&grant.tenant, &grant.jurisdiction, &grant.period.key)
                    .await?
                    .is_some()
            {
                return Err(WatchError::Evidence);
            }
            Ok(receipt)
        })
        .await
        .map_err(|_| WatchError::Unavailable)?
    }
}
